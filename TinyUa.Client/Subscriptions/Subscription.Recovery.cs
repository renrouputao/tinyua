using TinyUa.Client.Services;
using TinyUa.Core.Logging;
using TinyUa.Core.Types;

namespace TinyUa.Client.Subscriptions;

public partial class Subscription
{
    private volatile bool _historyLost;
    private volatile HashSet<uint>? _refreshPending;
    private long _refreshedItemCount;
    // Index existing Wait queue entries, including producers blocked on capacity.
    // A late response can arrive locally while the server evicts its replay copy.
    private readonly Dictionary<uint, DispatchItem> _queuedNotifications = new();

    private NotificationMessage? QueuedMessage(uint sequence)
        => _queuedNotifications.GetValueOrDefault(sequence)?.PublishResponse?.Parameters.NotificationMessage;

    private uint NextAvailable(uint missing, uint current, uint[] available)
    {
        uint next = current;
        foreach (var seq in _queuedNotifications.Keys)
            if (seq != 0 && IsNewer(seq, missing) && IsNewer(next, seq)) next = seq;
        foreach (var seq in available)
            if (seq != 0 && IsNewer(seq, missing) && IsNewer(next, seq)) next = seq;
        return next;
    }

    private async ValueTask DispatchLiveAsync(DispatchItem item)
    {
        var response = item.PublishResponse!;
        try
        {
            await FillGapAsync(response, item.Generation).ConfigureAwait(false);
            HandlePublishResponse(response, item.Generation);
            if (_refreshPending != null && !response.Parameters.MoreNotifications)
                await RefreshCurrentValuesAsync(item.Generation, false, _dispatchCancellation.Token).ConfigureAwait(false);
        }
        finally
        {
            lock (_lock)
            {
                if (_queuedNotifications.GetValueOrDefault(item.SequenceNumber) == item)
                    _queuedNotifications.Remove(item.SequenceNumber);
            }
        }
    }

    /// <summary>Current-value callbacks supplied by Read after missing history, excluding Publish and Republish.</summary>
    public long RefreshedItemCount => Interlocked.Read(ref _refreshedItemCount);

    internal bool NeedsRefresh => _failedSequence != 0 || _refreshPending != null;

    internal bool BelongsTo(NodeId? session) { lock (_lock) return ReferenceEquals(_sessionId, session); }

    private uint[] _transferHistory = [];

    internal uint NextTransferredSequence(uint missing)
    {
        lock (_lock)
        {
            uint next = 0;
            // A transferred retransmission queue can have holes. Choose the nearest
            // available successor, including across UInt32 rollover.
            foreach (var sequence in _transferHistory)
            {
                if (sequence != 0 && IsNewer(sequence, missing) && (next == 0 || IsNewer(next, sequence)))
                    next = sequence;
            }
            if (next == 0) _transferHistory = [];
            return next;
        }
    }

    internal void AdoptTransfer(NodeId? session, uint[] available)
    {
        lock (_lock)
        {
            if (!CanReuse) return;
            _sessionId = session;
            _transferHistory = available;
            _acknowledgementsInFlight.Clear();
            _acknowledgements.Clear();
            foreach (var sequence in available)
                if (sequence != 0 && !IsNewer(sequence, _lastDeliveredSequence))
                    _acknowledgements.Add(sequence);
        }
    }

    internal bool HasPendingRecoveryWork
    {
        get { lock (_lock) return NeedsRefresh || _queuedNotifications.Count != 0; }
    }

    internal Task<NotificationMessage> RequestRepublishAsync(uint sequence, CancellationToken ct)
        => _router.RepublishAsync(SubscriptionId, sequence, ct);

    internal Task EnqueueRefreshAsync(Exception? error, CancellationToken ct)
    {
        var completion = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var item = new DispatchItem(error, ct, completion) { Generation = Volatile.Read(ref _generation) };
        return EnqueueRecoveryAsync(item, completion, ct);
    }

    // Called under _lock. A lost message can have contained any handle. Subsequent
    // notifications remove their own handles before the worker reads the remainder.
    private void BeginRefresh()
    {
        _historyLost = true;
        _failedSequence = 0;
        _refreshPending = new HashSet<uint>(MonitoredItems.Keys);
    }

    private void ReportGap(uint missing, uint current)
    {
        var gap = new UaException(0x807B0000, $"Subscription {SubscriptionId}: missing notification {missing} before {current}.");
        _logger.LogWarning(gap.Message);
        RaisePublishError(gap);
    }

    private void ObserveKeepAliveSequence(uint sequence, int? generation)
    {
        // A keep-alive announces the next data sequence. Never acknowledge it.
        if (sequence == 0 || _router == null || _dispatchOptions.OverflowPolicy != NotificationOverflowPolicy.Wait) return;
        uint missing;
        lock (_lock)
        {
            if (!CanReuse || generation.HasValue && generation.Value != _generation) return;
            missing = NextSequence(_lastDeliveredSequence);
            if (sequence == missing || !IsNewer(sequence, missing)) return;
            BeginRefresh();
            _lastDeliveredSequence = sequence == 1 ? uint.MaxValue : sequence - 1;
        }
        ReportGap(missing, sequence);
    }

    private async Task FinishRecoveryAsync(DispatchItem item)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(item.RecoveryToken, _dispatchCancellation.Token);
        lifetime.Token.ThrowIfCancellationRequested();
        lock (_lock)
        {
            if (!CanReuse || item.Generation != _generation) return;
            if (item.RecoveryError != null || _failedSequence != 0) BeginRefresh();
        }
        if (item.RecoveryError != null) RaisePublishError(item.RecoveryError);
        try
        {
            await RefreshCurrentValuesAsync(item.Generation, true, lifetime.Token).ConfigureAwait(false);
        }
        catch (UaException ex) when (ex.Code != 0x800A0000 && !UaClient.IsConnectionError(ex))
        {
            // A rejected Read must not trap an otherwise usable session in a reconnect loop.
            // Keep the remaining handles pending for the next live response.
            RaisePublishError(ex);
        }
    }

    // Always invoked by the serial dispatch worker, with no subscription locks held over I/O
    // or user callbacks. Read samples do not have sequence numbers or enter the ack set.
    private async Task RefreshCurrentValuesAsync(int generation, bool reconnecting, CancellationToken ct)
    {
        if (_router == null) return;
        bool Current() => generation == _generation && CanReuse && (reconnecting || _running)
            && ReferenceEquals(_sessionId, _router.SessionId);

        MonitoredItem[] items;
        lock (_lock)
        {
            if (!Current() || _refreshPending == null) return;
            var pending = _refreshPending;
            items = MonitoredItems.Values.Where(item => pending.Contains(item.ClientHandle)).ToArray();
        }

        int batchSize = 500;
        for (int offset = 0; offset < items.Length;)
        {
            ct.ThrowIfCancellationRequested();
            lock (_lock) { if (!Current()) return; }
            int count = Math.Min(batchSize, items.Length - offset);
            var nodes = new NodeId[count];
            for (int i = 0; i < count; i++) nodes[i] = items[offset + i].NodeId;
            ReadResult[] results;
            try
            {
                results = await _router.ReadCurrentValuesAsync(nodes, ct).ConfigureAwait(false);
            }
            catch (UaException ex) when (count > 1 && ex.Code is 0x80100000 or 0x80B80000 or 0x80B90000)
            {
                batchSize = count / 2;
                continue;
            }
            ct.ThrowIfCancellationRequested();
            if (results.Length != count) throw new UaException(0x80070000, "Subscription refresh result count mismatch.");

            // A queued live response may carry an older sample. Drain it first and
            // recompute which handles still need refreshing at the end of that burst.
            if (!reconnecting && _dispatchQueue.Reader.TryPeek(out var queued) && queued.PublishResponse != null)
                return;

            for (int i = 0; i < count; i++)
            {
                var item = items[offset + i];
                var result = results[i];
                lock (_lock)
                {
                    if (!Current()) return;
                    if (!MonitoredItems.TryGetValue(item.ClientHandle, out var active) || active != item) continue;
                }
                DeliverSample(item.ClientHandle, result.DataValue, result.StatusCode, true, generation);
            }
            offset += count;
        }
        lock (_lock)
        {
            if (Current()) _refreshPending = null;
        }
    }
}

