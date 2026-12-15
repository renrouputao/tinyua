using TinyUa.Core;
using TinyUa.Core.Types;
using TinyUa.Core.Logging;
using TinyUa.Client.Services;

namespace TinyUa.Client.Subscriptions;

public partial class Subscription
{
    private volatile Task? _pendingRegistration;

    internal void ReleaseAcknowledgements()
    {
        lock (_lock) _acknowledgementsInFlight.Clear();
    }

    internal uint[] TakeAcknowledgements()
    {
        lock (_lock)
        {
            if (_acknowledgements.Count == _acknowledgementsInFlight.Count) return Array.Empty<uint>();
            var result = _acknowledgements.Where(x => !_acknowledgementsInFlight.Contains(x)).ToArray();
            foreach (var seq in result) _acknowledgementsInFlight.Add(seq);
            return result;
        }
    }

    internal void CompleteAcknowledgement(uint sequence, bool accepted)
    {
        lock (_lock)
        {
            _acknowledgementsInFlight.Remove(sequence);
            if (accepted) _acknowledgements.Remove(sequence);
        }
    }

    internal async Task<MonitoredItem[]> AddBatchAsync(NodeId[] nodes, double interval,
        DataChangeHandler? handler, uint queueSize, DataChangeHandlerEx? handlerEx, CancellationToken ct)
    {
        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        var registration = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _pendingRegistration = registration.Task;
        var added = new List<MonitoredItem>(nodes.Length);
        int batchSize = 100;
        try
        {
            ObjectDisposedException.ThrowIf(IsSubscriptionDisposed, this);
            for (int offset = 0; offset < nodes.Length;)
            {
                ct.ThrowIfCancellationRequested();
                var batch = nodes.Skip(offset).Take(batchSize).Select(node => new MonitoredItem
                {
                    NodeId = node ?? throw new ArgumentException("Null monitored node."),
                    ClientHandle = (uint)Interlocked.Increment(ref _nextClientHandle),
                    SamplingInterval = interval,
                    QueueSize = queueSize,
                    OnDataChange = handler,
                    OnDataChangeEx = handlerEx
                }).ToArray();

                // Keep observing the service result after caller cancellation so that the
                // server IDs from an already-sent request can still be released.
                var create = _router.CreateMonitoredItemsAsync(SubscriptionId, batch.Select(i => i.NodeId).ToArray(),
                    AttributeId.Value, interval, batch.Select(i => i.ClientHandle).ToArray(), queueSize);
                MonitoredItemCreateResult[]? results;
                try
                {
                    results = await create.WaitAsync(ct).ConfigureAwait(false);
                }
                catch (UaException ex) when (ex.Code == 0x80100000 && batchSize > 1)
                {
                    batchSize = Math.Max(1, batchSize / 2);
                    continue;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    RollbackPendingCreateAsync(create, SubscriptionId, _sessionId).Forget(_logger, "Cancelled monitored item creation");
                    throw;
                }

                StatusCode? failure = null;
                for (int i = 0; i < Math.Min(results?.Length ?? 0, batch.Length); i++)
                {
                    var result = results![i];
                    if (!result.StatusCode.IsGood)
                    {
                        failure ??= result.StatusCode;
                        continue;
                    }
                    var item = batch[i];
                    item.MonitoredItemId = item.ClientHandle;
                    item.ServerMonitoredItemId = result.MonitoredItemId;
                    added.Add(item);
                }
                if (results?.Length != batch.Length)
                    throw new UaException(0x80070000, "Monitored item result count mismatch.");
                failure?.Check();
                offset += batch.Length;
            }

            lock (_lock)
            {
                ct.ThrowIfCancellationRequested();
                ObjectDisposedException.ThrowIf(IsSubscriptionDisposed, this);
                foreach (var item in added) MonitoredItems[item.ClientHandle] = item;
            }
            return added.ToArray();
        }
        catch
        {
            foreach (var ids in added.Select(i => i.ServerMonitoredItemId).Chunk(batchSize))
            {
                try
                {
                    var rollback = RollbackItemsAsync(SubscriptionId, _sessionId, ids);
                    if (ct.IsCancellationRequested) rollback.Forget(_logger, "Cancelled monitored item rollback");
                    else await rollback.ConfigureAwait(false);
                }
                catch (Exception ex) { _logger.LogWarning(ex, "Failed to roll back monitored items"); }
            }
            throw;
        }
        finally
        {
            _pendingRegistration = null;
            registration.TrySetResult();
            _mutationLock.Release();
        }
    }

    private async Task RollbackPendingCreateAsync(Task<MonitoredItemCreateResult[]?> create, uint subscriptionId, NodeId? session)
    {
        var results = await create.ConfigureAwait(false);
        if (results == null) return;
        var ids = results.Where(i => i.StatusCode.IsGood).Select(i => i.MonitoredItemId).ToArray();
        await RollbackItemsAsync(subscriptionId, session, ids).ConfigureAwait(false);
    }

    private async Task RollbackItemsAsync(uint subscriptionId, NodeId? session, uint[] ids)
    {
        if (ids.Length == 0 || !ReferenceEquals(session, _router.SessionId) || subscriptionId != SubscriptionId) return;
        var statuses = await _router.DeleteMonitoredItemsAsync(subscriptionId, ids).ConfigureAwait(false);
        foreach (var status in statuses)
            if (!status.IsGood) _logger.LogWarning($"Monitored item rollback failed: {status.GetStatusText()}");
    }

    internal async Task<StatusCode[]> DeleteMonitoredItemsAsync(uint[] monitoredItemIds, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(monitoredItemIds);
        await _mutationLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(IsSubscriptionDisposed, this);
            MonitoredItem?[] items;
            lock (_lock) items = monitoredItemIds.Select(id => MonitoredItems.GetValueOrDefault(id)).ToArray();
            var results = new StatusCode[items.Length];
            var known = items.Select((item, index) => (item, index)).Where(x => x.item != null).ToArray();
            for (int i = 0; i < items.Length; i++) results[i] = new StatusCode(0x80420000);
            if (known.Length == 0) return results;
            var deleted = await _router.DeleteMonitoredItemsAsync(SubscriptionId,
                known.Select(x => x.item!.ServerMonitoredItemId).ToArray(), cancellationToken).ConfigureAwait(false);
            if (deleted.Length != known.Length) throw new UaException(0x80070000, "Delete result count mismatch.");
            lock (_lock)
                for (int i = 0; i < known.Length; i++)
                {
                    results[known[i].index] = deleted[i];
                    if (deleted[i].IsGood || deleted[i].Code == 0x80420000)
                        MonitoredItems.Remove(known[i].item!.ClientHandle);
                }
            return results;
        }
        finally { _mutationLock.Release(); }
    }

    internal async Task RebuildAsync(CancellationToken ct)
    {
        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        uint? createdId = null;
        try
        {
            ObjectDisposedException.ThrowIf(IsSubscriptionDisposed, this);
            StopPublishing();
            var response = await _router.CreateSubscriptionAsync(RequestedPublishingInterval, LifetimeCount, MaxKeepAliveCount, ct).ConfigureAwait(false);
            createdId = response.SubscriptionId;
            MonitoredItem[] items;
            lock (_lock)
            {
                ObjectDisposedException.ThrowIf(IsSubscriptionDisposed, this);
                _router.Unregister(SubscriptionId, this);
                SubscriptionId = response.SubscriptionId;
                _sessionId = _router.SessionId;
                PublishingInterval = response.RevisedPublishingInterval;
                LifetimeCount = response.RevisedLifetimeCount;
                MaxKeepAliveCount = response.RevisedMaxKeepAliveCount;
                _router.Register(SubscriptionId, this);
                _generation++;
                _lastSequenceNumber = 0;
                _lastDeliveredSequence = 0;
                _failedSequence = 0;
                _historyLost = false;
                _transferHistory = [];
                _refreshPending = null;
                _queuedNotifications.Clear();
                _acknowledgements.Clear();
                _acknowledgementsInFlight.Clear();
                items = MonitoredItems.Values.ToArray();
                foreach (var item in items)
                {
                    item.LastSourceTime = null;
                    item.FromRefresh = false;
                    item.LastScalar = null;
                }
            }
            foreach (var group in items.GroupBy(item => (item.SamplingInterval, item.QueueSize)))
            {
                var pending = group.ToArray();
                var batchSize = 100;
                for (var offset = 0; offset < pending.Length;)
                {
                    ObjectDisposedException.ThrowIf(IsSubscriptionDisposed, this);
                    var batch = pending.Skip(offset).Take(batchSize).ToArray();
                    MonitoredItemCreateResult[]? results;
                    try
                    {
                        results = await _router.CreateMonitoredItemsAsync(SubscriptionId, batch.Select(i => i.NodeId).ToArray(),
                            AttributeId.Value, group.Key.SamplingInterval, batch.Select(i => i.ClientHandle).ToArray(), group.Key.QueueSize, ct).ConfigureAwait(false);
                    }
                    catch (UaException ex) when (ex.Code == 0x80100000 && batchSize > 1)
                    { batchSize = Math.Max(1, batchSize / 2); continue; }
                    if (results?.Length != batch.Length) throw new UaException(0x80070000, "Rebuild result count mismatch.");
                    for (int i = 0; i < batch.Length; i++)
                    {
                        results[i].StatusCode.Check();
                        batch[i].ServerMonitoredItemId = results[i].MonitoredItemId;
                    }
                    offset += batch.Length;
                }
            }
        }
        catch
        {
            // Do not retain a half-built subscription as if recovery had succeeded.
            try
            {
                if (createdId.HasValue && !ct.IsCancellationRequested)
                    await _router.DeleteSubscriptionsAsync(new[] { createdId.Value }, ct).ConfigureAwait(false);
            }
            catch { }
            throw;
        }
        finally { _mutationLock.Release(); }
    }
}
