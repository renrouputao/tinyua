using TinyUa.Core;
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using System.Threading.Channels;
using TinyUa.Core.Logging;
using TinyUa.Core.Binary;
using TinyUa.Core.Types;
using TinyUa.Client.Connection;
using TinyUa.Client.Services;

namespace TinyUa.Client.Subscriptions
{
    /// <summary>
    /// Callback for data change notifications. Receives the source <see cref="NodeId"/>, the new value, and the quality status.
    /// </summary>
    /// <param name="nodeId">The NodeId of the monitored item that changed.</param>
    /// <param name="value">The new value, or null.</param>
    /// <param name="status">The quality status code.</param>
    public delegate void DataChangeHandler(NodeId nodeId, object? value, StatusCode status);

    /// <summary>
    /// Extended data change callback. Carries the same (nodeId, value, status) as
    /// <see cref="DataChangeHandler"/> plus the source and server timestamps from the notification.
    /// The timestamps are nullable — they are absent when the server does not return them.
    /// </summary>
    /// <param name="nodeId">The NodeId of the monitored item that changed.</param>
    /// <param name="value">The new value, or null.</param>
    /// <param name="status">The quality status code (always available, even when the value is null).</param>
    /// <param name="sourceTimestamp">The source timestamp, or null if not provided.</param>
    /// <param name="serverTimestamp">The server timestamp, or null if not provided.</param>
    public delegate void DataChangeHandlerEx(NodeId nodeId, object? value, StatusCode status,
        DateTime? sourceTimestamp, DateTime? serverTimestamp);

    internal static class SubscriptionManager
    {
        internal static async Task<Subscription> CreateSubscriptionAsync(SubscriptionRouter router, double publishingInterval = 1000.0, bool autoStart = true, int maxPublishRequests = 2, ILogger? logger = null, SubscriptionDispatchOptions? dispatchOptions = null, CancellationToken cancellationToken = default)
        {
            var session = router.SessionId;
            var result = await router.CreateSubscriptionAsync(publishingInterval, cancellationToken: cancellationToken).ConfigureAwait(false);
            if (!ReferenceEquals(session, router.SessionId))
                throw new UaConnectionException("Session changed during subscription creation.");
            var subscription = new Subscription(
                router,
                result.SubscriptionId,
                result.RevisedPublishingInterval,
                result.RevisedLifetimeCount,
                result.RevisedMaxKeepAliveCount,
                maxPublishRequests,
                logger,
                dispatchOptions,
                publishingInterval);

            if (autoStart)
                subscription.StartPublishing();

            return subscription;
        }
    }

    /// <summary>
    /// Represents a single item being monitored within a subscription.
    /// Tracks the item's identifier, node, sampling configuration and refresh ordering.
    /// </summary>
    public class MonitoredItem
    {
        internal uint MonitoredItemId { get; set; }
        internal uint ServerMonitoredItemId { get; set; }
        internal uint QueueSize { get; set; }
        internal uint ClientHandle { get; set; }
        internal NodeId NodeId { get; set; } = new NodeId();
        internal double SamplingInterval { get; set; }
        internal DataChangeHandler? OnDataChange { get; set; }
        internal DataChangeHandlerEx? OnDataChangeEx { get; set; }
        // Keep only fixed-size scalar samples for exact deduplication at a Read boundary.
        // Arrays, strings and other variable-sized payloads must not stay rooted here.
        internal DateTime? LastSourceTime;
        internal StatusCode LastSampleStatus;
        internal object? LastScalar;
        internal bool FromRefresh;
    }

    /// <summary>
    /// Represents an OPC UA subscription: a collection of monitored items plus the dispatch of
    /// their data change notifications. Publish requests are pumped by the session-level
    /// <see cref="PublishEngine"/>; StartPublishing/StopPublishing attach and detach this
    /// subscription from that engine. Call <see cref="Dispose"/> to release resources.
    /// </summary>
    public partial class Subscription : IDisposable
    {
        private readonly SubscriptionRouter _router = null!;
        private readonly ILogger _logger;
        private readonly object _lock = new();
        private readonly int _maxPublishRequests;
        private readonly SubscriptionDispatchOptions _dispatchOptions;
        private readonly Channel<DispatchItem> _dispatchQueue;
        private readonly CancellationTokenSource _dispatchCancellation = new();
        private readonly SemaphoreSlim _enqueueLock = new(1, 1);
        private readonly Task _dispatchWorker;
        private int _isDisposed;
        private int _dispatchStopped;
        private int _generation;
        private int _deleteSent;
        private volatile bool _deleting;
        private NodeId? _sessionId;
        // A DropNewest acknowledgement may run ahead of the ordered callback worker.
        private uint _lastDeliveredSequence;
        private volatile uint _failedSequence;
        internal bool HasNotificationGap => _failedSequence != 0 || _historyLost;
        internal uint NextRepublishSequence
        {
            get
            {
                lock (_lock)
                {
                    if (_failedSequence != 0 && IsNewer(_failedSequence, _lastDeliveredSequence))
                        return _failedSequence;
                    uint latest = _lastDeliveredSequence != 0 && IsNewer(_lastDeliveredSequence, _lastSequenceNumber)
                        ? _lastDeliveredSequence : _lastSequenceNumber;
                    return NextSequence(latest);
                }
            }
        }
        internal volatile bool _running;
        internal event Action<Subscription>? Disposed;
        private readonly SemaphoreSlim _mutationLock = new(1, 1);
        private readonly HashSet<uint> _acknowledgements = new();
        private readonly HashSet<uint> _acknowledgementsInFlight = new();
        private volatile uint _lastSequenceNumber;
        private int _publishCount;
        private int _notificationCount;
        private int _pendingNotificationMessages;
        private long _droppedNotificationMessages;

        internal uint SubscriptionId { get; private set; }
        internal double RequestedPublishingInterval { get; }
        internal double PublishingInterval { get; private set; }
        internal uint LifetimeCount { get; private set; }
        internal uint MaxKeepAliveCount { get; private set; }
        internal Dictionary<uint, MonitoredItem> MonitoredItems { get; } = new();
        private int _nextClientHandle = 0;

        internal event Action<NodeId, object?, StatusCode>? OnDataChange;

        internal event Action? OnKeepAlive;

        /// <summary>Raised on decoding and refresh errors or missing history (BadMessageNotAvailable).
        /// Refreshing current values cannot restore intermediate changes from lost history.</summary>
        public event Action<Exception>? OnPublishError;

        internal int PublishCount => _publishCount;
        internal int NotificationCount => _notificationCount;
        internal uint LastSequenceNumber => _lastSequenceNumber;

        /// <summary>Number of Publish responses currently queued for callback dispatch.</summary>
        public int PendingNotificationMessages => Math.Max(0, Volatile.Read(ref _pendingNotificationMessages));

        /// <summary>Number of Publish responses intentionally dropped by the configured overflow policy.</summary>
        public long DroppedNotificationMessages => Interlocked.Read(ref _droppedNotificationMessages);

        internal bool IsPublishing => _running;
        internal bool IsSubscriptionDisposed => Volatile.Read(ref _isDisposed) != 0;
        internal bool CanReuse => !_deleting && !IsSubscriptionDisposed;

        internal Subscription(SubscriptionRouter router, uint subscriptionId,
            double publishingInterval, uint lifetimeCount, uint maxKeepAliveCount,
            int maxPublishRequests = 2, ILogger? logger = null, SubscriptionDispatchOptions? dispatchOptions = null,
            double? requestedPublishingInterval = null)
        {
            _router = router;
            _sessionId = router?.SessionId;
            _logger = logger ?? NullLogger.Instance;
            SubscriptionId = subscriptionId;
            RequestedPublishingInterval = requestedPublishingInterval ?? publishingInterval;
            PublishingInterval = publishingInterval;
            LifetimeCount = lifetimeCount;
            MaxKeepAliveCount = maxKeepAliveCount;
            _maxPublishRequests = Math.Max(1, maxPublishRequests);
            _dispatchOptions = (dispatchOptions ?? new SubscriptionDispatchOptions()).Clone();
            var capacity = Math.Max(1, _dispatchOptions.QueueCapacity);
            _dispatchQueue = Channel.CreateBounded<DispatchItem>(new BoundedChannelOptions(capacity)
            {
                // DropOldest may dequeue on the producer as well as on the dispatch worker.
                SingleReader = _dispatchOptions.OverflowPolicy != NotificationOverflowPolicy.DropOldest,
                SingleWriter = false,
                FullMode = BoundedChannelFullMode.Wait,
                AllowSynchronousContinuations = false
            });
            _dispatchWorker = ProcessPublishResponsesAsync();
            _running = false;
            _lastSequenceNumber = 0;

            _router?.Register(subscriptionId, this);
        }

        /// <summary>
        /// Queues a decoded Publish response for this subscription's single callback worker.
        /// The enqueue lock preserves the router's response order when several Publish requests
        /// complete concurrently. With <see cref="NotificationOverflowPolicy.Wait"/>, this method
        /// waits for capacity; the Publish engine awaits it before replenishing its finite window.
        /// </summary>
        internal async Task EnqueuePublishResponseAsync(PublishResponse response)
        {
            var item = new DispatchItem(response) { Generation = Volatile.Read(ref _generation) };
            if (item.HasNotifications && _dispatchOptions.OverflowPolicy == NotificationOverflowPolicy.Wait)
            {
                lock (_lock)
                {
                    if (!CanReuse || item.Generation != _generation) return;
                    _queuedNotifications.TryAdd(item.SequenceNumber, item);
                }
            }
            await EnqueueDispatchAsync(item).ConfigureAwait(false);
        }

        /// <summary>
        /// Routes a Republish result through the normal serial dispatch worker and completes only
        /// after its sequence number and callback processing have finished. Reconnect therefore
        /// keeps the same acknowledgement and backpressure semantics as live publishing.
        /// </summary>
        internal Task EnqueueRepublishAsync(NotificationMessage message, CancellationToken cancellationToken = default)
        {
            var completion = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            return EnqueueRecoveryAsync(new DispatchItem(message, completion) { Generation = Volatile.Read(ref _generation) },
                completion, cancellationToken);
        }

        private async Task EnqueueRecoveryAsync(DispatchItem item, TaskCompletionSource<bool> completion, CancellationToken cancellationToken)
        {
            await EnqueueDispatchAsync(item, cancellationToken).ConfigureAwait(false);
            try
            {
                await completion.Task.WaitAsync(_dispatchCancellation.Token).WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_dispatchCancellation.IsCancellationRequested)
            {
            }
        }

        private async Task EnqueueDispatchAsync(DispatchItem item, CancellationToken cancellationToken = default)
        {
            using var linked = cancellationToken.CanBeCanceled
                ? CancellationTokenSource.CreateLinkedTokenSource(_dispatchCancellation.Token, cancellationToken)
                : null;
            var ct = linked?.Token ?? _dispatchCancellation.Token;
            if (IsSubscriptionDisposed || Volatile.Read(ref _dispatchStopped) != 0)
            {
                item.Cancel();
                return;
            }

            try
            {
                await _enqueueLock.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    if (IsSubscriptionDisposed || Volatile.Read(ref _dispatchStopped) != 0)
                    {
                        item.Cancel();
                        return;
                    }

                    if (_dispatchQueue.Writer.TryWrite(item))
                    {
                        Interlocked.Increment(ref _pendingNotificationMessages);
                        return;
                    }

                    switch (_dispatchOptions.OverflowPolicy)
                    {
                        case NotificationOverflowPolicy.Wait:
                            await _dispatchQueue.Writer.WriteAsync(item, ct).ConfigureAwait(false);
                            Interlocked.Increment(ref _pendingNotificationMessages);
                            return;

                        case NotificationOverflowPolicy.DropOldest:
                            if (_dispatchQueue.Reader.TryRead(out var dropped))
                            {
                                Interlocked.Decrement(ref _pendingNotificationMessages);
                                RecordDroppedItem(dropped);
                            }
                            if (_dispatchQueue.Writer.TryWrite(item))
                            {
                                Interlocked.Increment(ref _pendingNotificationMessages);
                                return;
                            }
                            RecordDroppedItem(item);
                            return;

                        case NotificationOverflowPolicy.DropNewest:
                            RecordDroppedItem(item);
                            return;

                        default:
                            throw new InvalidOperationException($"Unknown notification overflow policy: {_dispatchOptions.OverflowPolicy}");
                    }
                }
                finally
                {
                    _enqueueLock.Release();
                }
            }
            catch (OperationCanceledException) when (_dispatchCancellation.IsCancellationRequested)
            {
                item.Cancel();
            }
            catch (ChannelClosedException) when (Volatile.Read(ref _dispatchStopped) != 0)
            {
                item.Cancel();
            }
        }

        private async Task ProcessPublishResponsesAsync()
        {
            try
            {
                await foreach (var item in _dispatchQueue.Reader.ReadAllAsync(_dispatchCancellation.Token).ConfigureAwait(false))
                {
                    Interlocked.Decrement(ref _pendingNotificationMessages);
                    try
                    {
                        // Servers can send the first sample before CreateMonitoredItems returns.
                        // Keep it in the bounded dispatch path until the entire batch commits.
                        if (_pendingRegistration is { } pending)
                            await pending.WaitAsync(_dispatchCancellation.Token).ConfigureAwait(false);
                        if (!IsSubscriptionDisposed && item.Generation == Volatile.Read(ref _generation))
                        {
                            if (item.PublishResponse != null)
                            {
                                await DispatchLiveAsync(item).ConfigureAwait(false);
                            }
                            else if (item.RepublishedMessage != null)
                                ProcessNotification(item.RepublishedMessage, item.Generation);
                            else
                                await FinishRecoveryAsync(item).ConfigureAwait(false);
                        }
                        item.Complete();
                    }
                    catch (OperationCanceledException) when (_dispatchCancellation.IsCancellationRequested)
                    {
                        item.Cancel();
                        break;
                    }
                    catch (Exception ex)
                    {
                        item.Fail(ex);
                        RaisePublishError(ex);
                    }
                }
            }
            catch (OperationCanceledException) when (_dispatchCancellation.IsCancellationRequested)
            {
            }
            finally
            {
                while (_dispatchQueue.Reader.TryRead(out var item))
                    item.Cancel();
            }
        }

        private void RecordDroppedItem(DispatchItem item)
        {
            Interlocked.Increment(ref _droppedNotificationMessages);
            lock (_lock)
            {
                if (item.HasNotifications && item.Generation == _generation)
                    RecordSequence(item.SequenceNumber, item.PublishResponse?.Parameters.AvailableSequenceNumbers.Length != 0);
            }
            _logger.LogWarning($"Subscription {SubscriptionId}: notification dispatch queue is full; dropped PublishResponse seq={item.SequenceNumber} ({_dispatchOptions.OverflowPolicy})");
            if (item.PublishResponse == null)
                item.Fail(new UaException(0x80050000, "Republished notification dropped by dispatch policy."));
        }

        // Compare in the unsigned sequence space, including the wrap from uint.MaxValue to 1.
        private static bool IsNewer(uint sequence, uint previous)
            => previous == 0 || unchecked(sequence - previous) is > 0 and < 0x80000000u;

        private void RecordSequence(uint sequenceNumber, bool acknowledge)
        {
            if (sequenceNumber == 0) return;
            if (acknowledge) _acknowledgements.Add(sequenceNumber);
            else
            {
                _acknowledgements.Clear();
                _acknowledgementsInFlight.Clear();
            }
            if (IsNewer(sequenceNumber, _lastSequenceNumber)) _lastSequenceNumber = sequenceNumber;
        }

        private void StopDispatching()
        {
            if (Interlocked.Exchange(ref _dispatchStopped, 1) != 0)
                return;

            _dispatchQueue.Writer.TryComplete();
            _dispatchCancellation.Cancel();
        }

        internal async Task<MonitoredItem> AddMonitoredItemAsync(NodeId nodeId, DataChangeHandler? handler = null,
            uint queueSize = 0, CancellationToken cancellationToken = default)
            => await AddMonitoredItemAsync(nodeId, RequestedPublishingInterval, handler, queueSize, null, cancellationToken).ConfigureAwait(false);

        internal async Task<MonitoredItem> AddMonitoredItemAsync(NodeId nodeId, double samplingInterval,
            DataChangeHandler? handler = null, uint queueSize = 0, DataChangeHandlerEx? handlerEx = null,
            CancellationToken cancellationToken = default)
            => (await AddBatchAsync(new[] { nodeId }, samplingInterval, handler, queueSize, handlerEx, cancellationToken).ConfigureAwait(false))[0];

        internal Task AddMonitoredItemsAsync(NodeId[] nodeIds, DataChangeHandler? handler = null, uint queueSize = 0,
            CancellationToken cancellationToken = default)
            => AddBatchAsync(nodeIds, RequestedPublishingInterval, handler, queueSize, null, cancellationToken);

        /// <summary>Attaches this subscription to the session publish engine. Idempotent.</summary>
        internal void StartPublishing()
        {
            lock (_lock)
            {
                if (!CanReuse) return;
                if (_running) return;
                _running = true;
            }
            _router?.Engine.Attach(this, _maxPublishRequests);
        }

        /// <summary>Detaches this subscription from the session publish engine. Idempotent.</summary>
        internal void StopPublishing()
        {
            lock (_lock)
            {
                if (!_running) return;
                _running = false;
            }
            _router?.Engine.Detach(this);
        }

        /// <summary>
        /// Handles a decoded PublishResponse addressed to this subscription: updates the sequence
        /// number, dispatches notifications or the keep-alive event, and surfaces processing
        /// errors via <see cref="OnPublishError"/>.
        /// </summary>
        internal void HandlePublishResponse(PublishResponse response, int? generation = null)
        {
            Interlocked.Increment(ref _publishCount);
            try
            {
                response.ResponseHeader.ServiceResult.Check();

                ProcessNotification(response.Parameters.NotificationMessage, generation,
                    response.Parameters.AvailableSequenceNumbers.Length > 0);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, $"Subscription {SubscriptionId}: error processing PublishResponse");
                RaisePublishError(ex);
            }
        }

        private static readonly NodeId DataChangeType = new(811u);
        private static readonly NodeId StatusChangeType = new(820u);

        private static uint NextSequence(uint sequence) => sequence == uint.MaxValue ? 1 : sequence + 1;

        // Only the ordered worker fetches missing data. Queueing back to this same worker
        // and awaiting dispatch would deadlock when the queue is full.
        private async ValueTask FillGapAsync(PublishResponse response, int generation)
        {
            if (_router == null || _dispatchOptions.OverflowPolicy != NotificationOverflowPolicy.Wait ||
                !response.ResponseHeader.ServiceResult.IsGood) return;
            var publish = response.Parameters;
            var current = publish.NotificationMessage.SequenceNumber;
            if (current == 0) return;
            while (!_dispatchCancellation.IsCancellationRequested)
            {
                uint missing;
                NotificationMessage? message;
                lock (_lock)
                {
                    if (generation != _generation || !_running || !ReferenceEquals(_sessionId, _router.SessionId)) return;
                    missing = NextSequence(_lastDeliveredSequence);
                    if (missing == current || !IsNewer(current, _lastDeliveredSequence)) return;
                    message = QueuedMessage(missing);
                    if (message == null && Array.IndexOf(publish.AvailableSequenceNumbers, missing) < 0)
                    {
                        // A hole can be followed by recoverable messages before the current one.
                        // Preserve those changes in sequence order, including across rollover.
                        uint next = NextAvailable(missing, current, publish.AvailableSequenceNumbers);
                        if (next == current) return;
                        missing = next;
                        message = QueuedMessage(next);
                    }
                }
                if (message == null)
                {
                    try
                    {
                        message = await RequestRepublishAsync(missing, _dispatchCancellation.Token).ConfigureAwait(false);
                    }
                    catch (Exception ex)
                    {
                        lock (_lock) message = QueuedMessage(missing);
                        if (message == null)
                        {
                            _logger.LogWarning(ex, $"Subscription {SubscriptionId}: could not recover sequence {missing}");
                            return;
                        }
                    }
                }
                if (message.SequenceNumber != missing || message.NotificationData.Count == 0) return;
                try { ProcessNotification(message, generation, publish.AvailableSequenceNumbers.Length > 0); }
                catch (UaException ex) { RaisePublishError(ex); return; }
            }
        }

        private void ProcessNotification(NotificationMessage message, int? generation, bool acknowledge = true)
        {
            if (message.NotificationData.Count == 0)
            {
                ObserveKeepAliveSequence(message.SequenceNumber, generation);
                OnKeepAlive?.Invoke();
                return;
            }

            var sequence = message.SequenceNumber;
            if (sequence != 0 && !IsNewer(sequence, _lastDeliveredSequence)) return;
            List<MonitoredItemNotification>? changes = null;
            StatusCode? statusChange = null;
            try
            {
                foreach (var data in message.NotificationData)
                {
                    if (data.TypeId != DataChangeType && data.TypeId != StatusChangeType) continue;
                    if (data.Encoding != 1 || data.Body == null)
                        throw new InvalidOperationException("Missing binary notification body.");
                    var decoder = new BinaryDecoder(data.Body);
                    if (data.TypeId == StatusChangeType)
                    {
                        statusChange = new StatusCode(decoder.ReadUInt32());
                        DiagnosticInfo.Decode(decoder);
                        continue;
                    }

                    var decoded = DataChangeNotificationData.Decode(decoder);
                    if (changes == null) changes = decoded.Notifications;
                    else changes.AddRange(decoded.Notifications);
                }
            }
            catch (Exception ex)
            {
                lock (_lock)
                {
                    if (generation.HasValue && generation.Value != _generation) return;
                    if (_failedSequence == 0) _failedSequence = sequence;
                }
                throw new UaException(0x80070000, $"Subscription {SubscriptionId}, notification {sequence}: {ex.Message}");
            }

            uint missing = 0;
            lock (_lock)
            {
                if (IsSubscriptionDisposed || (generation.HasValue && generation.Value != _generation)) return;
                if (sequence != 0)
                {
                    // Live and republished messages share this worker. Check only at commit,
                    // after all older queued messages have been delivered or explicitly dropped.
                    if (!IsNewer(sequence, _lastDeliveredSequence)) return;
                    if (_dispatchOptions.OverflowPolicy == NotificationOverflowPolicy.Wait &&
                        (_lastDeliveredSequence != 0 || _router != null) && sequence != NextSequence(_lastDeliveredSequence))
                    {
                        missing = NextSequence(_lastDeliveredSequence);
                        BeginRefresh();
                    }
                    _lastDeliveredSequence = sequence;
                    if (sequence == _failedSequence) _failedSequence = 0;
                    RecordSequence(sequence, acknowledge);
                }
            }

            if (missing != 0)
            {
                ReportGap(missing, sequence);
            }
            if (statusChange is { IsGood: false } status)
            {
                if (status.Code is 0x800A0000 or 0x80280000) Invalidate();
                throw new UaException(status.Value, $"Subscription {SubscriptionId}: {status.GetStatusText()}");
            }
            if (changes == null) return;
            foreach (var item in changes)
            {
                if (generation.HasValue && generation.Value != Volatile.Read(ref _generation)) return;
                Interlocked.Increment(ref _notificationCount);
                ProcessDataChange(item.ClientHandle, item.Value, item.Value?.StatusCode ?? StatusCode.Good);
            }
        }

        private void ProcessDataChange(uint clientHandle, DataValue? value, StatusCode status)
            => DeliverSample(clientHandle, value, status, false, null);

        private void DeliverSample(uint clientHandle, DataValue? value, StatusCode status, bool refresh, int? generation)
        {

            MonitoredItem? item;
            object? capturedValue;
            StatusCode capturedStatus;
            DateTime? capturedSourceTs;
            DateTime? capturedServerTs;

            lock (_lock)
            {
                if (!CanReuse || (generation.HasValue && generation.Value != _generation)
                    || !MonitoredItems.TryGetValue(clientHandle, out item))
                    return;
                capturedValue = status.IsBad ? null : value?.Value?.Value;
                capturedSourceTs = value?.SourceTimestamp;
                if ((refresh || item.FromRefresh) && capturedSourceTs.HasValue && item.LastSourceTime.HasValue)
                {
                    if (capturedSourceTs < item.LastSourceTime) return;
                    if (capturedSourceTs == item.LastSourceTime && status == item.LastSampleStatus
                        && item.LastScalar != null && item.LastScalar.Equals(capturedValue))
                    {
                        _refreshPending?.Remove(clientHandle);
                        return;
                    }
                }
                item.LastSourceTime = capturedSourceTs;
                item.LastSampleStatus = status;
                item.FromRefresh = refresh;
                item.LastScalar = capturedValue is bool or byte or sbyte or short or ushort or int or uint or long or ulong
                    or float or double or DateTime or Guid ? capturedValue : null;
                _refreshPending?.Remove(clientHandle);
                capturedStatus = status;
                capturedServerTs = value?.ServerTimestamp;
            }

            if (refresh) Interlocked.Increment(ref _refreshedItemCount);
            try { item.OnDataChange?.Invoke(item.NodeId, capturedValue, capturedStatus); }
            catch (Exception ex) { _logger?.LogWarning(ex, $"Subscription {SubscriptionId}: OnDataChange handler threw"); }

            try { item.OnDataChangeEx?.Invoke(item.NodeId, capturedValue, capturedStatus, capturedSourceTs, capturedServerTs); }
            catch (Exception ex) { _logger?.LogWarning(ex, $"Subscription {SubscriptionId}: OnDataChangeEx handler threw"); }

            try { OnDataChange?.Invoke(item.NodeId, capturedValue, capturedStatus); }
            catch (Exception ex) { _logger?.LogWarning(ex, $"Subscription {SubscriptionId}: OnDataChange event handler threw"); }
        }

        internal async Task DeleteAsync(CancellationToken cancellationToken = default)
        {
            await _mutationLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            if (IsSubscriptionDisposed || cancellationToken.IsCancellationRequested)
            {
                _mutationLock.Release();
                cancellationToken.ThrowIfCancellationRequested();
                return;
            }

            // Once submitted, deletion owns the mutation lock and the server response.
            // Cancelling the caller's wait must not resurrect a deleted subscription.
            var deletion = FinishDeleteAsync();
            try { await deletion.WaitAsync(cancellationToken).ConfigureAwait(false); }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                deletion.Forget(_logger, "Finish subscription deletion");
                throw;
            }
        }

        private async Task FinishDeleteAsync()
        {
            bool wasPublishing = IsPublishing;
            _deleting = true;
            try
            {
                StopPublishing();
                if (_router != null && ReferenceEquals(_sessionId, _router.SessionId))
                {
                    try
                    {
                        var results = await _router.DeleteSubscriptionsAsync(new[] { SubscriptionId }).ConfigureAwait(false);
                        if (results.Length != 1) throw new UaException(0x80070000, "Delete subscription result count mismatch.");
                        results[0].Check();
                    }
                    catch (UaException ex) when (ex.Code == 0x80280000) { }
                }
                Invalidate();
            }
            catch
            {
                _deleting = false;
                if (wasPublishing && _router != null && ReferenceEquals(_sessionId, _router.SessionId))
                    StartPublishing();
                throw;
            }
            finally { _mutationLock.Release(); }
        }

        internal void Invalidate()
        {
            Interlocked.Exchange(ref _deleteSent, 1);
            Dispose();
        }

        /// <summary>
        /// Stops publishing and releases all resources held by this subscription.
        /// Safe to call multiple times; subsequent calls have no effect.
        /// </summary>
        public void Dispose()
        {
            if (Interlocked.CompareExchange(ref _isDisposed, 1, 0) != 0) return;

            StopPublishing();

            StopDispatching();

            _router?.Unregister(SubscriptionId, this);
            Disposed?.Invoke(this);
            lock (_lock)
            {
                MonitoredItems.Clear();
                _queuedNotifications.Clear();
                _refreshPending = null;
            }
            if (_router != null && Volatile.Read(ref _deleteSent) == 0)
                DeleteAfterDisposeAsync().Forget(_logger, "Dispose subscription on server");
        }

        private async Task DeleteAfterDisposeAsync()
        {
            await _mutationLock.WaitAsync().ConfigureAwait(false);
            try
            {
                if (Interlocked.Exchange(ref _deleteSent, 1) == 0 && ReferenceEquals(_sessionId, _router.SessionId))
                    await _router.DeleteSubscriptionsAsync(new[] { SubscriptionId }).ConfigureAwait(false);
            }
            finally { _mutationLock.Release(); }
        }

        private void RaisePublishError(Exception exception)
        {
            try { OnPublishError?.Invoke(exception); }
            catch (Exception ex) { _logger?.LogWarning(ex, "Publish error handler threw"); }
        }

        private sealed class DispatchItem
        {
            internal int Generation { get; init; }
            internal PublishResponse? PublishResponse { get; }
            internal NotificationMessage? RepublishedMessage { get; }
            internal Exception? RecoveryError { get; }
            internal CancellationToken RecoveryToken { get; }
            private readonly TaskCompletionSource<bool>? _completion;

            internal bool HasNotifications => (PublishResponse?.Parameters.NotificationMessage.NotificationData.Count
                ?? RepublishedMessage?.NotificationData.Count ?? 0) > 0;
            internal uint SequenceNumber => PublishResponse?.Parameters.NotificationMessage.SequenceNumber
                ?? RepublishedMessage?.SequenceNumber
                ?? 0;

            internal DispatchItem(PublishResponse response) => PublishResponse = response;

            internal DispatchItem(Exception? error, CancellationToken ct, TaskCompletionSource<bool> completion)
            {
                RecoveryError = error;
                RecoveryToken = ct;
                _completion = completion;
            }

            internal DispatchItem(NotificationMessage message, TaskCompletionSource<bool> completion)
            {
                RepublishedMessage = message;
                _completion = completion;
            }

            internal void Complete() => _completion?.TrySetResult(true);

            internal void Fail(Exception error) => _completion?.TrySetException(error);

            internal void Cancel() => _completion?.TrySetCanceled();
        }
    }
}
