using TinyUa.Core;
using System;
using System.Threading;
using System.Threading.Tasks;
using TinyUa.Core.Logging;
using TinyUa.Core.Types;
using TinyUa.Client.Security;
using TinyUa.Client.Services;
using TinyUa.Client.Subscriptions;
using TinyUa.Transport;
using TinyUa.Core.Security;

namespace TinyUa.Client.Connection
{

    internal class ReconnectEngine : IDisposable
    {
        private readonly UaConnection _connection;
        private readonly UaClientOptions _options;
        private readonly ILogger _logger;
        private readonly SubscriptionRegistry _subscriptions;
        private readonly object _lock = new();
        private volatile bool _reconnecting;
        private CancellationTokenSource? _reconnectCts;
        private TaskCompletionSource<bool>? _pendingReconnect;
        private bool _stopped;

        private NodeId? _lastSessionId;
        private NodeId? _lastAuthToken;

        internal bool IsReconnecting => _reconnecting;

        internal event Action<int, int>? ReconnectBackoff;
        internal event Action? ReconnectStarting;
        internal event Action<bool>? ReconnectCompleted;
        internal event Action? ReconnectFailed;

        internal ReconnectEngine(UaConnection connection, UaClientOptions options, ILogger? logger = null, SubscriptionRegistry? subscriptions = null)
        {
            _connection = connection ?? throw new ArgumentNullException(nameof(connection));
            _options = options ?? throw new ArgumentNullException(nameof(options));
            _subscriptions = subscriptions ?? new SubscriptionRegistry();
            _logger = logger ?? NullLogger.Instance;
        }

        internal void OnSessionEstablished(NodeId sessionId, NodeId authToken)
        {
            _lastSessionId = sessionId;
            _lastAuthToken = authToken;
        }

        internal async Task<bool> ReconnectAsync(string endpointUrl)
        {
            Task<bool>? pendingTask = null;
            CancellationTokenSource reconnectCts;
            TaskCompletionSource<bool> completion;
            lock (_lock)
            {
                if (_stopped) return false;
                if (_pendingReconnect != null)
                {
                    pendingTask = _pendingReconnect.Task;
                    reconnectCts = _reconnectCts!;
                    completion = _pendingReconnect;
                }
                else
                {
                    _reconnecting = true;
                    reconnectCts = _reconnectCts = new CancellationTokenSource();
                    completion = _pendingReconnect = new(TaskCreationOptions.RunContinuationsAsynchronously);
                }
            }
            if (pendingTask != null) return await pendingTask.ConfigureAwait(false);
            var cancellationToken = reconnectCts.Token;
            using var loggerScope = SecurityDebugLogger.BeginScope(_logger);
            bool success = false;
            try
            {
                // Only the owner of this flight can stop the previous session's workers.
                // A Read started by StateChanged may have joined or even completed recovery.
                ReconnectStarting?.Invoke();
                var retries = 0;
                var backoff = new BackoffPolicy(_options.ReconnectInitialDelayMs, _options.ReconnectMaxDelayMs, jitter: true);

                while (_options.ReconnectMaxRetries < 0 || retries < _options.ReconnectMaxRetries)
                {
                    if (reconnectCts.Token.IsCancellationRequested)
                        break;

                    bool handshaking = true;
                    try
                    {
                        var sessionUrl = await ConnectTransportAsync(endpointUrl, cancellationToken).ConfigureAwait(false);

                        bool sessionRecovered = await RecoverSessionAsync(sessionUrl, cancellationToken).ConfigureAwait(false);
                        handshaking = false;

                        bool lossless = await RecoverSubscriptionsAsync(sessionRecovered, cancellationToken).ConfigureAwait(false);

                        cancellationToken.ThrowIfCancellationRequested();
                        if (!_connection.IsAlive) throw new UaConnectionException("Transport closed during recovery.");
                        ReconnectCompleted?.Invoke(lossless);
                        success = true;
                        return true;
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { break; }
                    catch (Exception ex)
                    {
                        _logger.LogWarning(ex, $"Reconnect attempt {retries + 1} failed");
                        if (handshaking && ConnectionOrchestrator.IsTerminalHandshakeFailure(ex))
                            return false;

                        retries++;
                        if (_options.ReconnectMaxRetries >= 0 && retries >= _options.ReconnectMaxRetries)
                        {
                            _logger.LogError($"Reconnect: max retries ({_options.ReconnectMaxRetries}) exhausted");
                            return false;
                        }

                        var delay = backoff.NextDelay();
                        ReconnectBackoff?.Invoke(retries, delay);
                        try { await Task.Delay(delay, reconnectCts.Token); }
                        catch (OperationCanceledException) { break; }
                    }
                }

                return false;
            }
            finally
            {
                if (!success)
                {
                    // A cancelled handshake cannot carry graceful session-close traffic.
                    // Close it before completing StopAsync so shutdown never waits on the peer.
                    try { await _connection.DisconnectAsync().ConfigureAwait(false); } catch { }
                    // A Disconnected handler may immediately call RunAsync on the same connection.
                    if (!cancellationToken.IsCancellationRequested) ReconnectFailed?.Invoke();
                }
                lock (_lock)
                {
                    _reconnecting = false;
                    _reconnectCts = null;
                    _pendingReconnect = null;
                    completion.TrySetResult(success);
                }
                reconnectCts.Dispose();
            }
        }

        private async Task<string> ConnectTransportAsync(string endpointUrl, CancellationToken cancellationToken)
        {
            if (_connection.SecurityPolicy.SecurityMode != MessageSecurityMode.None)
            {
                var previous = _connection.SecurityPolicy;
                var orchestrator = new ConnectionOrchestrator(_connection, _options, _logger);
                var sessionUrl = await orchestrator.OpenTransportAsync(endpointUrl, cancellationToken).ConfigureAwait(false);
                if (!previous.SenderCertificate.AsSpan().SequenceEqual(_connection.SecurityPolicy.SenderCertificate)
                    || !previous.ReceiverCertificate.AsSpan().SequenceEqual(_connection.SecurityPolicy.ReceiverCertificate))
                {
                    _lastSessionId = null;
                    _lastAuthToken = null;
                }
                return sessionUrl;
            }
            _connection.ServerIdentity?.ValidateCertificate();
            var uri = new Uri(endpointUrl);
            // Uri.Port is -1 when an opc.tcp URL omits its port. Initial connection
            // normalizes this to the OPC UA default (4840); reconnect must do the same.
            await _connection.ConnectAsync(uri.DnsSafeHost, ResolvePort(uri), cancellationToken).ConfigureAwait(false);
            await _connection.SendHelloAsync(endpointUrl, _options.MaxMessageSize, cancellationToken).ConfigureAwait(false);

            var policy = _connection.SecurityPolicy;
            var nonce = new byte[policy.NonceLength];
            if (nonce.Length > 0)
                System.Security.Cryptography.RandomNumberGenerator.Fill(nonce);

            await _connection.OpenSecureChannelAsync(new OpenSecureChannelParameters
            {
                RequestType = SecurityTokenRequestType.Issue,
                SecurityMode = policy.SecurityMode,
                ClientNonce = nonce.Length > 0 ? nonce : null,
                RequestedLifetime = _options.ChannelLifetime
            }, cancellationToken).ConfigureAwait(false);
            return endpointUrl;
        }

        private async Task<bool> RecoverSessionAsync(string endpointUrl, CancellationToken cancellationToken)
        {
            bool sessionRecovered = false;
            if (_lastSessionId != null && _lastAuthToken != null)
            {
                try
                {
                    var identity = _connection.BuildIdentity(_options.Security.UserIdentity, endpointUrl);
                    await _connection.ActivateSessionAsync(_lastSessionId, _lastAuthToken, identity, cancellationToken).ConfigureAwait(false);
                    sessionRecovered = true;
                    _logger.LogInformation("Reconnect: Session reactivated successfully");
                }
                catch (UaException ex) when (!cancellationToken.IsCancellationRequested && _connection.IsAlive &&
                    !ConnectionOrchestrator.IsTerminalHandshakeFailure(ex) && ex.Code is not (0x80870000 or 0x80220000))
                {
                    _logger.LogDebug(ex, "Reconnect: ActivateSession failed, will create new session");
                }
            }

            if (!sessionRecovered)
            {

                var createResponse = await _connection.CreateSessionAsync(endpointUrl, _options.ApplicationName,
                    _options.ApplicationUri, _options.ProductUri, (uint)_options.SessionTimeout, cancellationToken).ConfigureAwait(false);
                var identity = UserIdentityFactory.Build(
                    _options.Security.UserIdentity, createResponse, _connection.SecurityPolicy,
                    _connection.UserTokenPolicyId, endpointUrl);
                _connection.UserTokenPolicyId = identity.PolicyId;
                await _connection.ActivateSessionAsync(identity, cancellationToken).ConfigureAwait(false);
                _logger.LogInformation("Reconnect: New session created");
            }

            _lastSessionId = _connection.SessionId;
            _lastAuthToken = _connection.AuthenticationToken;

            return sessionRecovered;
        }

        internal async Task<bool> RecoverSubscriptionsAsync(bool sessionRecovered, CancellationToken cancellationToken)
        {
            var subscriptions = _subscriptions.Snapshot();
            if (subscriptions.Length == 0) return true;

            // A worker owns one subscription until its last replay callback completes.
            // Delay rebuilding expired subscriptions until every replay worker has exited.
            var rebuild = new List<Subscription>();
            var replay = subscriptions.Where(s => sessionRecovered && s.BelongsTo(_connection.SessionId)).ToList();
            if (replay.Count != subscriptions.Length)
                await TransferAsync(subscriptions.Except(replay).Where(s => s.CanReuse).ToArray(), replay, rebuild, cancellationToken)
                    .ConfigureAwait(false);
            bool lossless = rebuild.Count == 0;
            if (replay.Count > 0)
            {
                var expired = new System.Collections.Concurrent.ConcurrentQueue<Subscription>();
                int gaps = 0;
                var options = new ParallelOptions
                {
                    MaxDegreeOfParallelism = Math.Min(replay.Count, _options.MaxRepublishConcurrency),
                    CancellationToken = cancellationToken
                };
                await Parallel.ForEachAsync(replay, options, async (sub, ct) =>
                {
                    if (!sub.CanReuse) return;
                    try
                    {
                        if (!await RepublishAsync(sub, ct).ConfigureAwait(false))
                            Interlocked.Increment(ref gaps);
                    }
                    catch (UaException ex) when (ex.Code == 0x80280000)
                    {
                        expired.Enqueue(sub);
                    }
                }).ConfigureAwait(false);
                lossless &= gaps == 0 && expired.IsEmpty;
                rebuild.AddRange(expired);
            }

            foreach (var sub in rebuild)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!sub.CanReuse) continue;
                try
                {
                    await sub.RebuildAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (ObjectDisposedException) when (sub.IsSubscriptionDisposed) { }
                catch
                {
                    // A retry must rebuild all subscriptions after a partial rebuild.
                    _lastSessionId = null;
                    _lastAuthToken = null;
                    throw;
                }
            }
            return lossless;
        }

        private async Task TransferAsync(Subscription[] candidates, List<Subscription> replay,
            List<Subscription> rebuild, CancellationToken ct)
        {
            // Part 4 §5.14.7 requires a signed channel for anonymous transfers.
            if (_options.Security.UserIdentity.Type == UserTokenType.Anonymous &&
                _connection.SecurityPolicy.SecurityMode == MessageSecurityMode.None)
            {
                rebuild.AddRange(candidates);
                return;
            }
            int size = 100;
            for (int offset = 0; offset < candidates.Length;)
            {
                int count = Math.Min(size, candidates.Length - offset);
                var ids = new uint[count];
                for (int i = 0; i < count; i++) ids[i] = candidates[offset + i].SubscriptionId;
                TransferResult[] results;
                try { results = await _connection.TransferSubscriptionsAsync(ids, ct).ConfigureAwait(false); }
                catch (UaException ex) when (count > 1 && ex.Code is 0x80100000 or 0x80B80000 or 0x80B90000)
                {
                    size = count / 2;
                    continue;
                }
                catch (UaException ex) when (ex.Code != 0x800A0000 && !UaClient.IsConnectionError(ex) && _connection.IsAlive)
                {
                    _logger.LogWarning(ex, "TransferSubscriptions rejected, rebuilding remaining subscriptions.");
                    rebuild.AddRange(candidates.Skip(offset));
                    return;
                }
                for (int i = 0; i < count; i++)
                {
                    var sub = candidates[offset + i];
                    if (!results[i].Status.IsGood) rebuild.Add(sub);
                    else
                    {
                        sub.AdoptTransfer(_connection.SessionId, results[i].Available);
                        replay.Add(sub);
                    }
                }
                offset += count;
            }
        }

        private async Task<bool> RepublishAsync(Subscription sub, CancellationToken cancellationToken)
        {
            uint sequence = sub.NextRepublishSequence;
            for (long count = 0; ; count++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (count > 0 && count % 1000 == 0) await Task.Yield();
                if (!sub.CanReuse) return true;
                try
                {
                    var message = await sub.RequestRepublishAsync(sequence, cancellationToken).ConfigureAwait(false);
                    if (message.SequenceNumber != sequence || message.NotificationData.Count == 0)
                        throw new UaException(0x80070000, $"Republish returned sequence {message.SequenceNumber} instead of {sequence}.");
                    await sub.EnqueueRepublishAsync(message, cancellationToken).ConfigureAwait(false);
                    sequence = sequence == uint.MaxValue ? 1 : sequence + 1;
                }
                catch (UaException ex) when (ex.Code == 0x807B0000)
                {
                    uint successor = sub.NextTransferredSequence(sequence);
                    if (successor != 0)
                    {
                        sequence = successor;
                        continue;
                    }
                    if (count > 0) _logger.LogDebug($"Reconnect: Republished {count} notifications for sub {sub.SubscriptionId}");
                    // BadMessageNotAvailable is the normal end of the retransmission queue.
                    // Only a previously detected hole needs a current-value read here.
                    if (sub.HasPendingRecoveryWork)
                        await sub.EnqueueRefreshAsync(null, cancellationToken).ConfigureAwait(false);
                    return !sub.HasNotificationGap;
                }
                catch (UaException ex) when (ex.Code is not (0x80280000 or 0x800A0000) && !UaClient.IsConnectionError(ex)
                    && _connection.IsAlive && !cancellationToken.IsCancellationRequested)
                {
                    _logger.LogWarning(ex, $"Reconnect: Republish failed for sub {sub.SubscriptionId} seq {sequence}");
                    await sub.EnqueueRefreshAsync(ex, cancellationToken).ConfigureAwait(false);
                    return false;
                }
            }
        }

        internal static int ResolvePort(Uri endpointUri)
        {
            if (endpointUri == null) throw new ArgumentNullException(nameof(endpointUri));
            return endpointUri.Port > 0 ? endpointUri.Port : 4840;
        }

        internal void CancelReconnect()
        {
            lock (_lock)
            {
                _stopped = true;
                try { _reconnectCts?.Cancel(); } catch (ObjectDisposedException) { }
            }
        }

        internal async Task StopAsync()
        {
            CancelReconnect();
            Task? pending;
            lock (_lock) pending = _pendingReconnect?.Task;
            if (pending != null) await pending.ConfigureAwait(false);
        }

        public void Dispose()
        {
            CancelReconnect();
        }

    }
}
