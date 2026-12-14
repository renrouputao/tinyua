using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using TinyUa.Core.Binary;
using TinyUa.Core.Logging;
using TinyUa.Core.Types;
using TinyUa.Client.Services;

namespace TinyUa.Client.Subscriptions
{
    /// <summary>
    /// Session-level publish pump. OPC UA Publish requests are not tied to a particular
    /// subscription — any response may carry data for any subscription — so a single engine
    /// keeps N requests in flight for the whole session, decodes each response once, dispatches
    /// it to the owning subscription via the router registry, and tops the pool back up.
    /// Subscriptions attach on StartPublishing and detach on StopPublishing/Dispose; the pump
    /// runs while at least one subscription is attached.
    /// </summary>
    internal sealed class PublishEngine
    {
        private readonly SubscriptionRouter _router;
        private readonly ILogger _logger;
        private readonly object _lock = new();
        private readonly HashSet<Subscription> _attached = new();
        private int _inFlight;
        private int _maxInFlight = 1;
        private int _serverLimit = int.MaxValue;
        private NodeId? _sessionId;
        private bool _waitingForResponse;
        private volatile bool _running;
        private int _epoch;
        private Timer? _fallbackTimer;

        /// <summary>
        /// Minimum per-Publish timeout. Allow a full window of idle keep-alives plus margin.
        /// Without this, a dropped Publish pins an in-flight slot forever (the 30s fallback timer
        /// only tops up when _inFlight &lt; _maxInFlight, so it cannot recover a leaked slot).
        /// </summary>
        private static readonly TimeSpan PublishResponseTimeout = TimeSpan.FromMinutes(2);

        internal PublishEngine(SubscriptionRouter router, ILogger logger)
        {
            _router = router;
            _logger = logger;
        }

        internal int InFlight => Volatile.Read(ref _inFlight);
        internal bool IsRunning => _running;

        internal void Attach(Subscription subscription, int maxPublishRequests)
        {
            lock (_lock)
            {
                if (!subscription.CanReuse || !subscription.IsPublishing) return;
                _attached.Add(subscription);
                if (maxPublishRequests > 0)
                    _maxInFlight = Math.Max(_maxInFlight, maxPublishRequests);
                if (!_running)
                {
                    _waitingForResponse = false;
                    if (!ReferenceEquals(_sessionId, _router.SessionId))
                    {
                        _sessionId = _router.SessionId;
                        _serverLimit = int.MaxValue;
                    }
                    _running = true;
                    // Safety net: if a response is lost without either completion callback firing
                    // (which the callback contract should prevent), the periodic top-up restores
                    // the in-flight pool instead of letting publishing silently stall.
                    _fallbackTimer = new Timer(_ => TopUp(), null, 30000, 30000);
                    _logger.LogDebug("PublishEngine: started");
                }
            }
            TopUp();
        }

        internal void Detach(Subscription subscription)
        {
            lock (_lock)
            {
                _attached.Remove(subscription);
                subscription.ReleaseAcknowledgements();
                if (_attached.Count == 0 && _running)
                {
                    _running = false;
                    _fallbackTimer?.Dispose();
                    _fallbackTimer = null;
                    // Increment the epoch so that in-flight callbacks from the now-stopped
                    // generation do NOT decrement _inFlight — preventing negative counts.
                    // Resetting _inFlight here lets a fresh attach start with a clean pool;
                    // old callbacks see a mismatched epoch and skip the decrement.
                    Interlocked.Increment(ref _epoch);
                    Volatile.Write(ref _inFlight, 0);
                    _logger.LogDebug("PublishEngine: stopped (no attached subscriptions)");
                }
            }
        }

        private void TopUp()
        {
            // Cap the sends triggered by one TopUp call: a synchronously failing send (e.g. dead
            // or not-yet-connected transport) releases its in-flight slot immediately, so an
            // unbounded refill loop would spin hot forever. Any shortfall is recovered by the
            // response callbacks and the fallback timer.
            lock (_lock)
            {
                int epoch = _epoch;
                int limit = Math.Min(_serverLimit, _maxInFlight);
                for (int fired = 0; _running && !_waitingForResponse && fired < limit && _inFlight < limit; fired++)
                {
                    _inFlight++;
                    SendOnePublishAsync(epoch).Forget(_logger, "PublishEngine.SendOnePublish");
                }
            }
        }

        /// <summary>
        /// Acknowledges the latest sequence number of every attached subscription, mirroring the
        /// per-subscription ack behavior of the previous per-subscription pumps.
        /// </summary>
        private SubscriptionAcknowledgement[] BuildAcknowledgements()
        {
            lock (_lock)
            {
                List<SubscriptionAcknowledgement>? acks = null;
                foreach (var sub in _attached)
                {
                    foreach (var seq in sub.TakeAcknowledgements())
                    {
                        (acks ??= new List<SubscriptionAcknowledgement>()).Add(new SubscriptionAcknowledgement
                        {
                            SubscriptionId = sub.SubscriptionId,
                            SequenceNumber = seq
                        });
                    }
                }
                return acks?.ToArray() ?? Array.Empty<SubscriptionAcknowledgement>();
            }
        }

        private async Task SendOnePublishAsync(int epoch)
        {
            if (!_running || epoch != Volatile.Read(ref _epoch))
            {
                // Engine stopped or epoch changed between TopUp and here. Detach already
                // reset _inFlight; do NOT decrement — that would produce a negative count.
                return;
            }

            var acknowledgements = BuildAcknowledgements();
            try
            {
                await _router.SendPublishAsync(acknowledgements,
                    body => OnPublishResponseAsync(body, epoch, acknowledgements),
                    ex => { FinishAcknowledgements(acknowledgements, null, epoch); OnPublishFaulted(ex, epoch); },
                    GetResponseTimeout())
                    .ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                FinishAcknowledgements(acknowledgements, null, epoch);
                // Synchronous send failure: per the SendRequestNoWait contract no callback will
                // fire, so the in-flight slot is released here (and only here) — but only if
                // the epoch hasn't changed (Detach already reset _inFlight).
                ReleaseCredit(epoch);
                _logger.LogDebug(ex, "PublishEngine: publish send failed");
            }
        }

        private void OnPublishFaulted(Exception ex, int epoch)
        {
            ReleaseCredit(epoch);
            _logger.LogDebug(ex, "PublishEngine: publish request faulted");
            if (epoch == Volatile.Read(ref _epoch) && _running && (ex is TimeoutException || UaClient.IsConnectionError(ex)))
                _router.ReportConnectionFailure(ex);
        }

        private void ReleaseCredit(int epoch)
        {
            lock (_lock) { if (epoch == _epoch) _inFlight--; }
        }

        private TimeSpan GetResponseTimeout()
        {
            lock (_lock)
            {
                double keepAlive = 0;
                foreach (var sub in _attached)
                    keepAlive = Math.Max(keepAlive, sub.PublishingInterval * sub.MaxKeepAliveCount);
                return ResponseTimeout(keepAlive, Math.Min(_maxInFlight, _serverLimit));
            }
        }

        internal static TimeSpan ResponseTimeout(double keepAliveMs, int window)
            => TimeSpan.FromMilliseconds(Math.Clamp(keepAliveMs * (window + 1d),
                PublishResponseTimeout.TotalMilliseconds, uint.MaxValue - 1));

        private void FinishAcknowledgements(SubscriptionAcknowledgement[] sent, TinyUa.Core.Types.StatusCode[]? results, int epoch)
        {
            lock (_lock)
            {
                if (epoch != _epoch) return;
                for (int i = 0; i < sent.Length; i++)
                    if (_router.TryGet(sent[i].SubscriptionId, out var sub) && sub != null)
                        sub.CompleteAcknowledgement(sent[i].SequenceNumber, results != null && i < results.Length
                            && (results[i].IsGood || results[i].Value == 0x807A0000));
            }
        }

        private async Task OnPublishResponseAsync(byte[] body, int epoch, SubscriptionAcknowledgement[] acknowledgements)
        {
            try
            {
                var decoder = new BinaryDecoder(body);
                var response = PublishResponse.Decode(decoder);
                response.ResponseHeader.ServiceResult.Check();
                lock (_lock)
                {
                    if (epoch != _epoch) return;
                    _waitingForResponse = false;
                }
                FinishAcknowledgements(acknowledgements, response.Parameters.Results, epoch);

                var subscriptionId = response.Parameters.SubscriptionId;
                if (_router.TryGet(subscriptionId, out var target) && target != null && target.CanReuse)
                {
                    await target.EnqueuePublishResponseAsync(response).ConfigureAwait(false);
                }
                else
                {
                    _logger.LogDebug($"PublishEngine: PublishResponse for unknown/disposed sub {subscriptionId}");
                }
            }
            catch (UaException ex) when (ex.StatusCode == 0x80780000) // BadTooManyPublishRequests
            {
                FinishAcknowledgements(acknowledgements, null, epoch);
                bool lastRequest;
                lock (_lock)
                {
                    if (epoch != _epoch) return;
                    _serverLimit = Math.Max(1, Math.Min(_maxInFlight, _serverLimit) - 1);
                    // Even Attach and the fallback timer must wait for a different response.
                    _waitingForResponse = true;
                    lastRequest = _inFlight == 1;
                }
                _logger.LogWarning(ex, "Publish window reduced to the server's capacity.");
                if (lastRequest)
                {
                    // No outstanding request can wake the pump. Avoid a tight retry loop.
                    await Task.Delay(TimeSpan.FromSeconds(1)).ConfigureAwait(false);
                    lock (_lock) { if (epoch == _epoch) _waitingForResponse = false; }
                }
            }
            catch (Exception ex)
            {
                FinishAcknowledgements(acknowledgements, null, epoch);
                if (epoch == Volatile.Read(ref _epoch) && _running &&
                    (UaClient.IsConnectionError(ex) || ex is UaException { StatusCode: 0x80790000 }))
                    _router.ReportConnectionFailure(ex);
                // After Detach, in-flight publishes commonly complete with BadNoSubscription /
                // BadSessionClosed service faults — expected teardown noise, not a warning.
                if (!_running)
                    _logger.LogDebug(ex, "PublishEngine: PublishResponse fault after stop (expected during teardown)");
                else
                    _logger.LogWarning(ex, "PublishEngine: error processing PublishResponse");
            }
            finally
            {
                // Keep this Publish slot occupied until the response is either accepted by the
                // subscription queue or deliberately dropped. In Wait mode this is the point
                // where a full queue becomes real backpressure: the finite Publish window cannot
                // refill, including from the fallback timer.
                ReleaseCredit(epoch);
                if (_running && epoch == Volatile.Read(ref _epoch))
                    TopUp();
            }
        }
    }
}
