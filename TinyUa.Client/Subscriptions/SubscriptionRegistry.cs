using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace TinyUa.Client.Subscriptions
{
    /// <summary>
    /// Tracks the client's active subscriptions and deduplicates concurrent subscription creation
    /// at the same publishing interval, so callers asking for an equal interval share one server
    /// subscription instead of racing to create duplicates.
    /// </summary>
    internal sealed class SubscriptionRegistry
    {
        private readonly List<Subscription> _active = new();
        private sealed class Creation
        {
            internal readonly TaskCompletionSource<Subscription> Completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
            internal int Waiters;
            internal bool Claimed;
        }

        private readonly Dictionary<double, Creation> _pendingCreates = new();
        private readonly object _lock = new();

        internal void Add(Subscription subscription)
        {
            lock (_lock)
            {
                if (subscription.IsSubscriptionDisposed) throw new ObjectDisposedException(nameof(Subscription));
                _active.Add(subscription);
                subscription.Disposed += Remove;
            }
        }

        internal void Remove(Subscription subscription)
        {
            lock (_lock)
            {
                _active.Remove(subscription);
                subscription.Disposed -= Remove;
            }
        }

        internal Subscription[] Snapshot()
        {
            lock (_lock)
                return _active.ToArray();
        }

        /// <summary>
        /// Removes and returns all active subscriptions and faults every pending create with
        /// <paramref name="pendingException"/>. Used on shutdown.
        /// </summary>
        internal Subscription[] DrainForShutdown(Exception pendingException)
        {
            lock (_lock)
            {
                var subs = _active.ToArray();
                _active.Clear();

                foreach (var kvp in _pendingCreates)
                    kvp.Value.Completion.TrySetException(pendingException);
                _pendingCreates.Clear();

                return subs;
            }
        }

        /// <summary>
        /// Returns an existing subscription with the same requested interval rounded to 0.001 ms, or
        /// creates one via <paramref name="factory"/>. Concurrent calls for the same interval
        /// share a single in-flight creation.
        /// </summary>
        internal async Task<Subscription> GetOrCreateAsync(double interval, Func<Task<Subscription>> factory, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            double key = Math.Round(interval, 3);
            Creation pending;
            bool owner = false;
            lock (_lock)
            {
                // A factory can already have registered its result while waiters have yet to
                // claim it. Join that creation before consulting the active list.
                if (!_pendingCreates.TryGetValue(key, out pending!))
                {
                    foreach (var sub in _active)
                        if (sub.CanReuse && Math.Round(sub.RequestedPublishingInterval, 3) == key)
                            return sub;

                    owner = true;
                    _pendingCreates[key] = pending = new Creation();
                }
                pending.Waiters++;
            }

            if (owner) _ = CompleteCreationAsync(key, pending, factory);
            bool claimed = false;
            try
            {
                var result = await pending.Completion.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
                claimed = true;
                return result;
            }
            finally
            {
                Subscription? abandoned;
                lock (_lock)
                {
                    pending.Claimed |= claimed;
                    pending.Waiters--;
                    abandoned = FinishCreation(key, pending);
                }
                abandoned?.Dispose();
            }
        }

        private async Task CompleteCreationAsync(double key, Creation pending, Func<Task<Subscription>> factory)
        {
            Subscription? result = null;
            Exception? failure = null;
            try { result = await factory().ConfigureAwait(false); }
            catch (Exception ex) { failure = ex; }

            Subscription? abandoned;
            lock (_lock)
            {
                if (failure != null) pending.Completion.TrySetException(failure);
                // Shutdown may already have faulted all waiters.
                abandoned = result != null && !pending.Completion.TrySetResult(result)
                    ? result : FinishCreation(key, pending);
            }
            abandoned?.Dispose();
        }

        // Called under _lock. The last cancelled waiter leaves observation of the
        // server reply to the factory. Remove an unclaimed result before releasing the lock.
        private Subscription? FinishCreation(double key, Creation pending)
        {
            var task = pending.Completion.Task;
            if (pending.Waiters != 0 || !task.IsCompleted) return null;
            if (_pendingCreates.TryGetValue(key, out var current) && current == pending)
                _pendingCreates.Remove(key);

            if (task.IsFaulted) _ = task.Exception;
            if (!task.IsCompletedSuccessfully || pending.Claimed) return null;
            Remove(task.Result);
            return task.Result;
        }
    }
}
