using System.Collections.Concurrent;
using TinyUa.Client.Connection;
using TinyUa.Client.Services;
using TinyUa.Client.Subscriptions;
using TinyUa.Core.Binary;
using TinyUa.Core.Types;

namespace TinyUa.Client.Tests;

public sealed class SubscriptionRecoveryTests
{
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(5);

    private sealed class Router(UaConnection connection) : SubscriptionRouter(connection)
    {
        internal Func<uint, uint, CancellationToken, Task<NotificationMessage>> Replay { get; init; }
            = (_, _, _) => Task.FromException<NotificationMessage>(new UaException(0x807B0000));

        internal Func<NodeId[], CancellationToken, Task<ReadResult[]>> Read { get; init; }
            = (_, _) => throw new InvalidOperationException("Unexpected refresh");

        internal override Task<NotificationMessage> RepublishAsync(uint id, uint sequence, CancellationToken ct)
            => Replay(id, sequence, ct);

        internal override Task<ReadResult[]> ReadCurrentValuesAsync(NodeId[] nodes, CancellationToken ct)
            => Read(nodes, ct);
    }

    private static Subscription NewSubscription(Router router, uint id, int items = 1)
    {
        var sub = new Subscription(router, id, 100, 100, 10);
        for (uint handle = 1; handle <= items; handle++)
            sub.MonitoredItems.Add(handle, new MonitoredItem { ClientHandle = handle, NodeId = new NodeId(handle) });
        return sub;
    }

    private static PublishResponse Sample(uint sequence, uint handle, int value, DateTime? time = null)
    {
        using var encoder = new BinaryEncoder();
        encoder.WriteInt32(1);
        encoder.WriteUInt32(handle);
        new DataValue(value) { SourceTimestamp = time }.Encode(encoder);
        encoder.WriteInt32(0);
        return new PublishResponse
        {
            Parameters = new PublishResult
            {
                SubscriptionId = 1,
                AvailableSequenceNumbers = [sequence],
                NotificationMessage = new NotificationMessage
                {
                    SequenceNumber = sequence,
                    NotificationData = [new ExtensionObject(new NodeId(811u), encoder.ToByteArray())]
                }
            }
        };
    }

    [Fact]
    public async Task ReplayContinuesPastOneThousandUntilTheServerEndsHistory()
    {
        await using var connection = new UaConnection();
        int requests = 0;
        var router = new Router(connection)
        {
            Replay = (_, seq, _) =>
            {
                requests++;
                if (seq == 1002) throw new UaException(0x807B0000);
                return Task.FromResult(Sample(seq, 1, (int)seq).Parameters.NotificationMessage);
            }
        };
        var registry = new SubscriptionRegistry();
        using var sub = NewSubscription(router, 1);
        registry.Add(sub);
        using var engine = new ReconnectEngine(connection, new UaClientOptions(), subscriptions: registry);
        Assert.True(await engine.RecoverSubscriptionsAsync(true, default).WaitAsync(Deadline));
        Assert.Equal(1002, requests);
        Assert.Equal(1001, sub.NotificationCount);
        Assert.Equal(1002u, sub.NextRepublishSequence);
        sub.Invalidate();
    }

    [Fact]
    public async Task EmptyRetransmissionListAdvancesCursorWithoutAck()
    {
        await using var connection = new UaConnection();
        using var sub = NewSubscription(new Router(connection), 1);
        var message = Sample(1, 1, 11);
        message.Parameters.AvailableSequenceNumbers = [];
        sub.HandlePublishResponse(message);
        Assert.Empty(sub.TakeAcknowledgements());
        Assert.Equal(2u, sub.NextRepublishSequence);
        sub.HandlePublishResponse(Sample(2, 1, 22));
        Assert.Equal(new uint[] { 2 }, sub.TakeAcknowledgements());
        sub.Invalidate();
    }

    [Fact]
    public async Task ClientSnapshotsRepublishLimit()
    {
        var options = new UaClientOptions { MaxRepublishConcurrency = 3 };
        await using var client = new UaClient(options);
        options.MaxRepublishConcurrency = 2;
        Assert.Equal(3, client.Options.MaxRepublishConcurrency);
        await using var built = UaClient.ConnectTo("opc.tcp://localhost").WithMaxRepublishConcurrency(5).Build();
        Assert.Equal(5, built.Options.MaxRepublishConcurrency);
        Assert.Throws<ArgumentOutOfRangeException>(() => options.MaxRepublishConcurrency = 0);
        Assert.Throws<ArgumentOutOfRangeException>(() => options.MaxRepublishConcurrency = -1);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    public async Task ReplaysBoundedAcrossSubscriptionsAndSerialWithinEach(int limit)
    {
        await using var connection = new UaConnection();
        var registry = new SubscriptionRegistry();
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var requests = new ConcurrentDictionary<uint, uint>();
        int active = 0, overLimit = 0;
        var router = new Router(connection)
        {
            Replay = async (id, seq, ct) =>
            {
                Assert.Equal(seq, requests.AddOrUpdate(id, 1u, (_, prev) => prev + 1));
                var busy = Interlocked.Increment(ref active);
                if (busy > limit) Interlocked.Increment(ref overLimit);
                if (busy == limit) reached.TrySetResult();
                try
                {
                    await release.Task.WaitAsync(ct);
                    if (seq == 4) throw new UaException(0x807B0000);
                    await Task.Yield();
                    return Sample(seq, 1, (int)seq).Parameters.NotificationMessage;
                }
                finally { Interlocked.Decrement(ref active); }
            }
        };
        var callbacks = new List<ConcurrentQueue<int>>();
        for (uint id = 1; id <= 12; id++)
        {
            var sub = NewSubscription(router, id);
            var observed = new ConcurrentQueue<int>();
            callbacks.Add(observed);
            sub.OnDataChange += (_, value, _) => observed.Enqueue((int)value!);
            registry.Add(sub);
        }
        var options = new UaClientOptions { MaxRepublishConcurrency = limit };
        using var engine = new ReconnectEngine(connection, options, subscriptions: registry);
        using var deadline = new CancellationTokenSource(Deadline);
        var recovery = engine.RecoverSubscriptionsAsync(true, deadline.Token);
        try
        {
            await reached.Task.WaitAsync(deadline.Token);
            Assert.Equal(limit, requests.Count);
            release.SetResult();
            Assert.True(await recovery);
            Assert.Equal(0, overLimit);
            Assert.Equal(12, requests.Count);
            Assert.All(requests.Values, count => Assert.Equal(4u, count));
            Assert.All(callbacks, queue => Assert.Equal(new[] { 1, 2, 3 }, queue));
        }
        finally
        {
            release.TrySetResult();
            foreach (var sub in registry.Snapshot()) sub.Invalidate();
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RecoveryCancelsAndJoinsOutstandingWork(bool failConnection)
    {
        await using var connection = new UaConnection();
        var registry = new SubscriptionRegistry();
        using var cancel = new CancellationTokenSource();
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int active = 0;
        var router = new Router(connection)
        {
            Replay = async (id, _, ct) =>
            {
                if (Interlocked.Increment(ref active) == 3) ready.TrySetResult();
                try
                {
                    await ready.Task.WaitAsync(ct);
                    if (failConnection && id == 1) throw new IOException("Session interrupted");
                    await Task.Delay(Timeout.Infinite, ct);
                    throw new InvalidOperationException();
                }
                finally { Interlocked.Decrement(ref active); }
            }
        };
        for (uint id = 1; id <= 12; id++) registry.Add(NewSubscription(router, id));
        using var engine = new ReconnectEngine(connection,
            new UaClientOptions { MaxRepublishConcurrency = 3 }, subscriptions: registry);
        var recovery = engine.RecoverSubscriptionsAsync(true, cancel.Token);
        try
        {
            await ready.Task.WaitAsync(Deadline);
            if (failConnection) await Assert.ThrowsAsync<IOException>(() => recovery.WaitAsync(Deadline));
            else
            {
                cancel.Cancel();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => recovery.WaitAsync(Deadline));
            }
            Assert.Equal(0, active);
        }
        finally
        {
            cancel.Cancel();
            foreach (var sub in registry.Snapshot()) sub.Invalidate();
        }
    }

    [Fact]
    public async Task MissingSequenceDoesNotDiscardOtherAvailableHistory()
    {
        await using var connection = new UaConnection();
        var router = new Router(connection)
        {
            Replay = (_, seq, _) => Task.FromResult(Sample(seq, 1, (int)seq).Parameters.NotificationMessage)
        };
        using var sub = NewSubscription(router, 1);
        sub._running = true;
        var seen = new ConcurrentQueue<int>();
        sub.OnDataChange += (_, value, _) => seen.Enqueue((int)value!);
        var fifth = Sample(5, 1, 5);
        fifth.Parameters.AvailableSequenceNumbers = [4, 1, 3, 5];
        await sub.EnqueuePublishResponseAsync(Sample(1, 1, 1));
        await sub.EnqueuePublishResponseAsync(fifth);
        await sub.EnqueueRepublishAsync(Sample(6, 1, 6).Parameters.NotificationMessage).WaitAsync(Deadline);
        Assert.Equal(new[] { 1, 3, 4, 5, 6 }, seen);
        Assert.True(sub.HasNotificationGap);
        Assert.Equal(0, sub.RefreshedItemCount);
        sub.Invalidate();
    }

    [Fact]
    public async Task LaterQueuedResponseWinsWhenRepublishCopyHasAlreadyExpired()
    {
        await using var connection = new UaConnection();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var router = new Router(connection)
        {
            Replay = async (_, _, ct) =>
            {
                started.TrySetResult();
                await release.Task.WaitAsync(Deadline, ct);
                throw new UaException(0x807B0000);
            }
        };
        using var sub = NewSubscription(router, 1);
        sub._running = true;
        var seen = new ConcurrentQueue<int>();
        sub.OnDataChange += (_, value, _) => seen.Enqueue((int)value!);
        var third = Sample(3, 1, 3);
        third.Parameters.AvailableSequenceNumbers = [2, 3];
        await sub.EnqueuePublishResponseAsync(Sample(1, 1, 1));
        await sub.EnqueuePublishResponseAsync(third);
        await started.Task.WaitAsync(Deadline);
        await sub.EnqueuePublishResponseAsync(Sample(2, 1, 2));
        release.SetResult();
        await sub.EnqueueRepublishAsync(Sample(4, 1, 4).Parameters.NotificationMessage).WaitAsync(Deadline);
        Assert.Equal(new[] { 1, 2, 3, 4 }, seen);
        Assert.False(sub.HasNotificationGap);
        Assert.Equal(0, sub.RefreshedItemCount);
        sub.Invalidate();
    }

    [Fact]
    public async Task ReconnectWithConfirmedHoleRestoresValuesButDoesNotClaimLosslessHistory()
    {
        await using var connection = new UaConnection();
        var registry = new SubscriptionRegistry();
        var timestamp = DateTime.UtcNow;
        var router = new Router(connection)
        {
            Read = (nodes, _) => Task.FromResult(nodes.Select(node => new ReadResult
            {
                NodeId = node, StatusCode = StatusCode.Good,
                DataValue = new DataValue((int)node.GetNumericId()) { SourceTimestamp = timestamp }
            }).ToArray())
        };
        using var sub = NewSubscription(router, 1, 3);
        registry.Add(sub);
        var seen = new ConcurrentQueue<int>();
        sub.OnDataChange += (_, value, _) => seen.Enqueue((int)value!);
        sub.HandlePublishResponse(Sample(1, 1, 1, timestamp));
        sub.HandlePublishResponse(Sample(3, 2, 2, timestamp));
        Assert.True(sub.NeedsRefresh);
        using var engine = new ReconnectEngine(connection, new UaClientOptions(), subscriptions: registry);
        Assert.False(await engine.RecoverSubscriptionsAsync(true, default).WaitAsync(Deadline));
        Assert.False(sub.NeedsRefresh);
        Assert.Equal(1, sub.RefreshedItemCount);
        Assert.Equal(new[] { 1, 2, 3 }, seen);
        Assert.Equal(new uint[] { 1, 3 }, sub.TakeAcknowledgements().Order());
        sub.Invalidate();
    }

    [Fact]
    public async Task QueuedLiveSampleDuringRefreshIsDeliveredBeforeReadAndCannotBeOverwritten()
    {
        await using var connection = new UaConnection();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var router = new Router(connection)
        {
            Read = async (nodes, ct) =>
            {
                started.TrySetResult();
                await release.Task.WaitAsync(Deadline, ct);
                return [new ReadResult { NodeId = nodes.Single(), StatusCode = StatusCode.Good, DataValue = new DataValue(99) }];
            }
        };
        using var sub = NewSubscription(router, 1, 2);
        sub._running = true;
        var seen = new ConcurrentQueue<int>();
        sub.OnDataChange += (_, value, _) => seen.Enqueue((int)value!);
        await sub.EnqueuePublishResponseAsync(Sample(2, 1, 2));
        await started.Task.WaitAsync(Deadline);
        await sub.EnqueuePublishResponseAsync(Sample(3, 2, 3));
        release.SetResult();
        await sub.EnqueueRepublishAsync(Sample(4, 1, 4).Parameters.NotificationMessage).WaitAsync(Deadline);
        Assert.Equal(new[] { 2, 3, 4 }, seen);
        Assert.Equal(0, sub.RefreshedItemCount);
        Assert.False(sub.NeedsRefresh);
        sub.Invalidate();
    }

    [Fact]
    public async Task LostHistoryReadsOnlyUncoveredHandlesAndPreservesTimestampsAndAckOrder()
    {
        await using var connection = new UaConnection();
        var timestamp = DateTime.UtcNow;
        var reads = new ConcurrentQueue<uint>();
        var router = new Router(connection)
        {
            Read = (nodes, _) =>
            {
                foreach (var node in nodes) reads.Enqueue(node.GetNumericId());
                return Task.FromResult(nodes.Select(n => new ReadResult
                {
                    NodeId = n, StatusCode = StatusCode.Good,
                    DataValue = new DataValue(42) { SourceTimestamp = timestamp }
                }).ToArray());
            }
        };
        using var sub = NewSubscription(router, 1, 3);
        sub._running = true;
        var callbacks = new ConcurrentQueue<(uint, int, DateTime?)>();
        var errors = new ConcurrentQueue<Exception>();
        foreach (var item in sub.MonitoredItems.Values)
            item.OnDataChangeEx = (id, value, _, source, _) => callbacks.Enqueue((id.GetNumericId(), (int)value!, source));
        sub.OnPublishError += errors.Enqueue;
        var third = Sample(3, 2, 20);
        third.Parameters.MoreNotifications = true;
        third.Parameters.AvailableSequenceNumbers = [2, 3];
        await sub.EnqueuePublishResponseAsync(Sample(1, 1, 10));
        await sub.EnqueuePublishResponseAsync(third);
        await sub.EnqueuePublishResponseAsync(Sample(4, 3, 30));
        await sub.EnqueueRepublishAsync(Sample(4, 3, 30).Parameters.NotificationMessage).WaitAsync(Deadline);
        Assert.Equal(new uint[] { 1 }, reads);
        Assert.Equal(1, sub.RefreshedItemCount);
        Assert.Equal(0x807B0000u, Assert.IsType<UaException>(Assert.Single(errors)).StatusCode);
        Assert.True(sub.HasNotificationGap);
        Assert.Equal((1u, 42, timestamp), callbacks.Last());
        Assert.Equal(new uint[] { 1, 3, 4 }, sub.TakeAcknowledgements().Order());
        await sub.EnqueueRepublishAsync(Sample(5, 1, 11, timestamp.AddSeconds(-1)).Parameters.NotificationMessage);
        await sub.EnqueueRepublishAsync(Sample(6, 1, 43, timestamp.AddSeconds(1)).Parameters.NotificationMessage);
        Assert.Equal(new[] { 10, 20, 30, 42, 43 }, callbacks.Select(c => c.Item2));
        sub.Invalidate();
    }

    [Fact]
    public async Task BatchesShrinkOnServerLimitAndDoNotAcknowledgeMissingHistory()
    {
        await using var connection = new UaConnection();
        var batches = new ConcurrentQueue<int>();
        var router = new Router(connection)
        {
            Read = (nodes, _) =>
            {
                batches.Enqueue(nodes.Length);
                if (nodes.Length > 250) throw new UaException(0x80100000);
                return Task.FromResult(nodes.Select(n => new ReadResult
                {
                    NodeId = n, StatusCode = StatusCode.Good, DataValue = new DataValue(42)
                }).ToArray());
            }
        };
        using var sub = NewSubscription(router, 1, 1002);
        sub._running = true;
        await sub.EnqueuePublishResponseAsync(Sample(2, 1, 21));
        await sub.EnqueueRepublishAsync(Sample(2, 1, 21).Parameters.NotificationMessage).WaitAsync(Deadline);
        Assert.Equal(new[] { 500, 250, 250, 250, 250, 1 }, batches);
        Assert.Equal(1001, sub.RefreshedItemCount);
        Assert.Equal(new uint[] { 2 }, sub.TakeAcknowledgements());
        Assert.False(sub.NeedsRefresh);
        sub.Invalidate();
    }
}
