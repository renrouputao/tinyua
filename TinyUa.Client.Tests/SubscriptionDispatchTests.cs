using System.Collections.Concurrent;
using TinyUa.Client.Connection;
using TinyUa.Client.Services;
using TinyUa.Client.Subscriptions;
using TinyUa.Core.Types;
using TinyUa.Core.Binary;

namespace TinyUa.Client.Tests;

public class SubscriptionDispatchTests
{
    [Fact]
    public void PublishTimeoutAllowsAllIdleRequestsToReturn()
    {
        Assert.Equal(TimeSpan.FromMinutes(2), PublishEngine.ResponseTimeout(1000, 2));
        Assert.Equal(TimeSpan.FromSeconds(500), PublishEngine.ResponseTimeout(100000, 4));
    }

    private sealed class RecoveryRouter(UaConnection connection) : SubscriptionRouter(connection)
    {
        internal override Task<NotificationMessage> RepublishAsync(uint id, uint sequence, CancellationToken ct)
            => Task.FromResult(CreateDataNotification(sequence).Parameters.NotificationMessage);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task GapIsFilledBeforeDeliveryOrReportedWithoutStaleReplay(bool available)
    {
        await using var connection = new UaConnection();
        using var sub = new Subscription(new RecoveryRouter(connection), 1, 1000, 10, 5);
        sub.MonitoredItems[1] = new MonitoredItem { ClientHandle = 1 };
        sub._running = true;
        var seen = new ConcurrentQueue<uint>();
        var errors = new ConcurrentQueue<Exception>();
        sub.OnDataChange += (_, value, _) => seen.Enqueue((uint)value!);
        sub.OnPublishError += errors.Enqueue;
        await sub.EnqueuePublishResponseAsync(CreateDataNotification(1));
        var third = CreateDataNotification(3);
        third.Parameters.AvailableSequenceNumbers = available ? [2, 3] : [3];
        await sub.EnqueuePublishResponseAsync(third);
        await sub.EnqueueRepublishAsync(CreateDataNotification(2).Parameters.NotificationMessage);
        Assert.Equal(available ? new uint[] { 1, 2, 3 } : new uint[] { 1, 3 }, seen);
        Assert.Equal(!available, sub.HasNotificationGap);
        Assert.Equal(available ? 0 : 1, errors.Count);
        Assert.Equal(4u, sub.NextRepublishSequence);
        sub.Invalidate();
    }

    [Fact]
    public void ExpiredSubscriptionReportsOriginalStatusAndLeavesRegistry()
    {
        using var sub = CreateSubscription(NotificationOverflowPolicy.Wait);
        var registry = new SubscriptionRegistry();
        registry.Add(sub);
        Exception? error = null;
        sub.OnPublishError += ex => error = ex;
        var response = CreateDataNotification(1);
        response.Parameters.NotificationMessage.NotificationData =
            [new ExtensionObject(new NodeId(820u), [0, 0, 10, 128, 0])];
        sub.HandlePublishResponse(response);
        Assert.Equal(0x800A0000u, Assert.IsType<UaException>(error).StatusCode);
        Assert.True(sub.IsSubscriptionDisposed);
        Assert.Empty(registry.Snapshot());
    }

    [Fact]
    public async Task RepublishBehindBlockedCallbacksDeliversEachSequenceOnceAcrossWrap()
    {
        using var release = new ManualResetEventSlim();
        using var sub = CreateSubscription(NotificationOverflowPolicy.Wait);
        var seen = new ConcurrentQueue<uint>();
        sub.OnDataChange += (_, value, _) =>
        {
            seen.Enqueue((uint)value!);
            release.Wait(TimeSpan.FromSeconds(5));
        };
        try
        {
            await sub.EnqueuePublishResponseAsync(CreateDataNotification(uint.MaxValue - 1));
            await WaitUntilAsync(() => seen.Count == 1);
            await sub.EnqueuePublishResponseAsync(CreateDataNotification(uint.MaxValue));
            var waiting = sub.EnqueuePublishResponseAsync(CreateDataNotification(1));
            var retry = sub.EnqueueRepublishAsync(CreateDataNotification(uint.MaxValue).Parameters.NotificationMessage);
            release.Set();
            await Task.WhenAll(waiting, retry).WaitAsync(TimeSpan.FromSeconds(2));
            await sub.EnqueueRepublishAsync(CreateDataNotification(1).Parameters.NotificationMessage);
            var sameValue = CreateDataNotification(1).Parameters.NotificationMessage;
            sameValue.SequenceNumber = 2;
            await sub.EnqueueRepublishAsync(sameValue);
            Assert.Equal(new uint[] { uint.MaxValue - 1, uint.MaxValue, 1, 1 }, seen);
            Assert.Equal(2u, sub.LastSequenceNumber);
        }
        finally { release.Set(); }
    }

    [Fact]
    public async Task IncompleteNotificationHasNoPartialCallbacksOrAckAndRepublishReportsError()
    {
        using var sub = CreateSubscription(NotificationOverflowPolicy.Wait);
        var errors = new ConcurrentQueue<Exception>();
        sub.OnPublishError += errors.Enqueue;
        int delivered = 0;
        sub.OnDataChange += (_, _, _) => { delivered++; throw new InvalidOperationException("handler"); };
        var response = CreateDataNotification(7);
        var message = response.Parameters.NotificationMessage;
        message.NotificationData.Add(new ExtensionObject(new NodeId(811u), new byte[] { 1 }));
        sub.HandlePublishResponse(response);
        Assert.Single(errors);
        await Assert.ThrowsAsync<UaException>(() => sub.EnqueueRepublishAsync(message));
        Assert.True(sub.HasNotificationGap);
        Assert.Equal(7u, sub.NextRepublishSequence);
        Assert.Equal(0u, sub.LastSequenceNumber);
        Assert.Empty(sub.TakeAcknowledgements());
        Assert.Equal(0, delivered);
        message.NotificationData.RemoveAt(1);
        await sub.EnqueueRepublishAsync(message);
        Assert.False(sub.HasNotificationGap);
        Assert.Equal(8u, sub.NextRepublishSequence);
        Assert.Equal(7u, sub.LastSequenceNumber);
        Assert.Equal(new uint[] { 7 }, sub.TakeAcknowledgements());
        Assert.Equal(1, delivered);
    }

    [Fact]
    public void Options_Clone_CopiesSubscriptionDispatch()
    {
        var source = new UaClientOptions
        {
            SubscriptionDispatch = new SubscriptionDispatchOptions
            {
                QueueCapacity = 7,
                OverflowPolicy = NotificationOverflowPolicy.DropOldest
            }
        };

        var clone = source.Clone();
        source.SubscriptionDispatch.QueueCapacity = 3;

        Assert.Equal(7, clone.SubscriptionDispatch.QueueCapacity);
        Assert.Equal(NotificationOverflowPolicy.DropOldest, clone.SubscriptionDispatch.OverflowPolicy);
    }

    [Fact]
    public async Task WaitPolicy_BoundsTheQueue_AndPreservesCallbackOrder()
    {
        using var callbackEntered = new ManualResetEventSlim();
        using var releaseCallback = new ManualResetEventSlim();
        var observed = new ConcurrentQueue<uint>();
        var subscription = CreateSubscription(NotificationOverflowPolicy.Wait);

        try
        {
            subscription.OnDataChange += (_, _, _) =>
            {
                observed.Enqueue(subscription.LastSequenceNumber);
                callbackEntered.Set();
                releaseCallback.Wait(TimeSpan.FromSeconds(5));
            };

            await subscription.EnqueuePublishResponseAsync(CreateDataNotification(1));
            Assert.True(callbackEntered.Wait(TimeSpan.FromSeconds(2)));

            await subscription.EnqueuePublishResponseAsync(CreateDataNotification(2));
            var thirdEnqueue = subscription.EnqueuePublishResponseAsync(CreateDataNotification(3));

            await Task.Delay(100);
            Assert.False(thirdEnqueue.IsCompleted);
            Assert.Equal(1, subscription.PendingNotificationMessages);

            releaseCallback.Set();
            await thirdEnqueue.WaitAsync(TimeSpan.FromSeconds(2));
            await WaitUntilAsync(() => observed.Count == 3);

            Assert.Equal(new uint[] { 1, 2, 3 }, observed);
            Assert.Equal(0, subscription.DroppedNotificationMessages);
        }
        finally
        {
            releaseCallback.Set();
            subscription.Dispose();
        }
    }

    [Fact]
    public async Task DropNewest_AcknowledgesDroppedSequence_WithoutRegressing()
    {
        using var callbackEntered = new ManualResetEventSlim();
        using var releaseCallback = new ManualResetEventSlim();
        var subscription = CreateSubscription(NotificationOverflowPolicy.DropNewest);

        try
        {
            subscription.OnDataChange += (_, _, _) =>
            {
                callbackEntered.Set();
                releaseCallback.Wait(TimeSpan.FromSeconds(5));
            };

            await subscription.EnqueuePublishResponseAsync(CreateDataNotification(1));
            Assert.True(callbackEntered.Wait(TimeSpan.FromSeconds(2)));
            await subscription.EnqueuePublishResponseAsync(CreateDataNotification(2));
            await subscription.EnqueuePublishResponseAsync(CreateDataNotification(3));

            Assert.Equal(1, subscription.DroppedNotificationMessages);
            Assert.Equal(3u, subscription.LastSequenceNumber);

            releaseCallback.Set();
            await WaitUntilAsync(() => subscription.PendingNotificationMessages == 0);
            await WaitUntilAsync(() => subscription.NotificationCount == 2);
            Assert.Equal(3u, subscription.LastSequenceNumber);
        }
        finally
        {
            releaseCallback.Set();
            subscription.Dispose();
        }
    }

    private static Subscription CreateSubscription(NotificationOverflowPolicy overflowPolicy)
    {
        var sub = new Subscription(
        router: null!,
        subscriptionId: 1,
        publishingInterval: 1000,
        lifetimeCount: 10,
        maxKeepAliveCount: 5,
        dispatchOptions: new SubscriptionDispatchOptions
        {
            QueueCapacity = 1,
            OverflowPolicy = overflowPolicy
        });
        sub.MonitoredItems[1] = new MonitoredItem { ClientHandle = 1, NodeId = new NodeId(2258u) };
        return sub;
    }

    private static PublishResponse CreateDataNotification(uint sequenceNumber)
    {
        using var encoder = new BinaryEncoder();
        encoder.WriteInt32(1);
        encoder.WriteUInt32(1);
        new DataValue((object)sequenceNumber).Encode(encoder);
        encoder.WriteInt32(0);
        return new PublishResponse
        {
            Parameters = new PublishResult
            {
                SubscriptionId = 1,
                AvailableSequenceNumbers = [sequenceNumber],
                NotificationMessage = new NotificationMessage
                {
                    SequenceNumber = sequenceNumber,
                    NotificationData = new() { new ExtensionObject { TypeId = new NodeId(811u), Encoding = 1, Body = encoder.ToByteArray() } }
                }
            }
        };
    }

    private static async Task WaitUntilAsync(Func<bool> predicate)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(2);
        while (!predicate())
        {
            if (DateTime.UtcNow >= deadline)
                throw new TimeoutException("Condition was not met within 2 seconds.");
            await Task.Delay(10);
        }
    }
}
