using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TinyUa.Client;
using TinyUa.Client.Connection;
using TinyUa.Client.Security;
using TinyUa.Client.Services;
using TinyUa.Client.Subscriptions;
using TinyUa.Core.Logging;
using TinyUa.Core.Security;
using TinyUa.Core.Types;
using TinyUa.Testing;

namespace TinyUa.Security.Tests;

[Collection("SecureServer")]
public class AuditLifecycleRegressionTests
{
    private readonly OpcfSecureServerFixture _server;
    private readonly Xunit.Abstractions.ITestOutputHelper _output;
    public AuditLifecycleRegressionTests(OpcfSecureServerFixture server, Xunit.Abstractions.ITestOutputHelper output)
    { _server = server; _output = output; }
    private ILogger Logger => new DelegateLogger((level, ex, message) => _output.WriteLine($"{level}: {message} {ex}"), LogLevel.Debug);

    private static UaClientOptions Options() => new()
    {
        Timeout = 5000,
        ReconnectMaxRetries = 0,
        WarmupOnConnect = false,
        SessionKeepAliveIntervalMs = -1,
        ReconnectInitialDelayMs = 20,
        ReconnectMaxDelayMs = 50
    };

    [Fact]
    public async Task BuilderResetsModeAndCheckedWritePreservesServerStatus()
    {
        await using var client = await UaClient.ConnectTo(_server.EndpointUrl)
            .WithSecurity("Basic256Sha256").WithSecurity("None").WithoutReconnect().BuildAndRunAsync();
        Assert.Equal(MessageSecurityMode.None, client.Options.Security.Mode);
        var expected = await client.WriteAsync("i=2259", 0);
        Assert.True(expected!.StatusCode.IsBad);
        var failure = await Assert.ThrowsAsync<UaOperationException>(() => client.WriteValueCheckedAsync("i=2259", 0));
        Assert.Equal(expected.StatusCode.Value, Assert.IsType<UaException>(failure.InnerException).StatusCode);
        Assert.Contains(expected.StatusCode.GetStatusText(), failure.Message);
        var legacy = await Assert.ThrowsAsync<UaOperationException>(() => client.WriteValueAsync("i=2259", 0));
        Assert.Equal(expected.StatusCode.Value, Assert.IsType<UaException>(legacy.InnerException).StatusCode);
    }

    [Fact]
    public async Task ReadInsideReconnectingEventCannotStopRecoveredPublishOrKeepAlive()
    {
        await using var proxy = new UaFaultProxy(_server.EndpointUrl, int.MaxValue);
        var options = Options();
        options.Timeout = 1000;
        options.ReconnectMaxRetries = 2;
        await using var client = new UaClient(proxy.Url, options);
        await client.RunAsync();
        var sample = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var (sub, _) = await client.SubscribeAsync(new NodeId(2258u), (_, _, _) => sample.TrySetResult(), 3000);
        var recovered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.SubscriptionsRecovered += ok => recovered.TrySetResult(ok);
        Task<ReadResult?>? concurrent = null;
        using var completed = new ManualResetEventSlim();
        client.SubscriptionsRecovered += _ => completed.Set();
        client.StateChanged += state =>
        {
            if (state != ClientState.Reconnecting) return;
            concurrent = Task.Run(() => client.ReadAsync(new NodeId(2259u)));
            completed.Wait(TimeSpan.FromSeconds(3));
        };
        proxy.StallResponse = 7;
        var read = client.ReadAsync(new NodeId(2259u));
        await proxy.FaultReached.Task.WaitAsync(TimeSpan.FromSeconds(4));
        proxy.StallResponse = int.MaxValue;
        await Assert.ThrowsAsync<UaConnectionException>(() => read);
        proxy.ResumeResponse.TrySetResult();
        Assert.True(await recovered.Task.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.True((await concurrent!)!.StatusCode.IsGood);
        Assert.True(sub.IsPublishing);
        Assert.NotNull(typeof(UaClient).GetField("_keepAliveManager", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(client));
        await sample.Task.WaitAsync(TimeSpan.FromSeconds(8));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CancelledCreatorLeavesOnlyClaimedSubscriptionsOnServer(bool hasWaiter)
    {
        await using var proxy = new UaFaultProxy(_server.EndpointUrl, 5);
        await using var client = new UaClient(proxy.Url, Options());
        await client.RunAsync();
        var session = client.SessionId!.ToString();
        using var cancel = new CancellationTokenSource();
        var creator = client.CreateSubscriptionAsync(200, cancel.Token);
        await proxy.FaultReached.Task.WaitAsync(TimeSpan.FromSeconds(4));
        Assert.Equal(1, _server.CountSubscriptions(session));
        var waiter = hasWaiter ? client.CreateSubscriptionAsync(200) : null;
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => creator);
        proxy.ResumeResponse.TrySetResult();
        if (waiter != null)
        {
            var sub = await waiter.WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Same(sub, await client.CreateSubscriptionAsync(200));
            Assert.Equal(1, _server.CountSubscriptions(session));
            await client.DeleteSubscriptionAsync(sub);
        }
        using var deadline = new CancellationTokenSource(3000);
        while (_server.CountSubscriptions(session) != 0) await Task.Delay(10, deadline.Token);
        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task CancelledDeleteFinishesWithoutReusingDeadSubscription()
    {
        await using var proxy = new UaFaultProxy(_server.EndpointUrl, int.MaxValue);
        await using var client = new UaClient(proxy.Url, Options());
        await client.RunAsync();
        var sub = await client.CreateSubscriptionAsync(3000);
        proxy.StallResponse = 6;
        using var cancel = new CancellationTokenSource();
        var deletion = client.DeleteSubscriptionAsync(sub, cancel.Token);
        await proxy.FaultReached.Task.WaitAsync(TimeSpan.FromSeconds(4));
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => deletion);
        Assert.False(sub.CanReuse);
        Assert.False(sub.IsPublishing);
        proxy.ResumeResponse.TrySetResult();
        using var deadline = new CancellationTokenSource(3000);
        while (!sub.IsSubscriptionDisposed) await Task.Delay(10, deadline.Token);
        Assert.Equal(0, _server.CountSubscriptions(client.SessionId!.ToString()));
        var next = await client.CreateSubscriptionAsync(3000);
        Assert.NotSame(sub, next);
        Assert.True(next.IsPublishing);
    }

    [Fact]
    public async Task PublishWindowShrinksOnOverloadAndContinuesAfterNormalReply()
    {
        var options = Options();
        options.MaxPublishRequests = 21;
        int faults = 0;
        var log = new DelegateLogger((_, ex, _) =>
        {
            if (ex is UaException { StatusCode: Opc.Ua.StatusCodes.BadTooManyPublishRequests })
                Interlocked.Increment(ref faults);
        }, LogLevel.Warning);
        await using var client = new UaClient(_server.EndpointUrl, options, log);
        await client.RunAsync();
        var sub = await client.CreateSubscriptionAsync(1500);
        using var deadline = new CancellationTokenSource(7000);
        while (sub.PublishCount == 0 || Volatile.Read(ref faults) == 0) await Task.Delay(10, deadline.Token);
        Assert.Equal(1, Volatile.Read(ref faults));
        Assert.True(sub.IsPublishing);
    }

    [Fact]
    public async Task WarmupDisconnectCannotCompleteTheHandshake()
    {
        await using var proxy = new UaFaultProxy(_server.EndpointUrl, 5, closeAtFault: true);
        var options = Options();
        options.WarmupOnConnect = true;
        await using var client = new UaClient(proxy.Url, options);
        var states = new List<ClientState>();
        client.StateChanged += states.Add;
        await Assert.ThrowsAsync<UaConnectionException>(() => client.RunAsync());
        Assert.True(proxy.FaultReached.Task.IsCompleted);
        Assert.DoesNotContain(ClientState.Connected, states);
        Assert.Equal(ClientState.Disconnected, client.State);
    }

    [Fact]
    public async Task SlowCallbackAndSessionReactivationDoNotRepeatQueuedSamples()
    {
        await using var proxy = new UaFaultProxy(_server.EndpointUrl, int.MaxValue);
        var options = Options();
        options.ReconnectMaxRetries = 2;
        await using var client = new UaClient(proxy.Url, options);
        await client.RunAsync();
        var recovered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.SubscriptionsRecovered += lossless => recovered.TrySetResult(lossless);
        var seen = new System.Collections.Concurrent.ConcurrentQueue<DateTime>();
        using var release = new ManualResetEventSlim();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try
        {
            var sub = await client.SubscribeAsync<DateTime>("i=2258", time =>
            {
                seen.Enqueue(time);
                release.Wait(deadline.Token);
            }, 100);
            while (seen.IsEmpty || sub.PendingNotificationMessages < 2) await Task.Delay(20, deadline.Token);
            proxy.StallResponse = 4;
            proxy.DropConnections();
            await proxy.FaultReached.Task.WaitAsync(deadline.Token);
            proxy.ResumeResponse.TrySetResult();
            release.Set();
            Assert.True(await recovered.Task.WaitAsync(deadline.Token));
            while (seen.Count < 4) await Task.Delay(20, deadline.Token);
            var samples = seen.ToArray();
            Assert.Equal(samples.Distinct().Order().ToArray(), samples);
        }
        finally { release.Set(); }
    }

    [Fact]
    public async Task DisconnectDuringRepublishUsesAnotherReconnectAttempt()
    {
        await using var proxy = new UaFaultProxy(_server.EndpointUrl, int.MaxValue);
        var options = Options();
        options.ReconnectMaxRetries = 2;
        options.ReconnectInitialDelayMs = options.ReconnectMaxDelayMs = 200;
        await using var client = new UaClient(proxy.Url, options);
        await client.RunAsync();
        var (sub, _) = await client.SubscribeAsync(new NodeId(2258u), (_, _, _) => { }, 100);
        var recovered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var connected = new List<bool>();
        client.StateChanged += state => { if (state == ClientState.Connected) connected.Add(client.IsConnected); };
        client.SubscriptionsRecovered += lossless => recovered.TrySetResult(lossless);
        proxy.StallResponse = 4;
        proxy.CloseAtFault = true;
        proxy.DropConnections();
        await proxy.FaultReached.Task.WaitAsync(TimeSpan.FromSeconds(5));
        proxy.StallResponse = int.MaxValue;
        await recovered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(3, proxy.Accepted);
        Assert.Equal(new[] { true }, connected);
        Assert.True(sub.IsPublishing);
        Assert.True((await client.ReadAsync(new NodeId(2258u)))!.StatusCode.IsGood);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public async Task ManualRestartAfterTerminalDisconnectStartsWithFreshSubscriptions(int retries)
    {
        await using var proxy = new UaFaultProxy(_server.EndpointUrl, int.MaxValue, closeAtFault: true);
        var options = Options();
        options.ReconnectMaxRetries = retries;
        await using var client = new UaClient(proxy.Url, options);
        await client.RunAsync();
        var (previous, _) = await client.SubscribeAsync(new NodeId(2258u), (_, _, _) => { }, 100);
        var stopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        client.StateChanged += state => { if (state == ClientState.Disconnected) stopped.TrySetResult(); };
        proxy.StallResponse = 1;
        proxy.DropConnections();
        await stopped.Task.WaitAsync(TimeSpan.FromSeconds(6));
        Assert.True(previous.IsSubscriptionDisposed);
        proxy.StallResponse = int.MaxValue;
        await client.RunAsync();
        var received = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var (current, _) = await client.SubscribeAsync(new NodeId(2258u), (_, _, _) => received.TrySetResult(), 100);
        Assert.NotSame(previous, current);
        await client.DeleteSubscriptionAsync(previous);
        await received.Task.WaitAsync(TimeSpan.FromSeconds(4));
        Assert.True(current.IsPublishing);
    }

    [Fact]
    public async Task LossInsideConnectedCallbackStartsAnotherRecovery()
    {
        await using var proxy = new UaFaultProxy(_server.EndpointUrl, int.MaxValue);
        var options = Options();
        options.ReconnectMaxRetries = 2;
        await using var client = new UaClient(proxy.Url, options);
        await client.RunAsync();
        var connection = (UaConnection)typeof(UaClient).GetField("_client", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(client)!;
        int completions = 0;
        var recovered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        client.StateChanged += state =>
        {
            if (state == ClientState.Connected && Interlocked.Increment(ref completions) == 1)
                connection.ReportConnectionFailure(new IOException("Disconnected during completion"));
        };
        client.SubscriptionsRecovered += _ => recovered.TrySetResult();
        proxy.DropConnections();
        await recovered.Task.WaitAsync(TimeSpan.FromSeconds(8));
        Assert.Equal(3, proxy.Accepted);
        Assert.True(client.IsConnected);
        Assert.True((await client.ReadAsync(new NodeId(2258u)))!.StatusCode.IsGood);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(100)]
    public async Task FailedBatchRollsBackNewItemsAndKeepsPreviousRegistration(int count)
    {
        await using var client = new UaClient(_server.EndpointUrl, Options());
        await client.RunAsync();
        var (sub, original) = await client.SubscribeAsync(new NodeId(2259u), (_, _, _) => { }, 100);
        var nodes = Enumerable.Repeat(new NodeId(2258u), count).Append(new NodeId("NonexistentForTest", 2)).ToArray();
        int leaked = 0;
        var error = await Assert.ThrowsAsync<UaException>(() =>
            client.SubscribeAsync(nodes, (_, _, _) => Interlocked.Increment(ref leaked), 100));
        Assert.Equal(0x80340000u, error.StatusCode);
        Assert.Equal(original, Assert.Single(sub.MonitoredItems).Key);
        var sample = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var (retry, _) = await client.SubscribeAsync(new NodeId(2258u), (_, _, _) => sample.TrySetResult(), 100);
        Assert.Same(sub, retry);
        await sample.Task.WaitAsync(TimeSpan.FromSeconds(4));
        Assert.Equal(0, Volatile.Read(ref leaked));
    }

    [Fact]
    public async Task CancelledBatchKeepsPreviouslyCommittedItems()
    {
        await using var proxy = new UaFaultProxy(_server.EndpointUrl, int.MaxValue);
        await using var client = new UaClient(proxy.Url, Options());
        await client.RunAsync();
        var sub = await client.CreateSubscriptionAsync(1000);
        sub.StopPublishing();
        var original = await sub.AddMonitoredItemAsync(new NodeId(2259u));
        using var cancellation = new CancellationTokenSource();
        proxy.StallResponse = 8;
        var pending = client.SubscribeAsync(Enumerable.Repeat(new NodeId(2258u), 101).ToArray(),
            (_, _, _) => { }, 1000, cancellationToken: cancellation.Token);
        await proxy.FaultReached.Task.WaitAsync(TimeSpan.FromSeconds(4));
        cancellation.Cancel();
        proxy.ResumeResponse.TrySetResult();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending.WaitAsync(TimeSpan.FromSeconds(3)));
        using var deadline = new CancellationTokenSource(3000);
        while (proxy.ItemDeleteRequests < 2) await Task.Delay(10, deadline.Token);
        Assert.Equal(original.ClientHandle, Assert.Single(sub.MonitoredItems).Key);
        Assert.True((await client.DeleteMonitoredItemsAsync(sub, new[] { original.ClientHandle }))[0].IsGood);
    }

    [Fact]
    public async Task DeleteWithLostResultCanBeRetriedAfterServerAlreadyDeletedSubscription()
    {
        await using var proxy = new UaFaultProxy(_server.EndpointUrl, int.MaxValue);
        await using var client = new UaClient(proxy.Url, Options());
        await client.RunAsync();
        var sub = await client.CreateSubscriptionAsync(1000);
        sub.StopPublishing();
        proxy.StallResponse = 6;
        using var cancellation = new CancellationTokenSource();
        var pending = client.DeleteSubscriptionAsync(sub, cancellation.Token);
        await proxy.FaultReached.Task.WaitAsync(TimeSpan.FromSeconds(4));
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        Assert.False(sub.IsSubscriptionDisposed);
        proxy.ResumeResponse.TrySetResult();
        await client.DeleteSubscriptionAsync(sub);
        Assert.True(sub.IsSubscriptionDisposed);
        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task DeletedItemReleasesItsCallbackWhileSubscriptionStaysActive()
    {
        await using var client = new UaClient(_server.EndpointUrl, Options());
        await client.RunAsync();
        var sub = await client.CreateSubscriptionAsync(1000);
        sub.StopPublishing();
        var callback = await AddAndRemoveCallbackAsync(client);
        for (int i = 0; i < 5 && callback.IsAlive; i++)
        {
            await Task.Delay(20);
            GC.Collect();
            GC.WaitForPendingFinalizers();
        }
        Assert.False(callback.IsAlive);
        Assert.Same(sub, await client.CreateSubscriptionAsync(1000));
    }

    private static async Task<WeakReference> AddAndRemoveCallbackAsync(UaClient client)
    {
        var target = new object();
        DataChangeHandler callback = (_, _, _) => GC.KeepAlive(target);
        var (subscription, id) = await client.SubscribeAsync(new NodeId(2258u), callback, 1000);
        var results = await client.DeleteMonitoredItemsAsync(subscription, new uint[] { 0, id });
        Assert.Equal(0x80420000u, results[0].Value);
        Assert.True(results[1].IsGood);
        return new WeakReference(callback);
    }

    [Fact]
    public async Task RevisedIntervalsAreSharedAndCancelledDeletionCanBeRetried()
    {
        await using var client = new UaClient(_server.EndpointUrl, Options());
        await client.RunAsync();
        var (sub, _) = await client.SubscribeAsync(new NodeId(2258u), (_, _, _) => { }, 1);
        Assert.True(sub.PublishingInterval > 1);
        var (second, _) = await client.SubscribeAsync(new NodeId(2259u), (_, _, _, _, _) => { }, 1);
        Assert.Same(sub, second);
        Assert.Same(sub, await client.CreateSubscriptionAsync(1));
        Assert.All(sub.MonitoredItems.Values, item => Assert.Equal(1, item.SamplingInterval));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            client.DeleteSubscriptionAsync(sub, new CancellationToken(true)));
        Assert.False(sub.IsSubscriptionDisposed);
        Assert.True(sub.IsPublishing);
        Assert.Same(sub, await client.CreateSubscriptionAsync(1));
        await client.DeleteSubscriptionAsync(sub);
        Assert.True(sub.IsSubscriptionDisposed);
        Assert.NotSame(sub, await client.CreateSubscriptionAsync(1));
    }

    [Fact]
    public async Task ConcurrentRunWaitsAndSecondaryCancellationDoesNotCancelOwner()
    {
        await using var proxy = new UaFaultProxy();
        await using var client = new UaClient(proxy.Url, Options());
        using var ownerCancellation = new CancellationTokenSource();
        var first = client.RunAsync(ownerCancellation.Token);
        await proxy.FaultReached.Task.WaitAsync(TimeSpan.FromSeconds(3));
        using var waiterCancellation = new CancellationTokenSource();
        var second = client.RunAsync(waiterCancellation.Token);
        Assert.False(second.IsCompleted);
        waiterCancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => second);
        Assert.False(first.IsCompleted);
        var stops = Enumerable.Range(0, 16).Select(_ => client.StopAsync()).ToArray();
        await Task.WhenAll(stops).WaitAsync(TimeSpan.FromSeconds(3));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        Assert.Equal(ClientState.Disconnected, client.State);
        Assert.Equal(1, proxy.Accepted);
    }

    [Theory]
    [InlineData("Read")]
    [InlineData("Browse")]
    [InlineData("Write")]
    [InlineData("Subscribe")]
    public async Task PublicOperationsCancelWhileServerResponseIsStalled(string operation)
    {
        await using var proxy = new UaFaultProxy(_server.EndpointUrl, stallResponse: 5);
        await using var client = new UaClient(proxy.Url, Options());
        await client.RunAsync();
        using var cancel = new CancellationTokenSource();
        Task pending = operation switch
        {
            "Read" => client.ReadAsync(new NodeId(2259u), cancellationToken: cancel.Token),
            "Browse" => client.BrowseAsync(new NodeId(85u), cancellationToken: cancel.Token),
            // The reference server's read-only standard node cannot modify a device.
            "Write" => client.WriteAsync(new NodeId(2259u), 0, cancellationToken: cancel.Token),
            _ => client.SubscribeAsync(new NodeId(2258u), (_, _, _) => { }, cancellationToken: cancel.Token)
        };
        await proxy.FaultReached.Task.WaitAsync(TimeSpan.FromSeconds(3));
        var watch = Stopwatch.StartNew();
        cancel.Cancel();
        var error = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending.WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.Equal(cancel.Token, error.CancellationToken);
        Assert.True(watch.ElapsedMilliseconds < 1500);
        proxy.DropConnections();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SecureReactivationUsesLatestNonceAndOriginalIdentity(bool username)
    {
        var options = Options();
        options.ReconnectMaxRetries = 3;
        options.Security = new SecurityOptions
        {
            Policy = "Basic256Sha256",
            Mode = MessageSecurityMode.SignAndEncrypt,
            ServerCertificateValidator = certificate => certificate.Equals(_server.ServerCertificate),
            UserIdentity = username ? new UserIdentityOptions
            {
                Type = UserTokenType.UserName,
                Username = OpcfSecureServerFixture.UserName,
                Password = OpcfSecureServerFixture.UserPassword
            } : new UserIdentityOptions()
        };
        await using var connection = new UaConnection(5000, Logger);
        var orchestrator = new ConnectionOrchestrator(connection, options, Logger);
        await orchestrator.ConnectAsync(_server.EndpointUrl);
        var session = connection.SessionId;
        using var engine = new ReconnectEngine(connection, options, Logger);
        engine.OnSessionEstablished(session!, connection.AuthenticationToken!);
        for (int attempt = 0; attempt < 2; attempt++)
        {
            await connection.DisconnectAsync();
            Assert.True(await engine.ReconnectAsync(_server.EndpointUrl));
            Assert.Equal(session, connection.SessionId);
            var values = await connection.ReadAsync(new[] { new NodeId(2259u) });
            Assert.True(values![0].StatusCode.IsGood);
        }
        await engine.StopAsync();
        await connection.CloseSessionAsync();
    }

    [Fact]
    public async Task RebuildPreservesPublicHandlesAndDoesNotResurrectDeletedItems()
    {
        await using var proxy = new UaFaultProxy(_server.EndpointUrl, int.MaxValue);
        var options = Options();
        options.ReconnectMaxRetries = 3;
        options.MaxPublishRequests = 1;
        await using var client = new UaClient(proxy.Url, options);
        await client.RunAsync();
        var removed = await client.SubscribeAsync(new NodeId(2259u), (_, _, _) => { }, 100);
        var current = await client.SubscribeAsync(new NodeId(2258u), (_, _, _) => { }, 100);
        Assert.Same(removed.Subscription, current.Subscription);
        var sub = current.Subscription;
        Assert.True((await client.DeleteMonitoredItemsAsync(sub, new[] { removed.MonitoredItemId }))[0].IsGood);
        sub.StopPublishing();
        var recovered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.SubscriptionsRecovered += lossless => recovered.TrySetResult(lossless);
        var connection = (UaConnection)typeof(UaClient).GetField("_client", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(client)!;
        await connection.CloseSessionAsync();
        proxy.DropConnections();
        Assert.False(await recovered.Task.WaitAsync(TimeSpan.FromSeconds(12)));
        Assert.Single(sub.MonitoredItems);
        Assert.DoesNotContain(sub.MonitoredItems.Values, i => i.MonitoredItemId == removed.MonitoredItemId);
        Assert.Contains(sub.MonitoredItems.Values, i => i.MonitoredItemId == current.MonitoredItemId);
        Assert.True((await client.DeleteMonitoredItemsAsync(sub, new[] { current.MonitoredItemId }))[0].IsGood);
        Assert.Empty(sub.MonitoredItems);
        sub.Dispose();
        var fresh = await client.SubscribeAsync(new NodeId(2258u), (_, _, _) => { }, 100);
        Assert.NotSame(sub, fresh.Subscription);
    }

    [Fact]
    public async Task WriteWhoseResponseIsLostIsNeverReplayedAfterReconnect()
    {
        await using var proxy = new UaFaultProxy(_server.EndpointUrl, 5, closeAtFault: true);
        var options = Options();
        options.ReconnectMaxRetries = 3;
        await using var client = new UaClient(proxy.Url, options);
        await client.RunAsync();
        await Assert.ThrowsAnyAsync<Exception>(() => client.WriteAsync(new NodeId(2259u), 0));
        proxy.StallResponse = int.MaxValue;
        // Waiting through the subsequent Read proves recovery completed without replaying Write.
        var read = await client.ReadAsync(new NodeId(2259u));
        Assert.True(read!.StatusCode.IsGood);
        Assert.Equal(1, proxy.UnsecuredWriteRequests);
    }

    [Fact]
    public async Task StopCancelsSilentReconnectAndCannotReturnToConnected()
    {
        await using var proxy = new UaFaultProxy(_server.EndpointUrl, int.MaxValue);
        var options = Options();
        options.ReconnectMaxRetries = -1;
        await using var client = new UaClient(proxy.Url, options, Logger);
        await client.RunAsync();
        proxy.StallResponse = 1;
        proxy.DropConnections();
        await proxy.FaultReached.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await client.StopAsync().WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(ClientState.Disconnected, client.State);
        proxy.StallResponse = int.MaxValue;
        await client.RunAsync();
        Assert.True(client.IsConnected);
    }

    [Theory]
    [InlineData("Basic256Sha256", false)]
    [InlineData("Aes256_Sha256_RsaPss", true)]
    public void X509IdentitySignsWithConfiguredUserCertificate(string policyName, bool pss)
    {
        var file = Path.Combine(Path.GetTempPath(), $"tinyua-user-{Guid.NewGuid():N}.pfx");
        using var key = RSA.Create(2048);
        using var certificate = new CertificateRequest("CN=Separate User", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        try
        {
            File.WriteAllBytes(file, certificate.Export(X509ContentType.Pfx, "test-password"));
            var response = new CreateSessionResponse
            {
                ServerCertificate = _server.ServerCertificate!.RawData,
                ServerNonce = RandomNumberGenerator.GetBytes(32),
                ServerEndpoints = new[] { new EndpointDescription
                {
                    SecurityPolicyUri = "http://opcfoundation.org/UA/SecurityPolicy#None", SecurityMode = MessageSecurityMode.None,
                    UserIdentityTokens = new[] { new UserTokenPolicy
                    {
                        TokenType = UserTokenType.Certificate, PolicyId = "user-x509",
                        SecurityPolicyUri = "http://opcfoundation.org/UA/SecurityPolicy#" + policyName
                    } }
                } }
            };
            var identity = UserIdentityFactory.Build(new UserIdentityOptions
            {
                Type = UserTokenType.Certificate,
                CertificatePath = file,
                PrivateKeyPassword = "test-password"
            }, response, new NoneSecurityPolicy(), null);
            Assert.Equal(certificate.RawData, identity.IssuedId);
            Assert.Equal("user-x509", identity.PolicyId);
            Assert.True(key.VerifyData(response.ServerCertificate.Concat(response.ServerNonce).ToArray(), identity.SignatureData!,
                HashAlgorithmName.SHA256, pss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1));
        }
        finally { File.Delete(file); }
    }
}
