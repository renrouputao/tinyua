using TinyUa.Client;
using TinyUa.Client.Connection;
using TinyUa.Core.Logging;
using TinyUa.Core.Security;
using TinyUa.Core.Types;
using TinyUa.Testing;

namespace TinyUa.Security.Tests;

[Collection("SecureServer")]
public sealed class HandshakeRetryTests(OpcfSecureServerFixture server)
{
    private UaClientOptions Options() => new()
    {
        Timeout = 5000, ReconnectMaxRetries = 2, ReconnectInitialDelayMs = 10,
        Security = new()
        {
            Policy = "Basic256Sha256", Mode = MessageSecurityMode.SignAndEncrypt,
            ServerCertificateValidator = cert => cert.Equals(server.ServerCertificate),
            UserIdentity = new()
            {
                Type = UserTokenType.UserName, Username = OpcfSecureServerFixture.UserName,
                Password = OpcfSecureServerFixture.UserPassword
            }
        }
    };

    [Fact]
    public async Task RejectedIdentityDoesNotRepeatActivateSession()
    {
        var options = Options();
        options.Security.UserIdentity.Password = "rejected-by-test-fixture";
        var before = server.UserNameAttempts;
        await using var client = new UaClient(server.EndpointUrl, options);
        var error = await Assert.ThrowsAsync<UaConnectionException>(() => client.RunAsync());
        Assert.Equal(0x80210000u, Assert.IsType<UaException>(error.InnerException).StatusCode);
        Assert.Equal(1, server.UserNameAttempts - before);
        Assert.Equal(ClientState.Disconnected, client.State);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RejectedRecoveryDoesNotCreateAnotherSessionOrRetry(bool revokeTrust)
    {
        var options = Options();
        await using var connection = new UaConnection(5000);
        await new ConnectionOrchestrator(connection, options, NullLogger.Instance).ConnectAsync(server.EndpointUrl);
        using var engine = new ReconnectEngine(connection, options);
        engine.OnSessionEstablished(connection.SessionId!, connection.AuthenticationToken!);
        await connection.DisconnectAsync();
        var before = server.UserNameAttempts;
        if (revokeTrust)
            options.Security.ServerCertificateValidator = _ => false;
        else
            options.Security.UserIdentity.Password = "rejected-by-test-fixture";
        int backoffs = 0;
        engine.ReconnectBackoff += (_, _) => backoffs++;
        Assert.False(await engine.ReconnectAsync(server.EndpointUrl).WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.Equal(revokeTrust ? 0 : 1, server.UserNameAttempts - before);
        Assert.Equal(0, backoffs);
        Assert.False(connection.IsAlive);
    }

    [Theory]
    [InlineData("Basic256Sha256", MessageSecurityMode.Sign, 0x80540000u)]
    [InlineData("Basic256", MessageSecurityMode.SignAndEncrypt, 0x80550000u)]
    public async Task UnavailableEndpointDoesNotRetryOrDowngrade(string policy, MessageSecurityMode mode, uint code)
    {
        await using var proxy = new UaFaultProxy(server.EndpointUrl, 0);
        var options = Options();
        options.Security.Policy = policy;
        options.Security.Mode = mode;
        await using var client = new UaClient(proxy.Url, options);
        var error = await Assert.ThrowsAsync<UaConnectionException>(() => client.RunAsync());
        Assert.Equal(code, Assert.IsType<UaException>(error.InnerException).StatusCode);
        Assert.Equal(1, proxy.Accepted);
        Assert.Null(client.SessionId);
    }

    [Theory]
    [InlineData("Basic256Sha256")]
    [InlineData("Aes128Sha256RsaOaep")]
    [InlineData("Aes256Sha256RsaPss")]
    public async Task EncryptedLoginResumesLiveSubscriptionAfterSocketLoss(string policy)
    {
        await using var proxy = new UaFaultProxy(server.EndpointUrl, 0);
        var options = Options();
        options.Security.Policy = policy;
        await using var client = new UaClient(proxy.Url, options);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var ct = timeout.Token;
        var recovered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.SubscriptionsRecovered += lossless => recovered.TrySetResult(lossless);
        var before = server.UserNameAttempts;
        await client.RunAsync(ct);
        var session = client.SessionId;
        await client.RenewChannelNowAsync(ct);
        var times = System.Threading.Channels.Channel.CreateUnbounded<DateTime>();
        var (sub, _) = await client.SubscribeAsync(new NodeId(2258u), (_, value, status) =>
        {
            if (status.IsGood && value is DateTime time) times.Writer.TryWrite(time);
        }, 100, 10, ct);
        await times.Reader.ReadAsync(ct);
        proxy.DropConnections();
        Assert.True(await recovered.Task.WaitAsync(ct));
        Assert.NotNull(session);
        Assert.Equal(session, client.SessionId);
        Assert.Equal(2, server.UserNameAttempts - before);
        var read = await client.ReadAsync(new NodeId(2258u), cancellationToken: ct);
        Assert.NotNull(read);
        Assert.True(read.StatusCode.IsGood);
        var now = Assert.IsType<DateTime>(read.DataValue?.Value?.Value);
        while (await times.Reader.ReadAsync(ct) <= now) { }
        Assert.Equal(0, sub.DroppedNotificationMessages);
        await client.DeleteSubscriptionAsync(sub, ct);
    }
}
