using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using TinyUa.Client;
using TinyUa.Client.Connection;
using TinyUa.Client.Security;
using TinyUa.Client.Services;
using TinyUa.Client.Subscriptions;
using TinyUa.Core.Binary;
using TinyUa.Core.Logging;
using TinyUa.Core.Security;
using TinyUa.Core.Types;
using TinyUa.Transport;

namespace TinyUa.Security.Tests;

[Collection("SecureServer")]
public class StandardSessionTests(OpcfSecureServerFixture server)
{
    private UaClientOptions Options() => new()
    {
        ReconnectMaxRetries = 0,
        Timeout = 5000,
        Security = new SecurityOptions
        {
            Policy = "Basic256Sha256", Mode = MessageSecurityMode.SignAndEncrypt,
            ServerCertificateValidator = leaf => leaf.Equals(server.ServerCertificate)
        }
    };

    [Fact]
    public async Task RenewalRevalidatesCurrentTrustDecision()
    {
        var options = Options();
        bool trust = true;
        int checks = 0;
        options.Security.ServerCertificateValidator = cert =>
        {
            checks++;
            return trust && cert.Equals(server.ServerCertificate);
        };
        await using var connection = new UaConnection(5000);
        await new ConnectionOrchestrator(connection, options, NullLogger.Instance).ConnectAsync(server.EndpointUrl);
        var initial = checks;
        await connection.RenewSecureChannelAsync();
        Assert.True(checks > initial);
        trust = false;
        var error = await Assert.ThrowsAsync<UaException>(() => connection.RenewSecureChannelAsync());
        Assert.Equal(0x801A0000u, error.StatusCode);
        await connection.CloseSessionAsync();
    }

    [Fact]
    public async Task ExplicitTrustAnchorIsSnapshottedAndCanBeRemoved()
    {
        var options = Options();
        options.Security.ServerCertificateValidator = null;
        Assert.False(options.Security.AutoAcceptServerCertificate);
        var path = Path.Combine(Path.GetTempPath(), $"tinyua-{Guid.NewGuid():N}.der");
        try
        {
            File.WriteAllBytes(path, server.ServerCertificate!.RawData);
            options.Security.TrustedCertificatePaths = [path];
            await using var client = new UaClient(server.EndpointUrl, options);
            options.Security.TrustedCertificatePaths[0] = "should not be used";
            await client.RunAsync();
            Assert.True(client.IsConnected);
            File.Delete(path);
            await Assert.ThrowsAsync<FileNotFoundException>(() => client.RenewChannelNowAsync());
        }
        finally { File.Delete(path); }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task UntrustedSelfSignedPeerFailsBeforeSessionCreation(bool legacyAutoAccept)
    {
        var options = Options();
        options.Security.AutoAcceptServerCertificate = legacyAutoAccept;
        options.Security.ServerCertificateValidator = null;
        await using var client = new UaClient(server.EndpointUrl, options);
        var ex = await Assert.ThrowsAsync<UaConnectionException>(() => client.RunAsync());
        Assert.Equal(0x801A0000u, Assert.IsType<UaException>(ex.InnerException).StatusCode);
        Assert.Null(client.SessionId);
    }

    [Fact]
    public void EndpointMatchingIgnoresOrderingButDetectsChangedAdvertisedParameters()
    {
        static EndpointDescription Description(string policy) => new()
        {
            SecurityPolicyUri = policy,
            EndpointUrl = "opc.tcp://localhost:48420",
            TransportProfileUri = "tcp",
            ServerDescription = new ApplicationDescription { ApplicationUri = "urn:test" },
            UserIdentityTokens = [new UserTokenPolicy { PolicyId = "anon" }]
        };
        var original = new[] { Description("A"), Description("B") };
        var returned = new[] { Description("B"), Description("A") };
        ServerIdentity.CheckEndpoints(original, returned, "tcp");
        returned[1].UserIdentityTokens![0].PolicyId = "changed";
        Assert.Throws<UaException>(() => ServerIdentity.CheckEndpoints(original, returned, "tcp"));
        Assert.Throws<UaException>(() => ServerIdentity.CheckEndpoints(original, [], "tcp"));
    }

    [Fact]
    public void ValidateHostnameUriAndNoneChannelUserCertificate()
    {
        var options = Options().Security;
        byte[] raw = server.ServerCertificate!.RawData;
        var endpoint = new EndpointDescription
        {
            SecurityMode = MessageSecurityMode.None,
            SecurityPolicyUri = new NoneSecurityPolicy().Uri,
            ServerDescription = new ApplicationDescription { ApplicationUri = "urn:example:wrong" },
            UserIdentityTokens = [new UserTokenPolicy { TokenType = UserTokenType.UserName, SecurityPolicyUri = "Basic256Sha256" }]
        };
        var identity = new ServerIdentity(options, server.EndpointUrl, NullLogger.Instance);
        Assert.Equal(0x80170000u, Assert.Throws<UaException>(() => identity.Bind(null, endpoint, raw)).StatusCode);
        var other = new ServerIdentity(options, "opc.tcp://wrong.invalid", NullLogger.Instance);
        Assert.Equal(0x80160000u, Assert.Throws<UaException>(() => other.Bind(null, null, raw)).StatusCode);
        options.UserIdentity.Type = UserTokenType.UserName;
        options.ServerCertificateValidator = _ => false;
        endpoint.ServerDescription.ApplicationUri = ClientCertificateProvider.GetUriFromCertificate(server.ServerCertificate);
        var user = new ServerIdentity(options, server.EndpointUrl, NullLogger.Instance);
        var response = new CreateSessionResponse { ServerEndpoints = [endpoint], ServerCertificate = raw, ServerNonce = new byte[32] };
        Assert.Equal(0x801A0000u, Assert.Throws<UaException>(() => user.CheckSession(response, new NoneSecurityPolicy())).StatusCode);
    }

    [Fact]
    public void SessionNonceBoundariesAndReplay()
    {
        UaConnection.CheckSessionNonce(null, false);
        UaConnection.CheckSessionNonce(new byte[32], true);
        UaConnection.CheckSessionNonce(new byte[128], true);
        foreach (int length in new[] { 0, 31, 129 })
            Assert.Throws<UaException>(() => UaConnection.CheckSessionNonce(new byte[length], true));
        Assert.Throws<UaException>(() => UaConnection.CheckSessionNonce(new byte[32], true, new byte[32]));
    }

    [Fact]
    public async Task TransferPreservesServerSubscriptionAfterClosingSessionWithoutDeletingIt()
    {
        var options = Options();
        options.ReconnectMaxRetries = 1;
        options.Security.UserIdentity = new UserIdentityOptions
        {
            Type = UserTokenType.UserName, Username = OpcfSecureServerFixture.UserName,
            Password = OpcfSecureServerFixture.UserPassword
        };
        await using var connection = new UaConnection(5000);
        await new ConnectionOrchestrator(connection, options, NullLogger.Instance).ConnectAsync(server.EndpointUrl);
        var registry = new SubscriptionRegistry();
        var router = new SubscriptionRouter(connection);
        using var sub = await SubscriptionManager.CreateSubscriptionAsync(router, 100, autoStart: false);
        registry.Add(sub);
        var id = sub.SubscriptionId;
        var original = connection.SessionId!;
        var auth = connection.AuthenticationToken!;
        var received = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var item = await sub.AddMonitoredItemAsync(new NodeId(2258u), (_, _, s) => { if (s.IsGood) received.TrySetResult(); });
        Assert.True(connection.CreateRequestHeader(100, sessionless: true).AuthenticationToken.IsNull());
        Assert.Equal(auth, connection.CreateRequestHeader(100).AuthenticationToken);
        await connection.CloseSessionAsync(deleteSubscriptions: false);
        await connection.DisconnectAsync();
        using var engine = new ReconnectEngine(connection, options, subscriptions: registry);
        engine.OnSessionEstablished(original, auth);
        Assert.True(await engine.ReconnectAsync(server.EndpointUrl).WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.NotEqual(original, connection.SessionId);
        Assert.Equal(id, sub.SubscriptionId);
        Assert.True(sub.BelongsTo(connection.SessionId));
        sub.StartPublishing();
        await received.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var deleted = await sub.DeleteMonitoredItemsAsync([item.MonitoredItemId]);
        Assert.True(deleted.Single().IsGood);
        await sub.DeleteAsync();
        await connection.CloseSessionAsync();
    }

    [Fact]
    public async Task MixedTransferRebuildsOnlyTheExpiredSubscription()
    {
        var options = Options();
        options.ReconnectMaxRetries = 1;
        options.Security.UserIdentity = new UserIdentityOptions
        {
            Type = UserTokenType.UserName, Username = OpcfSecureServerFixture.UserName,
            Password = OpcfSecureServerFixture.UserPassword
        };
        await using var connection = new UaConnection(5000);
        await new ConnectionOrchestrator(connection, options, NullLogger.Instance).ConnectAsync(server.EndpointUrl);
        var router = new SubscriptionRouter(connection);
        var registry = new SubscriptionRegistry();
        using var retained = await SubscriptionManager.CreateSubscriptionAsync(router, 100, autoStart: false);
        using var expired = await SubscriptionManager.CreateSubscriptionAsync(router, 200, autoStart: false);
        registry.Add(retained);
        registry.Add(expired);
        uint oldId = retained.SubscriptionId, expiredId = expired.SubscriptionId;
        Assert.True((await router.DeleteSubscriptionsAsync([expiredId])).Single().IsGood);
        using var engine = new ReconnectEngine(connection, options, subscriptions: registry);
        engine.OnSessionEstablished(connection.SessionId!, connection.AuthenticationToken!);
        bool? lossless = null;
        engine.ReconnectCompleted += ok => lossless = ok;
        await connection.CloseSessionAsync(deleteSubscriptions: false);
        await connection.DisconnectAsync();
        Assert.True(await engine.ReconnectAsync(server.EndpointUrl).WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.False(lossless);
        Assert.Equal(oldId, retained.SubscriptionId);
        Assert.NotEqual(expiredId, expired.SubscriptionId);
        Assert.Equal(2, server.CountSubscriptions(connection.SessionId!.ToString()));
        await retained.DeleteAsync();
        await expired.DeleteAsync();
        await connection.CloseSessionAsync();
    }

    [Fact]
    public async Task ReleaseBrowseContinuationPointBeforeFinalPage()
    {
        await using var client = new UaClient(server.EndpointUrl, Options());
        await client.RunAsync();
        var browse = await client.BrowseAsync(new NodeId(2253u), maxReferences: 1);
        var point = Assert.Single(browse!).ContinuationPoint;
        Assert.NotEmpty(point!);
        Assert.True(await client.ReleaseContinuationPointAsync(point!));
        var next = await client.BrowseNextAsync(point!);
        Assert.Equal(0x804A0000u, Assert.Single(next!).StatusCode.Value);
    }

    [Theory]
    [InlineData(UserTokenType.UserName)]
    [InlineData(UserTokenType.Certificate)]
    public void NullPolicyIdIsPreserved(UserTokenType type)
    {
        using var writer = new BinaryEncoder();
        new ActivateSessionParameters { UserIdentity = new UserIdentityToken { TokenType = type } }.Encode(writer);
        using var reader = new BinaryDecoder(writer.ToByteArray());
        _ = SignatureData.Decode(reader);
        Assert.Equal(-1, reader.ReadInt32());
        int locales = reader.ReadInt32();
        for (int i = 0; i < locales; i++) reader.ReadString();
        Assert.Null(new BinaryDecoder(ExtensionObject.Decode(reader).Body!).ReadString());
    }

    [Theory]
    [InlineData("Basic256Sha256", 32)]
    [InlineData("Aes128_Sha256_RsaOaep", 16)]
    [InlineData("Aes256_Sha256_RsaPss", 32)]
    public void RsaSecretUsesUtf8ByteCountAndAuthenticatedEnvelope(string policy, int keyLength)
    {
        var uri = SecurityPolicyFactory.NormalizePolicyUri(policy);
        var nonce = RandomNumberGenerator.GetBytes(32);
        var certificate = server.ServerCertificate!;
        using var rsa = certificate.GetRSAPrivateKey()!;
        var padding = policy.EndsWith("Pss") ? RSAEncryptionPadding.OaepSHA256 : RSAEncryptionPadding.OaepSHA1;
        var shortText = new string('x', 64);
        byte[] Encode(string text) => UserIdentityToken.CreateUserName("test", text, "id", nonce,
            certificate.RawData, uri).Password!;
        var legacy = rsa.Decrypt(Encode(shortText), padding);
        Assert.Equal(100, legacy.Length);
        var text = new string('水', 21) + "ab";
        var envelope = Encode(text);
        using var reader = new BinaryDecoder(envelope);
        Assert.Equal(Opc.Ua.DataTypes.RsaEncryptedSecret, NodeIdCodec.Decode(reader).GetNumericId());
        Assert.Equal(1, reader.ReadByte());
        Assert.Equal(envelope.Length - reader.Position - 4, reader.ReadInt32());
        Assert.Equal(uri, reader.ReadString());
        Assert.Equal(SHA1.HashData(certificate.RawData), reader.ReadByteString());
        Assert.True(reader.ReadDateTime() > DateTime.UtcNow.AddMinutes(-1));
        using var keys = new BinaryDecoder(rsa.Decrypt(reader.ReadBytes(reader.ReadUInt16()), padding));
        var signingKey = keys.ReadByteString()!;
        var key = keys.ReadByteString()!;
        var iv = keys.ReadByteString()!;
        Assert.Equal(keyLength, key.Length);
        Assert.Equal(16, iv.Length);
        var ciphertext = reader.ReadBytes(reader.Remaining - 32);
        Assert.Equal(HMACSHA256.HashData(signingKey, envelope.AsSpan(0, envelope.Length - 32)), reader.ReadBytes(32));
        using var aes = Aes.Create();
        aes.Key = key;
        using var payload = new BinaryDecoder(aes.DecryptCbc(ciphertext, iv, PaddingMode.None));
        Assert.Equal(nonce, payload.ReadByteString());
        Assert.Equal(Encoding.UTF8.GetBytes(text), payload.ReadByteString());
        int pad = payload.Remaining - 2;
        Assert.All(payload.ReadBytes(pad), x => Assert.Equal((byte)pad, x));
        Assert.Equal(pad, payload.ReadUInt16());
    }
}
