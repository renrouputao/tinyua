using TinyUa.Core.Binary;
using TinyUa.Core.Security;
using TinyUa.Core.Security.Certificates;
using TinyUa.Core.Types;
using TinyUa.Transport;

namespace TinyUa.Security.Tests;

/// <summary>
/// Regression coverage for channel-token renewal: PLC clock skew on the previous token and
/// concurrent revolves that used to zero the channel/token ids.
/// </summary>
public class TokenRenewalTests
{
    private const uint ChannelId = 5;

    private static ChannelSecurityToken Token(uint tokenId, DateTime createdAt, uint lifetime = 3600000)
        => new() { ChannelId = ChannelId, TokenId = tokenId, CreatedAt = createdAt, RevisedLifetime = lifetime };

    private static SecureConnection Open(ChannelSecurityToken token)
    {
        var connection = new SecureConnection(new NoneSecurityPolicy());
        connection.SetChannel(token, SecurityTokenRequestType.Issue, null, null);
        return connection;
    }

    private static object? Deliver(SecureConnection sender, SecureConnection receiver)
    {
        var wire = sender.MessageToBinary(new ArraySegment<byte>(new byte[16]));
        var decoder = new BinaryDecoder(wire);
        var header = Header.Decode(decoder);
        header.ChannelId = decoder.ReadUInt32();
        return receiver.ReceiveFromHeaderAndBody(header, decoder.GetRemainingBytes());
    }

    [Theory]
    [InlineData(-120)]          // PLC clock two hours behind.
    [InlineData(int.MinValue)]  // Server sent CreatedAt = 0 (decoded as DateTime.MinValue).
    public void OldTokenReplyAfterRenew_IsAcceptedDespiteServerClockSkew(int skewMinutes)
    {
        var createdAt = skewMinutes == int.MinValue ? DateTime.MinValue : DateTime.UtcNow.AddMinutes(skewMinutes);
        var client = Open(Token(1, createdAt));
        var server = Open(Token(1, createdAt));

        client.InstallRenewedToken(Token(2, createdAt), null, null);

        // The server keeps using token 1 until it sees the client's first token-2 message.
        Assert.NotNull(Deliver(server, client));
        Assert.Equal(2u, client.SecurityToken.TokenId);
    }

    [Fact]
    public void ExpiredCurrentAndPreviousTokensAreRejectedAfterTransitAllowance()
    {
        var sender = Open(Token(1, DateTime.UtcNow));
        foreach (bool renewed in new[] { false, true })
        {
            var receiver = Open(Token(1, DateTime.UtcNow, 100));
            receiver.SecurityToken.InstalledTicks = Environment.TickCount64 - 200;
            if (renewed) receiver.InstallRenewedToken(Token(2, DateTime.UtcNow), null, null);
            Assert.Equal(0x80870000u, Assert.Throws<UaException>(() => Deliver(sender, receiver)).StatusCode);
        }
    }

    [Fact]
    public void IdleBetweenTwoRenewalsStillAcceptsPreviousGenerationUntilFirstNewReply()
    {
        var pair = CertificateGenerator.CreateSelfSigned("RenewalTest", "urn:tinyua:renewal");
        using var key = pair.PrivateKey;
        using var cert = pair.Certificate;
        using var a = SecurityPolicyFactory.Create("Basic256Sha256", cert, cert, MessageSecurityMode.SignAndEncrypt);
        using var b = SecurityPolicyFactory.Create("Basic256Sha256", cert, cert, MessageSecurityMode.SignAndEncrypt);
        var client = new SecureConnection(a);
        var server = new SecureConnection(b);
        var now = DateTime.UtcNow;
        var nonces = Enumerable.Range(0, 6).Select(_ => System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToArray();
        client.SetChannel(Token(1, now), SecurityTokenRequestType.Issue, nonces[0], nonces[1]);
        client.InstallRenewedToken(Token(2, now), nonces[2], nonces[3]);
        client.InstallRenewedToken(Token(3, now), nonces[4], nonces[5]);
        server.SetChannel(Token(2, now), SecurityTokenRequestType.Issue, nonces[3], nonces[2]);
        Assert.NotNull(Deliver(server, client));
        server.InstallRenewedToken(Token(3, now), nonces[5], nonces[4]);
        Assert.NotNull(Deliver(server, client));
        Assert.Equal(0u, client.PrevSecurityToken.TokenId);
    }

    [Fact]
    public void RevolveTokens_WithoutPendingToken_KeepsCurrentToken()
    {
        var client = Open(Token(1, DateTime.UtcNow));
        client.InstallRenewedToken(Token(2, DateTime.UtcNow), null, null);

        client.RevolveTokens();

        Assert.Equal(ChannelId, client.SecurityToken.ChannelId);
        Assert.Equal(2u, client.SecurityToken.TokenId);
    }

    [Fact]
    public async Task ConcurrentRenewAndRevolve_NeverZeroesTheChannel()
    {
        var client = Open(Token(1, DateTime.UtcNow));
        using var stop = new CancellationTokenSource();
        var zeroed = 0;

        var revolvers = Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
        {
            while (!stop.IsCancellationRequested)
            {
                client.RevolveTokens();
                if (client.SecurityToken.ChannelId == 0 || client.SecurityToken.TokenId == 0)
                    Interlocked.Exchange(ref zeroed, 1);
            }
        })).ToArray();

        for (uint tokenId = 2; tokenId < 20000; tokenId++)
            client.InstallRenewedToken(Token(tokenId, DateTime.UtcNow), null, null);

        stop.Cancel();
        await Task.WhenAll(revolvers);
        Assert.Equal(0, zeroed);
        Assert.Equal(19999u, client.SecurityToken.TokenId);
    }
}
