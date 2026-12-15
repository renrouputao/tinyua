using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using TinyUa.Client;
using TinyUa.Client.Discovery;
using TinyUa.Core.Security;
using TinyUa.Core.Types;
using TinyUa.Testing;

namespace TinyUa.Benchmarks;

// Read-only local interoperability checks. The proxy isolates socket failures to this test.
internal static class KepwareSecurityBenchmark
{
    private static string? Setting(string key) => Environment.GetEnvironmentVariable(key)
        ?? Environment.GetEnvironmentVariable(key, EnvironmentVariableTarget.User);

    internal static async Task RunAsync(string url)
    {
        var uri = new Uri(url);
        if (uri.Scheme != "opc.tcp" || !uri.IsLoopback || uri.UserInfo.Length != 0)
            throw new ArgumentException("A local opc.tcp endpoint is required.");
        var server = Setting("TINYUA_SERVER_CERT") ?? throw new ArgumentException("Set TINYUA_SERVER_CERT to the local server DER.");
        var client = Setting("TINYUA_CLIENT_CERT") ?? throw new ArgumentException("Set TINYUA_CLIENT_CERT to the trusted client PFX.");
        using var pin = new X509Certificate2(server);
        var host = Setting("TINYUA_SERVER_DNS") ?? uri.DnsSafeHost;
        if (!pin.MatchesHostname(host, false, false))
            throw new ArgumentException("The expected DNS name must be in the pinned server certificate SAN.");
        var username = Setting("TINYUA_TEST_USERNAME");
        var password = Setting("TINYUA_TEST_PASSWORD");
        var endpoints = await EndpointDiscoverer.DiscoverAsync(url, 5000);
        foreach (var ep in endpoints) Console.WriteLine(ep.DisplayText);

        var options = new UaClientOptions { Timeout = 5000, ReconnectMaxRetries = 0, WarmupOnConnect = false,
            ReconnectInitialDelayMs = 250, ReconnectMaxDelayMs = 1000 };
        var security = options.Security;
        security.Certificate = new CertificateOptions { CertificatePath = client, AutoGenerate = false,
            PrivateKeyPassword = Setting("TINYUA_CLIENT_CERT_PASSWORD") };
        var supported = new[] { "Basic256Sha256", "Aes128Sha256RsaOaep", "Aes256Sha256RsaPss" };
        var first = endpoints.FirstOrDefault(ep => ep.IsSecure && supported.Any(p => SecurityPolicyFactory.NormalizePolicyUri(p) == ep.SecurityPolicyUri))
            ?? throw new InvalidOperationException("No supported secure endpoints.");
        security.Policy = first.SecurityPolicyUri;
        security.Mode = first.SecurityMode;
        security.TrustedCertificatePaths = [server];
        if (!pin.MatchesHostname(uri.DnsSafeHost, false, false))
            await ExpectRejectedAsync(url, options, "loopback hostname", 0x80160000);
        // The proxy URL always contains 127.0.0.1. Verify the intended host and exact
        // out-of-band certificate on every handshake and renewal, including reconnects.
        security.AllowServerHostNameMismatch = true;
        security.TrustedCertificatePaths = [];
        using (var chain = new X509Chain())
        {
            chain.ChainPolicy.DisableCertificateDownloads = true;
            if (!chain.Build(pin) && chain.ChainStatus.Any(s => s.Status == X509ChainStatusFlags.UntrustedRoot))
                await ExpectRejectedAsync(url, options, "no trust anchor", 0x801A0000);
        }
        security.TrustedCertificatePaths = [server];
        security.ServerCertificateValidator = _ => false;
        await ExpectRejectedAsync(url, options, "trust callback veto", 0x801A0000);
        security.ServerCertificateValidator = cert => cert.RawDataMemory.Span.SequenceEqual(pin.RawDataMemory.Span)
            && cert.MatchesHostname(host, false, false);
        if (first.UserTokenTypes.Contains(UserTokenType.Anonymous))
            await CheckTrustRemovalAsync(url, options.Clone());

        foreach (var policy in supported)
        foreach (var mode in new[] { MessageSecurityMode.Sign, MessageSecurityMode.SignAndEncrypt })
        {
            var matches = endpoints.Where(e => e.SecurityPolicyUri == SecurityPolicyFactory.NormalizePolicyUri(policy)).ToList();
            if (matches.Any(e => e.SecurityMode == mode)) continue;
            security.Policy = policy;
            security.Mode = mode;
            await ExpectRejectedAsync(url, options, $"{policy}/{mode} unavailable", matches.Count == 0 ? 0x80550000u : 0x80540000u);
        }
        int passed = 0;
        foreach (var ep in endpoints.Where(e => e.IsSecure))
        {
            var policy = supported.FirstOrDefault(p => SecurityPolicyFactory.NormalizePolicyUri(p) == ep.SecurityPolicyUri);
            security.Policy = policy ?? ep.SecurityPolicyUri;
            security.Mode = ep.SecurityMode;
            security.UserIdentity = new();
            if (policy == null)
            {
                await using var rejected = new UaClient(url, options);
                try { await rejected.RunAsync(); }
                catch (UaConnectionException ex) when (ex.InnerException is ArgumentException { ParamName: "policyUri" })
                {
                    Console.WriteLine($"REJECT unsupported {ep.SecurityPolicy}");
                    continue;
                }
                throw new InvalidOperationException("Unexpected connection with unsupported security policy.");
            }
            if (ep.UserTokenTypes.Contains(UserTokenType.Anonymous))
            {
                await ExerciseAsync(url, options);
                var manual = options.Clone();
                manual.Security.AutoDiscoverServerCertificate = false;
                manual.Security.ServerCertificatePath = server;
                await ExerciseAsync(url, manual);
                passed += 2;
            }
            if (ep.UserTokenTypes.Contains(UserTokenType.UserName) && !string.IsNullOrEmpty(username) && !string.IsNullOrEmpty(password))
            {
                security.UserIdentity = new() { Type = UserTokenType.UserName, Username = username, Password = password };
                await ExerciseAsync(url, options);
                passed++;
            }
            else Console.WriteLine("SKIP UserName (credentials or token policy unavailable)");
        }
        if (passed == 0) throw new InvalidOperationException("No compatible user identity was available.");
    }

    private static async Task CheckTrustRemovalAsync(string url, UaClientOptions options)
    {
        await using var proxy = new UaFaultProxy(url, 0);
        options.ReconnectMaxRetries = 2;
        var checkPin = options.Security.ServerCertificateValidator!;
        bool trusted = true;
        int rejections = 0;
        options.Security.ServerCertificateValidator = cert =>
        {
            if (Volatile.Read(ref trusted)) return checkPin(cert);
            Interlocked.Increment(ref rejections);
            return false;
        };
        await using var client = new UaClient(proxy.Url, options);
        var disconnected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        client.StateChanged += state =>
        {
            if (state == ClientState.Disconnected) disconnected.TrySetResult();
        };
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await client.RunAsync(timeout.Token);
        Volatile.Write(ref trusted, false);
        proxy.DropConnections();
        await disconnected.Task.WaitAsync(timeout.Token);
        if (rejections != 1 || client.IsConnected)
            throw new InvalidOperationException("Reconnect did not stop on the first certificate rejection.");
        Console.WriteLine("PASS removed trust stopped reconnect after one rejection");
    }

    private static async Task ExpectRejectedAsync(string url, UaClientOptions options, string reason, uint code)
    {
        await using var client = new UaClient(url, options);
        try { await client.RunAsync(); }
        catch (UaConnectionException ex) when (ex.InnerException is UaException error && error.Code == code)
        {
            Console.WriteLine($"REJECT {reason}: 0x{code:X8}");
            return;
        }
        throw new InvalidOperationException($"Unexpected acceptance of {reason}.");
    }

    private static async Task ExerciseAsync(string url, UaClientOptions options)
    {
        Console.WriteLine($"Testing {options.Security.Policy}/{options.Security.Mode}/{options.Security.UserIdentity.Type} discovery={options.Security.AutoDiscoverServerCertificate}");
        await using var proxy = new UaFaultProxy(url, 0);
        var run = options.Clone();
        run.ReconnectMaxRetries = 1;
        await using var client = new UaClient(proxy.Url, run);
        var recovered = Channel.CreateUnbounded<bool>();
        var samples = Channel.CreateUnbounded<DateTime>();
        client.SubscriptionsRecovered += lossless => recovered.Writer.TryWrite(lossless);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var ct = deadline.Token;
        await client.RunAsync(ct);
        await client.RenewChannelNowAsync(ct);
        var (sub, _) = await client.SubscribeAsync(new NodeId(2258u), (_, value, status) =>
        {
            if (status.IsGood && value is DateTime time) samples.Writer.TryWrite(time);
        }, 250, 10, ct);
        int errors = 0;
        sub.OnPublishError += _ => Interlocked.Increment(ref errors);
        var previous = await samples.Reader.ReadAsync(ct);
        for (int i = 1; i <= 3; i++)
        {
            var session = client.SessionId;
            var clock = Stopwatch.StartNew();
            if (i == 2) proxy.StallResponse = 1;
            proxy.DropConnections();
            if (i == 2)
            {
                await proxy.FaultReached.Task.WaitAsync(ct);
                await Task.Delay(2000, ct);
                proxy.StallResponse = 0;
                proxy.ResumeResponse.TrySetResult();
            }
            var lossless = await recovered.Reader.ReadAsync(ct);
            var elapsed = clock.ElapsedMilliseconds;
            var result = await client.ReadAsync(new NodeId(2258u), cancellationToken: ct);
            if (result?.StatusCode.IsGood != true || result.DataValue?.Value?.Value is not DateTime now)
                throw new InvalidOperationException("ServerStatus.CurrentTime read failed.");
            DateTime next;
            do { next = await samples.Reader.ReadAsync(ct); } while (next <= now || next <= previous);
            previous = next;
            Console.WriteLine($"Cycle {i}: connected={elapsed}ms fresh={clock.ElapsedMilliseconds}ms sameSession={Equals(session, client.SessionId)} lossless={lossless} seq={sub.LastSequenceNumber}");
            if (!lossless || session == null || !Equals(session, client.SessionId))
                throw new InvalidOperationException("The session or subscription history was lost during a short outage.");
        }
        await client.DeleteSubscriptionAsync(sub, ct);
        if (sub.DroppedNotificationMessages != 0 || errors != 0)
            throw new InvalidOperationException($"Dropped={sub.DroppedNotificationMessages}, publishErrors={errors}");
        Console.WriteLine("PASS renew, subscribe, reconnect, read, unsubscribe");
    }
}
