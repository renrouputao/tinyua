using System.Diagnostics;
using TinyUa.Client;
using TinyUa.Core.Logging;
using TinyUa.Core.Security;

namespace TinyUa.Benchmarks;

/// <summary>
/// Live channel-token renewal stress test. A deliberately tiny ChannelLifetime makes the
/// keep-alive scheduler renew every lifetime*0.75, so hours of production renewals happen in
/// minutes, while concurrent reads and subscription Publish traffic contend with each renewal.
/// Any disconnect, reconnect, or token error fails the run.
/// Usage: dotnet run --project TinyUa.Benchmarks -- renewstress [url] [seconds] [lifetimeMs] [policy]
/// </summary>
internal static class RenewStressBenchmark
{
    private const string CurrentTimeNode = "i=2258";

    public static async Task RunAsync(string[] args)
    {
        var url = args.Length > 0 ? args[0] : "opc.tcp://localhost:49320";
        var seconds = args.Length > 1 ? int.Parse(args[1]) : 60;
        var lifetimeMs = args.Length > 2 ? uint.Parse(args[2]) : 4000u;
        var policy = args.Length > 3 ? args[3] : "None";
        var renewEveryMs = args.Length > 4 ? int.Parse(args[4]) : 200;
        var certFile = Environment.GetEnvironmentVariable("TINYUA_CLIENT_CERT");

        Console.WriteLine("TinyUa Channel-Token Renewal Stress Test");
        Console.WriteLine($"Server:          {url}");
        Console.WriteLine($"Policy:          {policy}");
        Console.WriteLine($"ChannelLifetime: {lifetimeMs}ms  (renew every {lifetimeMs * 0.75:F0}ms)");
        Console.WriteLine($"Renew every:     {renewEveryMs}ms (driven directly, not via keep-alive)");
        Console.WriteLine($"Duration:        {seconds}s");
        Console.WriteLine();

        var tokenErrors = new List<string>();
        var warnings = 0;
        var channelOpens = 0;   // Issue + every Renew; renewals = opens - 1.
        var logger = new DelegateLogger((level, error, message) =>
        {
            if (message.StartsWith("Channel Token RevisedLifetime", StringComparison.Ordinal))
            {
                var n = Interlocked.Increment(ref channelOpens);
                if (n > 1 && (n - 1) % 100 == 0) Console.WriteLine($"  [renew #{n - 1}] {message}");
            }
            if (level < LogLevel.Warning) return;
            Interlocked.Increment(ref warnings);
            var text = $"{message} {error?.Message}";
            if (text.Contains("token", StringComparison.OrdinalIgnoreCase)
                || text.Contains("channel id", StringComparison.OrdinalIgnoreCase)
                || text.Contains("security", StringComparison.OrdinalIgnoreCase))
            {
                lock (tokenErrors) tokenErrors.Add(text);
            }
            Console.WriteLine($"  [{level}] {text}");
        });

        var options = new UaClientOptions
        {
            ApplicationName = "TinyUa-Renew-Stress",
            Timeout = 15000,
            ChannelLifetime = lifetimeMs,
            SessionTimeout = 120000,
            ReconnectMaxRetries = 0,   // A reconnect attempt means the channel broke: fail loudly.
            MaxPublishRequests = 2
        };
        options.Security.Policy = policy;
        options.Security.Mode = policy == "None" ? MessageSecurityMode.None : MessageSecurityMode.SignAndEncrypt;
        if (!string.IsNullOrEmpty(certFile))
        {
            options.Security.Certificate = new CertificateOptions
            {
                CertificatePath = certFile, AutoGenerate = false
            };
        }

        await using var client = new UaClient(url, options, logger);

        var states = new List<string>();
        client.StateChanged += state =>
        {
            lock (states) states.Add(state.ToString());
            Console.WriteLine($"  [state] {state}");
        };

        await client.RunAsync();
        Console.WriteLine($"Connected. RevisedChannelLifetime={client.RevisedChannelLifetime}ms (server may raise the requested value; renewals follow the revised one)");
        Console.WriteLine();

        var reads = 0;
        var readFailures = 0;
        var notifications = 0;
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));

        using var subscription = await client.SubscribeAsync<DateTime>(CurrentTimeNode,
            _ => Interlocked.Increment(ref notifications), interval: 250);

        // Four concurrent readers keep the send lock busy so every renewal lands mid-traffic.
        var readers = Enumerable.Range(0, 4).Select(_ => Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                try
                {
                    await client.ReadValueAsync<DateTime>(CurrentTimeNode);
                    Interlocked.Increment(ref reads);
                }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
                catch (Exception ex)
                {
                    Interlocked.Increment(ref readFailures);
                    Console.WriteLine($"  [read failed] {ex.GetType().Name}: {ex.Message}");
                }
            }
        })).ToArray();

        // The keep-alive scheduler follows the SERVER-revised lifetime, which KEPServer raises to
        // 10 minutes. Driving renewal directly compresses hours of renewals into this run, and
        // hits the same code path (OpenSecureChannel/Renew -> InstallRenewedToken under the send
        // lock) that the keep-alive loop uses.
        var renewFailures = 0;
        var renewer = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                try
                {
                    await client.RenewChannelNowAsync(stop.Token);
                    await Task.Delay(renewEveryMs, stop.Token);
                }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
                catch (Exception ex)
                {
                    Interlocked.Increment(ref renewFailures);
                    Console.WriteLine($"  [renew failed] {ex.GetType().Name}: {ex.Message}");
                }
            }
        });

        var sw = Stopwatch.StartNew();
        var lastReport = 0L;
        while (!stop.IsCancellationRequested)
        {
            try { await Task.Delay(1000, stop.Token); } catch (OperationCanceledException) { break; }
            if (sw.ElapsedMilliseconds - lastReport < 10000) continue;
            lastReport = sw.ElapsedMilliseconds;
            Console.WriteLine($"  t={sw.Elapsed.TotalSeconds:F0}s reads={Volatile.Read(ref reads)} notifications={Volatile.Read(ref notifications)} state={client.State}");
        }

        await Task.WhenAll(readers);
        await renewer;
        sw.Stop();

        Console.WriteLine();
        Console.WriteLine($"Elapsed:         {sw.Elapsed.TotalSeconds:F1}s");
        Console.WriteLine($"Reads OK:        {reads}");
        Console.WriteLine($"Read failures:   {readFailures}");
        Console.WriteLine($"Notifications:   {notifications}");
        Console.WriteLine($"Final state:     {client.State}");
        Console.WriteLine($"Warnings:        {warnings}");
        var renewals = Math.Max(0, Volatile.Read(ref channelOpens) - 1);
        Console.WriteLine($"Renewals:        {renewals}");

        string[] unexpectedStates;
        lock (states) unexpectedStates = states.Where(s => s is "Reconnecting" or "Disconnected" or "Faulted").ToArray();
        string[] errors;
        lock (tokenErrors) errors = tokenErrors.ToArray();

        var failures = new List<string>();
        if (readFailures > 0) failures.Add($"{readFailures} read(s) failed");
        if (renewFailures > 0) failures.Add($"{renewFailures} renewal(s) failed");
        if (unexpectedStates.Length > 0) failures.Add($"unexpected states: {string.Join(", ", unexpectedStates)}");
        if (errors.Length > 0) failures.Add($"token/channel errors: {string.Join(" | ", errors)}");
        if (reads == 0) failures.Add("no reads completed");
        if (renewals == 0) failures.Add("no renewal happened");
        if (notifications == 0) failures.Add("no notifications received");

        Console.WriteLine();
        if (failures.Count > 0)
        {
            Console.WriteLine($"FAILED: {string.Join("; ", failures)}");
            Environment.ExitCode = 1;
            return;
        }
        Console.WriteLine("PASSED: channel survived every renewal with no disconnect or token error.");
    }
}
