using System.Net;
using System.Net.NetworkInformation;

namespace Fagomson.RdpOverSsh.Services;

internal static class ServerPingService
{
    internal static async Task<ServerProbeResult> RunAsync(string host, IPAddress? connectedAddress, bool english,
        Action<string> log, CancellationToken token)
    {
        using var trace = ClientDiagnostics.Begin("tool.ping", "source", host, "connected_address", connectedAddress,
            "selection", "all resolved IPv4 addresses");
        log("PING " + host + (english ? ": resolving all addresses..." : ": определяем все адреса..."));
        IReadOnlyList<IPAddress> resolved;
        using (var lookupCancellation = CancellationTokenSource.CreateLinkedTokenSource(token))
        {
            // Use the same profile parsing and IPv4 resolver as connection selection.
            // Do not substitute the current connection or filter by SSH availability.
            var lookup = new EndpointResolver().ResolveAsync(host, lookupCancellation.Token);
            _ = lookup.ContinueWith(task => { var ignored = task.Exception; }, CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            try
            {
                if (await Task.WhenAny(lookup, Task.Delay(TimeSpan.FromSeconds(5), lookupCancellation.Token)) != lookup)
                {
                    trace.Note("dns.wait-ended", "cancelled", token.IsCancellationRequested);
                    token.ThrowIfCancellationRequested();
                    throw new TimeoutException(english ? "DNS lookup timed out." : "Истекло время ожидания DNS.");
                }
                resolved = await lookup;
            }
            finally { lookupCancellation.Cancel(); }
        }
        token.ThrowIfCancellationRequested();
        var addresses = resolved.Distinct().ToArray();
        trace.Note("dns.reply", "addresses", string.Join(", ", addresses.Select(address => address.ToString())),
            "count", addresses.Length);
        if (addresses.Length == 0)
            throw new InvalidOperationException(english ? "No IPv4 address was found." : "IPv4-адрес не найден.");
        log("PING " + host + " -> " + string.Join(", ", addresses.Select(address => address.ToString())) +
            (english ? " (4 ICMP requests per address)" : " (4 ICMP-запроса на каждый адрес)"));

        var received = new int[addresses.Length];
        using (var gate = new SemaphoreSlim(8))
        {
            for (var round = 1; round <= 4; round++)
            {
                token.ThrowIfCancellationRequested();
                // Each round covers every address. Bound concurrency so an
                // unreachable endpoint does not hold up the other replies.
                var replies = await Task.WhenAll(addresses.Select(address =>
                    ProbeAsync(address, round, english, log, trace, gate, token)));
                for (var index = 0; index < replies.Length; index++)
                    if (replies[index]) received[index]++;
                if (round < 4) await Task.Delay(250, token);
            }
        }
        token.ThrowIfCancellationRequested();
        for (var index = 0; index < addresses.Length; index++)
        {
            trace.Note("completed", "address", addresses[index], "sent", 4, "received", received[index]);
            log("PING " + addresses[index] + (english ? ": received " : ": получено ") + received[index] + "/4" +
                (english ? ", lost " : ", потери ") + ((4 - received[index]) * 25) + "%.");
        }
        if (received.Any(count => count == 0)) log(english
            ? "Some addresses did not reply to ICMP. ICMP may be filtered; this does not prove the server is down."
            : "Некоторые адреса не ответили на ICMP. ICMP может блокироваться; это не означает, что сервер выключен.");
        var result = new ServerProbeResult(addresses.Length, received.Count(count => count > 0));
        trace.Note("summary", "addresses", result.AddressCount, "responding", result.RespondingCount,
            "partial", result.PartiallyResponded);
        return result;
    }

    private static async Task<bool> ProbeAsync(IPAddress address, int attempt, bool english, Action<string> log,
        ClientDiagnostics.Scope trace, SemaphoreSlim gate, CancellationToken token)
    {
        await gate.WaitAsync(token);
        try
        {
            using (var ping = new Ping())
            using (token.Register(() => { try { ping.SendAsyncCancel(); } catch (InvalidOperationException) { } }))
            {
                token.ThrowIfCancellationRequested();
                try
                {
                    var reply = await ping.SendPingAsync(address, 1500, new byte[32], new PingOptions(64, true));
                    token.ThrowIfCancellationRequested();
                    trace.Note("reply", "address", address, "attempt", attempt, "status", reply.Status,
                        "rtt_ms", reply.RoundtripTime);
                    var result = reply.Status == IPStatus.Success
                        ? reply.RoundtripTime + (english ? " ms" : " мс")
                        : reply.Status == IPStatus.TimedOut
                            ? (english ? "timeout" : "тайм-аут") : reply.Status.ToString();
                    log("PING " + address + " [" + attempt + "/4]: " + result);
                    return reply.Status == IPStatus.Success;
                }
                catch (PingException ex)
                {
                    token.ThrowIfCancellationRequested();
                    trace.Failure(ex);
                    log("PING " + address + " [" + attempt + "/4]: " + ex.Message);
                    return false;
                }
            }
        }
        finally { gate.Release(); }
    }
}
