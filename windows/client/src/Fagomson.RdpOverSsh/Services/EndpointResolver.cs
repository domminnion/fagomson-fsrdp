using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using Newtonsoft.Json.Linq;

namespace Fagomson.RdpOverSsh.Services;

public sealed class EndpointCandidate
{
    public EndpointCandidate(IPAddress address, long latencyMs) { Address = address; LatencyMs = latencyMs; }
    public IPAddress Address { get; private set; }
    public long LatencyMs { get; private set; }
}

public static class EndpointAddressList
{
    public static IReadOnlyList<string> Parse(string value)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in (value ?? "").Split(new[] { ';' }, StringSplitOptions.None))
        {
            var candidate = raw.Trim();
            if (candidate.Length == 0) continue;
            if (candidate.IndexOf("://", StringComparison.OrdinalIgnoreCase) >= 0)
                throw new ArgumentException("В поле SSH-сервера указываются только IP или DNS-имена без протокола.");

            string normalized;
            IPAddress address;
            if (IPAddress.TryParse(candidate, out address))
            {
                if (address.AddressFamily != AddressFamily.InterNetwork)
                    throw new ArgumentException("Сейчас список SSH-адресов поддерживает IPv4. Порт указывается в отдельном поле.");
                normalized = address.ToString();
            }
            else
            {
                if (candidate.IndexOf(':') >= 0)
                    throw new ArgumentException("Не добавляйте порт к адресу SSH-сервера. Используйте отдельное поле «SSH-порт».");
                candidate = candidate.TrimEnd('.');
                if (candidate.Length == 0 || Uri.CheckHostName(candidate) == UriHostNameType.Unknown)
                    throw new ArgumentException("Некорректный адрес SSH-сервера: «" + raw.Trim() + "».");
                normalized = candidate.ToLowerInvariant();
            }

            if (seen.Add(normalized)) result.Add(normalized);
        }

        if (result.Count == 0) throw new ArgumentException("Укажите хотя бы один адрес SSH-сервера.");
        return result;
    }

    public static string Normalize(string value) => string.Join("; ", Parse(value));
    public static string GetPrimary(string value) => Parse(value)[0];
    public static bool HasMultiple(string value) => Parse(value).Count > 1;
    public static string GetComparisonKey(string value) => string.Join(";", Parse(value).OrderBy(item => item, StringComparer.OrdinalIgnoreCase));

    public static bool IsSingleLiteral(string value)
    {
        var entries = Parse(value);
        IPAddress address;
        return entries.Count == 1 && IPAddress.TryParse(entries[0], out address);
    }

    public static string RemoveLiteralAddresses(string value, IEnumerable<IPAddress> addresses, out IReadOnlyList<string> removed)
    {
        var entries = Parse(value).ToList();
        var rejected = new HashSet<string>(addresses.Select(address => address.ToString()), StringComparer.OrdinalIgnoreCase);
        var removedItems = entries.Where(entry => rejected.Contains(entry)).ToList();
        var remaining = entries.Where(entry => !rejected.Contains(entry)).ToList();
        if (remaining.Count == 0)
        {
            removed = new string[0];
            return string.Join("; ", entries);
        }
        removed = removedItems;
        return string.Join("; ", remaining);
    }
}

public sealed class EndpointResolver
{
    private static readonly HttpClient Http = new HttpClient { Timeout = TimeSpan.FromSeconds(6) };

    public async Task<IReadOnlyList<IPAddress>> ResolveAsync(string host, CancellationToken token)
    {
        using var trace = ClientDiagnostics.Begin("dns.resolve", "source_chars", host?.Length ?? 0);
        var sources = EndpointAddressList.Parse(host);
        trace.Note("sources", "hosts", string.Join("; ", sources));
        var results = await Task.WhenAll(sources.Select(source => ResolveOneAsync(source, token)));
        var addresses = results.SelectMany(items => items).Where(address => address.AddressFamily == AddressFamily.InterNetwork).Distinct().ToArray();
        trace.Note("result", "addresses", string.Join(", ", addresses.Select(item => item.ToString())), "count", addresses.Length);
        return addresses;
    }

    public async Task<IReadOnlyList<IPAddress>> ResolveFreshAsync(string host, CancellationToken token)
    {
        using var trace = ClientDiagnostics.Begin("dns.resolve-fresh", "source_chars", host?.Length ?? 0);
        var sources = EndpointAddressList.Parse(host);
        var literals = new List<IPAddress>();
        var names = new List<string>();
        foreach (var source in sources)
        {
            IPAddress literal;
            if (IPAddress.TryParse(source, out literal)) literals.Add(literal); else names.Add(source);
        }
        var urls = names.SelectMany(name => new[]
        {
            "https://cloudflare-dns.com/dns-query?name=" + Uri.EscapeDataString(name) + "&type=A",
            "https://dns.google/resolve?name=" + Uri.EscapeDataString(name) + "&type=A"
        }).ToArray();
        if (urls.Length == 0) { trace.Note("literal-only", "count", literals.Count); return literals; }
        trace.Note("queries", "hosts", string.Join("; ", names), "query_count", urls.Length);
        var results = await Task.WhenAll(urls.Select(x => QueryDnsOverHttpsAsync(x, token)));
        var addresses = literals.Concat(results.SelectMany(x => x)).Distinct().ToArray();
        trace.Note("result", "addresses", string.Join(", ", addresses.Select(item => item.ToString())), "count", addresses.Length);
        return addresses;
    }

    private static async Task<IReadOnlyList<IPAddress>> ResolveOneAsync(string source, CancellationToken token)
    {
        using var trace = ClientDiagnostics.Begin("dns.lookup", "host", source);
        IPAddress literal;
        if (IPAddress.TryParse(source, out literal)) { trace.Note("literal", "address", literal); return new[] { literal }; }
        try
        {
            var addresses = await Task.Run(() => Dns.GetHostAddresses(source), token);
            trace.Note("reply", "addresses", string.Join(", ", addresses.Select(item => item.ToString())));
            return addresses.Where(address => address.AddressFamily == AddressFamily.InterNetwork).ToArray();
        }
        catch (SocketException ex) { trace.Failure(ex); trace.Note("fallback", "result", "empty"); return new IPAddress[0]; }
    }

    private static async Task<IReadOnlyList<IPAddress>> QueryDnsOverHttpsAsync(string uri, CancellationToken token)
    {
        using var trace = ClientDiagnostics.Begin("dns.https", "query", uri);
        try
        {
            using (var request = new HttpRequestMessage(HttpMethod.Get, uri))
            {
                request.Headers.Accept.ParseAdd("application/dns-json");
                using (var response = await Http.SendAsync(request, token))
                {
                    trace.Note("response", "status", (int)response.StatusCode);
                    response.EnsureSuccessStatusCode();
                    var root = JObject.Parse(await response.Content.ReadAsStringAsync());
                    var list = new List<IPAddress>();
                    foreach (var answer in root["Answer"] ?? new JArray())
                    {
                        IPAddress address;
                        if ((int?)answer["type"] == 1 && IPAddress.TryParse((string?)answer["data"], out address) && address.AddressFamily == AddressFamily.InterNetwork) list.Add(address);
                    }
                    trace.Note("answers", "addresses", string.Join(", ", list.Select(item => item.ToString())));
                    return list;
                }
            }
        }
        catch (Exception ex) when (!token.IsCancellationRequested) { trace.Failure(ex); trace.Note("fallback", "result", "empty"); return new IPAddress[0]; }
    }

    public async Task<IReadOnlyList<EndpointCandidate>> ProbeAsync(IEnumerable<IPAddress> addresses, int port, TimeSpan timeout, Action<string> log, CancellationToken token)
    {
        using var trace = ClientDiagnostics.Begin("tcp.probe-group", "port", port, "timeout_ms", timeout.TotalMilliseconds);
        var results = await Task.WhenAll(addresses.Select(a => ProbeOneAsync(a, port, timeout, log, token)));
        var reachable = results.Where(x => x != null).Cast<EndpointCandidate>().OrderBy(x => x.LatencyMs).ToArray();
        trace.Note("result", "attempted", results.Length, "reachable", reachable.Length,
            "ordered_addresses", string.Join(", ", reachable.Select(item => item.Address.ToString())));
        return reachable;
    }

    private static async Task<EndpointCandidate?> ProbeOneAsync(IPAddress address, int port, TimeSpan timeout, Action<string> log, CancellationToken token)
    {
        using var trace = ClientDiagnostics.Begin("tcp.probe", "address", address, "port", port, "timeout_ms", timeout.TotalMilliseconds);
        var watch = Stopwatch.StartNew();
        using (var client = new TcpClient(AddressFamily.InterNetwork))
        {
            try
            {
                var connect = Task.Factory.FromAsync(client.BeginConnect, client.EndConnect, address, port, null);
                if (ClientDiagnostics.Enabled)
                    _ = connect.ContinueWith(failed => ClientDiagnostics.Failure("tcp.probe.background", failed.Exception!, trace.Id),
                        CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                var delay = Task.Delay(timeout, token);
                if (await Task.WhenAny(connect, delay) != connect) { trace.Note("wait-ended", "cancelled", token.IsCancellationRequested, "connect_status", connect.Status); token.ThrowIfCancellationRequested(); log(address + ":" + port + (LocalizationService.IsEnglish ? " timed out" : " — тайм-аут")); return null; }
                await connect; watch.Stop(); log(address + ":" + port + (LocalizationService.IsEnglish ? " responded in " + watch.ElapsedMilliseconds + " ms" : " отвечает за " + watch.ElapsedMilliseconds + " мс"));
                trace.Note("connected", "latency_ms", watch.ElapsedMilliseconds);
                return new EndpointCandidate(address, watch.ElapsedMilliseconds);
            }
            catch (Exception ex) when (!(ex is OperationCanceledException)) { trace.Failure(ex); log(address + ":" + port + (LocalizationService.IsEnglish ? " is unavailable (" : " — недоступен (") + ex.Message + ")"); return null; }
        }
    }
}
