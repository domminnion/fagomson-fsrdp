using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Fagomson.RdpOverSsh.Services;

internal static class ServerSshProbeService
{
    internal static async Task<IPAddress[]> ResolveAsync(string host, CancellationToken token)
    {
        using var trace = ClientDiagnostics.Begin("tool.ssh.dns", "host", host);
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
        var pending = new EndpointResolver().ResolveAsync(host, lifetime.Token);
        ObserveFault(pending);
        try
        {
            if (await Task.WhenAny(pending, Task.Delay(TimeSpan.FromSeconds(5), lifetime.Token)) != pending)
            {
                trace.Note("wait-ended", "cancelled", token.IsCancellationRequested);
                token.ThrowIfCancellationRequested();
                throw new TimeoutException(LocalizationService.IsEnglish ? "DNS lookup timed out." : "Истекло время ожидания DNS.");
            }
            var addresses = (await pending).Where(a => a.AddressFamily == AddressFamily.InterNetwork).Distinct().ToArray();
            token.ThrowIfCancellationRequested();
            trace.Note("result", "addresses", string.Join(", ", addresses.Select(item => item.ToString())));
            if (addresses.Length == 0) throw new InvalidOperationException(LocalizationService.IsEnglish ? "No IPv4 address was found." : "IPv4-адрес не найден.");
            return addresses;
        }
        finally { lifetime.Cancel(); }
    }

    internal static async Task<ServerProbeResult> RunAsync(string host, int port, IPAddress? connectedAddress, bool english,
        Action<string> log, CancellationToken token)
    {
        if (port < 1 || port > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        using var trace = ClientDiagnostics.Begin("tool.ssh.probe-set", "host", host, "port", port,
            "connected_address", connectedAddress, "selection", "all resolved IPv4 addresses");
        log("SSH " + host + (english ? ": resolving all addresses..." : ": определяем все адреса..."));
        var addresses = await ResolveAsync(host, token);
        token.ThrowIfCancellationRequested();
        log("SSH " + host + " -> " + string.Join(", ", addresses.Select(address => address.ToString())));
        using var gate = new SemaphoreSlim(8);
        var replies = await Task.WhenAll(addresses.Select(async address =>
        {
            await gate.WaitAsync(token);
            try { return await ProbeAddressAsync(host, port, address, english, log, token); }
            finally { gate.Release(); }
        }));
        token.ThrowIfCancellationRequested();
        var result = new ServerProbeResult(addresses.Length, replies.Count(reply => reply));
        trace.Note("summary", "addresses", result.AddressCount, "responding", result.RespondingCount,
            "partial", result.PartiallyResponded);
        log("SSH " + host + (english ? ": responding addresses " : ": ответили адреса ") +
            result.RespondingCount + "/" + result.AddressCount + ".");
        if (!result.AllResponded) log(english
            ? "Check the address and SSH port in this profile; the server may use a different port."
            : "Проверьте адрес и SSH-порт профиля: сервер может использовать другой порт.");
        return result;
    }

    private static async Task<bool> ProbeAddressAsync(string host, int port, IPAddress address, bool english,
        Action<string> log, CancellationToken token)
    {
        var target = address + ":" + port;
        using var trace = ClientDiagnostics.Begin("tool.ssh.probe", "target", target);
        log("SSH " + host + " -> " + target + (english ? ": checking TCP and SSH identification, without authentication."
            : ": проверяем TCP и ответ SSH, без авторизации."));
        using (var client = new TcpClient(AddressFamily.InterNetwork))
        using (var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token))
        {
            lifetime.CancelAfter(TimeSpan.FromSeconds(5));
            var connected = false;
            try
            {
                using (lifetime.Token.Register(() => client.Close()))
                {
                    var connecting = client.ConnectAsync(address, port);
                    ObserveFault(connecting);
                    if (await Task.WhenAny(connecting, Task.Delay(TimeSpan.FromSeconds(5), lifetime.Token)) != connecting)
                        throw new TimeoutException();
                    await connecting;
                    token.ThrowIfCancellationRequested();
                    connected = true;
                    trace.Note("tcp.connected");
                    log("SSH " + target + (english ? ": TCP port is open." : ": TCP-порт открыт."));
                    lifetime.CancelAfter(TimeSpan.FromSeconds(4));
                    using (var stream = client.GetStream())
                    {
                        // Exchange only protocol identification. Never send credentials or start key exchange.
                        var hello = Encoding.ASCII.GetBytes("SSH-2.0-FSRDP_Probe\r\n");
                        await stream.WriteAsync(hello, 0, hello.Length, lifetime.Token);
                        var buffer = new byte[256];
                        var line = new StringBuilder();
                        var total = 0;
                        while (total < 8192)
                        {
                            var count = await stream.ReadAsync(buffer, 0, buffer.Length, lifetime.Token);
                            if (count == 0) break;
                            total += count;
                            for (var i = 0; i < count; i++)
                            {
                                var ch = (char)buffer[i];
                                if (ch == '\n')
                                {
                                    var value = line.ToString().TrimEnd('\r');
                                    if (IsSshIdentification(value))
                                    {
                                        trace.Note("identified", "identification", value, "bytes_received", total);
                                        log("SSH " + target + (english ? ": SSH responds: " : ": SSH отвечает: ") + value);
                                        return true;
                                    }
                                    if (value.StartsWith("SSH-", StringComparison.Ordinal)) break;
                                    line.Clear();
                                }
                                else if (ch == '\r' || (ch >= ' ' && ch <= '~')) line.Append(ch);
                                else throw new InvalidDataException();
                                if (line.Length > 1024) throw new InvalidDataException();
                            }
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is SocketException || ex is IOException || ex is ObjectDisposedException ||
                                       ex is OperationCanceledException || ex is TimeoutException)
            {
                trace.Failure(ex);
                trace.Note("interrupted", "tcp_connected", connected, "cancelled", token.IsCancellationRequested);
                token.ThrowIfCancellationRequested();
            }
            trace.Note("not-confirmed", "tcp_connected", connected);
            log("SSH " + target + (connected
                ? (english ? ": TCP is open, but an SSH response was not confirmed." : ": TCP открыт, но ответ SSH не подтверждён.")
                : (english ? ": connection was not established." : ": соединение не установлено.")));
        }
        return false;
    }

    internal static bool IsSshIdentification(string value)
    {
        var prefixLength = value.StartsWith("SSH-2.0-", StringComparison.Ordinal) ? 8 :
            value.StartsWith("SSH-1.99-", StringComparison.Ordinal) ? 9 : 0;
        return prefixLength > 0 && value.Length > prefixLength && value.Length <= 253 &&
            value.All(ch => ch >= ' ' && ch <= '~') && value[prefixLength] != ' ';
    }

    private static void ObserveFault(Task task)
    {
        _ = task.ContinueWith(failed => { var error = failed.Exception; if (error != null) ClientDiagnostics.Failure("tool.ssh.background", error); }, TaskContinuationOptions.OnlyOnFaulted);
    }
}
