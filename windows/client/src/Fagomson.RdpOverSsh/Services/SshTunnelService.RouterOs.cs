using System.IO;
using System.Net;
using System.Net.Sockets;
using Fagomson.RdpOverSsh.Models;
using Renci.SshNet;

namespace Fagomson.RdpOverSsh.Services;

public sealed partial class SshTunnelService
{
    public RemoteServerInformation? RouterOsInformation { get; private set; }
    public bool IsRouterOs => RouterOsInformation != null;

    private async Task IdentifyRouterOsAsync(SshClient client, ConnectionProfile profile,
        Action<string> log, CancellationToken token)
    {
        var banner = client.ConnectionInfo.ServerVersion ?? "";
        var routerBanner = RouterOsDiscovery.HasRouterOsBanner(banner);
        var previousHint = profile.DetectedServerType == "RouterOS";
        profile.DetectedServerType = "";
        // Known OpenSSH Windows/Linux servers retain their existing fast path.
        if (!routerBanner && !previousHint && OpenSshCapabilities.Identify(banner, false) == SshImplementation.OpenSsh)
            return;

        using var trace = ClientDiagnostics.Begin("routeros.identify", "transport", GetHashCode(),
            "endpoint", _currentEndpoint, "banner", banner, "previous_hint", previousHint);
        try
        {
            var result = await ExecuteCommandAsync(RouterOsDiscovery.IdentityCommand, TimeSpan.FromSeconds(6), token);
            RouterOsInformation = RouterOsDiscovery.Parse(result.Output);
            trace.Note("resource", "exit", result.ExitStatus, "identified", RouterOsInformation != null);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) { trace.Failure(ex); }
        token.ThrowIfCancellationRequested();

        // Even a restricted RouterOS account must never trigger a Windows/Linux RDP probe.
        if (RouterOsInformation == null && routerBanner)
            RouterOsInformation = new RemoteServerInformation
            {
                ShortName = "RouterOS",
                DisplayName = "RouterOS",
                Description = RouterOsDiscovery.Text("MikroTik RouterOS (версию получить не удалось)",
                    "MikroTik RouterOS (version could not be retrieved)")
            };
        if (!IsRouterOs) return;
        profile.DetectedServerType = "RouterOS";
        trace.Note("identified", "description", RouterOsInformation!.Description, "rdp", "skipped");
        log(RouterOsInformation.Description + RouterOsDiscovery.Text(
            ". Вместо RDP используется проверка Winbox через SSH.",
            ". Winbox over SSH replaces the RDP check."));
    }

    public async Task<WinboxProbeResult> ProbeWinboxAsync(TimeSpan timeout, CancellationToken token)
    {
        using var trace = ClientDiagnostics.Begin("winbox.probe", "transport", GetHashCode(),
            "endpoint", _currentEndpoint, "timeout_ms", timeout.TotalMilliseconds);
        var port = 0;
        WinboxProbeResult Result(bool available, string ru, string en,WinboxProbeState state=WinboxProbeState.Unknown)
        {
            if(available)state=WinboxProbeState.Reachable;
            trace.Note("result", "available", available, "port", port, "message", en,"state",state);
            return new WinboxProbeResult(available, port, RouterOsDiscovery.Text(ru, en),state);
        }

        var client = _client;
        if (!IsRouterOs || client == null || !client.IsConnected)
            return Result(false, "Сначала подключитесь по SSH к RouterOS.", "Connect to RouterOS through SSH first.");
        try
        {
            var settings = await ExecuteCommandAsync(RouterOsDiscovery.WinboxSettingsCommand, TimeSpan.FromSeconds(6), token);
            var disabled = RouterOsDiscovery.Marker(settings.Output, "__FSRDP_WINBOX_DISABLED__").ToLowerInvariant();
            var forwarding = RouterOsDiscovery.Marker(settings.Output, "__FSRDP_SSH_FORWARDING__").ToLowerInvariant();
            int.TryParse(RouterOsDiscovery.Marker(settings.Output, "__FSRDP_WINBOX_PORT__"), out port);
            trace.Note("settings", "exit", settings.ExitStatus, "port", port, "disabled", disabled, "forwarding", forwarding);
            if (port < 1 || port > 65535)
                return Result(false, "Не удалось прочитать порт Winbox. Проверьте права учётной записи; настройки роутера не менялись.",
                    "Could not read the Winbox port. Check account permissions; router settings were not changed.");
            if (disabled == "true" || disabled == "yes")
                return Result(false, "Сервис Winbox отключён на роутере. SSH и SFTP продолжают работать.",
                    "The router's Winbox service is disabled. SSH and SFTP remain available.",WinboxProbeState.Disabled);
            if (forwarding == "no" || forwarding == "remote")
                return Result(false, "Перенаправление Winbox через SSH запрещено: forwarding-enabled=" + forwarding +
                    ". Сам Winbox может работать напрямую. Для туннеля требуется local или both. Настройки роутера не менялись.",
                    "Winbox SSH forwarding is denied: forwarding-enabled=" + forwarding +
                    ". Winbox itself may work directly. The tunnel requires local or both. Router settings were not changed.",WinboxProbeState.ForwardingDenied);

            var available = await ProbeWinboxSocketAsync(client, port, timeout, token);
            token.ThrowIfCancellationRequested();
            if (!ReferenceEquals(client, _client) || !IsConnected)
                return Result(false, "SSH-сессия завершилась во время проверки.", "The SSH session ended during the check.");
            if(available)
            {
                var result=WinboxProbeResult.Reachable(port);
                trace.Note("result","available",true,"port",port,"message",result.Message,"state",result.State);
                return result;
            }
            return Result(false, "Не удалось подтвердить TCP-доступ к Winbox через SSH (порт " + port + "). Это не подтверждает отключение самого сервиса. Проверьте журнал и повторите проверку; прямой доступ проверяется отдельно.",
                "Could not confirm TCP access to Winbox through SSH (port " + port + "). This does not establish that the service is disabled. Check the log and retry; direct access is separate.");
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            trace.Failure(ex);
            token.ThrowIfCancellationRequested();
            return Result(false, "Проверка Winbox через SSH не завершена. Подробности в диагностическом логе; настройки роутера не менялись.",
                "The Winbox-over-SSH check could not finish. See the diagnostic log; router settings were not changed.");
        }
    }

    private static Task<bool> ProbeWinboxSocketAsync(SshClient ssh, int port, TimeSpan timeout, CancellationToken token)
    {
        // A loopback TCP connect alone only proves that our listener is running.
        // SSH.NET returns a SOCKS5 success reply after the remote direct-tcpip channel opens.
        // No SOCKS bytes or guessed Winbox protocol messages are sent to the Winbox service.
        return Task.Run(async () =>
        {
            token.ThrowIfCancellationRequested();
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(timeout > TimeSpan.Zero ? timeout : TimeSpan.FromSeconds(5));
            ForwardedPortDynamic? proxy = null;
            try
            {
                for (var attempt = 0; attempt < 5; attempt++)
                {
                    token.ThrowIfCancellationRequested();
                    var candidate = new ForwardedPortDynamic("127.0.0.1", (uint)FindFreeTcpPort());
                    try
                    {
                        ssh.AddForwardedPort(candidate);
                        candidate.Start();
                        proxy = candidate;
                        break;
                    }
                    catch (SocketException) when (attempt < 4)
                    {
                        DisposeWinboxProbeProxy(ssh, candidate);
                    }
                    catch
                    {
                        DisposeWinboxProbeProxy(ssh, candidate);
                        throw;
                    }
                }
                if (proxy == null) return false;
                using var socket = new TcpClient(AddressFamily.InterNetwork);
                using var cancellation = deadline.Token.Register(() => { try { socket.Close(); } catch { } });
                deadline.Token.ThrowIfCancellationRequested();
                await socket.ConnectAsync(IPAddress.Loopback, (int)proxy.BoundPort).ConfigureAwait(false);
                using var stream = socket.GetStream();
                var greeting = new byte[] { 5, 1, 0 };
                await stream.WriteAsync(greeting, 0, greeting.Length, deadline.Token).ConfigureAwait(false);
                var accepted = await ReadWinboxProxyReplyAsync(stream, 2, deadline.Token).ConfigureAwait(false);
                if (accepted[0] != 5 || accepted[1] != 0) return false;
                var request = new byte[] { 5, 1, 0, 1, 127, 0, 0, 1, (byte)(port >> 8), (byte)port };
                await stream.WriteAsync(request, 0, request.Length, deadline.Token).ConfigureAwait(false);
                var reply = await ReadWinboxProxyReplyAsync(stream, 10, deadline.Token).ConfigureAwait(false);
                ClientDiagnostics.Event("winbox.channel", "destination", "127.0.0.1", "port", port,
                    "socks_version", reply[0], "socks_reply", reply[1]);
                return reply[0] == 5 && reply[1] == 0;
            }
            catch (Exception) when (deadline.IsCancellationRequested)
            {
                token.ThrowIfCancellationRequested();
                ClientDiagnostics.Event("winbox.channel.timeout", "port", port);
                return false;
            }
            finally
            {
                if (proxy != null) DisposeWinboxProbeProxy(ssh, proxy);
            }
        });
    }

    private static async Task<byte[]> ReadWinboxProxyReplyAsync(NetworkStream stream, int length, CancellationToken token)
    {
        var bytes = new byte[length];
        var offset = 0;
        while (offset < length)
        {
            var count = await stream.ReadAsync(bytes, offset, length - offset, token).ConfigureAwait(false);
            if (count == 0) throw new IOException("SSH SOCKS probe closed before its reply was complete.");
            offset += count;
        }
        return bytes;
    }

    private static void DisposeWinboxProbeProxy(SshClient ssh, ForwardedPortDynamic proxy)
    {
        try { if (proxy.IsStarted) proxy.Stop(); } catch (Exception ex) { ClientDiagnostics.Failure("winbox.proxy.stop", ex); }
        try { ssh.RemoveForwardedPort(proxy); } catch (Exception ex) { ClientDiagnostics.Failure("winbox.proxy.remove", ex); }
        try { proxy.Dispose(); } catch (Exception ex) { ClientDiagnostics.Failure("winbox.proxy.dispose", ex); }
    }
}
