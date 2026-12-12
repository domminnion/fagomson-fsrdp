using System.IO;
using System.Reflection;

namespace Fagomson.RdpOverSsh.Services;

public sealed partial class SshAccessManagerService
{
    private OpenSshCapabilities _connection;

    internal bool IsCurrentConnection => _session.CanOpenSshTools && ReferenceEquals(_connection, _session.Tunnel.Capabilities);
    internal bool IsCurrentOpenSsh => IsCurrentConnection && _connection.CanManage;
    internal SshImplementation Implementation => _connection.Implementation;

    internal void RequireCurrentOpenSsh()
    {
        _session.Tunnel.Capabilities.Require();
        if (!IsCurrentOpenSsh)
            throw new InvalidOperationException(ServerMaintenanceService.Text(
                "SSH-подключение изменилось. Откройте управление для текущего подключения.",
                "The SSH connection changed. Open management for the current connection."));
    }

    private static string ReadUpdateProbe(string extension)
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("FSRDP.Maintenance.openssh-update-probe." + extension)
            ?? throw new InvalidOperationException("OpenSSH update probe is missing.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().Replace("\r\n", "\n");
    }

    internal async Task ProbeUpdateAsync(CancellationToken token, bool requireReady = false)
    {
        RequireCurrentOpenSsh();
        var connection = _connection;
        var revision = connection.BeginProbe();
        string? marker = null;
        try
        {
            var platform = await DetectPlatformAsync(token);
            RequireCurrentOpenSsh();
            var windows = platform == SshServerPlatform.Windows;
            var script = ReadUpdateProbe(windows ? "ps1" : "sh");
            var command = windows ? EncodeRawPowerShell(script) : "sh -c " + ShellQuote(script);
            var usePassword = !windows && HasSudoPassword;
            var result = usePassword
                ? await _session.Tunnel.ExecuteCommandAsync("sudo -S -k -p '' -- " + command, _sudoPassword + "\n", TimeSpan.FromSeconds(20), token)
                : await _session.Tunnel.ExecuteCommandAsync(command, TimeSpan.FromSeconds(20), token);
            if (result.Success)
            {
                var lines = result.Output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                    .Where(line => line.StartsWith("FSRDP-UPDATE:", StringComparison.Ordinal)).ToArray();
                if (lines.Length == 1) marker = lines[0].Substring("FSRDP-UPDATE:".Length);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (Exception ex) { ClientDiagnostics.Failure("openssh.update.probe", ex); }
        RequireCurrentOpenSsh();
        if (!ReferenceEquals(connection, _connection)) throw new OperationCanceledException();
        var state = connection.FinishProbe(revision, marker);
        _session.NotifyOpenSshUpdateChanged();
        if (requireReady && (state != OpenSshUpdateState.Ready || !_connection.CanUpdate))
            throw new InvalidOperationException(ServerMaintenanceService.Text("Текущая проверка не подтвердила возможность обновить OpenSSH.", "The current check did not confirm that OpenSSH can be updated."));
    }
}
