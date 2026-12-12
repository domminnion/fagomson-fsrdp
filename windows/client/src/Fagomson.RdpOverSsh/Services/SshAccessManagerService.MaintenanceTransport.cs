using System.Text;

namespace Fagomson.RdpOverSsh.Services;

public sealed partial class SshAccessManagerService
{
    internal async Task<Dictionary<string, string>> MaintenancePowerShellAsync(string script, CancellationToken token)
    {
        var wrapped = "$ErrorActionPreference='Stop';try{\n" +
            "[Console]::WriteLine('__FSRDP_PSVERSION__='+[string]$PSVersionTable.PSVersion);\n" +
            "[Console]::WriteLine('__FSRDP_CLRVERSION__='+[string][Environment]::Version);\n" +
            "[Console]::WriteLine('__FSRDP_PROCESSBITS__='+([IntPtr]::Size*8));\n" +
            "if($null -eq $PSVersionTable -or $PSVersionTable.PSVersion.Major -lt 2){throw 'Windows PowerShell 2.0 or later is required.'}\n" +
            script + "\n}catch{" +
            "[Console]::WriteLine('__FSRDP_ERROR64__='+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_.Exception.Message)));" +
            "[Console]::WriteLine('__FSRDP_ERROR_CMD64__='+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$_.InvocationInfo.MyCommand.Name)));" +
            "[Console]::WriteLine('__FSRDP_ERROR_ID64__='+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$_.FullyQualifiedErrorId)));" +
            "[Console]::WriteLine('__FSRDP_ERROR_LINE__='+[string]$_.InvocationInfo.ScriptLineNumber);exit 1}";
        return await RunMaintenancePowerShellTransportAsync(wrapped, token);
    }

    internal async Task<Dictionary<string, string>> MaintenanceRootAsync(string script, CancellationToken token, TimeSpan? timeout = null)
    {
        using var trace = ClientDiagnostics.Begin("maintenance.root", "script_chars", script.Length,
            "timeout_ms", (timeout ?? TimeSpan.FromSeconds(35)).TotalMilliseconds,
            "sudo_stdin", _platform == SshServerPlatform.Unix && !string.IsNullOrEmpty(_sudoPassword));
        var inner = "sh -c " + ShellQuote(script);
        var wrapper = "if [ \"$(id -u)\" = 0 ]; then " + inner +
            "; elif [ \"${FSRDP_SUDO_STDIN:-0}\" = 1 ]; then LC_ALL=C sudo -S -k -p '' " + inner +
            "; else LC_ALL=C sudo -n " + inner + "; fi";
        var command = "sh -c " + ShellQuote(wrapper);
        if (Encoding.UTF8.GetByteCount(command) > 24000)
            return await MaintenanceRootChunkedAsync(script, token, timeout);
        if (!timeout.HasValue) return await RunMarkedAsync(command, token, true);
        var useSudoInput = _platform == SshServerPlatform.Unix && !string.IsNullOrEmpty(_sudoPassword);
        if (useSudoInput) command = "FSRDP_SUDO_STDIN=1 " + command;
        var result = useSudoInput
            ? await _session.Tunnel.ExecuteCommandAsync(command, _sudoPassword + "\n", timeout.Value, token)
            : await _session.Tunnel.ExecuteCommandAsync(command, timeout.Value, token);
        return ParseMarkedCommandResult(result.Output, result.Error, result.Success, result.ExitStatus.ToString());
    }
}
