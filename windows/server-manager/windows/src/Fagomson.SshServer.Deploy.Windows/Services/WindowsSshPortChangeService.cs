using System.IO;
using System.Net.NetworkInformation;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Fagomson.SshServer.Deploy.Core;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed class WindowsSshPortChangeService(IProgress<string> progress)
{
    private const string ManagedFirewallRule = "Fagomson-SSH-Server-Deploy-In-TCP";
    private static string ConfigPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ssh", "sshd_config");
    private static string StateRoot => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Fagomson", "SSHServerDeploy");

    public static bool? InspectPasswordAuthentication() =>
        File.Exists(ConfigPath) ? OpenSshConfigTextProbe.PasswordAuthenticationEnabled(ConfigPath) : null;

    public static int? InspectConfiguredPort() =>
        File.Exists(ConfigPath) ? OpenSshConfigTextProbe.PrimaryPort(ConfigPath) : null;

    public async Task<SshPortChangeResult> RunAsync(SshPortChangeRequest request, CancellationToken cancellationToken = default)
    {
        WindowsManagerOwnership.RequirePanelAccess();
        SshPortChangePolicy.Validate(request);
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new InvalidOperationException("Для смены порта требуются права администратора.");
        if (WindowsOpenSshDeploymentService.LoadPendingOriginalOpenSshReset() is not null)
            throw new InvalidOperationException("Сначала завершите отложенное удаление SSH.");
        if (!File.Exists(ConfigPath)) throw new InvalidOperationException("Не найден sshd_config.");

        var executable = ResolveDaemon(WindowsOpenSshDeploymentService.InspectExistingOpenSsh().ServicePath);
        var serviceState = await PowerShellAsync(
            "$s=Get-Service sshd -ErrorAction Stop; Write-Output $s.Status", cancellationToken);
        var wasRunning = serviceState.StandardOutput.Trim().Equals("Running", StringComparison.OrdinalIgnoreCase);
        var before = await ReadEffectiveAsync(executable, ConfigPath, cancellationToken);
        var previousPorts = SshPortChangePolicy.ReadEffectivePorts(before);
        if (!previousPorts.Contains(request.CurrentPort))
            throw new InvalidOperationException("Порт SSH изменился после открытия окна. Откройте операцию заново.");
        if (previousPorts.Length == 1 && previousPorts[0] == request.NewPort)
            return new SshPortChangeResult { NewPort = request.NewPort, PreviousPorts = previousPorts };
        if (!previousPorts.Contains(request.NewPort) && IPGlobalProperties.GetIPGlobalProperties()
                .GetActiveTcpListeners().Any(endpoint => endpoint.Port == request.NewPort))
            throw new InvalidOperationException("TCP-порт уже занят другим процессом: " + request.NewPort);

        SshPasswordRecoveryPolicy.RejectLinks(ConfigPath);
        Directory.CreateDirectory(StateRoot);
        var lockPath = Path.Combine(StateRoot, "ssh-maintenance.lock");
        SshPasswordRecoveryPolicy.RejectLinks(lockPath);
        using var operationLock = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);

        var id = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..8];
        var backup = Path.Combine(StateRoot, "Backups", "ssh-port-change-" + id);
        Directory.CreateDirectory(backup);
        await PowerShellAsync("& icacls.exe " + Quote(backup) +
            " /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null; " +
            "if ($LASTEXITCODE -ne 0) { throw 'Cannot protect SSH backup directory.' }", cancellationToken);

        var files = CollectConfigurationFiles();
        var originals = files.ToDictionary(path => path, File.ReadAllBytes, StringComparer.OrdinalIgnoreCase);
        for (var index = 0; index < files.Count; index++)
            File.WriteAllBytes(Path.Combine(backup, index.ToString("D3") + "-" + Path.GetFileName(files[index])), originals[files[index]]);
        var statePath = Path.Combine(StateRoot, "deployment-state.json");
        var originalState = File.Exists(statePath) ? File.ReadAllBytes(statePath) : null;
        var legacyFirewall = Environment.OSVersion.Version is { Major: 6, Minor: 1 }
            ? await CaptureWindows7FirewallAsync(request, previousPorts, cancellationToken)
            : null;
        if (legacyFirewall is not null)
            File.WriteAllText(Path.Combine(backup, "firewall-port-before.json"),
                JsonSerializer.Serialize(legacyFirewall), new UTF8Encoding(false));
        var managedRuleExisted = legacyFirewall is null &&
            await FirewallRuleExistsAsync(ManagedFirewallRule, cancellationToken);
        var legacyFirewallChanged = false;
        var temporaryRule = "Fagomson-SSH-Server-Manager-Port-Change-" + id;
        var filesChanged = false;
        var stateChanged = false;
        var managedRuleChanged = false;
        WindowsManagerOwnership.RequirePanelAccess();
        try
        {
            progress.Report("Открываем новый порт в Windows Firewall.");
            if (legacyFirewall is not null)
            {
                // Keep the old port until sshd is listening on the new one; retain all rule restrictions.
                legacyFirewallChanged = true;
                await SetWindows7FirewallPortsAsync(legacyFirewall, legacyFirewall.PendingPorts, cancellationToken);
            }
            else
                await EnsureFirewallRuleAsync(temporaryRule, "Fagomson SSH Server temporary port " + request.NewPort,
                    request.NewPort, cancellationToken);

            progress.Report("Создаём конфигурацию SSH для TCP " + request.NewPort + ".");
            filesChanged = true;
            File.WriteAllText(ConfigPath,
                SshPortChangePolicy.RewritePrimaryConfig(File.ReadAllText(ConfigPath), request.NewPort),
                new UTF8Encoding(false));
            foreach (var file in files.Where(path => !path.Equals(ConfigPath, StringComparison.OrdinalIgnoreCase)))
            {
                var source = File.ReadAllText(file);
                var updated = SshPortChangePolicy.DisableGlobalPortDirectives(source, out var changed);
                if (changed > 0) File.WriteAllText(file, updated, new UTF8Encoding(false));
            }
            var planned = await ReadEffectiveAsync(executable, ConfigPath, cancellationToken);
            SshMaintenancePolicy.RequireOnlyPortChanged(before, planned, request.NewPort);

            progress.Report("Перезапускаем службу SSH.");
            await ApplyServiceAsync(wasRunning, cancellationToken);
            var after = await ReadEffectiveAsync(executable, ConfigPath, cancellationToken);
            SshMaintenancePolicy.RequireOnlyPortChanged(before, after, request.NewPort);
            await SshMaintenancePolicy.VerifyListenersAsync(after, cancellationToken);

            if (originalState is not null)
            {
                stateChanged = true;
                UpdateStatePort(statePath, request.NewPort);
            }
            if (legacyFirewall is not null)
                await SetWindows7FirewallPortsAsync(legacyFirewall, legacyFirewall.TargetPorts, cancellationToken);
            else
            {
                managedRuleChanged = true;
                await EnsureFirewallRuleAsync(ManagedFirewallRule,
                    "Fagomson SSH Server (TCP " + request.NewPort + ")", request.NewPort, cancellationToken);
                await RemoveFirewallRuleAsync(temporaryRule, cancellationToken);
            }
            File.WriteAllText(Path.Combine(backup, "completed.txt"), DateTimeOffset.UtcNow.ToString("O"));
            progress.Report("SSH-сервер перезапущен и отвечает на TCP " + request.NewPort + ".");
            return new SshPortChangeResult
            {
                Changed = true,
                PreviousPorts = previousPorts,
                NewPort = request.NewPort,
                BackupDirectory = backup,
                FirewallSummary = "Windows Firewall: TCP " + request.NewPort + " разрешён."
            };
        }
        catch (Exception error)
        {
            var rollback = "Исходный порт и конфигурация восстановлены.";
            try
            {
                // Cancellation must not prevent restoring the Windows 7 firewall and SSH configuration.
                using var rollbackDeadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
                var rollbackToken = legacyFirewall is null ? cancellationToken : rollbackDeadline.Token;
                if (legacyFirewallChanged && legacyFirewall is not null)
                    await SetWindows7FirewallPortsAsync(legacyFirewall, legacyFirewall.OriginalPorts, rollbackToken);
                if (filesChanged)
                    foreach (var pair in originals) File.WriteAllBytes(pair.Key, pair.Value);
                if (stateChanged && originalState is not null) File.WriteAllBytes(statePath, originalState);
                if (wasRunning)
                {
                    await ApplyServiceAsync(true, rollbackToken);
                    await SshMaintenancePolicy.VerifyListenersAsync(before, rollbackToken);
                }
                else
                    await PowerShellAsync("Stop-Service sshd -Force -ErrorAction SilentlyContinue", rollbackToken);
                if (managedRuleChanged)
                {
                    if (managedRuleExisted)
                        await EnsureFirewallRuleAsync(ManagedFirewallRule,
                            "Fagomson SSH Server (TCP " + request.CurrentPort + ")", request.CurrentPort, cancellationToken);
                    else
                        await RemoveFirewallRuleAsync(ManagedFirewallRule, cancellationToken);
                }
                if (legacyFirewall is null)
                    await RemoveFirewallRuleAsync(temporaryRule, cancellationToken);
            }
            catch (Exception rollbackError)
            {
                rollback = "Автоматический откат не завершён: " + rollbackError.Message;
            }
            throw new InvalidOperationException(error.Message + Environment.NewLine + rollback +
                Environment.NewLine + "Резервная копия: " + backup, error);
        }
    }

    private static List<string> CollectConfigurationFiles()
    {
        var files = new List<string> { ConfigPath };
        var dropIn = Path.Combine(Path.GetDirectoryName(ConfigPath)!, "sshd_config.d");
        if (Directory.Exists(dropIn))
            files.AddRange(Directory.GetFiles(dropIn, "*.conf").Order(StringComparer.OrdinalIgnoreCase));
        foreach (var file in files) SshPasswordRecoveryPolicy.RejectLinks(file);
        return files;
    }

    private static string ResolveDaemon(string servicePath)
    {
        var match = Regex.Match(servicePath, @"^\s*(?:""(?<path>[^""]+)""|(?<path>.+?\.exe))(?:\s+.*)?$",
            RegexOptions.IgnoreCase);
        if (!match.Success) throw new InvalidOperationException("Не удалось определить путь службы sshd.");
        var path = Path.GetFullPath(Environment.ExpandEnvironmentVariables(match.Groups["path"].Value));
        if (!File.Exists(path)) throw new FileNotFoundException("Не найден sshd.exe.", path);
        return path;
    }

    private static async Task<string> ReadEffectiveAsync(string executable, string config, CancellationToken token)
    {
        var check = await WindowsSshdConfigCheck.RunAsync(executable, ["-t", "-f", config], TimeSpan.FromSeconds(30), token);
        if (check.ExitCode != 0) throw new InvalidOperationException("Проверка SSH: " + check.CombinedOutput);
        var effective = await WindowsSshdConfigCheck.RunAsync(executable, ["-T", "-f", config], TimeSpan.FromSeconds(30), token);
        if (effective.ExitCode != 0) throw new InvalidOperationException("Проверка SSH: " + effective.CombinedOutput);
        return effective.StandardOutput;
    }

    private static Task<ProcessResult> ApplyServiceAsync(bool wasRunning, CancellationToken token) => PowerShellAsync(
        (wasRunning ? "Restart-Service sshd -Force; " : "Start-Service sshd; ") +
        "(Get-Service sshd).WaitForStatus('Running','00:00:20')", token);

    private static void UpdateStatePort(string path, int port)
    {
        var root = JsonNode.Parse(File.ReadAllText(path))?.AsObject()
                   ?? throw new InvalidOperationException("Не удалось прочитать состояние менеджера.");
        root["sshPort"] = port;
        File.WriteAllText(path, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }), new UTF8Encoding(false));
    }


    private sealed record Windows7FirewallState(
        string Name, string OriginalPorts, string PendingPorts, string TargetPorts);

    private static async Task<Windows7FirewallState> CaptureWindows7FirewallAsync(
        SshPortChangeRequest request, int[] previousPorts, CancellationToken token)
    {
        // Win7 has the firewall COM API, but not the NetSecurity PowerShell module.
        // Do not manufacture a broad allow rule when an existing rule cannot be identified safely.
        var result = await PowerShellAsync(
            "$fw=New-Object -ComObject HNetCfg.FwPolicy2; " +
            "$rules=@($fw.Rules | Where-Object { $_.Name -eq " + Quote(ManagedFirewallRule) + " }); " +
            "if($rules.Count -eq 0){$rules=@($fw.Rules | Where-Object { $_.Name -eq 'OpenSSH-Server-In-TCP' })}; " +
            "if($rules.Count -ne 1){throw 'Windows 7: cannot uniquely identify the SSH firewall rule. Configure the port rule manually.'}; " +
            "$r=$rules[0]; " +
            "if($r.Protocol -ne 6 -or $r.Direction -ne 1 -or $r.Action -ne 1 -or -not $r.Enabled)" +
            "{throw 'Windows 7: the SSH firewall rule must be an enabled inbound TCP allow rule.'}; " +
            "[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$r.Name)); " +
            "[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$r.LocalPorts))", token);
        var lines = result.StandardOutput.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length != 2)
            throw new InvalidOperationException("Windows 7: не удалось прочитать правило брандмауэра SSH.");
        var name = Encoding.UTF8.GetString(Convert.FromBase64String(lines[0].Trim()));
        var originalPorts = Encoding.UTF8.GetString(Convert.FromBase64String(lines[1].Trim()));
        if (name != ManagedFirewallRule && name != "OpenSSH-Server-In-TCP")
            throw new InvalidOperationException("Windows 7: неизвестное правило брандмауэра SSH.");
        var ports = new List<int>();
        foreach (var item in originalPorts.Split(','))
        {
            if (!int.TryParse(item.Trim(), out var port) || port is < 1 or > 65535)
                throw new InvalidOperationException(
                    "Windows 7: правило SSH использует диапазон или специальные порты. Измените его вручную.");
            ports.Add(port);
        }
        if (!ports.Contains(request.CurrentPort))
            throw new InvalidOperationException(
                "Windows 7: текущий порт SSH не совпадает с правилом брандмауэра. Изменения не применены.");
        return new Windows7FirewallState(name, originalPorts,
            string.Join(",", ports.Append(request.NewPort).Distinct().Order()),
            string.Join(",", ports.Except(previousPorts).Append(request.NewPort).Distinct().Order()));
    }

    private static Task<ProcessResult> SetWindows7FirewallPortsAsync(
        Windows7FirewallState state, string ports, CancellationToken token) =>
        PowerShellAsync(
            "$fw=New-Object -ComObject HNetCfg.FwPolicy2; " +
            "$rules=@($fw.Rules | Where-Object { $_.Name -eq " + Quote(state.Name) + " }); " +
            "if($rules.Count -ne 1){throw 'Windows 7: SSH firewall rule changed during port migration.'}; " +
            "$r=$rules[0]; " +
            "if($r.Protocol -ne 6 -or $r.Direction -ne 1 -or $r.Action -ne 1 -or -not $r.Enabled)" +
            "{throw 'Windows 7: SSH firewall rule properties changed during port migration.'}; " +
            "function NormalizePorts([string]$p){ (($p -split ',' | ForEach-Object { [int]$_ } | Sort-Object -Unique) -join ',') }; " +
            "$allowed=@((NormalizePorts " + Quote(state.OriginalPorts) + ")," +
            "(NormalizePorts " + Quote(state.PendingPorts) + ")," +
            "(NormalizePorts " + Quote(state.TargetPorts) + ")); " +
            "if($allowed -notcontains (NormalizePorts ([string]$r.LocalPorts)))" +
            "{throw 'Windows 7: SSH firewall ports changed externally; refusing to overwrite them.'}; " +
            "$r.LocalPorts=" + Quote(ports) + "; " +
            "if((NormalizePorts ([string]$r.LocalPorts)) -ne (NormalizePorts " + Quote(ports) + "))" +
            "{throw 'Windows 7: SSH firewall port update was not applied.'}", token);

    private static async Task<bool> FirewallRuleExistsAsync(string name, CancellationToken token)
    {
        var result = await PowerShellAsync(
            "$r=Get-NetFirewallRule -Name " + Quote(name) + " -ErrorAction SilentlyContinue; if($null -ne $r){'yes'}", token);
        return result.StandardOutput.Contains("yes", StringComparison.OrdinalIgnoreCase);
    }

    private static Task<ProcessResult> EnsureFirewallRuleAsync(string name, string displayName, int port, CancellationToken token) =>
        PowerShellAsync("$name=" + Quote(name) + "; $display=" + Quote(displayName) + "; $port=" + port + "; " +
            "Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue; " +
            "New-NetFirewallRule -Name $name -DisplayName $display -Enabled True -Direction Inbound -Protocol TCP " +
            "-Action Allow -LocalPort $port -Profile Any | Out-Null", token);

    private static Task<ProcessResult> RemoveFirewallRuleAsync(string name, CancellationToken token) =>
        PowerShellAsync("Get-NetFirewallRule -Name " + Quote(name) +
            " -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue", token);

    private static async Task<ProcessResult> PowerShellAsync(string script, CancellationToken token)
    {
        var result = await ProcessRunner.RunPowerShellAsync("$ErrorActionPreference='Stop'; " + script,
            TimeSpan.FromMinutes(1), token);
        if (result.ExitCode != 0) throw new InvalidOperationException(result.CombinedOutput);
        return result;
    }

    private static string Quote(string value) => "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";
}
