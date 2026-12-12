using System.IO;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Fagomson.SshServer.Deploy.Core;
using Fagomson.SshServer.Deploy.Windows.Models;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed class WindowsSshPasswordRecoveryService(IProgress<DeploymentProgress> progress)
{
    public async Task<SshPasswordRecoveryResult> RunAsync(SshPasswordRecoveryRequest request)
    {
        WindowsManagerOwnership.RequirePanelAccess();
        if (!request.Confirmed) throw new InvalidOperationException(SshPasswordRecoveryPolicy.ConfirmRequiredFor(request.Enable));
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new InvalidOperationException("Для изменения парольного доступа требуются права администратора.");
        if (WindowsOpenSshDeploymentService.LoadPendingOriginalOpenSshReset() is not null)
            throw new InvalidOperationException("Сначала завершите отложенное удаление SSH.");

        Report(10, "Проверяем службу SSH и текущую политику входа.");
        var state = await PowerShellAsync(
            "if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) { " +
            "$s=Get-CimInstance Win32_Service -Filter \"Name='sshd'\" } " +
            "else { $s=Get-WmiObject Win32_Service -Filter \"Name='sshd'\" }; " +
            "if ($null -eq $s) { throw 'The sshd service is missing.' }; " +
            "Write-Output ($s.PathName+'|'+$s.State+'|'+$s.StartMode+'|'+$s.StartName)");
        var fields = state.StandardOutput.Trim().Split('|');
        if (fields.Length != 4 || fields[3] != "LocalSystem" ||
            fields[2] == "Disabled" || (fields[1] != "Running" && fields[1] != "Stopped"))
            throw new InvalidOperationException("Служба SSH отключена или имеет нестандартные настройки. Требуется ручная проверка.");

        var match = Regex.Match(fields[0], @"^\s*(?:""(?<path>[^""]+)""|(?<path>.+?\.exe))\s*$", RegexOptions.IgnoreCase);
        if (!match.Success) throw new InvalidOperationException("Нестандартные параметры службы SSH требуют ручной проверки.");
        var executable = Path.GetFullPath(Environment.ExpandEnvironmentVariables(match.Groups["path"].Value));
        var known = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "OpenSSH", "sshd.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "OpenSSH-Win64", "sshd.exe"),
            Path.Combine(Environment.SystemDirectory, "OpenSSH", "sshd.exe")
        };
        if (!known.Contains(executable, StringComparer.OrdinalIgnoreCase) || !File.Exists(executable))
            throw new InvalidOperationException("Неизвестный путь службы SSH. Требуется ручная проверка.");
        SshPasswordRecoveryPolicy.RejectLinks(executable);

        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Fagomson", "SSHServerDeploy");
        var config = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ssh", "sshd_config");
        SshPasswordRecoveryPolicy.RejectLinks(root);
        SshPasswordRecoveryPolicy.RejectLinks(config);
        if (!File.Exists(config)) throw new InvalidOperationException("Не найден sshd_config.");
        // Do not race the client's delayed policy rollback.
        if (File.Exists(Path.Combine(Path.GetDirectoryName(config)!, "fsrdp-policy-active.token")))
            throw new InvalidOperationException("Дождитесь завершения изменения политики SSH в клиенте.");
        Directory.CreateDirectory(root);
        var lockPath = Path.Combine(root, "ssh-maintenance.lock");
        SshPasswordRecoveryPolicy.RejectLinks(lockPath);
        using var operationLock = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        var original = File.ReadAllBytes(config);
        var before = await ReadEffectiveAsync(executable, config);
        if (request.Enable) SshPasswordRecoveryPolicy.RequireCompatiblePolicy(before);
        var running = fields[1] == "Running";
        if (running && SshPasswordRecoveryPolicy.IsConfigured(before, request.Enable))
        {
            Report(100, SshPasswordRecoveryPolicy.AlreadyFor(request.Enable));
            return new SshPasswordRecoveryResult
            {
                AlreadyConfigured = true, AlreadyEnabled = request.Enable, Enabled = request.Enable
            };
        }

        var id = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..8];
        var backup = Path.Combine(root, "Backups", "ssh-password-access-" + id);
        SshPasswordRecoveryPolicy.RejectLinks(backup);
        Directory.CreateDirectory(backup);
        await PowerShellAsync("& icacls.exe " + Quote(backup) +
            " /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null; " +
            "if ($LASTEXITCODE -ne 0) { throw 'Cannot protect SSH backup directory.' }");
        var saved = Path.Combine(backup, "sshd_config");
        var candidate = config + ".fsrdp-password-" + id;
        var applied = false;
        byte[]? installed = null;
        try
        {
            SshPasswordRecoveryPolicy.RequireOriginalFile(config, original);
            File.Copy(config, saved, false);
            File.Copy(config, candidate, false);
            File.WriteAllText(candidate, SshPasswordRecoveryPolicy.SetGlobalPasswordAccess(File.ReadAllText(candidate), request.Enable),
                new UTF8Encoding(false));
            Report(35, "Резервная копия: " + backup);
            var planned = await ReadEffectiveAsync(executable, candidate);
            SshPasswordRecoveryPolicy.RequireOnlyPasswordChanged(before, planned, request.Enable);
            SshPasswordRecoveryPolicy.RequireOriginalFile(config, original);
            installed = File.ReadAllBytes(candidate);
            // File.Replace retains the original destination security descriptor.
            WindowsManagerOwnership.RequirePanelAccess();
            File.Replace(candidate, config, null);
            applied = true;
            Report(65, request.Enable
                ? "Применяем общую политику парольного входа SSH."
                : "Запрещаем общий парольный вход SSH.");
            await ApplyServiceAsync(running);
            var after = await ReadEffectiveAsync(executable, config);
            SshPasswordRecoveryPolicy.RequireOnlyPasswordChanged(before, after, request.Enable);
            await SshMaintenancePolicy.VerifyListenersAsync(after, CancellationToken.None);
            File.WriteAllText(Path.Combine(backup, "completed.txt"), DateTimeOffset.UtcNow.ToString("O"));
            Report(100, SshPasswordRecoveryPolicy.SuccessFor(request.Enable));
            Report(100, SshPasswordRecoveryPolicy.FollowUpFor(request.Enable));
            return new SshPasswordRecoveryResult { Enabled = request.Enable, BackupDirectory = backup };
        }
        catch (Exception error) when (applied)
        {
            var rollback = "Исходная конфигурация SSH восстановлена.";
            try
            {
                SshPasswordRecoveryPolicy.RequireOriginalFile(config, installed!);
                File.Copy(saved, candidate, false);
                File.Replace(candidate, config, null);
                if (running)
                {
                    await ApplyServiceAsync(true);
                    await SshMaintenancePolicy.VerifyListenersAsync(before, CancellationToken.None);
                }
                else
                    await PowerShellAsync("Stop-Service sshd -Force; (Get-Service sshd).WaitForStatus('Stopped','00:00:20')");
            }
            catch (Exception restoreError)
            {
                rollback = "Не удалось автоматически восстановить SSH: " + restoreError.Message;
            }
            throw new InvalidOperationException(error.Message + "\n" + rollback + "\nРезервная копия: " + backup, error);
        }
        finally
        {
            if (File.Exists(candidate)) File.Delete(candidate);
        }
    }

    private static async Task<string> ReadEffectiveAsync(string executable, string config)
    {
        var check = await ProcessRunner.RunAsync(executable, ["-t", "-f", config], TimeSpan.FromSeconds(30));
        if (check.ExitCode != 0) throw new InvalidOperationException("Проверка SSH: " + check.CombinedOutput);
        var effective = await ProcessRunner.RunAsync(executable, ["-T", "-f", config], TimeSpan.FromSeconds(30));
        if (effective.ExitCode != 0) throw new InvalidOperationException("Проверка SSH: " + effective.CombinedOutput);
        return ParseEffectiveOutput(effective.StandardOutput);
    }

    internal static string ParseEffectiveOutput(string output)
    {
        var effective = WindowsSshdConfigCheck.NormalizeEffectiveOutput(output);
        if (!Regex.IsMatch(effective, @"(?m)^passwordauthentication (?:yes|no)[ \t]*$", RegexOptions.CultureInvariant))
            throw new InvalidOperationException("SSH не сообщил действующую настройку парольного входа.");
        return effective;
    }

    private static Task<ProcessResult> ApplyServiceAsync(bool running) => PowerShellAsync(
        (running ? "Restart-Service sshd -Force; " : "Start-Service sshd; ") +
        "(Get-Service sshd).WaitForStatus('Running','00:00:20')");

    private static async Task<ProcessResult> PowerShellAsync(string script)
    {
        var result = await ProcessRunner.RunPowerShellAsync("$ErrorActionPreference='Stop'; " + script, TimeSpan.FromMinutes(1));
        if (result.ExitCode != 0) throw new InvalidOperationException(result.CombinedOutput);
        return result;
    }

    private static string Quote(string value) => "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";
    private void Report(int percent, string message) =>
        progress.Report(new DeploymentProgress(percent, message, message));
}
