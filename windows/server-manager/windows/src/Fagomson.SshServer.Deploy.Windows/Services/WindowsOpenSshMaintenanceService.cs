using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Fagomson.SshServer.Deploy.Core;
using Fagomson.SshServer.Deploy.Windows.Models;
using Microsoft.Win32;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed class WindowsOpenSshMaintenanceService(IProgress<DeploymentProgress> progress)
{
    private const string QueryService =
        "if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) { " +
        "$s=Get-CimInstance Win32_Service -Filter \"Name='sshd'\" -ErrorAction Stop } " +
        "else { $s=Get-WmiObject Win32_Service -Filter \"Name='sshd'\" -ErrorAction Stop }; ";
    private const string FirewallProperties =
        "'Name','Description','ApplicationName','ServiceName','Protocol','LocalPorts','RemotePorts'," +
        "'LocalAddresses','RemoteAddresses','Direction','InterfaceTypes','Interfaces','Grouping'," +
        "'Profiles','EdgeTraversal','EdgeTraversalOptions','Action','Enabled'";
    private const string FirewallFilter =
        "$_.Name -like '*OpenSSH*' -or $_.ApplicationName -like '*\\sshd.exe'";

    public async Task<(SshMaintenanceResult? Installation, string? Notice)> RunAsync(SshMaintenanceRequest request,
        Func<SshMaintenanceVersions, Task<bool>> confirmMaintenance,
        CancellationToken cancellationToken = default)
    {
        WindowsManagerOwnership.RequirePanelAccess();
        if (!request.Confirmed) throw new InvalidOperationException("Переустановка SSH не подтверждена.");
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        if (!new System.Security.Principal.WindowsPrincipal(identity)
                .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator))
            throw new InvalidOperationException("Требуются права администратора.");
        if (WindowsOpenSshDeploymentService.LoadPendingOriginalOpenSshReset() != null)
            throw new InvalidOperationException("Сначала завершите отложенное удаление SSH.");

        var service = await InspectServiceAsync(cancellationToken);
        if (service[3] != "LocalSystem")
            throw new InvalidOperationException("Обслуживание SSH с нестандартной учётной записью службы требует ручной проверки.");
        if (service[1] is not ("Running" or "Stopped"))
            throw new InvalidOperationException("Дождитесь, пока служба SSH завершит запуск или остановку.");
        var running = service[1] == "Running";
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var configDirectory = Path.Combine(programData, "ssh");
        var config = Path.Combine(configDirectory, "sshd_config");
        var (oldExecutable, standalone) = ParseServiceCommand(service[0]);
        if (standalone && !WindowsOpenSshRepairPayload.Supports(oldExecutable))
            return (null, await DescribeStandaloneBuildAsync(oldExecutable, cancellationToken));
        if (!File.Exists(config))
            throw new InvalidOperationException("Не найден sshd_config. Без сохранённой конфигурации требуется отдельное восстановление.");
        SshPasswordRecoveryPolicy.RejectLinks(configDirectory);

        var stateRoot = Path.Combine(programData, "Fagomson", "SSHServerDeploy");
        var backup = Path.Combine(stateRoot, "Backups", "ssh-maintenance-" +
            DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..8]);
        WindowsProtectedStorage.EnsureDirectory(stateRoot);
        var lockPath = Path.Combine(stateRoot, "ssh-maintenance.lock");
        if (File.Exists(lockPath) && (File.GetAttributes(lockPath) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("Недопустимый файл блокировки обслуживания SSH.");
        using var operationLock = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        if (standalone)
            return (await RepairStandaloneAsync(oldExecutable, config, service, stateRoot, backup,
                identity.User!.Value, confirmMaintenance, cancellationToken), null);

        var snapshot = Path.Combine(backup, "ssh");
        var firewall = Path.Combine(backup, "firewall.clixml");
        var oldRuntime = Path.GetDirectoryName(oldExecutable)!;
        var runtimeBackup = Path.Combine(backup, "previous-program-files");
        string? before = null;
        Dictionary<string, string>? hashes = null;
        Dictionary<string, string>? runtimeHashes = null;
        ServiceRegistration? registration = null;
        var stopping = false;
        var installerMayHaveChangedFiles = false;
        var agentWasRunning = false;
        var installer = new GitHubOpenSshInstaller(progress);
        try
        {
            var installation = await installer.InstallLatestAsync(stateRoot, cancellationToken,
                reinstall: true, beforeInstall: async () =>
                {
                    WindowsManagerOwnership.RequirePanelAccess();
                    if (!service.SequenceEqual(await InspectServiceAsync(cancellationToken)))
                        throw new InvalidOperationException("Настройки службы изменились после подтверждения. Запустите обновление заново.");
                    before = await ReadEffectiveAsync(oldExecutable, config, cancellationToken)
                        ?? throw new InvalidOperationException("Исходная конфигурация SSH не прошла проверку. Обновление остановлено.");
                    WindowsProtectedStorage.EnsureDirectory(backup);
                    registration = await CaptureRegistrationAsync(service[0], cancellationToken);
                    agentWasRunning = (await PowerShellAsync(
                        "$agent=Get-Service ssh-agent -ErrorAction SilentlyContinue; if ($agent -and $agent.Status -eq 'Running') { 'running' }",
                        cancellationToken)).StandardOutput.Trim() == "running";
                    runtimeHashes = await CaptureSnapshotAsync(oldRuntime, runtimeBackup, cancellationToken);
                    var statePath = Path.Combine(stateRoot, "deployment-state.json");
                    if (File.Exists(statePath)) File.Copy(statePath, Path.Combine(backup, "deployment-state.json"));
                    await SaveFirewallAsync(firewall, cancellationToken);
                    File.WriteAllText(Path.Combine(backup, "maintenance.json"), JsonSerializer.Serialize(new
                    {
                        startedAt = DateTimeOffset.UtcNow, registration,
                        wasRunning = running, startMode = service[2], agentWasRunning
                    }));
                    Report(30, "Останавливаем SSH после загрузки проверенного пакета.");
                    stopping = true;
                    await StopServiceAsync(cancellationToken);
                    hashes = await CaptureSnapshotAsync(configDirectory, snapshot, cancellationToken);
                    installerMayHaveChangedFiles = true;
                }, confirmMaintenance: confirmMaintenance, installedSshdPath: oldExecutable);
            if (installation.RepairSameVersionInPlace)
                return (await RepairStandaloneAsync(oldExecutable, config, service, stateRoot, backup,
                    identity.User!.Value, confirmMaintenance, cancellationToken, installation.Version), null);
            if ((await InspectServiceAsync(cancellationToken))[1] != "Stopped")
                throw new InvalidOperationException("MSI запустил службу до проверки настроек.");
            await RestoreConfigurationAsync(installation.SshdPath);
            var previousSftp = Path.Combine(oldRuntime, "sftp-server.exe");
            var sftpPath = await PinDefaultSftpPathAsync(config, installation.SshdPath, previousSftp, cancellationToken);
            var after = await ReadEffectiveAsync(installation.SshdPath, config, cancellationToken)
                ?? throw new InvalidOperationException("Не удалось проверить конфигурацию обновлённого SSH.");
            if (before != null) RequireUpgradePolicyUnchanged(before, after, sftpPath, previousSftp);
            await VerifySftpAsync(after, installation.SshdPath, cancellationToken);
            await RestoreServiceAsync(service[2], running, cancellationToken, registration!.DelayedStart);
            if (running) await SshMaintenancePolicy.VerifyListenersAsync(after, cancellationToken);
            if (agentWasRunning) await StartAgentAsync(cancellationToken);
            File.WriteAllText(Path.Combine(backup, "completed.json"), JsonSerializer.Serialize(new
            {
                completedAt = DateTimeOffset.UtcNow, installation.Version, installation.Sha256,
                installation.RebootRequired
            }));
            Report(100, "OpenSSH переустановлен / обновлён. Настройки и ключи сохранены.");
            Report(100, "Версия OpenSSH: " + installation.Version);
            Report(100, "Резервная копия: " + backup);
            if (!running) Report(100, "Служба SSH была остановлена и оставлена остановленной.");
            return (new SshMaintenanceResult
            {
                Version = installation.Version, BackupDirectory = backup,
                ServiceWasRunning = running, RebootRequired = installation.RebootRequired
            }, null);
        }
        catch (Exception error) when (stopping)
        {
            var recovery = "Настройки SSH восстановлены.";
            try
            {
                if (installerMayHaveChangedFiles)
                {
                    await StopServiceAsync(CancellationToken.None);
                    await RestoreMsiBackupAsync(() => RestoreConfigurationAsync(oldExecutable),
                        () => RestoreRuntimeAsync(oldRuntime, runtimeBackup, runtimeHashes!),
                        () => RestoreRegistrationAsync(registration!));
                }
                var effective = await ReadEffectiveAsync(oldExecutable, config, CancellationToken.None)
                    ?? throw new InvalidOperationException("sshd_config validation failed.");
                if (before != null) RequireUpgradePolicyUnchanged(before, effective);
                await RestoreServiceAsync(service[2], running, CancellationToken.None, registration!.DelayedStart);
                if (running) await SshMaintenancePolicy.VerifyListenersAsync(effective, CancellationToken.None);
                if (installerMayHaveChangedFiles && agentWasRunning) await StartAgentAsync(CancellationToken.None);
            }
            catch (Exception restoreError)
            {
                recovery = "Не удалось восстановить работу SSH: " + restoreError.Message;
            }
            throw new InvalidOperationException(error.Message + "\n" + recovery +
                "\nРезервная копия: " + backup + "\nВерсия пакетов автоматически не откатывается.", error);
        }

        async Task RestoreConfigurationAsync(string executable)
        {
            SshMaintenancePolicy.RequireFilesUnchanged(snapshot, hashes!);
            SshPasswordRecoveryPolicy.RejectLinks(configDirectory);
            await CopyDirectoryAsync(snapshot, configDirectory, true, CancellationToken.None);
            SshMaintenancePolicy.RequireFilesUnchanged(configDirectory, hashes!);
            await RestoreFirewallAsync(firewall, oldExecutable, executable, CancellationToken.None);
        }
    }

    private async Task<SshMaintenanceResult> RepairStandaloneAsync(string executable, string config,
        string[] service, string stateRoot, string backup, string actorSid,
        Func<SshMaintenanceVersions, Task<bool>> confirmMaintenance, CancellationToken cancellationToken,
        string? expectedMsiRelease = null)
    {
        if (service[1] is not ("Running" or "Stopped"))
            throw new InvalidOperationException("Дождитесь, пока служба SSH завершит запуск или остановку.");
        var running = service[1] == "Running";
        var directory = Path.GetDirectoryName(executable)!;
        WindowsProtectedStorage.RequireInstallationPayload(directory, actorSid);
        SshPasswordRecoveryPolicy.RejectLinks(config);

        var staged = Path.Combine(backup, "verified-package");
        var original = Path.Combine(backup, "previous-program-files");
        WindowsProtectedStorage.EnsureDirectory(staged);
        var installer = new GitHubOpenSshInstaller(progress);
        var (release, sha256) = await installer.DownloadRecoveryFilesAsync(stateRoot, staged, cancellationToken, expectedMsiRelease);
        var candidateExecutable = Path.Combine(staged, "sshd.exe");
        var installed = TryFileVersion(executable) ?? new Version(10, 4, 0, 0);
        var candidate = TryFileVersion(candidateExecutable)
            ?? throw new InvalidOperationException("Не удалось определить версию OpenSSH из GitHub.");
        if (installed > candidate)
            throw new InvalidOperationException("Установленная версия OpenSSH новее доступной. Замена остановлена.");
        var versions = new SshMaintenanceVersions
        {
            Source = "Официальный Win32-OpenSSH (GitHub), " + release,
            Packages = [new SshPackageVersion("OpenSSH Server", installed.ToString(), candidate.ToString())]
        };
        WindowsProtectedStorage.EnsureDirectory(original);
        var payload = new WindowsOpenSshRepairPayload(directory, staged, original);

        var originalConfig = await File.ReadAllBytesAsync(config, cancellationToken);
        using (var savedConfig = WindowsProtectedStorage.CreateFile(Path.Combine(backup, "sshd_config")))
            await savedConfig.WriteAsync(originalConfig, cancellationToken);
        Report(34, "Проверяем существующий sshd_config с загруженной сборкой OpenSSH.");
        var candidatePolicy = await ReadEffectiveAsync(candidateExecutable, config, cancellationToken)
            ?? throw new InvalidOperationException("Сборка из GitHub не прошла проверку текущей конфигурации OpenSSH.");
        await VerifySftpAsync(candidatePolicy, executable, cancellationToken, staged);
        if (!await confirmMaintenance(versions)) throw new SshMaintenanceCancelledException();
        WindowsManagerOwnership.RequirePanelAccess();
        cancellationToken.ThrowIfCancellationRequested();
        if (!service.SequenceEqual(await InspectServiceAsync(cancellationToken)))
            throw new InvalidOperationException("Настройки службы изменились. Запустите проверку заново.");
        WindowsProtectedStorage.RequireInstallationPayload(directory, actorSid);
        SshPasswordRecoveryPolicy.RequireOriginalFile(config, originalConfig);

        byte[]? writtenConfig = null;
        var delayedStart = ReadDelayedStart();
        try
        {
            Report(45, "Останавливаем службу и переустанавливаем файлы текущей сборки OpenSSH.");
            await StopServiceAsync(cancellationToken);
            payload.Apply();
            SshPasswordRecoveryPolicy.RequireOriginalFile(config, originalConfig);
            var sftpPath = Path.Combine(directory, "sftp-server.exe");
            writtenConfig = await BuildSftpConfigAsync(config, sftpPath, null, cancellationToken);
            if (writtenConfig is not null)
                await WriteConfigAsync(config, writtenConfig, originalConfig, cancellationToken);
            var installedPolicy = await ReadEffectiveAsync(executable, config, cancellationToken)
                ?? throw new InvalidOperationException("Переустановленный OpenSSH не прошёл проверку конфигурации.");
            RequireUpgradePolicyUnchanged(candidatePolicy, installedPolicy, writtenConfig is null ? null : sftpPath);
            await VerifySftpAsync(installedPolicy, executable, cancellationToken);
            await RestoreServiceAsync(service[2], running, cancellationToken, delayedStart);
            if (running) await SshMaintenancePolicy.VerifyListenersAsync(installedPolicy, cancellationToken);
        }
        catch (Exception error)
        {
            try
            {
                await StopServiceAsync(CancellationToken.None);
                var failures = payload.Restore();
                if (writtenConfig is not null && !File.ReadAllBytes(config).AsSpan().SequenceEqual(originalConfig))
                    await WriteConfigAsync(config, originalConfig, writtenConfig, CancellationToken.None);
                if (failures.Count > 0) throw new IOException(string.Join(Environment.NewLine, failures));
                await RestoreServiceAsync(service[2], running, CancellationToken.None, delayedStart);
            }
            catch (Exception recovery)
            {
                throw new InvalidOperationException(error.Message + "\nОшибка отката: " + recovery.Message +
                    "\nРезервная копия: " + backup, error);
            }
            throw new InvalidOperationException(error.Message + "\nИсходные файлы службы восстановлены. Резервная копия: " + backup, error);
        }

        Report(100, $"Установлен OpenSSH {release}. SHA-256: {sha256}.");
        Report(100, "Резервная копия: " + backup);
        return new SshMaintenanceResult { Version = release, BackupDirectory = backup, ServiceWasRunning = running };

        static Version? TryFileVersion(string path)
        {
            if (!File.Exists(path)) return null;
            var info = FileVersionInfo.GetVersionInfo(path);
            return info.FileMajorPart > 0 ? new Version(info.FileMajorPart, info.FileMinorPart,
                info.FileBuildPart, info.FilePrivatePart) : null;
        }
    }

    private async Task<string?> PinDefaultSftpPathAsync(string config, string executable, string previousSftp,
        CancellationToken cancellationToken)
    {
        var sftpPath = Path.Combine(Path.GetDirectoryName(executable)!, "sftp-server.exe");
        var original = await File.ReadAllBytesAsync(config, cancellationToken);
        var updated = await BuildSftpConfigAsync(config, sftpPath, previousSftp, cancellationToken);
        if (updated is null) return null;

        if (!File.Exists(sftpPath))
            throw new FileNotFoundException("В установленном пакете OpenSSH отсутствует sftp-server.exe.", sftpPath);
        await WriteConfigAsync(config, updated, original, cancellationToken);
        Report(85, "Указан полный путь к SFTP из установленного пакета OpenSSH.");
        return sftpPath;
    }

    private static async Task<byte[]?> BuildSftpConfigAsync(string config, string sftpPath, string? previousSftp,
        CancellationToken cancellationToken)
    {
        var original = await File.ReadAllTextAsync(config, cancellationToken);
        var updated = WithExplicitSftpPath(original, sftpPath, previousSftp);
        return updated == original ? null : new UTF8Encoding(false).GetBytes(updated);
    }

    private static async Task WriteConfigAsync(string config, byte[] content, byte[] expected, CancellationToken cancellationToken)
    {
        var temporary = config + ".maintenance-" + Guid.NewGuid().ToString("N");
        try
        {
            using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                await file.WriteAsync(content, cancellationToken);
            SshPasswordRecoveryPolicy.RequireOriginalFile(config, expected);
            File.Replace(temporary, config, null);
        }
        finally { File.Delete(temporary); }
    }

    internal static string WithExplicitSftpPath(string configuration, string sftpPath, string? previousSftp = null)
    {
        // An SSH child may have a PATH that does not include the new MSI's directory.
        // Change only the stock executable name and retain options and whitespace.
        const string pattern = "(?im)^(?<prefix>[ \\t]*Subsystem[ \\t]+sftp[ \\t]+)(?<command>\"[^\"\\r\\n]+\"|[^ \\t\\r\\n]+)";
        var command = sftpPath.Replace('\\', '/');
        if (command.Contains(' ') || command.Contains('\t')) command = "\"" + command + "\"";
        return Regex.Replace(configuration, pattern, match =>
        {
            var old = match.Groups["command"].Value.Trim('"').Replace('\\', '/');
            return old.Equals("sftp-server.exe", StringComparison.OrdinalIgnoreCase) ||
                old.Equals(previousSftp?.Replace('\\', '/'), StringComparison.OrdinalIgnoreCase)
                ? match.Groups["prefix"].Value + command : match.Value;
        });
    }

    internal static string? ResolveSftpTarget(string effective, string daemon, string? staged = null)
    {
        var line = effective.Split('\n', StringSplitOptions.TrimEntries)
            .FirstOrDefault(value => value.StartsWith("subsystem sftp ", StringComparison.OrdinalIgnoreCase));
        if (line is null) return null;
        var match = Regex.Match(line["subsystem sftp ".Length..], """\A(?:"(?<path>[^"]+)"|(?<path>\S+))(?:[ \t]|\z)""");
        if (!match.Success) throw new InvalidOperationException("Не удалось определить программу SFTP из настроек OpenSSH.");
        var path = match.Groups["path"].Value;
        if (path == "internal-sftp") return null;
        var stock = Path.Combine(Path.GetDirectoryName(daemon)!, "sftp-server.exe");
        if (staged is not null && (path.Equals("sftp-server.exe", StringComparison.OrdinalIgnoreCase) ||
                Path.IsPathFullyQualified(path) && Path.GetFullPath(path).Equals(stock, StringComparison.OrdinalIgnoreCase)))
            return Path.Combine(staged, "sftp-server.exe");
        if (!Path.IsPathFullyQualified(path))
            throw new InvalidOperationException("SFTP использует относительный путь. Укажите полный путь к программе или internal-sftp.");
        return Path.GetFullPath(path);
    }

    internal static async Task VerifySftpAsync(string effective, string daemon, CancellationToken cancellationToken, string? staged = null)
    {
        var actual = ResolveSftpTarget(effective, daemon, staged);
        if (actual is null) return;
        if (!File.Exists(actual))
            throw new FileNotFoundException("В sshd_config указан недоступный файл SFTP: " + actual, actual);
        var packaged = Path.Combine(staged ?? Path.GetDirectoryName(daemon)!, "sftp-server.exe");
        if (!actual.Equals(packaged, StringComparison.OrdinalIgnoreCase)) return;
        var check = await ProcessRunner.RunAsync(actual, ["-Q", "requests"], TimeSpan.FromSeconds(15), cancellationToken);
        if (check.ExitCode != 0 || string.IsNullOrWhiteSpace(check.StandardOutput))
            throw new InvalidOperationException("Программа SFTP из настроек OpenSSH не запускается. " + check.CombinedOutput);
    }

    internal static void RequireUpgradePolicyUnchanged(string before, string after, string? pinnedSftpPath = null,
        string? previousSftp = null)
    {
        if (pinnedSftpPath != null) before = WithExplicitSftpPath(before, pinnedSftpPath, previousSftp);

        // OpenSSH 10.4 lists the new hybrid key filename in its default configuration
        // even when that key file does not exist. Configuration and key hashes are
        // checked separately. Exempt only the single addition to the stock key set.
        const string prefix = @"hostkey __PROGRAMDATA__\ssh/ssh_host_";
        const string hybrid = prefix + "mldsa44_ed25519_key";
        string[] previousDefaults = [prefix + "ecdsa_key", prefix + "ed25519_key", prefix + "rsa_key"];
        var previousKeys = before.Split('\n', StringSplitOptions.TrimEntries)
            .Where(line => line.StartsWith("hostkey ", StringComparison.Ordinal)).Order(StringComparer.Ordinal);
        if (previousKeys.SequenceEqual(previousDefaults, StringComparer.Ordinal))
        {
            var nextLines = after.Split('\n', StringSplitOptions.TrimEntries);
            if (nextLines.Count(line => line == hybrid) == 1)
                after = string.Join('\n', nextLines.Where(line => line != hybrid));
        }
        SshMaintenancePolicy.RequireUnchanged(before, after);
    }

    internal static (string Path, bool Standalone) ParseServiceCommand(string command)
    {
        const string pattern = """\A[ \t]*(?:"(?<path>[^"\r\n]+[\\/]sshd\.exe)"|(?<path>[^"\r\n]+?[\\/]sshd\.exe))(?:[ \t]+(?-i:-f)[ \t]+(?:"(?<config>[^"\r\n]+)"|(?<config>[^"\s]+)))?[ \t]*\z""";
        var match = Regex.Match(command, pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        if (!match.Success)
            throw new InvalidOperationException("Обновление поддерживает запуск sshd.exe и параметр -f со штатным файлом конфигурации.");
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var path = ExpandFullPath(match.Groups["path"].Value);
        var config = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ssh", "sshd_config");
        if (match.Groups["config"].Success &&
            !ExpandFullPath(match.Groups["config"].Value).Equals(config, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("В параметре -f указан другой файл. Обновление поддерживает штатный sshd_config в ProgramData\\ssh.");

        string[] expected =
        {
            Path.Combine(programFiles, "OpenSSH", "sshd.exe"),
            Path.Combine(programFiles, "OpenSSH-Win64", "sshd.exe"),
            Path.Combine(Environment.SystemDirectory, "OpenSSH", "sshd.exe")
        };
        if (expected.Contains(path, StringComparer.OrdinalIgnoreCase)) return (path, false);

        var directory = Path.GetDirectoryName(path)!;
        if (string.Equals(Path.GetDirectoryName(directory), programFiles, StringComparison.OrdinalIgnoreCase) &&
            Regex.IsMatch(Path.GetFileName(directory), @"\AFagomson-OpenSSH-\d+\.\d+p\d+-ci-\d+\z",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
            return (path, true);

        throw new InvalidOperationException("Неизвестный каталог SSH. Штатное обновление предназначено для пакета Windows или официального Win32-OpenSSH.");

        static string ExpandFullPath(string value)
        {
            var expanded = Environment.ExpandEnvironmentVariables(value);
            if (!Path.IsPathFullyQualified(expanded))
                throw new InvalidOperationException("Для службы SSH указан относительный путь.");
            return Path.GetFullPath(expanded);
        }
    }

    private static async Task<string> DescribeStandaloneBuildAsync(string executable, CancellationToken cancellationToken)
    {
        if (!File.Exists(executable))
            throw new FileNotFoundException("Файл sshd.exe отдельной сборки недоступен.", executable);

        var file = FileVersionInfo.GetVersionInfo(executable);
        var installed = new Version(file.FileMajorPart, file.FileMinorPart, file.FileBuildPart, file.FilePrivatePart);
        var details = $"Служба SSH использует отдельную сборку Fagomson ({file.ProductVersion ?? installed.ToString()}).";
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(20));
        try
        {
            var available = await GitHubOpenSshInstaller.GetLatestPackageVersionAsync(deadline.Token);
            details += $"\nОфициальный пакет на GitHub: {available}.";
            if (installed.Major > 0 && available <= installed)
                details += "\nБолее новой версии в официальном канале нет.";
        }
        catch (Exception error) when (!cancellationToken.IsCancellationRequested &&
            error is InvalidOperationException or TimeoutException or OperationCanceledException)
        {
            details += "\nНе удалось проверить версию официального пакета.";
        }
        return details + "\nЭта сборка обслуживается отдельно от установщика Microsoft.";
    }

    private static async Task<string[]> InspectServiceAsync(CancellationToken cancellationToken)
    {
        var result = await PowerShellAsync(QueryService +
            "if ($null -eq $s) { throw 'The sshd service is missing.' }; " +
            "Write-Output ($s.PathName+'|'+$s.State+'|'+$s.StartMode+'|'+$s.StartName)", cancellationToken);
        var fields = result.StandardOutput.Trim().Split('|');
        if (fields.Length != 4) throw new InvalidOperationException("Не удалось проверить службу SSH.");
        return fields;
    }

    private static Task<ProcessResult> StopServiceAsync(CancellationToken cancellationToken) =>
        PowerShellAsync(
            "$s=Get-Service sshd -ErrorAction SilentlyContinue; " +
            "if ($null -ne $s -and $s.Status -ne 'Stopped') { " +
            "Stop-Service sshd -Force -ErrorAction Stop; $s.WaitForStatus('Stopped','00:00:20') }", cancellationToken);

    internal sealed record ServiceRegistration(string Command, string DisplayName, string Description, string[] Dependencies,
        bool DelayedStart, string SecurityDescriptor, string[] RequiredPrivileges);

    private static bool ReadDelayedStart()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\sshd");
        return key?.GetValue("DelayedAutoStart") is 1;
    }

    private static async Task<ServiceRegistration> CaptureRegistrationAsync(string command, CancellationToken cancellationToken)
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\sshd")
            ?? throw new InvalidOperationException("Не удалось сохранить регистрацию службы SSH.");
        if (key.GetValue("Type") is not 16)
            throw new InvalidOperationException("Нестандартный тип службы SSH. Требуется ручная проверка.");
        var security = await RunScAsync(["sdshow", "sshd"], cancellationToken);
        var sddl = security.StandardOutput.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .SingleOrDefault(line => line.StartsWith("D:", StringComparison.Ordinal) ||
                line.StartsWith("O:", StringComparison.Ordinal) || line.StartsWith("G:", StringComparison.Ordinal))
            ?? throw new InvalidOperationException("Не удалось сохранить разрешения службы SSH.");
        _ = new System.Security.AccessControl.RawSecurityDescriptor(sddl);
        return new ServiceRegistration(command, key.GetValue("DisplayName") as string ?? "OpenSSH SSH Server",
            key.GetValue("Description") as string ?? "", key.GetValue("DependOnService") as string[] ?? [],
            key.GetValue("DelayedAutoStart") is 1, sddl, key.GetValue("RequiredPrivileges") as string[] ?? []);
    }

    private static async Task RestoreRegistrationAsync(ServiceRegistration saved)
    {
        var existing = await PowerShellAsync("if (Get-Service sshd -ErrorAction SilentlyContinue) { 'present' }",
            CancellationToken.None);
        if (existing.StandardOutput.Trim() == "present")
        {
            await RunScAsync(["config", "sshd", "binPath=", saved.Command, "DisplayName=", saved.DisplayName,
                "depend=", saved.Dependencies.Length == 0 ? "/" : string.Join("/", saved.Dependencies)], CancellationToken.None);
            await RunScAsync(["description", "sshd", saved.Description], CancellationToken.None);
        }
        else
            await PowerShellAsync(NewServiceCommand(saved), CancellationToken.None);
        if (saved.RequiredPrivileges.Length != 0)
            await RunScAsync(["privs", "sshd", string.Join("/", saved.RequiredPrivileges)], CancellationToken.None);
        await RunScAsync(["sdset", "sshd", saved.SecurityDescriptor], CancellationToken.None);
        var restored = await InspectServiceAsync(CancellationToken.None);
        if (restored[1] != "Stopped" || !restored[0].Equals(saved.Command, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Исходная регистрация службы SSH не подтверждена.");
    }

    internal static string NewServiceCommand(ServiceRegistration saved)
    {
        var dependencies = saved.Dependencies.Length == 0 ? "" :
            " -DependsOn @(" + string.Join(",", saved.Dependencies.Select(Quote)) + ")";
        return "New-Service -Name sshd -BinaryPathName " + Quote(saved.Command) +
            " -DisplayName " + Quote(saved.DisplayName) + " -Description " + Quote(saved.Description) +
            " -StartupType Manual" + dependencies + " | Out-Null";
    }

    internal static async Task RestoreMsiBackupAsync(Func<Task> restoreConfiguration, Func<Task> restoreRuntime,
        Func<Task> restoreRegistration)
    {
        await restoreConfiguration();
        await restoreRuntime();
        await restoreRegistration();
    }

    private static async Task<ProcessResult> RunScAsync(string[] arguments, CancellationToken cancellationToken)
    {
        var result = await ProcessRunner.RunAsync(Path.Combine(Environment.SystemDirectory, "sc.exe"),
            arguments, TimeSpan.FromSeconds(30), cancellationToken);
        if (result.ExitCode != 0) throw new InvalidOperationException(result.CombinedOutput);
        return result;
    }

    private static Task<ProcessResult> StartAgentAsync(CancellationToken cancellationToken) =>
        PowerShellAsync("Start-Service ssh-agent -ErrorAction Stop", cancellationToken);

    private static async Task RestoreServiceAsync(string startMode, bool running, CancellationToken cancellationToken,
        bool delayedStart = false)
    {
        var mode = startMode switch { "Auto" => "Automatic", "Manual" => "Manual", "Disabled" => "Disabled",
            _ => throw new InvalidOperationException("Unknown SSH service startup mode.") };
        // Temporarily permit starting an originally running disabled service, then restore its mode.
        await PowerShellAsync(
            "Set-Service sshd -StartupType " + (running && mode == "Disabled" ? "Manual" : mode) + "; " +
            (running ? "Start-Service sshd; (Get-Service sshd).WaitForStatus('Running','00:00:20'); " : "") +
            "Set-Service sshd -StartupType " + mode, cancellationToken);
        if (mode == "Automatic" && delayedStart)
            await RunScAsync(["config", "sshd", "start=", "delayed-auto"], cancellationToken);
    }

    private static async Task<string?> ReadEffectiveAsync(string executable, string config, CancellationToken cancellationToken)
    {
        var check = await WindowsSshdConfigCheck.RunAsync(executable, ["-t", "-f", config], TimeSpan.FromMinutes(1), cancellationToken);
        if (check.ExitCode != 0) return null;
        var effective = await WindowsSshdConfigCheck.RunAsync(executable, ["-T", "-f", config], TimeSpan.FromMinutes(1), cancellationToken);
        return effective.ExitCode == 0 ? effective.StandardOutput : null;
    }

    private static async Task CopyDirectoryAsync(string source, string destination, bool mirror, CancellationToken cancellationToken)
    {
        SshMaintenancePolicy.SnapshotFiles(source);
        Directory.CreateDirectory(destination);
        SshMaintenancePolicy.SnapshotFiles(destination);
        var result = await ProcessRunner.RunAsync(Path.Combine(Environment.SystemDirectory, "robocopy.exe"),
            [source, destination, mirror ? "/MIR" : "/E", "/COPYALL", "/DCOPY:DAT", "/XJ", "/R:1", "/W:1", "/NFL", "/NDL", "/NP"],
            TimeSpan.FromMinutes(3), cancellationToken);
        if (result.ExitCode > 7) throw new InvalidOperationException("SSH backup/restore failed: " + result.CombinedOutput);
    }

    internal static async Task<Dictionary<string, string>> CaptureSnapshotAsync(string source, string destination,
        CancellationToken cancellationToken, Func<string, string, CancellationToken, Task>? copy = null)
    {
        if (Directory.Exists(destination)) throw new IOException("Каталог резервной копии SSH уже существует.");
        SshPasswordRecoveryPolicy.RejectLinks(source);
        var expected = SshMaintenancePolicy.SnapshotFiles(source);
        if (copy is null) await CopyDirectoryAsync(source, destination, false, cancellationToken);
        else await copy(source, destination, cancellationToken);
        SshMaintenancePolicy.RequireFilesUnchanged(destination, expected);
        return expected;
    }

    private static async Task RestoreRuntimeAsync(string destination, string backup, Dictionary<string, string> expected)
    {
        SshMaintenancePolicy.RequireFilesUnchanged(backup, expected);
        SshPasswordRecoveryPolicy.RejectLinks(destination);
        if (Directory.Exists(destination))
        {
            var actual = SshMaintenancePolicy.SnapshotFiles(destination);
            if (actual.Count == expected.Count && expected.All(pair =>
                    actual.TryGetValue(pair.Key, out var hash) && hash == pair.Value))
                return;
        }
        if (destination.Equals(Path.Combine(Environment.SystemDirectory, "OpenSSH"), StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Файлы системного OpenSSH изменились. Требуется восстановление компонента Windows.");
        await CopyDirectoryAsync(backup, destination, true, CancellationToken.None);
        SshMaintenancePolicy.RequireFilesUnchanged(destination, expected);
    }

    private static Task<ProcessResult> SaveFirewallAsync(string path, CancellationToken cancellationToken) =>
        PowerShellAsync(
            "$fw=New-Object -ComObject HNetCfg.FwPolicy2; $properties=@(" + FirewallProperties + "); " +
            "$items=@($fw.Rules | Where-Object { " + FirewallFilter + " } | ForEach-Object { " +
            "$rule=$_; $item=New-Object PSObject; foreach($property in $properties) { " +
            "$item | Add-Member NoteProperty $property ($rule.$property) }; $item }); " +
            "Export-Clixml -InputObject $items -Path " + Quote(path), cancellationToken);

    private static Task<ProcessResult> RestoreFirewallAsync(string path, string oldExecutable, string executable, CancellationToken cancellationToken) =>
        PowerShellAsync(
            "$items=Import-Clixml -Path ([System.Management.Automation.WildcardPattern]::Escape(" + Quote(path) + ")); " +
            "$fw=New-Object -ComObject HNetCfg.FwPolicy2; " +
            "$names=@($fw.Rules | Where-Object { " + FirewallFilter + " } | ForEach-Object { $_.Name }); " +
            "foreach($name in $names) { $fw.Rules.Remove($name) }; " +
            "foreach($item in $items) { $rule=New-Object -ComObject HNetCfg.FWRule; " +
            "if ($item.ApplicationName -and [Environment]::ExpandEnvironmentVariables($item.ApplicationName) -eq " +
            Quote(oldExecutable) + ") { $item.ApplicationName=" + Quote(executable) + " }; " +
            "foreach($property in @(" + FirewallProperties + ")) { " +
            "if ($null -ne $item.$property -and !($property -eq 'Interfaces' -and @($item.$property).Count -eq 0) " +
            "-and !(@('LocalPorts','RemotePorts') -contains $property -and @(6,17) -notcontains $item.Protocol)) { " +
            "$rule.$property=$item.$property } }; $fw.Rules.Add($rule) }", cancellationToken);

    private static string Quote(string value) => "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";

    private static async Task<ProcessResult> PowerShellAsync(string script, CancellationToken cancellationToken)
    {
        var result = await ProcessRunner.RunPowerShellAsync("$ErrorActionPreference='Stop'; " + script, TimeSpan.FromMinutes(2), cancellationToken);
        if (result.ExitCode != 0) throw new InvalidOperationException(result.CombinedOutput);
        return result;
    }

    private void Report(int percent, string message) =>
        progress.Report(new DeploymentProgress(percent, "Переустановить / обновить SSH", message));
}
