using Fagomson.SshServer.Deploy.Core.Localization;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Fagomson.SshServer.Deploy.Windows.Models;
using Microsoft.Win32;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed class WindowsOpenSshDeploymentService
{
	private sealed class PersistedDeploymentState
	{
		public string AdminUser { get; init; } = string.Empty;

		public bool AccountCreated { get; init; }

		public int SshPort { get; init; } = 22;

		public bool OriginalOpenSshExisted { get; init; }

		public bool OriginalOpenSshHadWindowsCapability { get; init; }

		public string OriginalOpenSshSource { get; init; } = string.Empty;

		public string OriginalOpenSshServicePath { get; init; } = string.Empty;

		public int? OriginalOpenSshPort { get; init; }

		public string OriginalOpenSshBackupDirectory { get; init; } = string.Empty;

		public string ProfileId { get; init; } = string.Empty;

		public string ProfileKeyTag { get; init; } = string.Empty;

		public string AuthorizedKeysPath { get; init; } = string.Empty;

		public bool AuthorizedKeysFileCreated { get; init; }

		public string ProfileTransferPath { get; init; } = string.Empty;

		public string UserProfileDirectory { get; init; } = string.Empty;
	}

	private const string FirewallRuleName = "Fagomson-SSH-Server-Deploy-In-TCP";

	private const string QuerySshdServicePowerShell = "if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) { $service=Get-CimInstance Win32_Service -Filter \"Name='sshd'\" -ErrorAction SilentlyContinue } else { $service=Get-WmiObject Win32_Service -Filter \"Name='sshd'\" -ErrorAction SilentlyContinue }; ";

	private readonly IProgress<DeploymentProgress> _progress;

	public WindowsOpenSshDeploymentService(IProgress<DeploymentProgress> progress)
	{
		_progress = progress;
	}

	public static bool IsGitHubOpenSshInstalled()
	{
		string folderPath = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
		if (!File.Exists(Path.Combine(folderPath, "OpenSSH", "sshd.exe")) && !File.Exists(Path.Combine(folderPath, "OpenSSH-Win64", "sshd.exe")))
		{
			return FindInstalledProductCode() != null;
		}
		return true;
	}

	public static WindowsExistingOpenSshInfo InspectExistingOpenSsh()
	{
		string folderPath = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
		string folderPath2 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
		string folderPath3 = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
		string path = Path.Combine(folderPath, "Fagomson", "SSHServerDeploy", "deployment-state.json");
		string path2 = Path.Combine(folderPath, "ssh", "sshd_config");
		string text = ReadSshdServicePath();
		bool flag = FindInstalledProductCode() != null;
		bool flag2 = File.Exists(Path.Combine(folderPath3, "System32", "OpenSSH", "sshd.exe")) || text.Contains("\\System32\\OpenSSH\\", StringComparison.OrdinalIgnoreCase);
		bool flag3 = File.Exists(Path.Combine(folderPath2, "OpenSSH", "sshd.exe")) || File.Exists(Path.Combine(folderPath2, "OpenSSH-Win64", "sshd.exe"));
		bool num = File.Exists(path);
		bool flag4 = (flag | flag2 | flag3) || text.Length > 0 || File.Exists(path2);
		bool flag5 = num & flag4;
		string source = (flag5 ? "управляемая установка FSRDP" : (flag ? "GitHub Win32-OpenSSH MSI" : (flag2 ? "системный компонент Windows OpenSSH Server" : (flag3 ? "Win32-OpenSSH в Program Files" : ((text.Length > 0) ? "сторонняя служба sshd" : (File.Exists(path2) ? "остаточная конфигурация C:\\ProgramData\\ssh" : "OpenSSH не обнаружен"))))));
		return new WindowsExistingOpenSshInfo(flag4, flag5, flag, flag2, source, text, ReadConfiguredSshPort());
	}

	public static string GetManagedAccountName()
	{
		try
		{
			string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Fagomson", "SSHServerDeploy", "deployment-state.json");
			if (!File.Exists(path))
			{
				return "fsrdp-admin";
			}
			using JsonDocument jsonDocument = JsonDocument.Parse(File.ReadAllText(path));
			if (jsonDocument.RootElement.TryGetProperty("adminUser", out var value))
			{
				string text = value.GetString();
				if (!string.IsNullOrWhiteSpace(text))
				{
					return text;
				}
			}
		}
		catch
		{
		}
		return "fsrdp-admin";
	}

	public static int GetManagedSshPort()
	{
		try
		{
			string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Fagomson", "SSHServerDeploy", "deployment-state.json");
			if (File.Exists(path))
			{
				using JsonDocument jsonDocument = JsonDocument.Parse(File.ReadAllText(path));
				if (jsonDocument.RootElement.TryGetProperty("sshPort", out var value) && value.TryGetInt32(out var value2) && value2 > 0 && value2 <= 65535)
				{
					return value2;
				}
			}
		}
		catch
		{
		}
		return ReadConfiguredSshPort() ?? 22;
	}

	public static bool CanRemoveManagedAccount()
	{
		try
		{
			return ReadDeploymentState(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Fagomson", "SSHServerDeploy"))?.AccountCreated ?? false;
		}
		catch
		{
			return false;
		}
	}

	public static WindowsPendingOpenSshReset? LoadPendingOriginalOpenSshReset()
	{
		try
		{
			string pendingOriginalOpenSshResetPath = GetPendingOriginalOpenSshResetPath();
			if (!File.Exists(pendingOriginalOpenSshResetPath))
			{
				return null;
			}
			return JsonSerializer.Deserialize<WindowsPendingOpenSshReset>(File.ReadAllText(pendingOriginalOpenSshResetPath), new JsonSerializerOptions
			{
				PropertyNameCaseInsensitive = true
			});
		}
		catch
		{
			return null;
		}
	}

	public static void SavePendingOriginalOpenSshReset(WindowsPendingOpenSshReset state)
	{
		string pendingOriginalOpenSshResetPath = GetPendingOriginalOpenSshResetPath();
		Directory.CreateDirectory(Path.GetDirectoryName(pendingOriginalOpenSshResetPath));
		File.WriteAllText(pendingOriginalOpenSshResetPath, JsonSerializer.Serialize(state, new JsonSerializerOptions
		{
			WriteIndented = true
		}), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
	}

	public static void ClearPendingOriginalOpenSshReset()
	{
		string pendingOriginalOpenSshResetPath = GetPendingOriginalOpenSshResetPath();
		if (File.Exists(pendingOriginalOpenSshResetPath))
		{
			File.Delete(pendingOriginalOpenSshResetPath);
		}
	}

	private static string GetPendingOriginalOpenSshResetPath()
	{
		return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Fagomson", "SSHServerDeploy", "pending-original-openssh.json");
	}

	public async Task<WindowsDeploymentResult> DeployAsync(WindowsDeploymentRequest request, CancellationToken cancellationToken = default(CancellationToken))
	{
		int sshPort = request.SshPort;
		if ((sshPort < 1 || sshPort > 65535) ? true : false)
		{
			throw new InvalidOperationException("SSH-порт должен быть в диапазоне от 1 до 65535.");
		}
		EnsureAdministrator();
        var authority = WindowsManagerOwnership.RequirePanelAccess();
        WindowsProfileKeyGenerator.ValidatePassphrase(request.KeyPassphrase);
		if (request.UserProvisioningOnly)
		{
			return await ProvisionUserAsync(request, cancellationToken);
		}
		if (request.CreateAccount)
			throw new InvalidOperationException(DeployLanguage.Text(
				"При развёртывании выбирается только существующий пользователь. Создавайте пользователей после установки через управление пользователями.",
				"Deployment requires an existing user. Create users after installation through user management."));
		var existingConfig = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ssh", "sshd_config");
        if (authority.Role == WindowsPanelRole.Administrator && !WindowsOpenSshInstallationProbe.Inspect().CanDeploy)
            throw new InvalidOperationException(DeployLanguage.Text("Для существующего сервера используйте переустановку OpenSSH.",
                "Use the OpenSSH reinstall action for an existing server."));
        var initialSid = string.IsNullOrEmpty(request.ExpectedUserSid)
            ? WindowsAccountService.GetAccountSid(request.UserName) : request.ExpectedUserSid;
        WindowsUserAccountActions.RequireTarget(request.UserName, initialSid);
        if (File.Exists(existingConfig)) WindowsPersonalSshAccess.RequirePersonalPolicy(existingConfig);
		EnsureRequestedPortAvailable(request.SshPort);
		if (!request.CreateAccount)
		{
			Report(3, "Учётная запись", "Проверяем пароль и права администратора для " + request.UserName + ".");
			WindowsAccountService.ValidateExistingAdministratorForProvisioning(request.UserName, request.Password);
		}
		string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
		string stateRoot = Path.Combine(programData, "Fagomson", "SSHServerDeploy");
		string backupDirectory = Path.Combine(stateRoot, "Backups", DateTime.Now.ToString("yyyyMMdd-HHmmss"));
		string configPath = Path.Combine(programData, "ssh", "sshd_config");
		string backupPath = string.Empty;
		bool accountCreated = false;
		WindowsPreparedFsrdpProfile preparedProfile = null;
		try
		{
			Report(5, "Проверка", "Права администратора подтверждены.");
			await BackupExistingOpenSshDataAsync(programData, backupDirectory, cancellationToken);
			GitHubOpenSshInstallation installation = await new GitHubOpenSshInstaller(_progress).InstallLatestAsync(stateRoot, cancellationToken,
                beforeInstall: () =>
                {
                    WindowsUserAccountActions.RequireTarget(request.UserName, initialSid);
                    return Task.CompletedTask;
                });
			string sshdPath = installation.SshdPath;
			string sshKeygenPath = installation.SshKeygenPath;
			Directory.CreateDirectory(Path.GetDirectoryName(configPath));
			Report(38, "Подготовка OpenSSH", "Создаём конфигурацию и host keys.");
			EnsureInitialConfiguration(configPath, sshdPath);
			ThrowIfFailed(await ProcessRunner.RunAsync(sshKeygenPath, new string[1] { "-A" }, TimeSpan.FromMinutes(2.0), cancellationToken), "OpenSSH не смог создать host keys");
			Report(48, "Резервная копия", "Сохраняем исходную конфигурацию в " + backupDirectory + ".");
			backupPath = SshdConfigEditor.ApplyPasswordBootstrapConfiguration(configPath, request.SshPort, backupDirectory);
			EnsureSftpSubsystem(configPath, sshdPath);
			Report(54, "Права OpenSSH", "Исправляем права sshd_config и host keys официальным скриптом.");
			await RepairHostPermissionsAsync(Path.GetDirectoryName(sshdPath), cancellationToken);
			Report(57, "Проверка конфигурации", "Выполняем встроенную проверку sshd -t.");
			ThrowIfFailed(await WindowsSshdConfigCheck.RunAsync(sshdPath, new string[3] { "-t", "-f", configPath }, TimeSpan.FromMinutes(1.0), cancellationToken), "Проверка sshd_config завершилась ошибкой");
			Report(65, "Учётная запись", "Используем существующего пользователя " + request.UserName + ", не изменяя пароль и права.");
			accountCreated = WindowsAccountService.EnsureAccount(request.UserName, request.Password, createAccount: false);
			Report(74, "Windows Firewall", $"Создаём входящее правило TCP {request.SshPort}.");
			await EnsureFirewallRuleAsync(request.SshPort, cancellationToken);
			Report(83, "Служба sshd", "Включаем автоматический запуск и запускаем GitHub OpenSSH.");
			ProcessResult serviceResult = await ProcessRunner.RunPowerShellAsync("$ErrorActionPreference='Stop'; Set-Service -Name 'sshd' -StartupType Automatic; if ((Get-Service -Name 'sshd').Status -eq 'Running') { Restart-Service -Name 'sshd' -Force } else { Start-Service -Name 'sshd' }; (Get-Service -Name 'sshd').WaitForStatus('Running','00:00:20')", TimeSpan.FromMinutes(1.0), cancellationToken);
			if (serviceResult.ExitCode != 0)
			{
				string text = await ReadOpenSshDiagnosticsAsync(cancellationToken);
				string combinedOutput = serviceResult.CombinedOutput;
				throw new InvalidOperationException("Не удалось запустить службу GitHub OpenSSH." + ((combinedOutput.Length == 0) ? string.Empty : (Environment.NewLine + combinedOutput)) + ((text.Length == 0) ? string.Empty : (Environment.NewLine + "OpenSSH журнал:" + Environment.NewLine + text)));
			}
			Report(92, "Локальная проверка", $"Проверяем доступность 127.0.0.1:{request.SshPort}.");
			await VerifyLocalPortAsync(request.SshPort, cancellationToken);
			string fingerprint = await ReadHostFingerprintAsync(programData, sshKeygenPath, cancellationToken);
			IReadOnlyList<string> addresses = GetLocalIpv4Addresses();
			Report(96, "Профиль FSRDP", "Создаём управляемый Ed25519-ключ и одноразовый ZIP-профиль.");
			preparedProfile = await WindowsFsrdpProfileService.CreateAsync(new WindowsFsrdpProfileRequest
			{
				DisplayName = request.DisplayName,
				UserName = request.UserName,
                ExpectedUserSid = initialSid,
				Password = request.Password,
                KeyPassphrase = request.KeyPassphrase,
                StoreInAdministratorVault = !request.CreateAccount && request.StoreInAdministratorVault,
                CopyToAdministratorVault = true,
                KeyGenerationProgress = phase => Report(request.UserProvisioningOnly ? 65 : 96, phase, phase),
				SshHost = (addresses.FirstOrDefault() ?? "127.0.0.1"),
				SshPort = request.SshPort,
				HostKeyFingerprint = fingerprint,
				SshKeygenPath = sshKeygenPath,
				SshConfigPath = configPath,
				SshConfigBackupPath = backupPath,
				BackupDirectory = backupDirectory
			}, cancellationToken);
			WriteDeploymentState(stateRoot, request, addresses, fingerprint, backupDirectory, installation.Version, installation.Sha256, accountCreated, preparedProfile);
			ClearPendingOriginalOpenSshReset();
			var cleanupWarnings = ReportProfileTransferCleanup(preparedProfile, request.UserName);
			Report(100, "Готово", $"GitHub OpenSSH слушает локальный порт {request.SshPort}. Следующий тест выполняется из FSRDP.", DeploymentMessageLevel.Success);
			return new WindowsDeploymentResult
			{
				DisplayName = request.DisplayName,
				UserName = request.UserName,
				SshPort = request.SshPort,
				LocalAddresses = addresses,
				HostKeyFingerprint = fingerprint,
				ProfileKeyFingerprint = preparedProfile.KeyFingerprint,
				ProfileTransferPath = preparedProfile.ProfileTransferPath,
                StoredInAdministratorVault = preparedProfile.StoredInAdministratorVault,
                AdministratorCopyPath = preparedProfile.AdministratorCopyPath,
                PackageCleanupWarnings = cleanupWarnings,
				BackupDirectory = backupDirectory,
				AccountCreated = accountCreated
			};
		}
		catch
		{
			Report(100, "Ошибка", "Возвращаем исходный sshd_config и удаляем только созданную мастером учётную запись.", DeploymentMessageLevel.Error);
			try
			{
				SshdConfigEditor.Restore(configPath, backupPath);
			}
			catch
			{
			}
			if (preparedProfile != null)
			{
				WindowsFsrdpProfileService.Rollback(preparedProfile);
			}
			if (accountCreated)
			{
				try
				{
					WindowsAccountService.DeleteCreatedAccount(request.UserName);
				}
				catch
				{
				}
			}
			throw;
		}
		finally
		{
			request.Password = string.Empty;
            request.KeyPassphrase = string.Empty;
		}
	}

	private async Task<WindowsDeploymentResult> ProvisionUserAsync(WindowsDeploymentRequest request, CancellationToken cancellationToken)
	{
        var batchIssue = request.KeyIssuanceMode != WindowsKeyIssuanceMode.Replace;
        if (batchIssue)
        {
            WindowsManagerOwnership.RequireOwner();
            if (request.CreateAccount || string.IsNullOrWhiteSpace(request.ExpectedUserSid))
                throw new ArgumentException("Batch issuance requires an existing account and its SID.");
        }
		WindowsExistingOpenSshInfo windowsExistingOpenSshInfo = InspectExistingOpenSsh();
		if (!windowsExistingOpenSshInfo.IsDetected)
		{
			throw new InvalidOperationException("OpenSSH Server не обнаружен. Установка не выполнялась.");
		}
		if (!request.CreateAccount)
		{
			Report(5, "Учётная запись", "Проверяем существующего пользователя " + request.UserName + ", не изменяя его права.");
            WindowsAccountService.ValidateExistingUserForProvisioning(request.UserName, request.Password,
                allowProfilePreparation: batchIssue);
            if (request.ExpectedUserSid.Length > 0 &&
                !WindowsAccountService.GetAccountSid(request.UserName).Equals(request.ExpectedUserSid, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException(DeployLanguage.Text("Учётная запись изменилась. Обновите список.", "The account changed. Refresh the list."));
		}
		string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
		string configPath = Path.Combine(programData, "ssh", "sshd_config");
		if (!File.Exists(configPath))
		{
			throw new InvalidOperationException("Не найден действующий sshd_config: " + configPath);
		}
		WindowsPersonalSshAccess.RequirePersonalPolicy(configPath);
		string sshKeygenPath = ResolveExistingSshKeygenPath(windowsExistingOpenSshInfo.ServicePath);
		string backupDirectory = Path.Combine(programData, "Fagomson", "SSHServerDeploy", "Backups", "user-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N").Substring(0, 6));
		Directory.CreateDirectory(backupDirectory);
		bool accountCreated = false;
        string createdAccountSid = string.Empty;
		WindowsPreparedFsrdpProfile preparedProfile = null;
		try
		{
			Report(20, "Учётная запись", request.CreateAccount
				? DeployLanguage.Text(
					$"Создаём пользователя {request.UserName}: {(request.CreateAsAdministrator ? "администратор" : "обычный пользователь")}.",
					$"Creating user {request.UserName}: {(request.CreateAsAdministrator ? "administrator" : "standard user")}.")
				: DeployLanguage.Text("Подготавливаем существующего пользователя без изменения прав.", "Preparing the existing user without changing permissions."));
			accountCreated = WindowsAccountService.EnsureAccount(request.UserName, request.Password, request.CreateAccount, request.CreateAsAdministrator);
            if (accountCreated) createdAccountSid = WindowsAccountService.GetAccountSid(request.UserName);
			Report(45, "OpenSSH", "Проверяем действующий SSH-порт без изменения службы и конфигурации.");
			await VerifyLocalPortAsync(request.SshPort, cancellationToken);
			string fingerprint = await ReadHostFingerprintAsync(programData, sshKeygenPath, cancellationToken);
			IReadOnlyList<string> addresses = GetLocalIpv4Addresses();
			Report(65, "Профиль FSRDP", "Создаём Ed25519-ключ и одноразовый ZIP-комплект пользователя.");
			preparedProfile = await WindowsFsrdpProfileService.CreateAsync(new WindowsFsrdpProfileRequest
			{
				DisplayName = request.DisplayName,
				UserName = request.UserName,
				Password = request.Password,
                KeyPassphrase = request.KeyPassphrase,
                StoreInAdministratorVault = !request.CreateAccount && request.StoreInAdministratorVault,
                CopyToAdministratorVault = request.CopyToAdministratorVault,
                KeyIssuanceMode = request.KeyIssuanceMode,
                ExpectedUserSid = request.ExpectedUserSid,
                KeyGenerationProgress = phase => Report(request.UserProvisioningOnly ? 65 : 96, phase, phase),
				SshHost = (addresses.FirstOrDefault() ?? "127.0.0.1"),
				SshPort = request.SshPort,
				HostKeyFingerprint = fingerprint,
				SshKeygenPath = sshKeygenPath,
				SshConfigPath = configPath,
				SshConfigBackupPath = string.Empty,
				BackupDirectory = backupDirectory,
				MigrateLegacySharedKeys = request.MigrateLegacySharedKeys,
				RdpEnabled = false
			}, cancellationToken);
			var cleanupWarnings = ReportProfileTransferCleanup(preparedProfile, request.UserName);
			Report(100, cleanupWarnings.Count == 0 ? "Готово" : "Очистка не завершена",
                cleanupWarnings.Count == 0
                    ? "Пользователь и ключевой комплект подготовлены. OpenSSH и Windows Firewall не изменялись."
                    : "Новый комплект сохранён и его ключ действует, но не все прежние ZIP удалось удалить.",
                cleanupWarnings.Count == 0 ? DeploymentMessageLevel.Success : DeploymentMessageLevel.Warning);
			return new WindowsDeploymentResult
			{
                PreviousKeysRetained = request.KeyIssuanceMode == WindowsKeyIssuanceMode.StageReplacement,
				DisplayName = request.DisplayName,
				UserName = request.UserName,
				SshPort = request.SshPort,
				LocalAddresses = addresses,
				HostKeyFingerprint = fingerprint,
				ProfileKeyFingerprint = preparedProfile.KeyFingerprint,
				ProfileTransferPath = preparedProfile.ProfileTransferPath,
                StoredInAdministratorVault = preparedProfile.StoredInAdministratorVault,
                AdministratorCopyPath = preparedProfile.AdministratorCopyPath,
                PackageCleanupWarnings = cleanupWarnings,
				BackupDirectory = backupDirectory,
				AccountCreated = accountCreated
			};
		}
        catch (Exception error)
        {
            var rollbackWarnings = new List<string>();
            if (preparedProfile?.KeyReplacement?.IsCommitted != true)
            {
                if (preparedProfile is not null)
                {
                    try { WindowsFsrdpProfileService.Rollback(preparedProfile); }
                    catch (Exception rollbackError) { rollbackWarnings.Add(rollbackError.Message); }
                }
                if (accountCreated)
                {
                    try
                    {
                        rollbackWarnings.AddRange(
                            WindowsUserLifecycleService.RollbackCreatedUser(request.UserName, createdAccountSid));
                    }
                    catch (Exception rollbackError)
                    {
                        rollbackWarnings.Add(DeployLanguage.Text(
                            "Откат созданной учётной записи не завершён: ",
                            "Rollback of the created account is incomplete: ") + rollbackError.Message);
                    }
                }
            }
            else if (accountCreated)
            {
                rollbackWarnings.Add(DeployLanguage.Text(
                    "Новый комплект уже введён в действие; созданная учётная запись сохранена.",
                    "The new package was already committed; the created account was preserved."));
            }

            if (rollbackWarnings.Count > 0)
            {
                var message = error.Message + Environment.NewLine +
                    string.Join(Environment.NewLine, rollbackWarnings.Distinct());
                if (error is OperationCanceledException)
                    throw new OperationCanceledException(message, error, cancellationToken);
                throw new InvalidOperationException(message, error);
            }
            throw;
        }
		finally
		{
			request.Password = string.Empty;
            request.KeyPassphrase = string.Empty;
		}
	}

    private IReadOnlyList<string> ReportProfileTransferCleanup(WindowsPreparedFsrdpProfile profile, string userName)
    {
        // Finalize key permissions before deleting old ZIPs, but keep the writer lock
        // until both cleanup passes finish. A failed key commit can still roll back.
        profile.KeyReplacement?.Commit(retainLock: true);
        var warnings = new List<string>();
        var removed = 0;
        try
        {
            try
            {
                var cleanup = profile.StoredInAdministratorVault
                    ? Fagomson.SshServer.Deploy.Core.ProfileTransferPackageCleanup.RemoveAllForUser(profile.UserProfileDirectory, userName)
                    : Fagomson.SshServer.Deploy.Core.ProfileTransferPackageCleanup.KeepLatest(
                        profile.UserProfileDirectory, profile.ProfileTransferPath, userName, profile.ProfileId);
                removed += cleanup.RemovedCount;
                warnings.AddRange(cleanup.Warnings);
            }
            catch (Exception error)
            {
                warnings.Add(DeployLanguage.Text(
                    "Очистка прежних комплектов в папке выдачи не завершена: ",
                    "Cleanup of previous transfer-folder packages is incomplete: ") + error.Message);
            }
            try
            {
                removed += WindowsPackageStorage.RemoveArchivedExcept(profile.UserSid,
                    profile.StoredInAdministratorVault ? profile.ProfileTransferPath :
                        (profile.AdministratorCopyPath.Length > 0 ? profile.AdministratorCopyPath : null));
            }
            catch (Exception error)
            {
                warnings.Add(DeployLanguage.Text(
                    "Очистка прежних комплектов в хранилище администратора не завершена: ",
                    "Cleanup of previous administrator-vault packages is incomplete: ") + error.Message);
            }
            foreach (var warning in warnings)
                Report(99, "Комплекты", warning, DeploymentMessageLevel.Warning);
            if (removed > 0)
                Report(99, "Комплекты", DeployLanguage.Text(
                    $"Удалено прежних комплектов: {removed}. Новый комплект сохранён.",
                    $"Removed previous packages: {removed}. The new package was kept."));
            if (profile.AdministratorCopyPath.Length > 0)
                Report(99, "Комплекты", DeployLanguage.Text(
                    "Одинаковые копии нового комплекта сохранены в папке выдачи и хранилище администратора.",
                    "Identical copies of the new package were saved in the transfer folder and administrator vault."));
            return warnings;
        }
        finally { profile.KeyReplacement?.Commit(); }
    }

	private static string ResolveExistingSshKeygenPath(string servicePath)
	{
		int num = servicePath.IndexOf("sshd.exe", StringComparison.OrdinalIgnoreCase);
		string text = ((num >= 0) ? servicePath.Substring(0, num + "sshd.exe".Length).Trim().Trim('"') : string.Empty);
		return new string[4]
		{
			(text.Length == 0) ? string.Empty : Path.Combine(Path.GetDirectoryName(text), "ssh-keygen.exe"),
			Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "OpenSSH", "ssh-keygen.exe"),
			Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "OpenSSH-Win64", "ssh-keygen.exe"),
			Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "OpenSSH", "ssh-keygen.exe")
		}.FirstOrDefault((string path) => path.Length > 0 && File.Exists(path)) ?? throw new InvalidOperationException("Не найден ssh-keygen.exe действующей установки OpenSSH.");
	}

	public async Task<WindowsRemovalResult> RemoveAsync(WindowsRemovalRequest request, CancellationToken cancellationToken = default(CancellationToken))
	{
		WindowsOpenSshDeploymentService windowsOpenSshDeploymentService = this;
		EnsureAdministrator();
        WindowsManagerOwnership.RequireOwner();
        if (request.DeleteCreatedAccount)
            WindowsManagerOwnership.RequireAccountDeletion(WindowsAccountService.GetAccountSid(request.UserName));
		if (!Enum.IsDefined(request.Mode))
		{
			throw new InvalidOperationException("Выбран неизвестный режим удаления.");
		}
		if (request.DeleteCreatedAccountProfile && !request.DeleteCreatedAccount)
		{
			throw new InvalidOperationException("Нельзя удалить локальный профиль без подтверждения удаления созданной менеджером учётной записи.");
		}
		if (request.RemoveProfileTransferPackage && request.Mode != WindowsUninstallMode.RemoveOpenSshServer)
		{
			throw new InvalidOperationException("Удаление одноразового ZIP доступно только вместе с максимальным удалением OpenSSH Server.");
		}
		if (request.RemoveKnownOpenSshFirewallRules && request.Mode != WindowsUninstallMode.RemoveOpenSshServer)
		{
			throw new InvalidOperationException("Удаление чужих правил OpenSSH доступно только вместе с максимальным удалением OpenSSH Server.");
		}
		string folderPath = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
		string stateRoot = Path.Combine(folderPath, "Fagomson", "SSHServerDeploy");
		PersistedDeploymentState deploymentState = ReadDeploymentState(stateRoot);
		if (request.Mode != WindowsUninstallMode.RemoveOpenSshServer && deploymentState == null)
		{
			throw new InvalidOperationException("Сохранённое состояние установки FSRDP не найдено.");
		}
		if (request.Mode == WindowsUninstallMode.PreserveSshProfile)
		{
			Report(100, "SSH-профиль сохранён", "SSH-служба, пользователь, ключ профиля и правило SSH-порта сохранены и остаются управляемыми.", DeploymentMessageLevel.Success);
			return new WindowsRemovalResult
			{
				Summary = "SSH-служба, пользователь, ключ профиля и правило SSH-порта сохранены. Встроенный Windows RDP не изменялся, состояние менеджера оставлено для последующего управления.",
				SshProfilePreserved = true
			};
		}
		if (request.DeleteCreatedAccount)
		{
			if (deploymentState == null || !deploymentState.AccountCreated)
			{
				throw new InvalidOperationException("Сохранённое состояние не подтверждает, что эта учётная запись создана менеджером. Её удаление заблокировано.");
			}
		}
		if (request.DeleteCreatedAccount && !string.Equals(request.UserName, deploymentState.AdminUser, StringComparison.OrdinalIgnoreCase))
		{
			throw new InvalidOperationException("Имя удаляемой учётной записи не совпадает с сохранённым состоянием менеджера.");
		}
		if (request.DeleteCreatedAccount && string.Equals(request.UserName, Environment.UserName, StringComparison.OrdinalIgnoreCase))
		{
			throw new InvalidOperationException("Нельзя удалить учётную запись " + request.UserName + ", под которой сейчас запущен мастер.");
		}
		bool forceRemoveOpenSsh = request.Mode == WindowsUninstallMode.RemoveOpenSshServer;
		bool restoreOriginalOpenSsh = request.Mode == WindowsUninstallMode.Full && (deploymentState?.OriginalOpenSshExisted ?? false);
		bool restoreWindowsCapability = restoreOriginalOpenSsh && deploymentState.OriginalOpenSshHadWindowsCapability;
		bool removeInstalledServer = (forceRemoveOpenSsh || !restoreOriginalOpenSsh) | restoreWindowsCapability;
		int? num = deploymentState?.SshPort;
		int num2;
		if (num.HasValue)
		{
			int valueOrDefault = num.GetValueOrDefault();
			if (valueOrDefault > 0 && valueOrDefault <= 65535)
			{
				num2 = deploymentState.SshPort;
				goto IL_02ea;
			}
		}
		num2 = GetManagedSshPort();
		goto IL_02ea;
		IL_02ea:
		int managedSshPort = num2;
		string backupDirectory = Path.Combine(stateRoot, "Backups", DateTime.Now.ToString("yyyyMMdd-HHmmss") + "-remove");
		string sshDataDirectory = Path.Combine(folderPath, "ssh");
		bool rebootRequired = false;
		bool retryRequired = false;
		bool accountRemoved = false;
		bool accountProfileRemoved = false;
		bool serverDataRemoved = false;
		bool managedProfileRemoved = false;
		bool managedKeyRemoved = false;
		bool profileTransferCleanupRetryRequired = false;
		List<string> cleanupWarnings = new List<string>();
		Report(5, "Проверка", "Права администратора подтверждены.");
		Report(7, "Режим удаления", forceRemoveOpenSsh ? "Удаляем FSRDP и OpenSSH Server независимо от происхождения установки." : (restoreOriginalOpenSsh ? "Удаляем изменения FSRDP и восстанавливаем прежнюю конфигурацию OpenSSH." : "Удаляем FSRDP и OpenSSH Server, установленный менеджером."));
		try
		{
			await BackupExistingOpenSshDataAsync(folderPath, backupDirectory, cancellationToken, "ssh-before-remove");
		}
		catch (Exception ex) when (!(ex is OperationCanceledException))
		{
			AddCleanupWarning(10, "Резервная копия", "Не удалось создать аварийную копию текущего состояния; подтверждённое удаление продолжается", ex, requiresRetry: false);
		}
		GitHubOpenSshInstaller gitHubOpenSshInstaller = new GitHubOpenSshInstaller(_progress);
		try
		{
			await gitHubOpenSshInstaller.StopExistingServiceAsync(cancellationToken, "перед удалением компонентов FSRDP.");
		}
		catch (Exception ex2) when (!(ex2 is OperationCanceledException))
		{
			AddCleanupWarning(28, "Служба sshd", "Не удалось штатно остановить sshd; продолжаем остальные этапы", ex2, requiresRetry: false);
		}
		Report(36, "Windows Firewall", "Удаляем правило TCP, созданное менеджером для порта " + managedSshPort + ".");
		try
		{
			await RemoveFirewallRuleAsync(forceRemoveOpenSsh && request.RemoveKnownOpenSshFirewallRules, managedSshPort, cancellationToken);
		}
		catch (Exception ex3) when (!(ex3 is OperationCanceledException))
		{
			AddCleanupWarning(36, "Windows Firewall", "Правило Firewall пока не удалено; очистка остальных компонентов продолжается", ex3);
		}
		if (removeInstalledServer)
		{
			string text = FindInstalledProductCode();
			string text2 = FindCachedOpenSshPackage(stateRoot);
			if (text == null)
			{
				text = text2;
			}
			string text3 = text;
			if (string.IsNullOrWhiteSpace(text3))
			{
				Report(48, "Удаление MSI", "Зарегистрированный MSI и пакет в кэше не найдены; очищаем остальные компоненты.", DeploymentMessageLevel.Warning);
			}
			else
			{
				string text4 = Path.Combine(stateRoot, "Logs");
				Directory.CreateDirectory(text4);
				string msiLogPath = Path.Combine(text4, "openssh-uninstall-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".log");
				Report(48, "Удаление MSI", "Удаляем GitHub Win32-OpenSSH штатным Windows Installer.");
				try
				{
					ProcessResult processResult = await ProcessRunner.RunAsync(Path.Combine(Environment.SystemDirectory, "msiexec.exe"), new string[6] { "/x", text3, "/qn", "/norestart", "/L*v", msiLogPath }, TimeSpan.FromMinutes(10.0), cancellationToken);
					bool flag;
					switch (processResult.ExitCode)
					{
					case 0:
					case 1605:
					case 1641:
					case 3010:
						flag = true;
						break;
					default:
						flag = false;
						break;
					}
					if (!flag)
					{
						AddCleanupWarning(54, "Удаление MSI", "Удаление MSI завершилось с кодом " + processResult.ExitCode + ". Журнал: " + msiLogPath + ((processResult.CombinedOutput.Length == 0) ? string.Empty : (Environment.NewLine + processResult.CombinedOutput)));
					}
					else
					{
						flag = rebootRequired;
						int valueOrDefault = processResult.ExitCode;
						bool flag2 = ((valueOrDefault == 1641 || valueOrDefault == 3010) ? true : false);
						rebootRequired = flag | flag2;
					}
				}
				catch (Exception ex4) when (!(ex4 is OperationCanceledException))
				{
					AddCleanupWarning(54, "Удаление MSI", "Windows Installer не завершил удаление; принудительная очистка продолжается", ex4);
				}
			}
			if (forceRemoveOpenSsh)
			{
				Report(60, "Windows Capability", "Удаляем системный компонент OpenSSH Server, если он установлен.");
				try
				{
					bool flag3 = rebootRequired;
					rebootRequired = flag3 | await RemoveWindowsOpenSshCapabilityAsync(cancellationToken);
				}
				catch (Exception ex5) when (!(ex5 is OperationCanceledException))
				{
					AddCleanupWarning(60, "Windows Capability", "Системный компонент OpenSSH Server пока не удалён", ex5);
				}
			}
			Report(65, "Служба sshd", "Удаляем регистрацию службы sshd.");
			try
			{
				ProcessResult processResult2 = await ProcessRunner.RunPowerShellAsync("$ErrorActionPreference='Stop'; if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) { $service=Get-CimInstance Win32_Service -Filter \"Name='sshd'\" -ErrorAction SilentlyContinue } else { $service=Get-WmiObject Win32_Service -Filter \"Name='sshd'\" -ErrorAction SilentlyContinue }; if ($null -ne $service) { & sc.exe delete sshd | Out-Null; if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1060 -and $LASTEXITCODE -ne 1072) { throw ('sc.exe delete sshd: ' + $LASTEXITCODE) }; $deadline=(Get-Date).AddSeconds(10); do { Start-Sleep -Milliseconds 500; if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) { $service=Get-CimInstance Win32_Service -Filter \"Name='sshd'\" -ErrorAction SilentlyContinue } else { $service=Get-WmiObject Win32_Service -Filter \"Name='sshd'\" -ErrorAction SilentlyContinue }; } while ($null -ne $service -and (Get-Date) -lt $deadline); if ($null -ne $service) { Write-Output '__FSRDP_REBOOT_REQUIRED__=yes' } }", TimeSpan.FromSeconds(20.0), cancellationToken);
				ThrowIfFailed(processResult2, "Не удалось удалить регистрацию службы sshd");
				rebootRequired |= processResult2.StandardOutput.Contains("__FSRDP_REBOOT_REQUIRED__=yes", StringComparison.OrdinalIgnoreCase);
			}
			catch (Exception ex6) when (!(ex6 is OperationCanceledException))
			{
				AddCleanupWarning(65, "Служба sshd", "Регистрацию службы sshd не удалось очистить", ex6);
			}
			Report(70, "Файлы программы", "Удаляем каталоги GitHub OpenSSH из Program Files.");
			string folderPath2 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
			string[] array = new string[2]
			{
				Path.Combine(folderPath2, "OpenSSH"),
				Path.Combine(folderPath2, "OpenSSH-Win64")
			};
			foreach (string text5 in array)
			{
				if (Directory.Exists(text5))
				{
					try
					{
						Directory.Delete(text5, recursive: true);
					}
					catch (Exception exception)
					{
						rebootRequired = true;
						AddCleanupWarning(72, "Файлы программы", "Windows пока удерживает " + text5 + ". После перезагрузки повторите удаление", exception);
					}
				}
			}
		}
		else
		{
			Report(70, "OpenSSH Server", "OpenSSH существовал до настройки менеджером: установленный сервер сохраняется.", DeploymentMessageLevel.Success);
		}
		if (deploymentState != null && !string.IsNullOrWhiteSpace(deploymentState.ProfileId))
		{
			Report(78, "Профиль FSRDP", "Удаляем управляемый ключ текущей установки.");
			try
			{
				WindowsManagedProfileCleanupResult windowsManagedProfileCleanupResult = WindowsFsrdpProfileService.RemoveManagedArtifacts(deploymentState.ProfileId, deploymentState.ProfileKeyTag, deploymentState.AuthorizedKeysPath, deploymentState.AuthorizedKeysFileCreated, string.Empty, deploymentState.UserProfileDirectory);
				managedProfileRemoved = windowsManagedProfileCleanupResult.ProfilePackageRemoved;
				managedKeyRemoved = windowsManagedProfileCleanupResult.ManagedKeyRemoved;
				foreach (string warning in windowsManagedProfileCleanupResult.Warnings)
				{
					cleanupWarnings.Add(warning);
					retryRequired = true;
					Report(78, "Профиль FSRDP", warning, DeploymentMessageLevel.Warning);
				}
			}
			catch (Exception exception2)
			{
				AddCleanupWarning(78, "Профиль FSRDP", "Не удалось полностью удалить управляемый профиль и ключ", exception2);
			}
		}
		if (request.RemoveProfileTransferPackage)
		{
			Report(79, "Папка передачи", DeployLanguage.Text(
				"Удаляем все распознанные ZIP-комплекты пользователя установки, включая комплекты прежних установок.",
				"Removing all recognized transfer ZIP packages for the deployment user, including previous installations."));
			try
			{
				if (deploymentState == null || string.IsNullOrWhiteSpace(deploymentState.AdminUser))
					throw new InvalidOperationException(DeployLanguage.Text(
						"Состояние менеджера не определяет владельца комплектов. Папки других пользователей не проверялись.",
						"Manager state does not identify the package owner. Other users' directories were not inspected."));

				string userHome = deploymentState.UserProfileDirectory;
				if (string.IsNullOrWhiteSpace(userHome))
					userHome = WindowsAccountService.GetProfileDirectory(deploymentState.AdminUser);
				var cleanup = Fagomson.SshServer.Deploy.Core.ProfileTransferPackageCleanup.RemoveAllForUser(
					userHome, deploymentState.AdminUser);
				managedProfileRemoved |= cleanup.RemovedCount > 0;
				profileTransferCleanupRetryRequired |= cleanup.RequiresRetry;
				Report(79, "Папка передачи", DeployLanguage.Text(
					$"Удалено ZIP-комплектов пользователя {deploymentState.AdminUser} из папки передачи: {cleanup.RemovedCount}.",
					$"Transfer ZIP packages removed for user {deploymentState.AdminUser}: {cleanup.RemovedCount}."));
				foreach (string warning in cleanup.Warnings)
				{
					cleanupWarnings.Add(warning);
					Report(79, "Папка передачи", warning, DeploymentMessageLevel.Warning);
				}
			}
			catch (Exception ex)
			{
				profileTransferCleanupRetryRequired |= deploymentState != null;
				AddCleanupWarning(79, "Папка передачи", DeployLanguage.Text(
					"Не удалось очистить ZIP-комплекты пользователя",
					"Could not clean up the user's transfer ZIP packages"), ex, requiresRetry: false);
			}
		}
		if (restoreWindowsCapability)
		{
			Report(81, "Windows Capability", "Возвращаем системный OpenSSH Server, существовавший до FSRDP.");
			try
			{
				bool flag3 = rebootRequired;
				rebootRequired = flag3 | await InstallWindowsOpenSshCapabilityAsync(cancellationToken);
			}
			catch (Exception ex7) when (!(ex7 is OperationCanceledException))
			{
				AddCleanupWarning(81, "Windows Capability", "Не удалось восстановить системный OpenSSH Server", ex7);
			}
		}
		if (restoreOriginalOpenSsh)
		{
			Report(84, "Конфигурация OpenSSH", "Возвращаем конфигурацию и host keys, существовавшие до FSRDP.");
			try
			{
				await RestoreOriginalOpenSshDataAsync(stateRoot, deploymentState.OriginalOpenSshBackupDirectory, sshDataDirectory, cancellationToken);
			}
			catch (Exception ex8) when (!(ex8 is OperationCanceledException))
			{
				AddCleanupWarning(84, "Конфигурация OpenSSH", "Не удалось восстановить исходные данные OpenSSH", ex8);
			}
			try
			{
				await EnsureRestoredOpenSshServiceAsync(deploymentState.OriginalOpenSshServicePath, cancellationToken);
				num = deploymentState.OriginalOpenSshPort;
				if (num.HasValue)
				{
					int valueOrDefault = num.GetValueOrDefault();
					if (valueOrDefault > 0 && valueOrDefault <= 65535)
					{
						await EnsureOriginalOpenSshFirewallRuleAsync(deploymentState.OriginalOpenSshPort.Value, cancellationToken);
					}
				}
			}
			catch (Exception ex9) when (!(ex9 is OperationCanceledException))
			{
				AddCleanupWarning(87, "Восстановление OpenSSH", "OpenSSH восстановлен не полностью", ex9);
			}
		}
		else
		{
			Report(84, "Данные OpenSSH", "Удаляем серверную конфигурацию, host keys и authorized_keys.");
			if (Directory.Exists(sshDataDirectory))
			{
				try
				{
					Directory.Delete(sshDataDirectory, recursive: true);
					serverDataRemoved = true;
				}
				catch (Exception exception3)
				{
					rebootRequired = true;
					AddCleanupWarning(86, "Данные OpenSSH", "Каталог данных OpenSSH пока не удалён", exception3);
				}
			}
			else
			{
				serverDataRemoved = true;
			}
		}
		if (request.DeleteCreatedAccount)
		{
			Report(91, "Учётная запись", "Удаляем локального пользователя " + request.UserName + ".");
			try
			{
				WindowsAccountService.DeleteCreatedAccount(request.UserName);
				accountRemoved = true;
			}
			catch (Exception exception4)
			{
				rebootRequired = true;
				AddCleanupWarning(91, "Учётная запись", "Созданную мастером учётную запись " + request.UserName + " пока не удалось удалить", exception4);
			}
			if (accountRemoved && request.DeleteCreatedAccountProfile && !string.IsNullOrWhiteSpace(deploymentState?.UserProfileDirectory))
			{
				Report(93, "Профиль пользователя", "Удаляем локальный профиль и файлы созданной менеджером учётной записи.");
				try
				{
					await RemoveCreatedAccountProfileAsync(deploymentState.UserProfileDirectory, cancellationToken);
					accountProfileRemoved = true;
				}
				catch (Exception exception5)
				{
					rebootRequired = true;
					AddCleanupWarning(93, "Профиль пользователя", "Локальный профиль пока не удалён", exception5);
				}
			}
		}
		else if (deploymentState?.AccountCreated ?? false)
		{
			Report(91, "Учётная запись", "Созданный менеджером пользователь " + deploymentState.AdminUser + " сохранён.");
		}
		string path = Path.Combine(stateRoot, "deployment-state.json");
		if (!retryRequired && !profileTransferCleanupRetryRequired)
		{
			if (File.Exists(path))
			{
				File.Delete(path);
			}
			ClearPendingOriginalOpenSshReset();
		}
		else if (retryRequired)
		{
			rebootRequired = true;
			Report(97, "Состояние менеджера", "Часть очистки требует повтора. Состояние менеджера сохранено; перезагрузите Windows и повторите выбранное удаление.", DeploymentMessageLevel.Warning);
		}
		else
		{
			Report(97, "Состояние менеджера", DeployLanguage.Text(
				"Очистка ZIP-комплектов не завершена. Состояние менеджера сохранено; проверьте предупреждения и повторите удаление.",
				"ZIP package cleanup is incomplete. Manager state was retained; review the warnings and retry removal."), DeploymentMessageLevel.Warning);
		}
		string text6 = ((!(deploymentState?.AccountCreated ?? false)) ? " Существующие системные пользователи сохранены." : ((!request.DeleteCreatedAccount) ? " Созданная менеджером учётная запись сохранена." : (request.DeleteCreatedAccountProfile ? " Созданная менеджером учётная запись и её локальный профиль удалены." : " Созданная менеджером учётная запись удалена, её локальный профиль сохранён.")));
		string text7 = (forceRemoveOpenSsh ? ("FSRDP и OpenSSH Server удалены. OpenSSH Client сохранён." + text6) : (restoreOriginalOpenSsh ? ("Управляемые настройки FSRDP удалены, существовавший ранее OpenSSH сохранён и его конфигурация восстановлена." + text6) : ("FSRDP и установленный им OpenSSH Server удалены." + text6)));
		if (retryRequired)
		{
			text7 += " Часть заблокированных компонентов требует повторной очистки после перезагрузки.";
		}
		if (profileTransferCleanupRetryRequired)
		{
			text7 += DeployLanguage.Text(
				" Очистка ZIP-комплектов не завершена; состояние менеджера сохранено для повторной попытки.",
				" ZIP package cleanup is incomplete; manager state was retained for another attempt.");
		}
		Report(100, "Удаление завершено", text7, (!retryRequired && !profileTransferCleanupRetryRequired && cleanupWarnings.Count <= 0) ? DeploymentMessageLevel.Success : DeploymentMessageLevel.Warning);
		return new WindowsRemovalResult
		{
			Summary = text7,
			BackupDirectory = backupDirectory,
			OpenSshRemoved = !restoreOriginalOpenSsh,
			AccountRemoved = accountRemoved,
			AccountProfileRemoved = accountProfileRemoved,
			ServerDataRemoved = serverDataRemoved,
			ManagedProfileRemoved = managedProfileRemoved,
			ManagedKeyRemoved = managedKeyRemoved,
			RebootRequired = rebootRequired,
			Warnings = cleanupWarnings
		};
		void AddCleanupWarning(int progress, string stage, string message, Exception? ex10 = null, bool requiresRetry = true)
		{
			string text8 = ((ex10 == null || string.IsNullOrWhiteSpace(ex10.Message)) ? message : (message + ": " + ex10.Message));
			cleanupWarnings.Add(text8);
			retryRequired |= requiresRetry;
			Report(progress, stage, text8, DeploymentMessageLevel.Warning);
		}
	}

	private async Task BackupExistingOpenSshDataAsync(string programData, string backupDirectory, CancellationToken cancellationToken, string snapshotDirectoryName = "ssh-before-github-install")
	{
		string source = Path.Combine(programData, "ssh");
		if (!Directory.Exists(source))
		{
			Report(8, "Резервная копия", "Существующая конфигурация OpenSSH не найдена.");
			return;
		}
		string destination = Path.Combine(backupDirectory, snapshotDirectoryName);
		Directory.CreateDirectory(destination);
		Report(8, "Резервная копия", "Сохраняем существующие конфигурацию и ключи перед изменением OpenSSH.");
		ProcessResult processResult = await ProcessRunner.RunAsync(Path.Combine(Environment.SystemDirectory, "robocopy.exe"), new string[10] { source, destination, "/E", "/COPYALL", "/DCOPY:DAT", "/R:1", "/W:1", "/NFL", "/NDL", "/NP" }, TimeSpan.FromMinutes(3.0), cancellationToken);
		if (processResult.ExitCode > 7)
		{
			throw new InvalidOperationException($"Не удалось сохранить каталог {source}. Код robocopy: {processResult.ExitCode}." + Environment.NewLine + processResult.CombinedOutput);
		}
		Report(10, "Резервная копия", "Существующие данные сохранены: " + destination + ".", DeploymentMessageLevel.Success);
	}

	private static void EnsureInitialConfiguration(string configPath, string sshdPath)
	{
		if (!File.Exists(configPath))
		{
			string text = Path.Combine(Path.GetDirectoryName(sshdPath), "sshd_config_default");
			if (!File.Exists(text))
			{
				throw new FileNotFoundException("Не найден ни существующий sshd_config, ни конфигурация GitHub по умолчанию.", text);
			}
			File.Copy(text, configPath, overwrite: false);
            File.WriteAllText(configPath, WindowsPersonalSshAccess.BuildPersonalConfiguration(File.ReadAllText(configPath)), new UTF8Encoding(false));
		}
	}

	private static async Task RepairHostPermissionsAsync(string installDirectory, CancellationToken cancellationToken)
	{
		string text = Path.Combine(installDirectory, "FixHostFilePermissions.ps1");
		if (!File.Exists(text))
		{
			throw new FileNotFoundException("В пакете OpenSSH не найден FixHostFilePermissions.ps1.", text);
		}
		string text2 = text.Replace("'", "''", StringComparison.Ordinal);
		ThrowIfFailed(await ProcessRunner.RunPowerShellAsync("$ErrorActionPreference='Stop'; & '" + text2 + "' -Confirm:$false", TimeSpan.FromMinutes(3.0), cancellationToken), "Не удалось исправить права файлов OpenSSH");
	}

	private static async Task EnsureFirewallRuleAsync(int port, CancellationToken cancellationToken)
	{
		ThrowIfFailed(await ProcessRunner.RunPowerShellAsync("$ErrorActionPreference='Stop'; " + $"$name='{"Fagomson-SSH-Server-Deploy-In-TCP"}'; $port={port}; " + "if (Get-Command New-NetFirewallRule -ErrorAction SilentlyContinue) { Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule; New-NetFirewallRule -Name $name -DisplayName ('Fagomson SSH Server (TCP ' + $port + ')') -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort $port | Out-Null } else { & netsh.exe advfirewall firewall delete rule name=\"$name\" | Out-Null; & netsh.exe advfirewall firewall add rule name=\"$name\" dir=in action=allow protocol=TCP localport=$port | Out-Null; if ($LASTEXITCODE -ne 0) { throw ('netsh не смог создать правило firewall, код ' + $LASTEXITCODE) } }", TimeSpan.FromMinutes(1.0), cancellationToken), "Не удалось подготовить правило Windows Firewall");
	}

	private static void EnsureSftpSubsystem(string configPath, string sshdPath)
	{
		string text = Path.Combine(Path.GetDirectoryName(sshdPath) ?? throw new InvalidOperationException("Не удалось определить каталог GitHub OpenSSH."), "sftp-server.exe");
		if (!File.Exists(text))
		{
			throw new FileNotFoundException("В установленном пакете GitHub OpenSSH не найден sftp-server.exe.", text);
		}
		string text2 = File.ReadAllText(configPath);
		string text3 = "Subsystem sftp \"" + text.Replace('\\', '/') + "\"";
		string contents = (Regex.IsMatch(text2, "(?m)^\\s*Subsystem\\s+sftp\\s+.*$") ? Regex.Replace(text2, "(?m)^\\s*Subsystem\\s+sftp\\s+.*$", text3) : (text2.TrimEnd() + Environment.NewLine + text3 + Environment.NewLine));
		File.WriteAllText(configPath, contents, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
	}

	private async Task RestoreOriginalOpenSshDataAsync(string stateRoot, string sourceDirectory, string destinationDirectory, CancellationToken cancellationToken)
	{
		if (Directory.Exists(destinationDirectory))
		{
			Directory.Delete(destinationDirectory, recursive: true);
		}
		if (string.IsNullOrWhiteSpace(sourceDirectory) || !Directory.Exists(sourceDirectory))
		{
			Report(85, "Конфигурация OpenSSH", "До FSRDP каталог ProgramData\\ssh отсутствовал; текущие серверные данные удалены.", DeploymentMessageLevel.Success);
			return;
		}
		string value = Path.GetFullPath(stateRoot).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
		string fullPath = Path.GetFullPath(sourceDirectory);
		if (!fullPath.StartsWith(value, StringComparison.OrdinalIgnoreCase))
		{
			throw new InvalidOperationException("Путь исходной резервной копии вышел за пределы состояния менеджера.");
		}
		Directory.CreateDirectory(destinationDirectory);
		ProcessResult processResult = await ProcessRunner.RunAsync(Path.Combine(Environment.SystemDirectory, "robocopy.exe"), new string[10] { fullPath, destinationDirectory, "/E", "/COPYALL", "/DCOPY:DAT", "/R:1", "/W:1", "/NFL", "/NDL", "/NP" }, TimeSpan.FromMinutes(3.0), cancellationToken);
		if (processResult.ExitCode <= 7)
		{
			return;
		}
		throw new InvalidOperationException("Robocopy не восстановил исходную конфигурацию. Код: " + processResult.ExitCode + "." + Environment.NewLine + processResult.CombinedOutput);
	}

	private static async Task<bool> InstallWindowsOpenSshCapabilityAsync(CancellationToken cancellationToken)
	{
		ProcessResult obj = await ProcessRunner.RunPowerShellAsync("$ErrorActionPreference='Stop'; $get=Get-Command Get-WindowsCapability -ErrorAction SilentlyContinue; $add=Get-Command Add-WindowsCapability -ErrorAction SilentlyContinue; if ($null -eq $get -or $null -eq $add) { throw 'Windows Capability API недоступен' }; $item=Get-WindowsCapability -Online | Where-Object { $_.Name -like 'OpenSSH.Server*' } | Select-Object -First 1; if ($null -eq $item) { throw 'OpenSSH.Server Capability не найден' }; $restart=$false; if ($item.State -ne 'Installed') { $result=Add-WindowsCapability -Online -Name $item.Name; if ($result.RestartNeeded) { $restart=$true } }; if ($restart) { Write-Output '__FSRDP_REBOOT_REQUIRED__=yes' }", TimeSpan.FromMinutes(10.0), cancellationToken);
		ThrowIfFailed(obj, "Не удалось восстановить Windows OpenSSH Capability");
		return obj.StandardOutput.Contains("__FSRDP_REBOOT_REQUIRED__=yes", StringComparison.OrdinalIgnoreCase);
	}

	private static async Task EnsureRestoredOpenSshServiceAsync(string originalServicePath, CancellationToken cancellationToken)
	{
		string text = originalServicePath.Replace("'", "''", StringComparison.Ordinal);
		ThrowIfFailed(await ProcessRunner.RunPowerShellAsync("$ErrorActionPreference='Stop'; $originalPath='" + text + "'; $service=Get-Service -Name 'sshd' -ErrorAction SilentlyContinue; if ($null -eq $service -and $originalPath.Length -gt 0) { New-Service -Name 'sshd' -BinaryPathName $originalPath -DisplayName 'OpenSSH SSH Server' -StartupType Automatic | Out-Null; $service=Get-Service -Name 'sshd' -ErrorAction Stop }; if ($null -eq $service) { throw 'служба sshd не зарегистрирована' }; Set-Service -Name 'sshd' -StartupType Automatic; if ($service.Status -ne 'Running') { Start-Service -Name 'sshd' }; (Get-Service -Name 'sshd').WaitForStatus('Running','00:00:20')", TimeSpan.FromMinutes(1.0), cancellationToken), "Не удалось запустить восстановленную службу sshd");
	}

	private static async Task EnsureOriginalOpenSshFirewallRuleAsync(int port, CancellationToken cancellationToken)
	{
		ThrowIfFailed(await ProcessRunner.RunPowerShellAsync("$ErrorActionPreference='Stop'; $port=" + port + "; $name='OpenSSH-Server-In-TCP'; if (Get-Command New-NetFirewallRule -ErrorAction SilentlyContinue) { Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule; New-NetFirewallRule -Name $name -DisplayName 'OpenSSH SSH Server (sshd)' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort $port | Out-Null } else { & netsh.exe advfirewall firewall delete rule name=\"$name\" | Out-Null; & netsh.exe advfirewall firewall add rule name=\"$name\" dir=in action=allow protocol=TCP localport=$port | Out-Null; if ($LASTEXITCODE -ne 0) { throw ('netsh firewall: ' + $LASTEXITCODE) } }", TimeSpan.FromMinutes(1.0), cancellationToken), "Не удалось восстановить правило Windows Firewall для прежнего SSH-порта");
	}

	private static async Task RemoveCreatedAccountProfileAsync(string profileDirectory, CancellationToken cancellationToken)
	{
		string fullProfilePath = Path.GetFullPath(profileDirectory).TrimEnd(Path.DirectorySeparatorChar);
		string text = Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)).TrimEnd(Path.DirectorySeparatorChar);
		string value = Path.GetFullPath(Path.GetDirectoryName(text) ?? throw new InvalidOperationException("Не удалось определить каталог профилей Windows.")).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
		if (!fullProfilePath.StartsWith(value, StringComparison.OrdinalIgnoreCase) || string.Equals(fullProfilePath, text, StringComparison.OrdinalIgnoreCase))
		{
			throw new InvalidOperationException("Путь локального профиля не прошёл безопасную проверку.");
		}
		string text2 = fullProfilePath.Replace("'", "''", StringComparison.Ordinal);
		ThrowIfFailed(await ProcessRunner.RunPowerShellAsync("$ErrorActionPreference='Stop'; $path='" + text2 + "'; $profile=$null; if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) { $profile=Get-CimInstance Win32_UserProfile | Where-Object { $_.LocalPath -eq $path } | Select-Object -First 1; if ($null -ne $profile) { if ($profile.Loaded) { throw 'профиль пользователя ещё загружен' }; $profile | Remove-CimInstance } } else { $profile=Get-WmiObject Win32_UserProfile | Where-Object { $_.LocalPath -eq $path } | Select-Object -First 1; if ($null -ne $profile) { if ($profile.Loaded) { throw 'профиль пользователя ещё загружен' }; $result=$profile.Delete(); if ($result.ReturnValue -ne 0) { throw ('Win32_UserProfile.Delete: ' + $result.ReturnValue) } } }", TimeSpan.FromMinutes(2.0), cancellationToken), "Не удалось удалить регистрацию локального профиля");
		if (Directory.Exists(fullProfilePath))
		{
			Directory.Delete(fullProfilePath, recursive: true);
		}
	}

	private static async Task<bool> RemoveWindowsOpenSshCapabilityAsync(CancellationToken cancellationToken)
	{
		ProcessResult obj = await ProcessRunner.RunPowerShellAsync("$ErrorActionPreference='Stop'; $getCommand=Get-Command Get-WindowsCapability -ErrorAction SilentlyContinue; $removeCommand=Get-Command Remove-WindowsCapability -ErrorAction SilentlyContinue; if ($null -eq $getCommand -or $null -eq $removeCommand) { exit 0 }; $restart=$false; $items=@(Get-WindowsCapability -Online | Where-Object { $_.Name -like 'OpenSSH.Server*' -and $_.State -eq 'Installed' }); foreach ($item in $items) { $result=Remove-WindowsCapability -Online -Name $item.Name; if ($result.RestartNeeded) { $restart=$true } }; if ($restart) { Write-Output '__FSRDP_REBOOT_REQUIRED__=yes' }; exit 0", TimeSpan.FromMinutes(10.0), cancellationToken);
		ThrowIfFailed(obj, "Не удалось удалить Windows OpenSSH Capability");
		return obj.StandardOutput.Contains("__FSRDP_REBOOT_REQUIRED__=yes", StringComparison.OrdinalIgnoreCase);
	}

	private static async Task RemoveFirewallRuleAsync(bool includeWindowsOpenSshRules, int sshPort, CancellationToken cancellationToken)
	{
		string text = (includeWindowsOpenSshRules ? "$true" : "$false");
		ThrowIfFailed(await ProcessRunner.RunPowerShellAsync("$ErrorActionPreference='Stop'; $managedName='Fagomson-SSH-Server-Deploy-In-TCP'; $standardName='OpenSSH-Server-In-TCP'; $managedDisplay='Fagomson SSH Server (TCP " + sshPort + ")'; $includeStandard=" + text + "; $getCommand=Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue; $removeCommand=Get-Command Remove-NetFirewallRule -ErrorAction SilentlyContinue; if ($null -ne $getCommand -and $null -ne $removeCommand) { $names=@($managedName); if ($includeStandard) { $names += $standardName }; foreach ($name in $names) { $rules=@(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue); if ($rules.Count -gt 0) { $rules | Remove-NetFirewallRule -ErrorAction Stop } }; if ($includeStandard) { $rules=@(Get-NetFirewallRule -DisplayName $managedDisplay -ErrorAction SilentlyContinue); if ($rules.Count -gt 0) { $rules | Remove-NetFirewallRule -ErrorAction Stop } } } else { & netsh.exe advfirewall firewall delete rule name=\"$managedName\" | Out-Null; if ($includeStandard) { & netsh.exe advfirewall firewall delete rule name=\"$standardName\" | Out-Null }; }; exit 0", TimeSpan.FromMinutes(1.0), cancellationToken), "Не удалось удалить правило Windows Firewall");
	}

	private static void EnsureRequestedPortAvailable(int port)
	{
		if (!IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any((IPEndPoint endpoint) => endpoint.Port == port))
		{
			return;
		}
		throw new InvalidOperationException($"TCP-порт {port} уже занят. Мастер остановлен до резервного копирования и установки, " + "существующая служба не изменена. Выберите свободный порт или сначала штатно удалите прежний SSH-сервер.");
	}

	private static async Task<string> ReadOpenSshDiagnosticsAsync(CancellationToken cancellationToken)
	{
		ProcessResult processResult = await ProcessRunner.RunPowerShellAsync("$log=Get-WinEvent -ListLog 'OpenSSH/Operational' -ErrorAction SilentlyContinue; if ($null -ne $log) { Get-WinEvent -LogName 'OpenSSH/Operational' -MaxEvents 5 -ErrorAction SilentlyContinue | ForEach-Object { ('[' + $_.TimeCreated.ToString('HH:mm:ss') + '] ' + $_.Message) } }", TimeSpan.FromMinutes(1.0), cancellationToken);
		return (processResult.ExitCode == 0) ? processResult.StandardOutput.Trim() : string.Empty;
	}

	private static async Task VerifyLocalPortAsync(int port, CancellationToken cancellationToken)
	{
		Exception lastError = null;
		for (int attempt = 0; attempt < 15; attempt++)
		{
			using TcpClient client = new TcpClient();
			using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
			timeout.CancelAfter(TimeSpan.FromSeconds(1.0));
			try
			{
				await client.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
				return;
			}
			catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
			{
				throw;
			}
			catch (Exception ex2)
			{
				lastError = ex2;
			}
			await Task.Delay(TimeSpan.FromSeconds(1.0), cancellationToken);
		}
		ProcessResult processResult = await ProcessRunner.RunPowerShellAsync("$service=Get-Service -Name 'sshd' -ErrorAction SilentlyContinue; if ($null -eq $service) { 'Служба отсутствует' } else { ('Статус=' + $service.Status + '; запуск=' + $service.StartType) }", TimeSpan.FromMinutes(1.0), cancellationToken);
		string serviceStatus = ((processResult.ExitCode == 0) ? processResult.StandardOutput.Trim() : "Статус службы не определён");
		string text = await ReadOpenSshDiagnosticsAsync(cancellationToken);
		throw new InvalidOperationException($"127.0.0.1:{port} не начал принимать подключения за 15 секунд. {serviceStatus}. Последняя ошибка: {lastError?.Message}" + ((text.Length == 0) ? string.Empty : (Environment.NewLine + "OpenSSH журнал:" + Environment.NewLine + text)));
	}

	internal static async Task<string> ReadHostFingerprintAsync(string programData, string sshKeygenPath, CancellationToken cancellationToken)
	{
		string text = Path.Combine(programData, "ssh", "ssh_host_ed25519_key.pub");
		if (!File.Exists(text))
		{
			return "Не определён";
		}
		ProcessResult processResult = await ProcessRunner.RunAsync(sshKeygenPath, new string[3] { "-l", "-f", text }, TimeSpan.FromMinutes(1.0), cancellationToken);
		return (processResult.ExitCode == 0 && processResult.StandardOutput.Trim().Length > 0) ? processResult.StandardOutput.Trim() : "Не определён";
	}

	internal static IReadOnlyList<string> GetLocalIpv4Addresses()
	{
		return (from address in (from address in (from adapter in NetworkInterface.GetAllNetworkInterfaces()
					where adapter.OperationalStatus == OperationalStatus.Up
					select adapter).SelectMany((NetworkInterface adapter) => adapter.GetIPProperties().UnicastAddresses)
				select address.Address into address
				where address.AddressFamily == AddressFamily.InterNetwork
				where !IPAddress.IsLoopback(address)
				where !address.ToString().StartsWith("169.254.", StringComparison.Ordinal)
				select address.ToString()).Distinct()
			orderby address
			select address).ToArray();
	}

	private static void WriteDeploymentState(string stateRoot, WindowsDeploymentRequest request, IReadOnlyList<string> addresses, string fingerprint, string backupDirectory, string openSshVersion, string packageSha256, bool accountCreated, WindowsPreparedFsrdpProfile profile)
	{
		Directory.CreateDirectory(stateRoot);
		string contents = JsonSerializer.Serialize(new
		{
			schemaVersion = 2,
			serverId = Guid.NewGuid().ToString("D"),
			displayName = request.DisplayName,
			operatingSystem = "windows",
			host = (addresses.FirstOrDefault() ?? "localhost"),
			sshPort = request.SshPort,
			adminUser = request.UserName,
			accountCreated = accountCreated,
			passwordAuthentication = true,
			openSshSource = "github:PowerShell/Win32-OpenSSH",
			openSshVersion = openSshVersion,
			packageSha256 = packageSha256,
			originalOpenSshExisted = request.OriginalOpenSshExisted,
			originalOpenSshHadWindowsCapability = request.OriginalOpenSshHadWindowsCapability,
			originalOpenSshSource = request.OriginalOpenSshSource,
			originalOpenSshServicePath = request.OriginalOpenSshServicePath,
			originalOpenSshPort = request.OriginalOpenSshPort,
			originalOpenSshBackupDirectory = request.OriginalOpenSshBackupDirectory,
			hostKeyFingerprint = fingerprint,
			profileId = profile.ProfileId,
			profileKeyTag = profile.KeyTag,
			profileKeyFingerprint = profile.KeyFingerprint,
			authorizedKeysPath = profile.AuthorizedKeysPath,
			authorizedKeysBackupPath = profile.AuthorizedKeysBackupPath,
			authorizedKeysFileCreated = profile.AuthorizedKeysFileCreated,
			profileTransferPath = profile.ProfileTransferPath,
			userProfileDirectory = profile.UserProfileDirectory,
			backupDirectory = backupDirectory,
			createdAtUtc = DateTime.UtcNow
		}, new JsonSerializerOptions
		{
			WriteIndented = true
		});
		File.WriteAllText(Path.Combine(stateRoot, "deployment-state.json"), contents);
	}

	private static PersistedDeploymentState? ReadDeploymentState(string stateRoot)
	{
		string path = Path.Combine(stateRoot, "deployment-state.json");
		if (!File.Exists(path))
		{
			return null;
		}
		return JsonSerializer.Deserialize<PersistedDeploymentState>(File.ReadAllText(path), new JsonSerializerOptions
		{
			PropertyNameCaseInsensitive = true
		});
	}

	private static string ReadSshdServicePath()
	{
		try
		{
			using RegistryKey registryKey = Registry.LocalMachine.OpenSubKey("SYSTEM\\CurrentControlSet\\Services\\sshd");
			return Environment.ExpandEnvironmentVariables(Convert.ToString(registryKey?.GetValue("ImagePath")) ?? string.Empty).Trim();
		}
		catch
		{
			return string.Empty;
		}
	}

	private static int? ReadConfiguredSshPort()
	{
		try
		{
			string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ssh", "sshd_config");
			if (!File.Exists(path))
			{
				return null;
			}
			foreach (string item in File.ReadLines(path))
			{
				string text = item.Trim();
				if (text.Length != 0 && !text.StartsWith('#'))
				{
					Match match = Regex.Match(text, "^Port\\s+(\\d+)(?:\\s|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
					if (match.Success && int.TryParse(match.Groups[1].Value, out var result) && result > 0 && result <= 65535)
					{
						return result;
					}
				}
			}
		}
		catch
		{
		}
		return null;
	}

	private static string? FindCachedOpenSshPackage(string stateRoot)
	{
		string path = Path.Combine(stateRoot, "Cache");
		if (!Directory.Exists(path))
		{
			return null;
		}
		return Directory.EnumerateFiles(path, "OpenSSH-Win64-v*.msi").OrderByDescending(File.GetLastWriteTimeUtc).FirstOrDefault();
	}

	private static string? FindInstalledProductCode()
	{
		RegistryView[] array = new RegistryView[2]
		{
			RegistryView.Registry64,
			RegistryView.Registry32
		};
		foreach (RegistryView view in array)
		{
			try
			{
				using RegistryKey registryKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
				using RegistryKey registryKey2 = registryKey.OpenSubKey("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall");
				if (registryKey2 == null)
				{
					continue;
				}
				string[] subKeyNames = registryKey2.GetSubKeyNames();
				foreach (string text in subKeyNames)
				{
					using RegistryKey registryKey3 = registryKey2.OpenSubKey(text);
					string obj = (registryKey3?.GetValue("DisplayName") as string) ?? string.Empty;
					string text2 = (registryKey3?.GetValue("Publisher") as string) ?? string.Empty;
					if (obj.Contains("OpenSSH", StringComparison.OrdinalIgnoreCase) && (text2.Length <= 0 || text2.Contains("Microsoft", StringComparison.OrdinalIgnoreCase)))
					{
						if (Guid.TryParse(text, out var _))
						{
							return text;
						}
						Match match = Regex.Match((registryKey3?.GetValue("UninstallString") as string) ?? string.Empty, "\\{[0-9A-Fa-f-]{36}\\}");
						if (match.Success)
						{
							return match.Value;
						}
					}
				}
			}
			catch
			{
			}
		}
		return null;
	}

	private static void EnsureAdministrator()
	{
		using WindowsIdentity ntIdentity = WindowsIdentity.GetCurrent();
		if (!new WindowsPrincipal(ntIdentity).IsInRole(WindowsBuiltInRole.Administrator))
		{
			throw new UnauthorizedAccessException("Мастер необходимо запустить с правами администратора.");
		}
	}

	private static void ThrowIfFailed(ProcessResult result, string message)
	{
		if (result.ExitCode != 0)
		{
			string combinedOutput = result.CombinedOutput;
			throw new InvalidOperationException((combinedOutput.Length == 0) ? message : (message + "." + Environment.NewLine + combinedOutput));
		}
	}

	private void Report(int percent, string step, string message, DeploymentMessageLevel level = DeploymentMessageLevel.Information)
	{
		_progress.Report(new DeploymentProgress(percent, step, message, level));
	}
}
