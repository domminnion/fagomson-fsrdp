using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using System.Runtime.InteropServices;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static class WindowsFsrdpProfileService
{
	private sealed class PortableConnectionProfile
	{
		public int FormatVersion { get; init; }

		public string Id { get; init; } = string.Empty;

		public string Name { get; init; } = string.Empty;

		public int TransportMode { get; init; }

		public string SshHost { get; init; } = string.Empty;

		public int SshPort { get; init; }

		public string Username { get; init; } = string.Empty;

		public int Authentication { get; init; }

		public string PrivateKeyPath { get; init; } = string.Empty;

		public string SshKeyId { get; init; } = string.Empty;

		public string ProtectedSshPassword { get; init; } = string.Empty;

		public string PortableProtectedSshPassword { get; init; } = string.Empty;

		public bool RememberSshPassword { get; init; }

		public bool RdpEnabled { get; init; }

		public string DestinationHost { get; init; } = "127.0.0.1";

		public int DestinationPort { get; init; } = 3389;

		public string RdpUsername { get; init; } = string.Empty;

		public string ProtectedRdpPassword { get; init; } = string.Empty;

		public string PortableCredentialKeyId { get; init; } = string.Empty;

		public string PortableCredentialKey { get; init; } = string.Empty;

		public string PortableProtectedRdpPassword { get; init; } = string.Empty;

		public bool RememberRdpPassword { get; init; }

		public int LocalPort { get; init; }

		public int ProbeTimeoutSeconds { get; init; } = 1;

		public int SshTimeoutSeconds { get; init; } = 2;

		public bool FullScreen { get; init; } = true;

		public bool RedirectClipboard { get; init; } = true;

		public bool RedirectPrinters { get; init; }

		public bool RedirectSmartCards { get; init; }

		public int RdpAudioMode { get; init; }

		public bool AutoReconnectRdp { get; init; } = true;

		public string LastSuccessfulIp { get; init; } = string.Empty;

		public string BitviseSourceProfilePath { get; init; } = string.Empty;

		public PortableManagedSshAccessState ManagedSshAccess { get; init; } = new PortableManagedSshAccessState();
	}

	private sealed class PortableManagedSshAccessState
	{
		public string ServerPlatform { get; init; } = string.Empty;

		public string KeyTag { get; init; } = string.Empty;

		public string KeyFingerprint { get; init; } = string.Empty;

		public string AuthorizedKeysPath { get; init; } = string.Empty;

		public string AuthorizedKeysBackupPath { get; init; } = string.Empty;

		public bool AuthorizedKeysFileCreated { get; init; }

		public int PreviousAuthentication { get; init; } = 1;

		public string PreviousPrivateKeyPath { get; init; } = string.Empty;

		public string SshConfigPath { get; init; } = string.Empty;

		public string SshConfigBackupPath { get; init; } = string.Empty;

		public bool? PreviousPasswordAuthenticationEnabled { get; init; }

		public bool? PasswordAuthenticationEnabled { get; init; }

		public DateTime? LastChangedUtc { get; init; }
	}

	private const string TransferDirectoryName = "FSRDP-Profile-Transfer";

	public static async Task<WindowsPreparedFsrdpProfile> CreateAsync(WindowsFsrdpProfileRequest request, CancellationToken cancellationToken)
	{
		string profileId = Guid.NewGuid().ToString("N");
		string keyTag = "fsrdp:" + profileId;
		string accountSid = ResolveAccountSid(request.UserName);
        if (request.ExpectedUserSid.Length > 0 && !accountSid.Equals(request.ExpectedUserSid, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The selected account changed before package preparation.");
        WindowsUserAccountActions.RequireTarget(request.UserName, accountSid);
        await WindowsPersonalSshAccess.RequireAccountConfigurationAsync(
            Path.Combine(Path.GetDirectoryName(request.SshKeygenPath)!, "sshd.exe"),
            request.SshConfigPath, request.UserName, cancellationToken);
        string userProfileDirectory = await EnsureUserProfileDirectoryAsync(request.UserName, request.Password, accountSid, cancellationToken,
            useNativeCreation: request.KeyIssuanceMode != Models.WindowsKeyIssuanceMode.Replace);
		WindowsPackageStorage.CreateProtectedDirectory(WindowsPackageStorage.Root);
        string transferDirectory = request.StoreInAdministratorVault
            ? WindowsPackageStorage.AdministratorDirectory(accountSid)
            : Path.Combine(userProfileDirectory, "FSRDP-Profile-Transfer");
		string outputPath = Path.Combine(transferDirectory, "FSRDP-Profile-" + profileId + ".zip");
        string administratorCopyPath = string.Empty;
		string temporaryRoot = Path.Combine(WindowsPackageStorage.Root, ".work-" + profileId);
		string privateKeyPath = Path.Combine(temporaryRoot, "fsrdp-" + profileId);
		string authorizedKeysPath = string.Empty;
		string authorizedKeysBackupPath = string.Empty;
		bool authorizedKeysFileCreated = false;
        WindowsManagedKeyRegistry.Replacement? replacement = null;
		try
		{
            WindowsPackageStorage.RequirePlainPath(transferDirectory);
            if (request.StoreInAdministratorVault) WindowsPackageStorage.CreateProtectedDirectory(transferDirectory);
            else
            {
                Directory.CreateDirectory(transferDirectory);
                await ApplyAclAsync(transferDirectory, accountSid, directory: true, cancellationToken);
            }
            WindowsPackageStorage.CreateProtectedDirectory(temporaryRoot);
			await ApplyAclAsync(temporaryRoot, null, directory: true, cancellationToken);
            await WindowsProfileKeyGenerator.CreateAsync(request.SshKeygenPath, privateKeyPath,
                keyTag, request.KeyPassphrase, cancellationToken, request.KeyGenerationProgress);
            cancellationToken.ThrowIfCancellationRequested();
			string publicKeyPath = privateKeyPath + ".pub";
			if (!File.Exists(privateKeyPath) || !File.Exists(publicKeyPath))
			{
				throw new InvalidOperationException("OpenSSH не создал полный комплект ключей профиля FSRDP.");
			}
			string publicKey = NormalizePublicKey(File.ReadAllText(publicKeyPath), keyTag);
			ProcessResult processResult = await ProcessRunner.RunAsync(request.SshKeygenPath, new string[5] { "-l", "-E", "sha256", "-f", publicKeyPath }, TimeSpan.FromMinutes(1.0), cancellationToken);
			ThrowIfFailed(processResult, "Не удалось определить отпечаток ключа профиля FSRDP");
			string keyFingerprint = ExtractFingerprint(processResult.StandardOutput);
			authorizedKeysPath = ResolveAuthorizedKeysPath(request.SshConfigPath, userProfileDirectory, request.UserName);
            request.KeyGenerationProgress?.Invoke(Fagomson.SshServer.Deploy.Core.Localization.DeployLanguage.Text(
                "Подготовка доступа и резервной копии authorized_keys", "Preparing authorized_keys access and backup"));
            replacement = WindowsManagedKeyRegistry.BeginReplacement(
                authorizedKeysPath, userProfileDirectory, request.UserName, request.BackupDirectory, accountSid);
            WindowsManagedKeyRegistry.CheckIssuanceMode(accountSid, request.KeyIssuanceMode);
            authorizedKeysFileCreated = replacement.AuthorizedKeysFileCreated;
            authorizedKeysBackupPath = replacement.AuthorizedKeysBackupPath;
            request.KeyGenerationProgress?.Invoke(Fagomson.SshServer.Deploy.Core.Localization.DeployLanguage.Text(
                "Подготовка ZIP-комплекта", "Preparing ZIP package"));
            ExportPackage(request, profileId, keyTag, keyFingerprint, authorizedKeysPath, authorizedKeysBackupPath,
                authorizedKeysFileCreated, privateKeyPath, publicKeyPath, outputPath, temporaryRoot);
            if (request.CopyToAdministratorVault && !request.StoreInAdministratorVault)
            {
                request.KeyGenerationProgress?.Invoke(Fagomson.SshServer.Deploy.Core.Localization.DeployLanguage.Text(
                    "Сохранение копии в хранилище администратора", "Saving an administrator-vault copy"));
                var administratorDirectory = WindowsPackageStorage.AdministratorDirectory(accountSid);
                WindowsPackageStorage.CreateProtectedDirectory(administratorDirectory);
                administratorCopyPath = Path.Combine(administratorDirectory, Path.GetFileName(outputPath));
                // Copy the exact completed ZIP while it is still private and before replacing the old key.
                WindowsPackageStorage.PublishPrivatePackage(outputPath, administratorCopyPath);
                request.KeyGenerationProgress?.Invoke(Fagomson.SshServer.Deploy.Core.Localization.DeployLanguage.Text(
                    "Проверка двух копий нового комплекта", "Checking both copies of the new package"));
                if (WindowsPackagePortService.Digest(WindowsPackagePortService.ReadBytes(outputPath)) !=
                    WindowsPackagePortService.Digest(WindowsPackagePortService.ReadBytes(administratorCopyPath)))
                    throw new IOException(Fagomson.SshServer.Deploy.Core.Localization.DeployLanguage.Text(
                        "Копии нового комплекта не совпадают. Прежний ключ не заменялся.",
                        "The new package copies do not match. The previous key was not replaced."));
            }
            cancellationToken.ThrowIfCancellationRequested();
            request.KeyGenerationProgress?.Invoke(Fagomson.SshServer.Deploy.Core.Localization.DeployLanguage.Text(
                "Установка нового SSH-ключа", "Installing the new SSH key"));
            WindowsUserAccountActions.RequireTarget(request.UserName, accountSid);
            WindowsClientKeyPolicy.MarkManaged([accountSid]);
            replacement.StartMutation();
            InstallManagedKey(authorizedKeysPath, publicKey, keyTag, request.BackupDirectory);
            if (request.KeyIssuanceMode == Models.WindowsKeyIssuanceMode.Replace)
                WindowsManagedKeyRegistry.ReplacePreviousKeys(authorizedKeysPath, keyTag, request.UserName, request.MigrateLegacySharedKeys);
            else
                WindowsManagedKeyRegistry.AddPersonalKey(authorizedKeysPath, keyTag, request.UserName, accountSid, request.KeyIssuanceMode);
            await ApplyAclAsync(authorizedKeysPath, IsAdministratorsAuthorizedKeys(authorizedKeysPath) ? null : accountSid, directory: false, cancellationToken);
            if (!request.StoreInAdministratorVault)
            {
                request.KeyGenerationProgress?.Invoke(Fagomson.SshServer.Deploy.Core.Localization.DeployLanguage.Text(
                    "Предоставление пользователю доступа к комплекту", "Granting the user access to the package"));
                await ApplyAclAsync(outputPath, accountSid, directory: false, cancellationToken);
            }
			return new WindowsPreparedFsrdpProfile
			{
				KeyReplacement = replacement,
                StoredInAdministratorVault = request.StoreInAdministratorVault,
                AdministratorCopyPath = administratorCopyPath,
                UserSid = accountSid,
                ProfileId = profileId,
				KeyTag = keyTag,
				KeyFingerprint = keyFingerprint,
				AuthorizedKeysPath = authorizedKeysPath,
				AuthorizedKeysBackupPath = authorizedKeysBackupPath,
				AuthorizedKeysFileCreated = authorizedKeysFileCreated,
				ProfileTransferPath = outputPath,
				UserProfileDirectory = userProfileDirectory
			};
		}
		catch
		{
			replacement?.Rollback();
			TryDelete(outputPath);
            if (administratorCopyPath.Length > 0) TryDelete(administratorCopyPath);
			TryDeleteEmptyDirectory(transferDirectory);
			throw;
		}
		finally
		{
            request.KeyPassphrase = string.Empty;
			try
			{
				if (Directory.Exists(temporaryRoot))
				{
					Directory.Delete(temporaryRoot, recursive: true);
				}
			}
			catch
			{
			}
		}
	}

	public static void Rollback(WindowsPreparedFsrdpProfile profile)
	{
        if (profile.KeyReplacement?.IsCommitted == true) return;
		if (profile.KeyReplacement is not null) profile.KeyReplacement.Rollback();
        else TryRestoreAuthorizedKeys(profile.AuthorizedKeysPath, profile.AuthorizedKeysBackupPath, profile.AuthorizedKeysFileCreated);
		TryDelete(profile.ProfileTransferPath);
        if (profile.AdministratorCopyPath.Length > 0) TryDelete(profile.AdministratorCopyPath);
		string directoryName = Path.GetDirectoryName(profile.ProfileTransferPath);
		if (!string.IsNullOrWhiteSpace(directoryName))
		{
			TryDeleteEmptyDirectory(directoryName);
		}
	}

	public static WindowsManagedProfileCleanupResult RemoveManagedArtifacts(string profileId, string keyTag, string authorizedKeysPath, bool authorizedKeysFileCreated, string profileTransferPath, string userProfileDirectory)
	{
		List<string> list = new List<string>();
		bool flag = false;
		bool profilePackageRemoved = false;
		try
		{
			if (!string.IsNullOrWhiteSpace(profileId) && string.Equals(keyTag, "fsrdp:" + profileId, StringComparison.Ordinal) && IsExpectedAuthorizedKeysPath(authorizedKeysPath, userProfileDirectory) && File.Exists(authorizedKeysPath))
			{
				List<string> list2 = File.ReadAllLines(authorizedKeysPath).ToList();
				List<string> list3 = list2.Where((string line) => !HasExactTag(line, keyTag)).ToList();
				flag = list3.Count != list2.Count;
				if (flag)
				{
					if (authorizedKeysFileCreated && list3.All(string.IsNullOrWhiteSpace))
					{
						File.Delete(authorizedKeysPath);
						string directoryName = Path.GetDirectoryName(authorizedKeysPath);
						if (!string.IsNullOrWhiteSpace(directoryName))
						{
							TryDeleteEmptyDirectory(directoryName);
						}
					}
					else
					{
						WriteLines(authorizedKeysPath, list3);
					}
				}
			}
			else if (!string.IsNullOrWhiteSpace(authorizedKeysPath))
			{
				list.Add("Путь к authorized_keys не прошёл безопасную проверку; файл сохранён без изменений.");
			}
		}
		catch (Exception ex)
		{
			list.Add("Управляемый ключ не удалён: " + ex.Message);
		}
		try
		{
			if (IsExpectedTransferPath(profileTransferPath, userProfileDirectory, profileId))
			{
				if (File.Exists(profileTransferPath))
				{
					File.Delete(profileTransferPath);
					profilePackageRemoved = true;
				}
				string directoryName2 = Path.GetDirectoryName(profileTransferPath);
				if (!string.IsNullOrWhiteSpace(directoryName2))
				{
					TryDeleteEmptyDirectory(directoryName2);
				}
			}
			else if (!string.IsNullOrWhiteSpace(profileTransferPath))
			{
				list.Add("Путь к одноразовому ZIP не прошёл безопасную проверку; файл сохранён.");
			}
		}
		catch (Exception ex2)
		{
			list.Add("Одноразовый ZIP-профиль не удалён: " + ex2.Message);
		}
		return new WindowsManagedProfileCleanupResult
		{
			ProfilePackageRemoved = profilePackageRemoved,
			ManagedKeyRemoved = flag,
			Warnings = list
		};
	}


    internal static async Task<string> EnsureUserProfileDirectoryAsync(
        string userName, string password, string accountSid, CancellationToken cancellationToken, bool useNativeCreation = false)
    {
        if (Environment.UserInteractive && !useNativeCreation)
            return await EnsureInteractiveUserProfileDirectoryAsync(userName, password, accountSid, cancellationToken);

        // SSH/service execution must not depend on starting a process on another user's desktop.
        return await Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            RequireProfileAccount(userName, accountSid);
            var existing = ReadProfileDirectory(accountSid);
            if (!string.IsNullOrWhiteSpace(existing))
            {
                WindowsPackageStorage.RequirePlainPath(existing);
                Directory.CreateDirectory(existing);
                return existing;
            }

            // The Windows 7 userenv RPC contract requires the MAX_PATH-sized buffer.
            var buffer = new StringBuilder(260);
            var result = CreateUserProfile(accountSid, userName, buffer, (uint)buffer.Capacity);
            const int alreadyExists = unchecked((int)0x800700B7);
            if (result != 0 && result != alreadyExists)
                throw new InvalidOperationException(DeployLanguage.Text(
                    $"Windows не смогла подготовить профиль пользователя (код 0x{result:X8}).",
                    $"Windows could not prepare the user profile (code 0x{result:X8})."),
                    Marshal.GetExceptionForHR(result));

            // Native profile creation cannot be cancelled midway. The caller rolls back
            // the registered SID/path if cancellation arrived while Windows was working.
            cancellationToken.ThrowIfCancellationRequested();
            RequireProfileAccount(userName, accountSid);
            var registered = ReadProfileDirectory(accountSid);
            if (string.IsNullOrWhiteSpace(registered) || !Directory.Exists(registered))
                throw new InvalidOperationException(DeployLanguage.Text(
                    "Windows не зарегистрировала готовый профиль пользователя.",
                    "Windows did not register a ready user profile."));
            if (result == 0 && (buffer.Length == 0 ||
                !Path.GetFullPath(registered).TrimEnd('\\').Equals(
                    Path.GetFullPath(buffer.ToString()).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)))
                throw new InvalidOperationException(DeployLanguage.Text(
                    "Путь созданного профиля не совпадает с регистрацией Windows.",
                    "The created profile path does not match its Windows registration."));
            WindowsPackageStorage.RequirePlainPath(registered);
            return registered;
        }, CancellationToken.None).ConfigureAwait(false);
    }

    private static async Task<string> EnsureInteractiveUserProfileDirectoryAsync(string userName, string password, string accountSid, CancellationToken cancellationToken)
	{
		string text = ReadProfileDirectory(accountSid);
		if (!string.IsNullOrWhiteSpace(text))
		{
			Directory.CreateDirectory(text);
			return text;
		}
		using Process process = new Process
		{
			StartInfo = new ProcessStartInfo
			{
				FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
				Arguments = "/d /c exit 0",
				WorkingDirectory = Environment.SystemDirectory,
				UseShellExecute = false,
				CreateNoWindow = true,
				UserName = userName,
				Domain = Environment.MachineName,
				PasswordInClearText = password,
				LoadUserProfile = true
			}
		};
		if (!process.Start())
		{
			throw new InvalidOperationException("Windows не смогла запустить подготовку профиля пользователя.");
		}
		await process.WaitForExitAsync(cancellationToken);
		if (process.ExitCode != 0)
		{
			throw new InvalidOperationException("Подготовка профиля пользователя завершилась с кодом " + process.ExitCode + ".");
		}
		string text2 = ReadProfileDirectory(accountSid);
		if (string.IsNullOrWhiteSpace(text2))
		{
			throw new InvalidOperationException("Windows выполнила вход, но не зарегистрировала профиль пользователя.");
		}
		Directory.CreateDirectory(text2);
		return text2;
	}

    private static void RequireProfileAccount(string userName, string expectedSid)
    {
        if (!WindowsAccountService.GetAccountSid(userName).Equals(expectedSid, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException(DeployLanguage.Text(
                "Учётная запись изменилась; подготовка профиля остановлена.",
                "The account changed; profile preparation stopped."));
    }

    [DllImport("userenv.dll", EntryPoint = "CreateProfile", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int CreateUserProfile(string sid, string userName, StringBuilder profilePath, uint pathLength);

	internal static string ReadProfileDirectory(string accountSid)
	{
		using RegistryKey registryKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
		using RegistryKey registryKey2 = registryKey.OpenSubKey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\" + accountSid, writable: false);
		string text = registryKey2?.GetValue("ProfileImagePath") as string;
		return string.IsNullOrWhiteSpace(text) ? string.Empty : Environment.ExpandEnvironmentVariables(text);
	}

	private static string ResolveAccountSid(string userName)
	{
		return ((SecurityIdentifier)new NTAccount(Environment.MachineName, userName).Translate(typeof(SecurityIdentifier))).Value;
	}

	private static string ResolveAuthorizedKeysPath(string sshConfigPath, string userProfileDirectory, string userName)
	{
        WindowsPersonalSshAccess.RequirePersonalPolicy(sshConfigPath);
        return Path.Combine(userProfileDirectory, ".ssh", "authorized_keys");
	}

	private static string InstallManagedKey(string authorizedKeysPath, string publicKey, string keyTag, string backupDirectory)
	{
		Directory.CreateDirectory(Path.GetDirectoryName(authorizedKeysPath) ?? throw new InvalidOperationException("Не удалось определить каталог authorized_keys."));
		bool num = File.Exists(authorizedKeysPath);
		string text = string.Empty;
		if (num)
		{
			string text2 = Path.Combine(backupDirectory, "profile-key");
			Directory.CreateDirectory(text2);
			text = Path.Combine(text2, Path.GetFileName(authorizedKeysPath) + ".before-fsrdp");
			File.Copy(authorizedKeysPath, text, overwrite: true);
		}
		List<string> list = (num ? File.ReadAllLines(authorizedKeysPath).ToList() : new List<string>());
		List<string> list2 = list.Where((string line) => HasExactTag(line, keyTag)).ToList();
		if (list2.Count > 0 && list2.Any((string line) => !HasSameKey(line, publicKey)))
		{
			throw new InvalidOperationException("В authorized_keys уже есть другая запись с идентификатором создаваемого профиля.");
		}
		if (!list.Any((string line) => HasSameKey(line, publicKey)))
		{
			list.Add(publicKey);
		}
		WriteLines(authorizedKeysPath, list);
		return text;
	}

	internal static void ExportPackage(WindowsFsrdpProfileRequest request, string profileId, string keyTag, string keyFingerprint, string authorizedKeysPath, string authorizedKeysBackupPath, bool authorizedKeysFileCreated, string privateKeyPath, string publicKeyPath, string outputPath, string temporaryRoot)
	{
		string text = Path.Combine(temporaryRoot, "content");
		string text2 = Path.Combine(text, "Keys");
		Directory.CreateDirectory(text2);
		string text3 = "fsrdp-" + profileId;
		File.Copy(privateKeyPath, Path.Combine(text2, text3), overwrite: true);
		File.Copy(publicKeyPath, Path.Combine(text2, text3 + ".pub"), overwrite: true);
		PortableConnectionProfile portableConnectionProfile = new PortableConnectionProfile
		{
			FormatVersion = 5,
			Id = profileId,
			Name = request.DisplayName,
			SshHost = request.SshHost,
			SshPort = request.SshPort,
			Username = request.UserName,
			PrivateKeyPath = "Keys/" + text3,
			RdpEnabled = request.RdpEnabled,
			DestinationPort = 3389,
			RdpUsername = request.UserName,
			ManagedSshAccess = new PortableManagedSshAccessState
			{
				ServerPlatform = "Windows",
				KeyTag = keyTag,
				KeyFingerprint = keyFingerprint,
				AuthorizedKeysPath = authorizedKeysPath,
				AuthorizedKeysBackupPath = authorizedKeysBackupPath,
				AuthorizedKeysFileCreated = authorizedKeysFileCreated,
				PreviousAuthentication = 1,
				SshConfigPath = request.SshConfigPath,
				SshConfigBackupPath = request.SshConfigBackupPath,
				PreviousPasswordAuthenticationEnabled = request.PasswordAuthenticationEnabled,
				PasswordAuthenticationEnabled = request.PasswordAuthenticationEnabled,
				LastChangedUtc = DateTime.UtcNow
			}
		};
		JsonSerializerOptions options = new JsonSerializerOptions
		{
			WriteIndented = true
		};
		File.WriteAllText(Path.Combine(text, "profile.json"), JsonSerializer.Serialize(new PortableConnectionProfile[1] { portableConnectionProfile }, options), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
		File.WriteAllText(Path.Combine(text, "package.json"), JsonSerializer.Serialize(new
		{
			Format = "FSRDP.ProfilePackage",
			Version = 2
		}, options), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
		File.WriteAllText(Path.Combine(text, "SERVER-INFO.txt"), BuildServerInfo(request, keyFingerprint), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
		string text4 = Path.Combine(temporaryRoot, "profile.zip");
		ZipFile.CreateFromDirectory(text, text4, CompressionLevel.Optimal, includeBaseDirectory: false);
        request.KeyGenerationProgress?.Invoke(Fagomson.SshServer.Deploy.Core.Localization.DeployLanguage.Text(
            "Сохранение ZIP-комплекта с ограниченными правами", "Saving the ZIP package with restricted permissions"));
		WindowsPackageStorage.PublishPrivatePackage(text4, outputPath);
	}

	private static string BuildServerInfo(WindowsFsrdpProfileRequest request, string keyFingerprint)
	{
        var protection = request.KeyPassphrase.Length > 0
            ? "encrypted with a passphrase; passphrase is not included"
            : "not encrypted with a passphrase";
		return $"Fagomson FSRDP server profile\n\nServer: {request.DisplayName}\nOperating system: Windows\nSSH endpoint: {request.SshHost}:{request.SshPort}\nSSH user: {request.UserName}\nSSH host key: {request.HostKeyFingerprint}\nProfile key: {keyFingerprint}\nPrivate key: {protection}\nRDP inside tunnel: 127.0.0.1:3389\nRDP password: not included; enter it in FSRDP\n\nThe automatically selected SSH address may be local. Edit the host or external port in FSRDP before connecting from another network.\nTreat this ZIP file as a private SSH key. Do not send it through an untrusted channel." + Environment.NewLine;
	}

	internal static async Task ApplyAclAsync(string path, string? userSid, bool directory, CancellationToken cancellationToken)
	{
		string text = (directory ? ":(OI)(CI)F" : ":F");
		List<string> list = new List<string> { path, "/inheritance:r", "/grant:r" };
		if (!string.IsNullOrWhiteSpace(userSid))
		{
			list.Add("*" + userSid + text);
		}
		list.Add("*S-1-5-18" + text);
		list.Add("*S-1-5-32-544" + text);
		ThrowIfFailed(await ProcessRunner.RunAsync(Path.Combine(Environment.SystemDirectory, "icacls.exe"), list, TimeSpan.FromMinutes(1.0), cancellationToken), "Не удалось ограничить права на профиль FSRDP");
	}

	internal static string NormalizePublicKey(string value, string keyTag)
	{
		string[] array = value.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
		if (array.Length < 2 || !array[0].StartsWith("ssh-", StringComparison.Ordinal))
		{
			throw new InvalidDataException("OpenSSH создал некорректный публичный ключ профиля.");
		}
		return array[0] + " " + array[1] + " " + keyTag;
	}

	internal static string ExtractFingerprint(string output)
	{
		Match match = Regex.Match(output, "SHA256:[A-Za-z0-9+/=]+");
		if (!match.Success)
		{
			throw new InvalidDataException("В выводе ssh-keygen отсутствует SHA256-отпечаток ключа.");
		}
		return match.Value;
	}

	private static bool HasSameKey(string line, string publicKey)
	{
		string[] array = line.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
		string[] array2 = publicKey.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
		if (array.Length >= 2 && array2.Length >= 2 && string.Equals(array[0], array2[0], StringComparison.Ordinal))
		{
			return string.Equals(array[1], array2[1], StringComparison.Ordinal);
		}
		return false;
	}

	private static bool HasExactTag(string line, string keyTag)
	{
		string[] array = line.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
		if (array.Length >= 3)
		{
			return string.Equals(array[^1], keyTag, StringComparison.Ordinal);
		}
		return false;
	}

	private static void WriteLines(string path, IReadOnlyCollection<string> lines)
	{
		string contents = ((lines.Count == 0) ? string.Empty : (string.Join(Environment.NewLine, lines) + Environment.NewLine));
		File.WriteAllText(path, contents, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
	}

	private static bool IsExpectedAuthorizedKeysPath(string path, string userProfileDirectory)
	{
		if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(userProfileDirectory))
		{
			return false;
		}
		string right = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ssh", "administrators_authorized_keys");
		string right2 = Path.Combine(userProfileDirectory, ".ssh", "authorized_keys");
		if (!SamePath(path, right))
		{
			return SamePath(path, right2);
		}
		return true;
	}

	private static bool IsAdministratorsAuthorizedKeys(string path)
	{
		string right = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ssh", "administrators_authorized_keys");
		return SamePath(path, right);
	}

	private static bool IsExpectedTransferPath(string path, string userProfileDirectory, string profileId)
	{
		if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(userProfileDirectory) || string.IsNullOrWhiteSpace(profileId))
		{
			return false;
		}
		string right = Path.Combine(userProfileDirectory, "FSRDP-Profile-Transfer", "FSRDP-Profile-" + profileId + ".zip");
		return SamePath(path, right);
	}

	private static bool SamePath(string left, string right)
	{
		return string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(left)), Path.TrimEndingDirectorySeparator(Path.GetFullPath(right)), StringComparison.OrdinalIgnoreCase);
	}

	private static void TryRestoreAuthorizedKeys(string path, string backupPath, bool fileCreated)
	{
		try
		{
			if (!string.IsNullOrWhiteSpace(path))
			{
				if (!string.IsNullOrWhiteSpace(backupPath) && File.Exists(backupPath))
				{
					Directory.CreateDirectory(Path.GetDirectoryName(path));
					File.Copy(backupPath, path, overwrite: true);
				}
				else if (fileCreated && File.Exists(path))
				{
					File.Delete(path);
				}
			}
		}
		catch
		{
		}
	}

	private static void TryDelete(string path)
	{
		try
		{
			if (!string.IsNullOrWhiteSpace(path) && File.Exists(path))
			{
				File.Delete(path);
			}
		}
		catch
		{
		}
	}

	private static void TryDeleteEmptyDirectory(string path)
	{
		try
		{
			if (Directory.Exists(path) && !Directory.EnumerateFileSystemEntries(path).Any())
			{
				Directory.Delete(path);
			}
		}
		catch
		{
		}
	}

	private static void ThrowIfFailed(ProcessResult result, string message)
	{
		if (result.ExitCode == 0)
		{
			return;
		}
		throw new InvalidOperationException(message + " (код " + result.ExitCode + ")" + ((result.CombinedOutput.Length == 0) ? string.Empty : (Environment.NewLine + result.CombinedOutput)));
	}
}

