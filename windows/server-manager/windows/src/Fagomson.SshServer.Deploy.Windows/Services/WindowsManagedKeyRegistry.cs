using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Security.AccessControl;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Models;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record WindowsMonitoredKey(string UserSid, string UserName, string KeyTag, string AuthorizedKeysPath,
    DateTimeOffset IssuedUtc, bool RetirementPending = false);

internal static class WindowsManagedKeyRegistry
{
    public static IReadOnlyList<WindowsMonitoredKey> GetMonitoringKeys() => LoadRegistry().Keys
        .Select(k => new WindowsMonitoredKey(k.UserSid, k.UserName, k.KeyTag, k.AuthorizedKeysPath, k.IssuedUtc,
            k.RetirementPending)).ToArray();
    internal static (bool Registered, bool Active) InspectIssuance(string userName, string sid)
    {
        WindowsUserAccountActions.RequireTarget(userName, sid);
        var keys = LoadRegistry().Keys.Where(key => key.UserSid.Equals(sid, StringComparison.OrdinalIgnoreCase)).ToArray();
        var active = false;
        foreach (var key in keys)
        {
            WindowsPackageStorage.RequirePlainPath(key.AuthorizedKeysPath);
            if (!File.Exists(key.AuthorizedKeysPath)) continue;
            active |= File.ReadLines(key.AuthorizedKeysPath).Any(line =>
                !line.TrimStart().StartsWith('#') && LineHasTag(line, key.KeyTag));
        }
        return (keys.Length > 0, active);
    }

    public static bool LineHasTag(string line, string tag) => string.Equals(GetManagedTag(line), tag, StringComparison.OrdinalIgnoreCase);

	private sealed class ManagedKeyRegistryDocument
	{
		public int SchemaVersion { get; set; } = 1;

		public List<ManagedKeyRecord> Keys { get; set; } = new List<ManagedKeyRecord>();
	}

	private sealed class ManagedKeyRecord
	{
		public string UserSid { get; set; } = string.Empty;

		public string UserName { get; set; } = string.Empty;

		public string KeyTag { get; set; } = string.Empty;

		public string AuthorizedKeysPath { get; set; } = string.Empty;

		public DateTimeOffset IssuedUtc { get; set; }
        public bool RetirementPending { get; set; }
	}

	private static readonly Regex ManagedTagPattern = new Regex("^fsrdp:[0-9a-f]{32}$", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    internal static string StoragePath => RegistryPath;

    // Called while the package writer lock is held.
    internal static void CheckIssuanceMode(string sid, WindowsKeyIssuanceMode mode)
    {
        var current = LoadRegistry().Keys.Where(key => key.UserSid.Equals(sid, StringComparison.OrdinalIgnoreCase)).ToArray();
        CheckIssuanceMode(current.Length, current.Any(key => key.RetirementPending), mode);
    }

    internal static void CheckIssuanceMode(int registeredCount, bool retirementPending, WindowsKeyIssuanceMode mode)
    {
        if (retirementPending)
            throw new InvalidOperationException(DeployLanguage.Text(
                "Сначала завершите начатую смену ключа.", "Finish the pending key change first."));
        if ((mode == WindowsKeyIssuanceMode.FirstIssue && registeredCount != 0) ||
            (mode == WindowsKeyIssuanceMode.StageReplacement && registeredCount == 0))
            throw new InvalidOperationException(DeployLanguage.Text(
                "Список ключей изменился. Обновите данные пользователя.", "The key list changed. Refresh the account."));
    }

    internal static void AddPersonalKey(string path, string tag, string userName, string sid, WindowsKeyIssuanceMode mode)
    {
        WindowsUserAccountActions.RequireTarget(userName, sid);
        var registry = LoadRegistry();
        if (mode == WindowsKeyIssuanceMode.StageReplacement)
        {
            foreach (var old in registry.Keys.Where(key => key.UserSid.Equals(sid, StringComparison.OrdinalIgnoreCase)))
                old.RetirementPending = true;
        }
        registry.Keys.Add(new ManagedKeyRecord
        {
            UserSid = sid, UserName = userName, KeyTag = tag, AuthorizedKeysPath = Path.GetFullPath(path),
            IssuedUtc = DateTimeOffset.UtcNow
        });
        SaveRegistry(registry);
    }

    internal static void FinishPersonalKeyChange(string userName, string sid)
    {
        WindowsManagerOwnership.RequireOwner();
        WindowsUserAccountActions.RequireTarget(userName, sid);
        WindowsPersonalSshAccess.RequirePersonalPolicy(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ssh", "sshd_config"));
        var registered = LoadRegistry().Keys.Where(key => key.UserSid.Equals(sid, StringComparison.OrdinalIgnoreCase)).ToArray();
        var current = registered.SingleOrDefault(key => !key.RetirementPending);
        if (current is null || !registered.Any(key => key.RetirementPending))
            throw new InvalidOperationException(DeployLanguage.Text(
                "Для пользователя нет ожидающей смены ключа.", "There is no pending key change for this account."));
        var profile = WindowsFsrdpProfileService.ReadProfileDirectory(sid);
        var backup = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Fagomson", "SSHServerDeploy", "Backups", "key-change-" + Guid.NewGuid().ToString("N"));
        var change = BeginReplacement(current.AuthorizedKeysPath, profile, userName, backup, sid);
        try
        {
            WindowsUserAccountActions.RequireTarget(userName, sid);
            var registry = LoadRegistry();
            var keys = registry.Keys.Where(key => key.UserSid.Equals(sid, StringComparison.OrdinalIgnoreCase)).ToArray();
            if (!registered.Select(KeyVersion).SequenceEqual(keys.Select(KeyVersion)) ||
                !File.Exists(current.AuthorizedKeysPath) ||
                !File.ReadLines(current.AuthorizedKeysPath).Any(line =>
                    !line.TrimStart().StartsWith('#') && LineHasTag(line, current.KeyTag)))
                throw new InvalidOperationException(DeployLanguage.Text(
                    "Список ключей изменился или новый ключ отсутствует. Прежние ключи сохранены.",
                    "The key list changed or the new key is missing. Previous keys were kept."));
            change.StartMutation();
            foreach (var old in keys.Where(key => key.RetirementPending)
                .GroupBy(key => Path.GetFullPath(key.AuthorizedKeysPath), StringComparer.OrdinalIgnoreCase))
                RemoveTrackedKeys(old.Key, old.Select(key => key.KeyTag), current.AuthorizedKeysPath, current.KeyTag);
            registry.Keys.RemoveAll(key => key.UserSid.Equals(sid, StringComparison.OrdinalIgnoreCase) && key.RetirementPending);
            SaveRegistry(registry);
            change.Commit();
        }
        catch { change.Rollback(); throw; }

        static (string, string, bool) KeyVersion(ManagedKeyRecord key) =>
            (key.KeyTag, key.AuthorizedKeysPath, key.RetirementPending);
    }

    internal static (bool Registered, bool Pending) KeyChangeState(string sid)
    {
        try
        {
            var keys = LoadRegistry().Keys.Where(key => key.UserSid.Equals(sid, StringComparison.OrdinalIgnoreCase)).ToArray();
            return (keys.Length > 0, keys.Any(key => key.RetirementPending));
        }
        catch { return default; }
    }

	private static readonly string RegistryPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Fagomson", "SSHServerManager", "managed-fsrdp-keys.json");

	public static void ReplacePreviousKeys(string authorizedKeysPath, string currentKeyTag, string userName, bool migrateLegacySharedKeys)
	{
		if (migrateLegacySharedKeys) throw new InvalidOperationException("Use the explicit personal SSH migration; unassigned shared keys are never deleted automatically.");
		if (string.IsNullOrWhiteSpace(authorizedKeysPath) || string.IsNullOrWhiteSpace(currentKeyTag) || string.IsNullOrWhiteSpace(userName))
		{
			throw new ArgumentException("Параметры реестра управляемых ключей не заполнены.");
		}
		string sid = ResolveSid(userName);
        WindowsUserAccountActions.RequireTarget(userName, sid);
		ManagedKeyRegistryDocument managedKeyRegistryDocument = LoadRegistry();
		string currentFullPath = Path.GetFullPath(authorizedKeysPath);
		bool num = string.Equals(Path.GetFileName(currentFullPath), "administrators_authorized_keys", StringComparison.OrdinalIgnoreCase);
		ManagedKeyRecord[] source = managedKeyRegistryDocument.Keys.Where((ManagedKeyRecord item) => string.Equals(item.UserSid, sid, StringComparison.OrdinalIgnoreCase)).ToArray();
		// Registered keys for this SID are retired in every allowed key file, including role changes.
        foreach (var group in source.GroupBy(item => Path.GetFullPath(item.AuthorizedKeysPath), StringComparer.OrdinalIgnoreCase))
            RemoveTrackedKeys(group.Key, group.Select(item => item.KeyTag), currentFullPath, currentKeyTag);
        if (num)
        {
            if (migrateLegacySharedKeys)
                RemoveUnregisteredSharedKeys(currentFullPath, currentKeyTag, managedKeyRegistryDocument);
        }
        else RemoveAllOtherManagedKeys(currentFullPath, currentKeyTag);
        managedKeyRegistryDocument.Keys.RemoveAll(item => item.UserSid.Equals(sid, StringComparison.OrdinalIgnoreCase));
		if (!managedKeyRegistryDocument.Keys.Any((ManagedKeyRecord item) => string.Equals(item.UserSid, sid, StringComparison.OrdinalIgnoreCase) && string.Equals(item.KeyTag, currentKeyTag, StringComparison.OrdinalIgnoreCase) && string.Equals(Path.GetFullPath(item.AuthorizedKeysPath), currentFullPath, StringComparison.OrdinalIgnoreCase)))
		{
			managedKeyRegistryDocument.Keys.Add(new ManagedKeyRecord
			{
				UserSid = sid,
				UserName = userName,
				KeyTag = currentKeyTag,
				AuthorizedKeysPath = currentFullPath,
				IssuedUtc = DateTimeOffset.UtcNow
			});
		}
		SaveRegistry(managedKeyRegistryDocument);
	}

    // Hold one cross-process writer lock through package publication and caller commit.
    public static Replacement BeginReplacement(string currentPath, string userProfile, string userName,
        string backupDirectory, string? expectedSid = null)
    {
        var gate = WindowsPackageStorage.AcquireMutationLock();
        try
        {
            var sid = expectedSid ?? ResolveSid(userName);
            WindowsUserAccountActions.RequireTarget(userName, sid);
            if (!Path.GetFullPath(WindowsFsrdpProfileService.ReadProfileDirectory(sid))
                    .Equals(Path.GetFullPath(userProfile), StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("The registered user profile changed.");
            var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                Path.GetFullPath(Path.Combine(userProfile, ".ssh", "authorized_keys")),
                Path.GetFullPath(GetSharedAdministratorsPath())
            };
            var paths = LoadRegistry().Keys.Where(k => k.UserSid.Equals(sid, StringComparison.OrdinalIgnoreCase))
                .Select(k => Path.GetFullPath(k.AuthorizedKeysPath)).Append(Path.GetFullPath(currentPath))
                .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            if (paths.Any(path => !allowed.Contains(path)))
                throw new InvalidOperationException("A registered key path is outside the account's authorized key locations.");
            return new Replacement(gate, paths, currentPath, backupDirectory);
        }
        catch { gate.Dispose(); throw; }
    }

    internal sealed class Replacement
    {
        private readonly FileStream _gate;
        private readonly WindowsKeyFileAccessScope _access;
        private readonly string _currentPath;
        private readonly Dictionary<string, byte[]?> _before = new(StringComparer.OrdinalIgnoreCase);
        private bool _mutating, _finished;
        public bool IsCommitted { get; private set; }
        public string AuthorizedKeysBackupPath { get; }
        public bool AuthorizedKeysFileCreated { get; }

        internal Replacement(FileStream gate, string[] keyPaths, string currentPath, string backupDirectory)
        {
            _gate = gate;
            _currentPath = Path.GetFullPath(currentPath);
            // Prepare exact key paths before reading backups. The registry JSON is not
            // a user key file and remains subject to its ordinary manager-vault ACL.
            _access = WindowsKeyFileAccessScope.Open(keyPaths);
            try
            {
                foreach (var path in keyPaths.Append(RegistryPath))
                {
                    WindowsPackageStorage.RequirePlainPath(path);
                    if (File.Exists(path) && new FileInfo(path).Length > 8 * 1024 * 1024)
                        throw new IOException("Key metadata is too large for safe replacement.");
                    _before[path] = File.Exists(path) ? File.ReadAllBytes(path) : null;
                }
                var backup = Path.Combine(backupDirectory, "profile-key");
                WindowsPackageStorage.CreateProtectedDirectory(backup);
                AuthorizedKeysFileCreated = _before[_currentPath] is null;
                AuthorizedKeysBackupPath = AuthorizedKeysFileCreated ? "" :
                    Path.Combine(backup, Path.GetFileName(_currentPath) + ".before-fsrdp");
                var index = 0;
                foreach (var entry in _before.Where(p => p.Value is not null))
                {
                    var destination = entry.Key.Equals(_currentPath, StringComparison.OrdinalIgnoreCase)
                        ? AuthorizedKeysBackupPath : Path.Combine(backup, "transaction-" + index++ + ".before");
                    File.WriteAllBytes(destination, entry.Value!);
                }
            }
            catch (Exception error)
            {
                try { _access.Restore(); }
                catch (Exception restoreError) { throw new AggregateException(
                    "Key backup failed and the original permissions could not be fully restored.", error, restoreError); }
                finally { _access.Dispose(); }
                throw;
            }
        }

        public void StartMutation()
        {
            // A separate administrator/editor may have changed content while the ZIP was prepared.
            foreach (var entry in _before)
            {
                WindowsPackageStorage.RequirePlainPath(entry.Key);
                var exists = File.Exists(entry.Key);
                if (entry.Value is null ? exists : !exists || !entry.Value.AsSpan().SequenceEqual(File.ReadAllBytes(entry.Key)))
                    throw new IOException("Key metadata changed during package preparation. No replacement was applied.");
            }
            _mutating = true;
        }

        public void Commit(bool retainLock = false)
        {
            if (_finished) return;
            if (!IsCommitted)
            {
                // Finish permissions before any previous package copies are removed.
                _access.Restore(keepFile: _currentPath);
                IsCommitted = true;
            }
            // Package cleanup must not race another issuance or delivery operation.
            if (!retainLock) Finish();
        }

        private void Finish()
        {
            if (_finished) return;
            _finished = true;
            _before.Clear();
            _access.Dispose();
            _gate.Dispose();
        }

        public void Rollback()
        {
            if (_finished) return;
            var failed = false;
            try
            {
                if (_mutating)
                {
                    // Commit may have restored some ACLs before a later restoration failed.
                    try { _access.GrantForRollback(); }
                    catch { failed = true; }
                    foreach (var entry in _before)
                    {
                        try
                        {
                            WindowsPackageStorage.RequirePlainPath(entry.Key);
                            if (entry.Value is null) { if (File.Exists(entry.Key)) File.Delete(entry.Key); }
                            else File.WriteAllBytes(entry.Key, entry.Value);
                        }
                        catch { failed = true; }
                    }
                }
            }
            finally
            {
                try { _access.Restore(); }
                catch { failed = true; }
                Finish();
            }
            if (failed)
                throw new IOException(Fagomson.SshServer.Deploy.Core.Localization.DeployLanguage.Text(
                    "Не удалось полностью восстановить прежние ключи или права доступа. Новый ZIP сохранён для восстановления. Проверьте резервные копии profile-key; повторный выпуск автоматически не выполняется.",
                    "Previous keys or permissions could not be fully restored. The new ZIP was kept for recovery. Review the profile-key backups; issuance is not retried automatically."));
        }
    }

    internal static void RelocateSharedKeys(IReadOnlyList<WindowsMonitoredKey> migrated)
    {
        WindowsManagerOwnership.RequireOwner();
        var registry = LoadRegistry();
        var shared = Path.GetFullPath(GetSharedAdministratorsPath());
        foreach (var key in migrated)
        {
            if (!ManagedTagPattern.IsMatch(key.KeyTag) || ResolveSid(key.UserName) != key.UserSid)
                throw new InvalidDataException("The confirmed SSH key owner changed.");
            var profile = WindowsFsrdpProfileService.ReadProfileDirectory(key.UserSid);
            if (profile.Length == 0 || !Path.GetFullPath(key.AuthorizedKeysPath).Equals(
                Path.GetFullPath(Path.Combine(profile, ".ssh", "authorized_keys")), StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("The personal SSH key path changed.");
            var previous = registry.Keys.Where(item => item.KeyTag.Equals(key.KeyTag, StringComparison.OrdinalIgnoreCase) &&
                Path.GetFullPath(item.AuthorizedKeysPath).Equals(shared, StringComparison.OrdinalIgnoreCase)).ToArray();
            registry.Keys.RemoveAll(item => previous.Contains(item));
            if (!registry.Keys.Any(item => item.UserSid == key.UserSid && item.KeyTag.Equals(key.KeyTag, StringComparison.OrdinalIgnoreCase) &&
                Path.GetFullPath(item.AuthorizedKeysPath).Equals(Path.GetFullPath(key.AuthorizedKeysPath), StringComparison.OrdinalIgnoreCase)))
                registry.Keys.Add(new ManagedKeyRecord { UserSid = key.UserSid, UserName = key.UserName,
                    KeyTag = key.KeyTag, AuthorizedKeysPath = key.AuthorizedKeysPath,
                    RetirementPending = key.RetirementPending || previous.Any(item => item.RetirementPending),
                    IssuedUtc = previous.FirstOrDefault()?.IssuedUtc ?? key.IssuedUtc });
        }
        SaveRegistry(registry);
    }

    internal static byte[] PrepareRotationRegistry(IReadOnlyList<WindowsMonitoredKey> keys)
    {
        WindowsManagerOwnership.RequireOwner();
        var shared = GetSharedAdministratorsPath();
        var affected = keys.Select(key => key.UserSid).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var registry = LoadRegistry();
        registry.Keys.RemoveAll(key => affected.Contains(key.UserSid) ||
            Path.GetFullPath(key.AuthorizedKeysPath).Equals(shared, StringComparison.OrdinalIgnoreCase));
        foreach (var key in keys)
        {
            WindowsUserAccountActions.RequireTarget(key.UserName, key.UserSid);
            registry.Keys.Add(new ManagedKeyRecord { UserSid = key.UserSid, UserName = key.UserName,
                KeyTag = key.KeyTag, AuthorizedKeysPath = key.AuthorizedKeysPath, IssuedUtc = key.IssuedUtc });
        }
        if (registry.Keys.Count > 4096) throw new InvalidDataException("The managed-key registry is full.");
        return JsonSerializer.SerializeToUtf8Bytes(registry, new JsonSerializerOptions { WriteIndented = true });
    }

	public static int CountUnregisteredSharedKeys()
	{
		var configPath = Path.Combine(Path.GetDirectoryName(GetSharedAdministratorsPath())!, "sshd_config");
        if (File.Exists(configPath))
        {
            try { WindowsPersonalSshAccess.RequirePersonalPolicy(configPath); return 0; }
            catch (InvalidOperationException) { }
            catch (InvalidDataException) { }
        }
		string sharedAdministratorsPath = GetSharedAdministratorsPath();
		if (!File.Exists(sharedAdministratorsPath))
		{
			return 0;
		}
		HashSet<string> registered = LoadRegistry().Keys.Select((ManagedKeyRecord item) => item.KeyTag).ToHashSet<string>(StringComparer.OrdinalIgnoreCase);
		return File.ReadAllLines(sharedAdministratorsPath).Select(GetManagedTag).Count((string tag) => tag != null && !registered.Contains(tag));
	}

	public static int RevokeUserKeys(string userName, string userProfileDirectory, bool removeLegacySharedKeys)
	{
        if (removeLegacySharedKeys) throw new InvalidOperationException("Use the explicit personal SSH migration; unassigned shared keys are never deleted automatically.");
        using var mutationLock = WindowsPackageStorage.AcquireMutationLock();
		string sid = ResolveSid(userName);
        WindowsUserAccountActions.RequireTarget(userName, sid);
		ManagedKeyRegistryDocument managedKeyRegistryDocument = LoadRegistry();
		ManagedKeyRecord[] source = managedKeyRegistryDocument.Keys.Where((ManagedKeyRecord item) => string.Equals(item.UserSid, sid, StringComparison.OrdinalIgnoreCase)).ToArray();
		int num = 0;
		foreach (IGrouping<string, ManagedKeyRecord> item in source.GroupBy<ManagedKeyRecord, string>((ManagedKeyRecord item) => Path.GetFullPath(item.AuthorizedKeysPath), StringComparer.OrdinalIgnoreCase))
		{
			num += RemoveExactManagedKeys(item.Key, item.Select((ManagedKeyRecord item) => item.KeyTag));
		}
		string path = Path.Combine(userProfileDirectory, ".ssh", "authorized_keys");
		num += RemoveAllManagedKeys(path);
		if (removeLegacySharedKeys)
		{
			num += RemoveUnregisteredSharedKeys(GetSharedAdministratorsPath(), null, managedKeyRegistryDocument);
		}
		managedKeyRegistryDocument.Keys.RemoveAll((ManagedKeyRecord item) => string.Equals(item.UserSid, sid, StringComparison.OrdinalIgnoreCase));
		SaveRegistry(managedKeyRegistryDocument);
        WindowsPackageStorage.RemoveArchivedExcept(sid, null);
		return num;
	}

	public static void ForgetUser(string userName)
	{
        using var mutationLock = WindowsPackageStorage.AcquireMutationLock();
		string sid = ResolveSid(userName);
        WindowsUserAccountActions.RequireTarget(userName, sid);
		ManagedKeyRegistryDocument managedKeyRegistryDocument = LoadRegistry();
		if (managedKeyRegistryDocument.Keys.RemoveAll((ManagedKeyRecord item) => string.Equals(item.UserSid, sid, StringComparison.OrdinalIgnoreCase)) > 0)
		{
			SaveRegistry(managedKeyRegistryDocument);
		}
	}

	private static string ResolveSid(string userName)
	{
		return ((SecurityIdentifier)new NTAccount(userName.Contains('\\', StringComparison.Ordinal) ? userName : (Environment.MachineName + "\\" + userName)).Translate(typeof(SecurityIdentifier))).Value;
	}

	private static void RemoveAllOtherManagedKeys(string path, string currentKeyTag)
	{
		Rewrite(path, delegate(string line)
		{
			string managedTag = GetManagedTag(line);
			return managedTag == null || string.Equals(managedTag, currentKeyTag, StringComparison.OrdinalIgnoreCase);
		});
	}

	private static int RemoveAllManagedKeys(string path)
	{
		return Rewrite(path, (string line) => GetManagedTag(line) == null);
	}

	private static int RemoveExactManagedKeys(string path, IEnumerable<string> tags)
	{
		HashSet<string> tagsToRemove = tags.ToHashSet<string>(StringComparer.OrdinalIgnoreCase);
		return Rewrite(path, delegate(string line)
		{
			string managedTag = GetManagedTag(line);
			return managedTag == null || !tagsToRemove.Contains(managedTag);
		});
	}

	private static int RemoveUnregisteredSharedKeys(string path, string? currentKeyTag, ManagedKeyRegistryDocument registry)
	{
		HashSet<string> registered = registry.Keys.Select((ManagedKeyRecord item) => item.KeyTag).ToHashSet<string>(StringComparer.OrdinalIgnoreCase);
		return Rewrite(path, delegate(string line)
		{
			string managedTag = GetManagedTag(line);
			return managedTag == null || string.Equals(managedTag, currentKeyTag, StringComparison.OrdinalIgnoreCase) || registered.Contains(managedTag);
		});
	}

	private static string GetSharedAdministratorsPath()
	{
		return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ssh", "administrators_authorized_keys");
	}

	private static void RemoveTrackedKeys(string path, IEnumerable<string> tags, string currentPath, string currentKeyTag)
	{
		HashSet<string> tagsToRemove = tags.ToHashSet<string>(StringComparer.OrdinalIgnoreCase);
		Rewrite(path, delegate(string line)
		{
			string managedTag = GetManagedTag(line);
			if (managedTag == null || !tagsToRemove.Contains(managedTag))
			{
				return true;
			}
			return string.Equals(Path.GetFullPath(path), currentPath, StringComparison.OrdinalIgnoreCase) && string.Equals(managedTag, currentKeyTag, StringComparison.OrdinalIgnoreCase);
		});
	}

	private static int Rewrite(string path, Func<string, bool> keepLine)
	{
		if (!File.Exists(path))
		{
			return 0;
		}
		string[] array = File.ReadAllLines(path);
		string[] array2 = array.Where(keepLine).ToArray();
		if (array2.Length != array.Length)
		{
			File.WriteAllLines(path, array2, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
		}
		return array.Length - array2.Length;
	}

	private static string? GetManagedTag(string line)
	{
		string[] array = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
		if (array.Length >= 3)
		{
			return array.Skip(2).FirstOrDefault((string field) => ManagedTagPattern.IsMatch(field));
		}
		return null;
	}

	private static ManagedKeyRegistryDocument LoadRegistry()
	{
		if (!File.Exists(RegistryPath))
		{
			return new ManagedKeyRegistryDocument();
		}
        WindowsPackageStorage.RequirePlainPath(RegistryPath);
        using var input = new FileStream(RegistryPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 8 * 1024 * 1024) throw new InvalidDataException("Invalid managed-key registry size.");
        var security = new FileInfo(RegistryPath).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
        var trusted = WindowsAccountService.GetLocalAccounts().Where(account => WindowsAccountService.IsAdministrator(account.Name))
            .Select(account => account.Sid).ToHashSet(StringComparer.OrdinalIgnoreCase);
        trusted.UnionWith(["S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"]);
        var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner is null || !trusted.Contains(owner.Value) ||
            new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0).DiscretionaryAcl is null)
            throw new UnauthorizedAccessException("The managed-key registry has an untrusted owner or unrestricted permissions.");
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            var rights = rule.FileSystemRights;
            if (((uint)rights & 0x10000000U) != 0) rights |= FileSystemRights.FullControl;
            if (((uint)rights & 0x40000000U) != 0) rights |= FileSystemRights.Write;
            if (rule.AccessControlType == AccessControlType.Allow && !trusted.Contains(rule.IdentityReference.Value) &&
                (rights & (FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership)) != 0)
                throw new UnauthorizedAccessException("The managed-key registry is writable by an untrusted account.");
        }
        var registry = JsonSerializer.Deserialize<ManagedKeyRegistryDocument>(input, new JsonSerializerOptions { MaxDepth = 16 })
            ?? throw new InvalidDataException("The managed-key registry is invalid.");
        if (registry.SchemaVersion != 1 || registry.Keys is null || registry.Keys.Count > 4096 ||
            registry.Keys.Any(key => key is null || key.UserSid is null || key.UserName is null || key.UserName.Length == 0 ||
                key.KeyTag is null || !ManagedTagPattern.IsMatch(key.KeyTag) || string.IsNullOrWhiteSpace(key.AuthorizedKeysPath)))
            throw new InvalidDataException("Unsupported or invalid managed-key registry.");
        foreach (var key in registry.Keys)
        {
            if (new SecurityIdentifier(key.UserSid).Value != key.UserSid || !key.UserSid.StartsWith("S-1-5-21-", StringComparison.Ordinal))
                throw new InvalidDataException("Invalid managed SSH account SID.");
            WindowsPackageStorage.RequirePlainPath(key.AuthorizedKeysPath);
        }
        return registry;
	}

	private static void SaveRegistry(ManagedKeyRegistryDocument registry)
	{
		WindowsProtectedStorage.EnsureDirectory(Path.GetDirectoryName(RegistryPath) ?? throw new InvalidOperationException("Не удалось определить каталог реестра управляемых ключей."));
		string text = RegistryPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
		try
		{
			using (var output = WindowsProtectedStorage.CreateFile(text))
            {
                JsonSerializer.Serialize(output, registry, new JsonSerializerOptions { WriteIndented = true });
                output.Flush(true);
            }
			WindowsPackageStorage.RequirePlainPath(RegistryPath);
			// Replace an existing registry without a rename-overwrite conflict with
			// the migration security lease, preserving its owner and DACL.
			if (File.Exists(RegistryPath)) File.Replace(text, RegistryPath, null);
			else File.Move(text, RegistryPath);
		}
		finally
		{
			if (File.Exists(text))
			{
				File.Delete(text);
			}
		}
	}
}
