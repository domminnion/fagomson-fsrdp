using System.Buffers.Binary;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Fagomson.SshServer.Deploy.Core;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record WindowsPersonalSshKey(string Identity, string Fingerprint, string KeyTag,
    string RegisteredSid, string RegisteredUser, bool Ambiguous);
internal sealed record WindowsPersonalSshPlan(string Revision, bool Configured,
    WindowsPersonalSshKey[] Keys, WindowsLocalAccount[] Accounts);
internal sealed record WindowsPersonalSshAssignment(string Identity, string Sid);
internal sealed record WindowsPersonalSshResult(bool AlreadyConfigured, int MigratedKeys, string BackupDirectory,
    int AdoptedAccounts = 0);

// Roles in the panel do not grant SSH access. Each public key is assigned to one
// local SID, and the daemon reads that account's own profile regardless of group.
internal static partial class WindowsPersonalSshAccess
{
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static string Config => Path.Combine(Environment.GetFolderPath(
        Environment.SpecialFolder.CommonApplicationData), "ssh", "sshd_config");
    private static string Shared => Path.Combine(Path.GetDirectoryName(Config)!, "administrators_authorized_keys");
    private static string StateRoot => Path.Combine(Environment.GetFolderPath(
        Environment.SpecialFolder.CommonApplicationData), "Fagomson", "SSHServerDeploy");
    private static readonly Regex PublicKey = new(@"(?:^|\s)(?<type>ssh-[\w-]+|ecdsa-[\w-]+|sk-[\w@.-]+)\s+(?<blob>[A-Za-z0-9+/]+={0,2})(?:\s|$)", RegexOptions.CultureInvariant);
    private static readonly Regex Tag = new(@"(?<!\S)fsrdp:[0-9a-f]{32}(?!\S)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private sealed record KeyLine(string Raw, string Identity, string Fingerprint, string KeyTag);
    private sealed record Capture(WindowsPersonalSshPlan Plan, string Candidate, KeyLine[] SharedKeys,
        Dictionary<string, byte[]?> Files, Dictionary<string, string> Profiles);
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    private static byte[]? Read(string path)
    {
        WindowsPackageStorage.RequirePlainPath(path);
        if (!File.Exists(path)) return null;
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length > 8 * 1024 * 1024) throw new IOException("SSH metadata exceeds the migration limit.");
        using var output = new MemoryStream(); input.CopyTo(output); return output.ToArray();
    }

    private static KeyLine[] Parse(byte[]? bytes)
    {
        if (bytes is null) return [];
        var results = new List<KeyLine>();
        foreach (var line in Utf8.GetString(bytes).TrimStart('\uFEFF').Split('\n'))
        {
            var raw = line.TrimEnd('\r');
            if (string.IsNullOrWhiteSpace(raw) || raw.TrimStart().StartsWith('#')) continue;
            if (raw.Length > 32768 || results.Count >= 1024) throw new InvalidDataException("Too many or oversized SSH key entries.");
            var match = PublicKey.Match(raw);
            if (!match.Success) throw new InvalidDataException(T("Нестандартная запись общего SSH-файла требует ручной проверки.",
                "A nonstandard shared SSH entry requires manual review."));
            var blob = Convert.FromBase64String(match.Groups["blob"].Value);
            if (blob.Length < 8) throw new InvalidDataException("Invalid public SSH key.");
            var length = BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(0, 4));
            if (length > 256 || length > blob.Length - 4 ||
                Encoding.ASCII.GetString(blob, 4, (int)length) != match.Groups["type"].Value)
                throw new InvalidDataException("The public SSH key type does not match its payload.");
            var hash = SHA256.HashData(blob);
            var tag = Tag.Match(raw);
            results.Add(new(raw, Convert.ToHexString(hash), "SHA256:" + Convert.ToBase64String(hash).TrimEnd('='),
                tag.Success ? tag.Value.ToLowerInvariant() : ""));
        }
        return results.ToArray();
    }

    internal static string BuildPersonalConfiguration(string original)
    {
        var lines = original.Split('\n').Select(line => line.TrimEnd('\r')).ToList();
        var firstMatch = lines.FindIndex(line => Regex.IsMatch(line, @"^\s*Match(?:\s|$)", RegexOptions.IgnoreCase));
        if (firstMatch < 0) firstMatch = lines.Count;
        var global = false;
        for (var index = 0; index < lines.Count; index++)
        {
            var active = lines[index].TrimStart();
            if (active.StartsWith('#') || active.Length == 0) continue;
            if (Regex.IsMatch(active, @"^Include(?:\s|$)", RegexOptions.IgnoreCase))
                throw new InvalidDataException(T("Конфигурация SSH использует Include. Автоматический переход остановлен; исходные файлы сохранены.",
                    "SSH configuration uses Include. Automatic migration is stopped; original files are preserved."));
            var match = Regex.Match(active, @"^AuthorizedKeysFile\s+(?<value>[^#]+)(?<comment>#.*)?$", RegexOptions.IgnoreCase);
            if (!match.Success) continue;
            var values = match.Groups["value"].Value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)
                .Select(value => value.Trim('"').Replace('\\', '/')).ToArray();
            var shared = values.Length == 1 && values[0].Equals("__PROGRAMDATA__/ssh/administrators_authorized_keys", StringComparison.OrdinalIgnoreCase);
            if (!shared && values.Any(value => value is not (".ssh/authorized_keys" or ".ssh/authorized_keys2")))
                throw new InvalidDataException(T("Нестандартный AuthorizedKeysFile требует ручного перехода. SSH не изменён.",
                    "A nonstandard AuthorizedKeysFile requires manual migration. SSH is unchanged."));
            if (index < firstMatch) global = true;
            var personal = shared ? ".ssh/authorized_keys" :
                string.Join(" ", values.Contains(".ssh/authorized_keys", StringComparer.Ordinal) ? values : values.Prepend(".ssh/authorized_keys"));
            var indent = lines[index][..(lines[index].Length - active.Length)];
            lines[index] = indent + "AuthorizedKeysFile " + personal +
                (match.Groups["comment"].Success ? " " + match.Groups["comment"].Value : "");
        }
        if (!global) lines.Insert(firstMatch, "AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2");
        return string.Join(Environment.NewLine, lines).TrimEnd() + Environment.NewLine;
    }

    private static bool HasSharedPolicy(string text) => Regex.IsMatch(text,
        @"(?im)^\s*AuthorizedKeysFile\s+[^#\r\n]*administrators_authorized_keys(?:[\s""#]|$)");

    private static Capture TakeCapture(bool reviewBindings = true)
    {
        WindowsPersonalSshMigrationDiagnostics.Mark("capture.owner-check");
        WindowsManagerOwnership.RequireOwner();
        WindowsPersonalSshMigrationDiagnostics.Mark("capture.config-read", Config);
        var config = Read(Config) ?? throw new FileNotFoundException(T("Конфигурация SSH ещё не создана.", "SSH configuration has not been created yet."));
        var text = Utf8.GetString(config).TrimStart('\uFEFF');
        WindowsPersonalSshMigrationDiagnostics.Mark("capture.config-candidate", Config);
        var candidate = BuildPersonalConfiguration(text);
        WindowsPersonalSshMigrationDiagnostics.Mark("capture.shared-keys-read", Shared);
        var shared = Read(Shared);
        WindowsPersonalSshMigrationDiagnostics.Mark("capture.registry-read", WindowsManagedKeyRegistry.StoragePath);
        var registry = Read(WindowsManagedKeyRegistry.StoragePath);
        WindowsPersonalSshMigrationDiagnostics.Mark("capture.registry-bindings", WindowsManagedKeyRegistry.StoragePath);
        var registered = WindowsManagedKeyRegistry.GetMonitoringKeys();
        var accounts = WindowsAccountService.GetLocalAccounts().Where(a => !a.ServiceAccount).ToArray();
        var profiles = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var files = new Dictionary<string, byte[]?>(StringComparer.OrdinalIgnoreCase)
            { [Config] = config, [Shared] = shared, [WindowsManagedKeyRegistry.StoragePath] = registry };
        foreach (var account in accounts)
        {
            var profile = WindowsFsrdpProfileService.ReadProfileDirectory(account.Sid);
            if (string.IsNullOrWhiteSpace(profile) || !Directory.Exists(profile)) continue;
            profile = Path.GetFullPath(profile);
            WindowsPersonalSshMigrationDiagnostics.Mark("capture.profile-directory", profile);
            WindowsPackageStorage.RequirePlainPath(profile);
            if (profiles.Values.Contains(profile, StringComparer.OrdinalIgnoreCase))
                throw new InvalidDataException("Different local SIDs share a profile directory. Automatic migration is refused.");
            profiles.Add(account.Sid, profile);
            foreach (var name in new[] { "authorized_keys", "authorized_keys2" })
            {
                var path = Path.Combine(profile, ".ssh", name);
                WindowsPersonalSshMigrationDiagnostics.Mark("capture.personal-keyfile-read", path);
                files.Add(path, Read(path));
            }
        }
        var sharedKeys = reviewBindings && HasSharedPolicy(text) ? Parse(shared) : [];
        var keys = sharedKeys.GroupBy(key => key.Identity, StringComparer.Ordinal).Select(group =>
        {
            var tags = group.Select(key => key.KeyTag).Where(tag => tag.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            if (tags.Length > 1) throw new InvalidDataException("One public key has conflicting managed tags.");
            var tag = tags.SingleOrDefault() ?? "";
            var identities = registered.Where(key => tag.Length > 0 && key.KeyTag.Equals(tag, StringComparison.OrdinalIgnoreCase) &&
                Path.GetFullPath(key.AuthorizedKeysPath).Equals(Shared, StringComparison.OrdinalIgnoreCase))
                .Select(key => key.UserSid).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            var sid = identities.Length == 1 ? identities[0] : "";
            var account = accounts.SingleOrDefault(a => a.Sid == sid);
            if (account is null || !profiles.ContainsKey(sid)) sid = "";
            return new WindowsPersonalSshKey(group.Key, group.First().Fingerprint, tag, sid,
                sid.Length == 0 ? "" : account!.Name, identities.Length > 1);
        }).ToArray();
        if (keys.Where(key => key.KeyTag.Length > 0).GroupBy(key => key.KeyTag, StringComparer.OrdinalIgnoreCase).Any(group => group.Count() > 1))
            throw new InvalidDataException("A managed tag identifies different public keys. Automatic migration is refused.");
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (var entry in files.OrderBy(entry => entry.Key, StringComparer.OrdinalIgnoreCase))
        {
            hash.AppendData(Encoding.UTF8.GetBytes(entry.Key)); hash.AppendData([0]);
            hash.AppendData([entry.Value is null ? (byte)0 : (byte)1]);
            if (entry.Value is not null) hash.AppendData(SHA256.HashData(entry.Value));
        }
        hash.AppendData(JsonSerializer.SerializeToUtf8Bytes(accounts.Select(a => new { a.Name, a.Sid, a.Disabled }).ToArray()));
        return new(new(Convert.ToHexString(hash.GetHashAndReset()), !HasSharedPolicy(text), keys,
            accounts.Where(a => profiles.ContainsKey(a.Sid)).ToArray()), candidate, sharedKeys, files, profiles);
    }

    internal static WindowsPersonalSshPlan Inspect()
    {
        using var diagnostics = WindowsPersonalSshMigrationDiagnostics.Begin("inspect");
        try
        {
            var plan = TakeCapture().Plan;
            diagnostics.Success();
            return plan;
        }
        catch (Exception error) { diagnostics.Failure(error); throw; }
    }

    internal static void RequirePersonalPolicy(string config)
    {
        var bytes = Read(config) ?? throw new FileNotFoundException("sshd_config is missing.");
        var text = Utf8.GetString(bytes).TrimStart('\uFEFF');
        _ = BuildPersonalConfiguration(text);
        if (HasSharedPolicy(text)) throw new InvalidOperationException(T(
            "Сначала владелец должен выполнить переход к персональному SSH-доступу через «Настройки → Общие → Владелец и полномочия панели». Общие ключи автоматически не заменяются.",
            "The owner must first migrate personal SSH access from Settings → General → Owner and panel permissions. Shared keys are not replaced automatically."));
    }

    internal static async Task RequireAccountConfigurationAsync(string daemon, string config, string user, CancellationToken token)
    {
        RequirePersonalPolicy(config);
        var effective = await Effective(daemon, config, user, token);
        _ = WindowsSshdEffectiveOutput.RequirePersonalKeyPaths(effective);
    }

    private static Task<string> Effective(string daemon, string config, string user, CancellationToken token)
    {
        return WindowsSshdConfigCheck.EffectiveAsync(daemon, config, user, token);
    }

    private static void ProtectPersonalFile(string path, string sid)
    {
        WindowsPersonalSshMigrationDiagnostics.Mark("permissions.personal-keyfile", path);
        WindowsPackageStorage.RequirePlainPath(path);
        var security = new FileSecurity(); security.SetAccessRuleProtection(true, false);
        // Atomic creation sets Administrators as the owner of new files. For an
        // existing file File.Replace retains its owner; only its DACL changes.
        foreach (var identity in new[] { sid, "S-1-5-18", "S-1-5-32-544" })
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(identity), FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(security);
    }

    private static void RequireUnchanged(string path, byte[]? expected)
    {
        var current = Read(path);
        if (expected is null ? current is not null : current is null || !expected.AsSpan().SequenceEqual(current))
            throw new IOException(T("Данные SSH изменились. Обновите план и подтвердите переход заново.",
                "SSH data changed. Refresh and confirm migration again."));
    }

    private static void ReplaceBytes(string path, byte[] bytes, byte[]? expected)
    {
        WindowsPackageStorage.RequirePlainPath(path);
        var stage = Path.Combine(Path.GetDirectoryName(path)!, ".personal-ssh-" + Guid.NewGuid().ToString("N") + ".tmp");
        var security = new FileSecurity(); security.SetAccessRuleProtection(true, false);
        security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        foreach (var sid in new[] { "S-1-5-18", "S-1-5-32-544" })
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), FileSystemRights.FullControl, AccessControlType.Allow));
        try
        {
            WindowsPersonalSshMigrationDiagnostics.Mark("keyfile.temporary-create", stage, path);
            using (var output = new FileInfo(stage).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                FileShare.None, 4096, FileOptions.WriteThrough, security))
            { output.Write(bytes); output.Flush(true); }
            WindowsPersonalSshMigrationDiagnostics.Mark("keyfile.compare-original", path, stage);
            RequireUnchanged(path, expected);
            WindowsPersonalSshMigrationDiagnostics.Mark(expected is null ? "keyfile.publish-new" : "keyfile.replace-existing", path, stage);
            if (expected is null) File.Move(stage, path, false); else File.Replace(stage, path, null);
        }
        catch (Exception error) { WindowsPersonalSshMigrationDiagnostics.RecordFailure(error); throw; }
        finally
        {
            WindowsPersonalSshMigrationDiagnostics.Mark("keyfile.temporary-cleanup", stage, path);
            WindowsPackageStorage.RequirePlainPath(stage);
            if (File.Exists(stage)) File.Delete(stage);
        }
    }

    internal static async Task<WindowsPersonalSshResult> MigrateAsync(string expectedRevision,
        IReadOnlyList<WindowsPersonalSshAssignment> assignments, bool confirmed, CancellationToken token)
    {
        using var diagnostics = WindowsPersonalSshMigrationDiagnostics.Begin("migration");
        try
        {
            var result = await MigrateCoreAsync(expectedRevision, assignments, confirmed, token);
            try { WindowsManagerOwnership.CompleteInitialAccountSetup(); }
            catch (Exception error) { WindowsManagerAudit.Write("accounts.setup.completed", "failed", errorType: error.GetType().Name); }
            diagnostics.Success();
            return result;
        }
        catch (Exception error) { diagnostics.Failure(error); throw; }
    }

    private static async Task<WindowsPersonalSshResult> MigrateCoreAsync(string expectedRevision,
        IReadOnlyList<WindowsPersonalSshAssignment> assignments, bool confirmed, CancellationToken token,
        RotationRequest? rotation = null)
    {
        WindowsPersonalSshMigrationDiagnostics.Mark("migration.confirmation");
        if (!confirmed) throw new InvalidOperationException("Explicit SSH migration confirmation is required.");
        WindowsPersonalSshMigrationDiagnostics.Mark("migration.owner-check");
        var owner = WindowsManagerOwnership.RequireOwner();
        WindowsPersonalSshMigrationDiagnostics.Mark("migration.writer-lock", WindowsPackageStorage.Root);
        using var gate = WindowsPackageStorage.AcquireMutationLock();
        var capture = TakeCapture(reviewBindings: rotation is null);
        WindowsPersonalSshMigrationDiagnostics.Mark("migration.plan-and-assignments", Config);
        if (capture.Plan.Revision != expectedRevision) throw new IOException("The migration plan changed. Refresh it first.");
        if (capture.Plan.Configured && rotation is null) return new(true, 0, "");
        var rotateUsers = rotation is null ? [] : ResolveRotationAccounts(rotation, owner.ActorSid);
        if (rotation is not null) capture = await PrepareRotationProfiles(capture, rotateUsers, token);
        if (assignments.Select(a => a.Identity).Distinct(StringComparer.Ordinal).Count() != assignments.Count ||
            assignments.Any(a => !capture.Plan.Keys.Any(key => key.Identity == a.Identity)))
            throw new ArgumentException("Unknown or duplicate SSH-key assignment.");
        var locations = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var key in rotation is null ? capture.Plan.Keys : [])
        {
            var chosen = assignments.SingleOrDefault(a => a.Identity == key.Identity)?.Sid ?? key.RegisteredSid;
            if (!capture.Profiles.ContainsKey(chosen)) throw new InvalidOperationException(T(
                "Для каждого общего ключа выберите существующую локальную учётку с готовым профилем. Ни один ключ не удалён.",
                "Choose an existing local account with a ready profile for every shared key. No key has been removed."));
            locations.Add(key.Identity, chosen);
        }
        var installed = new Dictionary<string, byte[]?>(StringComparer.OrdinalIgnoreCase);
        foreach (var group in (rotation is null ? capture.SharedKeys : []).GroupBy(key => locations[key.Identity], StringComparer.OrdinalIgnoreCase))
        {
            var path = Path.Combine(capture.Profiles[group.Key], ".ssh", "authorized_keys");
            var bytes = capture.Files[path];
            var previous = Parse(bytes);
            foreach (var key in group)
            {
                foreach (var other in capture.Profiles.Where(item => item.Key != group.Key))
                    foreach (var name in new[] { "authorized_keys", "authorized_keys2" })
                        if (Parse(capture.Files[Path.Combine(other.Value, ".ssh", name)]).Any(item => item.Identity == key.Identity))
                            throw new InvalidDataException(T("Один ключ уже найден в профилях разных пользователей. Сначала устраните неоднозначность вручную.",
                                "One key already exists in different user profiles. Resolve the ambiguity manually first."));
            }
            var original = bytes is null ? "" : Utf8.GetString(bytes).TrimStart('\uFEFF').TrimEnd();
            var additions = group.Where(key => !previous.Any(item => item.Raw == key.Raw)).Select(key => key.Raw).ToArray();
            installed[path] = Utf8.GetBytes(original + (original.Length == 0 ? "" : Environment.NewLine) +
                string.Join(Environment.NewLine, additions) + Environment.NewLine);
        }
        WindowsPersonalSshMigrationDiagnostics.Mark("migration.pending-operation-check", Config);
        if (WindowsOpenSshDeploymentService.LoadPendingOriginalOpenSshReset() is not null ||
            File.Exists(Path.Combine(Path.GetDirectoryName(Config)!, "fsrdp-policy-active.token")))
            throw new InvalidOperationException("Finish the pending SSH operation first.");
        WindowsPersonalSshMigrationDiagnostics.Mark("migration.state-directory", StateRoot);
        WindowsProtectedStorage.EnsureDirectory(StateRoot);
        WindowsPersonalSshMigrationDiagnostics.Mark("migration.password-policy-lock", Path.Combine(StateRoot, "ssh-password-access.lock"));
        using var policyLock = new FileStream(Path.Combine(StateRoot, "ssh-password-access.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        WindowsPersonalSshMigrationDiagnostics.Mark("migration.maintenance-lock", Path.Combine(StateRoot, "ssh-maintenance.lock"));
        using var maintenanceLock = new FileStream(Path.Combine(StateRoot, "ssh-maintenance.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        WindowsPersonalSshMigrationDiagnostics.Mark("migration.daemon-inspect");
        var info = WindowsOpenSshDeploymentService.InspectExistingOpenSsh();
        var command = Regex.Match(info.ServicePath, "^\\s*(?:\"(?<path>[^\"]+)\"|(?<path>.+?\\.exe))\\s*$", RegexOptions.IgnoreCase);
        if (!command.Success) throw new InvalidOperationException("A nonstandard sshd service requires manual migration.");
        var daemon = Path.GetFullPath(Environment.ExpandEnvironmentVariables(command.Groups["path"].Value));
        WindowsPersonalSshMigrationDiagnostics.Mark("migration.daemon-payload-check", daemon, Path.GetDirectoryName(daemon));
        WindowsPackageStorage.RequirePlainPath(daemon);
        WindowsProtectedStorage.RequireInstallationPayload(Path.GetDirectoryName(daemon)!, WindowsManagerOwnership.RequireOwner().ActorSid);
        WindowsPersonalSshMigrationDiagnostics.Mark("migration.service-status");
        var service = await ProcessRunner.RunPowerShellAsync("$ErrorActionPreference='Stop'; $s=Get-Service sshd; Write-Output $s.Status", TimeSpan.FromSeconds(30), token);
        if (service.ExitCode != 0 || service.StandardOutput.Trim() is not ("Running" or "Stopped"))
            throw new InvalidOperationException("The SSH service state is unavailable.");
        var running = service.StandardOutput.Trim() == "Running";
        var backup = Path.Combine(StateRoot, "Backups", "personal-ssh-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N"));
        WindowsPersonalSshMigrationDiagnostics.Mark("backup.directory-create", backup);
        WindowsProtectedStorage.EnsureDirectory(backup);
        var candidatePath = Path.Combine(backup, "sshd_config.candidate");
        WindowsPersonalSshMigrationDiagnostics.Mark("config.candidate-write", candidatePath);
        var candidate = rotation is null ? capture.Candidate : SshPasswordRecoveryPolicy.EnableGlobalPassword(capture.Candidate);
        using (var output = WindowsProtectedStorage.CreateFile(candidatePath)) { output.Write(Utf8.GetBytes(candidate)); output.Flush(true); }
        WindowsPersonalSshMigrationDiagnostics.Mark("config.candidate-syntax-check", candidatePath, daemon);
        var syntax = await WindowsSshdConfigCheck.RunAsync(daemon, ["-t", "-f", candidatePath], TimeSpan.FromSeconds(30), token);
        if (syntax.ExitCode != 0) throw new InvalidOperationException("SSH migration candidate: " + syntax.CombinedOutput);
        var affected = capture.Plan.Accounts.Where(a => WindowsAccountService.IsAdministrator(a.Name) || locations.Values.Contains(a.Sid))
            .Concat(rotateUsers)
            .Append(WindowsAccountService.GetLocalAccounts().Single(a => a.Sid == WindowsManagerOwnership.RequireOwner().ActorSid))
            .DistinctBy(a => a.Sid).ToArray();
        var rotating = rotateUsers.Select(a => a.Sid).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var account in affected)
        {
            rotation?.Progress.Report(T("Проверяем настройки SSH для ", "Checking SSH settings for ") + account.Name);
            WindowsPersonalSshMigrationDiagnostics.Mark("config.effective-before:" + account.Name, Config, daemon);
            var before = await Effective(daemon, Config, account.Name, token);
            WindowsPersonalSshMigrationDiagnostics.Mark("config.candidate-account:" + account.Name, candidatePath, daemon);
            var after = await Effective(daemon, candidatePath, account.Name, token);
            _ = WindowsSshdEffectiveOutput.RequirePersonalKeyPaths(after);
            static string OtherRules(string value) => WindowsSshdEffectiveOutput.WithoutAuthorizedKeys(value);
            if (rotation is not null && SshPasswordRecoveryPolicy.IsEnabled(after))
                SshPasswordRecoveryPolicy.RequireOnlyPasswordChanged(OtherRules(before), OtherRules(after));
            else if (OtherRules(before) != OtherRules(after))
                throw new InvalidDataException("Migration would change unrelated SSH rules.");
            if (rotating.Contains(account.Sid)) RequireRotationAuthentication(after, account.Name);
        }
        using var packages = new RotationPackages();
        if (rotation is not null)
        {
            if (!running || info.ConfiguredPort is not (>= 1 and <= 65535))
                throw new InvalidOperationException(T("Для перехода нужен запущенный OpenSSH с известным портом.",
                    "Migration requires the OpenSSH service to be running on a known port."));
            await PrepareRotationPackages(packages, rotateUsers, capture, daemon, info.ConfiguredPort.Value,
                backup, installed, rotation.Progress, token);
            WindowsClientKeyPolicy.MarkManaged(packages.Keys.Select(key => key.UserSid));
            installed[WindowsManagedKeyRegistry.StoragePath] = WindowsManagedKeyRegistry.PrepareRotationRegistry(packages.Keys);
        }
        var prepared = installed;
        installed = new Dictionary<string, byte[]?>(StringComparer.OrdinalIgnoreCase);
        var touched = prepared.Keys.Append(Config).Append(WindowsManagedKeyRegistry.StoragePath)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        foreach (var path in prepared.Keys)
        {
            var directory = Path.GetDirectoryName(path)!;
            WindowsPersonalSshMigrationDiagnostics.Mark("keyfile.directory-prepare", directory);
            Directory.CreateDirectory(directory); WindowsPackageStorage.RequirePlainPath(directory);
        }
        // Also hold each affected profile directory against renaming. These
        // nonexistent marker paths are never created or written.
        var profileMarkers = locations.Values.Concat(rotating).Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(sid => Path.Combine(capture.Profiles[sid],
            ".personal-ssh-profile-lease-" + Guid.NewGuid().ToString("N")));
        WindowsPersonalSshMigrationDiagnostics.Targets(touched.Append(Shared));
        WindowsPersonalSshMigrationDiagnostics.Mark("permissions.lease-open", Config);
        using var access = WindowsKeyFileAccessScope.Open(touched.Append(Shared).Concat(profileMarkers), allowAtomicReplacement: true);
        var started = false; var configurationChanged = false;
        try
        {
            var manifest = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase); var index = 0;
            foreach (var path in touched)
            {
                var bytes = capture.Files[path]; var name = "before-" + index++ + ".bin";
                WindowsPersonalSshMigrationDiagnostics.Mark("backup.original-write", Path.Combine(backup, name), path);
                if (bytes is not null) using (var output = WindowsProtectedStorage.CreateFile(Path.Combine(backup, name))) { output.Write(bytes); output.Flush(true); }
                manifest.Add(path, bytes is null ? null : name);
            }
            WindowsPersonalSshMigrationDiagnostics.Mark("backup.manifest-write", Path.Combine(backup, "manifest.json"));
            using (var output = WindowsProtectedStorage.CreateFile(Path.Combine(backup, "manifest.json")))
                JsonSerializer.Serialize(output, new { files = manifest.Select(entry => new { path = entry.Key, file = entry.Value }),
                    permissions = access.OriginalPermissions });
            WindowsPersonalSshMigrationDiagnostics.Mark("migration.owner-recheck");
            WindowsManagerOwnership.RequireOwner();
            foreach (var entry in capture.Files)
            {
                WindowsPersonalSshMigrationDiagnostics.Mark("migration.snapshot-recheck", entry.Key);
                RequireUnchanged(entry.Key, entry.Value);
            }
            token.ThrowIfCancellationRequested(); started = true;
            rotation?.Progress.Report(T("Переключаем OpenSSH и проверяем доступность службы…",
                "Switching OpenSSH and checking that the service is reachable…"));
            foreach (var entry in prepared)
            {
                ReplaceBytes(entry.Key, entry.Value!, capture.Files[entry.Key]);
                installed.Add(entry.Key, entry.Value);
            }
            WindowsPersonalSshMigrationDiagnostics.Mark("registry.relocate-shared-keys", WindowsManagedKeyRegistry.StoragePath);
            if (rotation is null)
            {
                var migrated = capture.Plan.Keys.Where(key => key.KeyTag.Length > 0).Select(key =>
                {
                    var sid = locations[key.Identity]; var account = capture.Plan.Accounts.Single(a => a.Sid == sid);
                    return new WindowsMonitoredKey(sid, account.Name, key.KeyTag,
                        Path.Combine(capture.Profiles[sid], ".ssh", "authorized_keys"), DateTimeOffset.UtcNow);
                }).ToArray();
                WindowsManagedKeyRegistry.RelocateSharedKeys(migrated);
                installed[WindowsManagedKeyRegistry.StoragePath] = Read(WindowsManagedKeyRegistry.StoragePath);
            }
            WindowsPersonalSshMigrationDiagnostics.Mark("config.compare-original", Config);
            RequireUnchanged(Config, capture.Files[Config]);
            WindowsPersonalSshMigrationDiagnostics.Mark("config.replace", Config, candidatePath);
            File.Replace(candidatePath, Config, null); configurationChanged = true;
            installed[Config] = Utf8.GetBytes(candidate);
            WindowsPersonalSshMigrationDiagnostics.Mark("permissions.restore-original", Config);
            access.Restore();
            if (rotation is null)
                foreach (var group in capture.SharedKeys.GroupBy(key => locations[key.Identity]))
                    ProtectPersonalFile(Path.Combine(capture.Profiles[group.Key], ".ssh", "authorized_keys"), group.Key);
            foreach (var key in packages.Keys) ProtectPersonalFile(key.AuthorizedKeysPath, key.UserSid);
            WindowsPersonalSshMigrationDiagnostics.Mark("service.restart-if-running");
            if (running) await RestartService();
            foreach (var account in affected)
            {
                WindowsPersonalSshMigrationDiagnostics.Mark("config.applied-account:" + account.Name, Config, daemon);
                var applied = await Effective(daemon, Config, account.Name, CancellationToken.None);
                _ = WindowsSshdEffectiveOutput.RequirePersonalKeyPaths(applied);
                if (rotating.Contains(account.Sid)) RequireRotationAuthentication(applied, account.Name);
                if (rotation is not null && account.Sid == owner.ActorSid)
                    await SshMaintenancePolicy.VerifyListenersAsync(applied, CancellationToken.None);
            }
            var keyCount = rotation is null ? capture.Plan.Keys.Length : packages.Keys.Count;
            if (WindowsOpenSshInstallationProbe.Inspect().Kind == OpenSshInstallationKind.ExternalOpenSsh)
                SaveUninstallRollback(backup, daemon, manifest, capture, installed, access.OriginalPermissions);
            WindowsPersonalSshMigrationDiagnostics.Mark("backup.completion-write", Path.Combine(backup, "completed.json"));
            using (var output = WindowsProtectedStorage.CreateFile(Path.Combine(backup, "completed.json")))
                JsonSerializer.Serialize(output, new { completedUtc = DateTimeOffset.UtcNow, keys = keyCount });
            var adopted = rotation is null ? 0 : AdoptRotatedAccounts(rotation, rotating);
            packages.Keep = true;
            WindowsManagerAudit.Write("ssh.personal.migrate", "success;keys=" + keyCount);
            return new(false, keyCount, backup, adopted);
        }
        catch (Exception error)
        {
            WindowsPersonalSshMigrationDiagnostics.RecordFailure(error);
            var warnings = new List<Exception>();
            if (started)
            {
                WindowsPersonalSshMigrationDiagnostics.Mark("rollback.permission-lease", Config);
                try { access.GrantForRollback(); } catch (Exception failed) { warnings.Add(failed); }
                foreach (var entry in installed.Reverse())
                {
                    try
                    {
                        WindowsPersonalSshMigrationDiagnostics.Mark("rollback.file-restore", entry.Key);
                        RequireUnchanged(entry.Key, entry.Value);
                        var original = capture.Files[entry.Key];
                        if (original is null) File.Delete(entry.Key); else ReplaceBytes(entry.Key, original, entry.Value);
                    }
                    catch (Exception failed) { warnings.Add(failed); }
                }
                if (configurationChanged && running) try { await RestartService(); } catch (Exception failed) { warnings.Add(failed); }
                try { File.Delete(Path.Combine(backup, "completed.json")); } catch (Exception failed) { warnings.Add(failed); }
            }
            WindowsPersonalSshMigrationDiagnostics.Mark("rollback.permissions-restore", Config);
            try { access.Restore(); } catch (Exception failed) { warnings.Add(failed); }
            if (warnings.Count > 0) packages.Keep = true;
            WindowsManagerAudit.Write("ssh.personal.migrate", "failed;rollback=" + (warnings.Count == 0 ? "restored" : "incomplete"), errorType: error.GetType().Name);
            throw new InvalidOperationException(error.Message + Environment.NewLine + T("Резервная копия: ", "Backup: ") + backup +
                (warnings.Count == 0 ? Environment.NewLine + T("Исходные ключи и конфигурация сохранены или восстановлены.",
                    "Original keys and configuration were preserved or restored.") : Environment.NewLine + T("Откат не завершён. Требуется восстановление из резервной копии; повтор автоматически не выполняется.",
                    "Rollback is incomplete. Restore the protected backup; no automatic retry is performed.")), error);
        }
        finally { access.Dispose(); }
    }

    private static async Task RestartService()
    {
        var result = await ProcessRunner.RunPowerShellAsync("$ErrorActionPreference='Stop'; Restart-Service sshd -Force; (Get-Service sshd).WaitForStatus('Running','00:00:20')", TimeSpan.FromSeconds(45));
        if (result.ExitCode != 0) throw new InvalidOperationException("SSH service restart: " + result.CombinedOutput);
    }
}
