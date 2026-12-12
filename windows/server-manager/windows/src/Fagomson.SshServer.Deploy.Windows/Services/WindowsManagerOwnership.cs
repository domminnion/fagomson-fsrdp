using Microsoft.Win32;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record WindowsAccountAdoptionPlan(string UserName, string Sid, string ProfileDirectory, long Revision);
internal sealed record WindowsAdoptedAccount(string Sid, string UserName, string AcceptedBySid, DateTimeOffset AcceptedUtc);

internal enum WindowsPanelRole { None, Owner, Administrator }
internal enum WindowsOwnershipStatus { NewInstallation, MigrationRequired, Ready, RecoveryRequired }
internal sealed record WindowsPanelAdministrator(string Sid, bool AllUsers, string[] UserSids);
internal sealed record WindowsOwnershipSnapshot(WindowsOwnershipStatus Status, long Revision,
    string ActorSid, string ActorName, WindowsPanelRole Role, string OwnerSid, string OwnerName,
    WindowsPanelAdministrator[] Administrators, string PendingOwnerSid, DateTimeOffset? TransferExpires,
    string Reason)
{
    public bool CanAcceptTransfer => Status == WindowsOwnershipStatus.Ready &&
        PendingOwnerSid == ActorSid && TransferExpires is DateTimeOffset expiry && expiry > DateTimeOffset.UtcNow;
}

// Machine-local authority. An SSH key, account name, executable path and Windows
// administrator membership alone never confer a role in the panel.
// Full Windows administrators remain outside the application's security boundary.
internal static class WindowsManagerOwnership
{
    private const int Schema = 1;
    private const int MaximumBytes = 1024 * 1024;
    private const string GuardKey = @"SOFTWARE\Fagomson\SSHServerManager\Ownership";
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };
    private static string Root => Path.Combine(Environment.GetFolderPath(
        Environment.SpecialFolder.CommonApplicationData), "Fagomson", "SSHServerManager", "Ownership");
    private static string StatePath => Path.Combine(Root, "authority.json");

    private sealed class Document
    {
        public int SchemaVersion { get; set; } = Schema;
        public string RegistrationId { get; set; } = "";
        public string MachineId { get; set; } = "";
        public string OwnerSid { get; set; } = "";
        public string RecoveryHash { get; set; } = "";
        public long Revision { get; set; }
        public List<WindowsPanelAdministrator> Administrators { get; set; } = [];
        public Dictionary<string, string> CreatedUsers { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public List<WindowsAdoptedAccount> AdoptedUsers { get; set; } = [];
        public bool InitialAccountSetupPending { get; set; }
        public string PendingOwnerSid { get; set; } = "";
        public DateTimeOffset? TransferExpires { get; set; }
        public List<AuditEntry> Events { get; set; } = [];
    }
    private sealed record Guard(int SchemaVersion, string RegistrationId, string MachineId,
        string OwnerSid, string RecoveryHash);
    private sealed record AuditEntry(DateTimeOffset Utc, string Action, string ActorSid, string TargetSid, long Revision);
    private sealed record Loaded(Document? Document, Guard? Guard, string Error);
    private sealed record Actor(string Sid, string Name);
    private sealed class Lease : IDisposable
    {
        private readonly Mutex _mutex = new(false, @"Global\Fagomson.SSHServerManager.Ownership");
        private bool _held;
        public Lease()
        {
            try
            {
                try { _held = _mutex.WaitOne(TimeSpan.FromSeconds(10)); }
                catch (AbandonedMutexException) { _held = true; }
                if (!_held) throw new IOException("Ownership is busy. Retry after the current operation finishes.");
            }
            catch { _mutex.Dispose(); throw; }
        }
        public void Dispose()
        {
            try { if (_held) { _held = false; _mutex.ReleaseMutex(); } }
            finally { _mutex.Dispose(); }
        }
    }

    private static string MachineId()
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
        var id = key?.GetValue("MachineGuid") as string;
        return Guid.TryParse(id, out var guid) ? guid.ToString("D") :
            throw new InvalidDataException("The local machine identity is unavailable.");
    }

    private static Actor CurrentActor()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) || identity.User is null)
            throw Denied("Запустите менеджер с правами администратора Windows.",
                "Run the manager with Windows administrator rights.");
        var account = WindowsAccountService.GetLocalAccounts().SingleOrDefault(a => a.Sid == identity.User.Value);
        if (account is null || account.Disabled || account.ServiceAccount ||
            !WindowsAccountService.IsAdministrator(account.Name))
            throw Denied("Нужна действующая локальная административная учётка, не SYSTEM или служебная учётка.",
                "An enabled local administrator account is required, not SYSTEM or a service identity.");
        return new Actor(account.Sid, Environment.MachineName + "\\" + account.Name);
    }

    private static UnauthorizedAccessException Denied(string ru, string en) =>
        new(DeployLanguage.Text(ru, en));

    private static bool Eligible(string sid)
    {
        var account = WindowsAccountService.GetLocalAccounts().SingleOrDefault(a => a.Sid == sid);
        return account is not null && !account.Disabled && !account.ServiceAccount &&
            WindowsAccountService.IsAdministrator(account.Name);
    }

    private static string NameFor(string sid)
    {
        if (sid.Length == 0) return "";
        var account = WindowsAccountService.GetLocalAccounts().SingleOrDefault(a => a.Sid == sid);
        return account is null ? DeployLanguage.Text("Учётка недоступна", "Account unavailable") :
            Environment.MachineName + "\\" + account.Name;
    }

    private static string ValidSid(string sid)
    {
        var value = new SecurityIdentifier(sid).Value;
        if (!value.StartsWith("S-1-5-21-", StringComparison.Ordinal))
            throw new InvalidDataException("A local account SID is required.");
        return value;
    }

    private static void Validate(Document document)
    {
        if (document.SchemaVersion != Schema) throw new NotSupportedException("Use the manager version that owns this schema.");
        if (document.Revision < 1 ||
            !Guid.TryParseExact(document.RegistrationId, "N", out _) ||
            document.MachineId != MachineId() || document.OwnerSid != ValidSid(document.OwnerSid) ||
            document.RecoveryHash is not { Length: 64 } || document.PendingOwnerSid is null || document.Administrators is null ||
            document.CreatedUsers is null || document.AdoptedUsers is null || document.AdoptedUsers.Count > 4096 ||
            document.Events is null || document.Administrators.Count > 64 ||
            document.CreatedUsers.Count > 4096 || document.Events.Count > 256)
            throw new InvalidDataException("Unsupported or invalid ownership registration.");
        _ = Convert.FromHexString(document.RecoveryHash);
        if (document.Administrators.Any(a => a is null)) throw new InvalidDataException("Invalid administrator entry.");
        if (document.Administrators.Select(a => a.Sid).Distinct(StringComparer.OrdinalIgnoreCase).Count() != document.Administrators.Count)
            throw new InvalidDataException("Duplicate panel administrator identities.");
        foreach (var grant in document.Administrators)
        {
            if (grant.Sid != ValidSid(grant.Sid) || grant.Sid == document.OwnerSid ||
                grant.UserSids is null || grant.UserSids.Length > 256 || grant.AllUsers && grant.UserSids.Length != 0)
                throw new InvalidDataException("Invalid delegated permissions.");
            foreach (var sid in grant.UserSids) _ = ValidSid(sid);
        }
        foreach (var entry in document.CreatedUsers) { _ = ValidSid(entry.Key); _ = ValidSid(entry.Value); }
        if (document.AdoptedUsers.Any(entry => entry is null || string.IsNullOrWhiteSpace(entry.UserName) ||
                entry.UserName.Length > 256 || entry.Sid != ValidSid(entry.Sid) ||
                entry.AcceptedBySid != ValidSid(entry.AcceptedBySid) || entry.AcceptedUtc == default) ||
            document.AdoptedUsers.Select(entry => entry.Sid).Distinct(StringComparer.OrdinalIgnoreCase).Count() != document.AdoptedUsers.Count)
            throw new InvalidDataException("Invalid accepted-account registration.");
        if (document.PendingOwnerSid.Length > 0)
        {
            _ = ValidSid(document.PendingOwnerSid);
            if (document.PendingOwnerSid == document.OwnerSid || document.TransferExpires is null)
                throw new InvalidDataException("Invalid ownership transfer.");
        }
    }

    private static Guard? ReadGuard()
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(GuardKey);
        return key is null ? null : ReadGuard(key);
    }

    private static Guard ReadGuard(RegistryKey key)
    {
        var text = key.GetValue("Registration") as string;
        if (text is null || text.Length > 8192) throw new InvalidDataException("Ownership anchor is incomplete.");
        var guard = JsonSerializer.Deserialize<Guard>(text) ?? throw new InvalidDataException("Ownership anchor is invalid.");
        if (guard.SchemaVersion != Schema) throw new NotSupportedException("Use the manager version that owns this anchor.");
        if (guard.MachineId != MachineId() ||
            !Guid.TryParseExact(guard.RegistrationId, "N", out _) || guard.OwnerSid != ValidSid(guard.OwnerSid) ||
            guard.RecoveryHash is not { Length: 64 })
            throw new InvalidDataException("Ownership anchor belongs to another or unsupported registration.");
        _ = Convert.FromHexString(guard.RecoveryHash);
        return guard;
    }

    internal static bool IsRegisteredProgramDataOwner(string sid)
    {
        try
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = machine.OpenSubKey(GuardKey);
            // The registry anchor is independent of ProgramData. Never derive trust in the
            // directory from the ownership document kept under that same directory.
            return key is not null &&
                WindowsProtectedStorage.IsProtectedOwnershipAnchor(key.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)) &&
                ReadGuard(key).OwnerSid == sid;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or JsonException or
            ArgumentException or FormatException or NotSupportedException or System.ComponentModel.Win32Exception or System.Security.SecurityException)
        {
            return false;
        }
    }

    private static byte[]? ReadStateBytes()
    {
        if (!File.Exists(StatePath)) return null;
        using var input = WindowsProtectedStorage.OpenRead(StatePath, allowAtomicReplacement: true);
        if (input.Length > MaximumBytes) throw new InvalidDataException("Ownership metadata is too large.");
        using var output = new MemoryStream();
        input.CopyTo(output);
        return output.ToArray();
    }

    private static Loaded Load()
    {
        Document? document = null;
        Guard? guard = null;
        try
        {
            var bytes = ReadStateBytes();
            if (bytes is not null)
            {
                var candidate = JsonSerializer.Deserialize<Document>(bytes) ??
                    throw new InvalidDataException("Ownership metadata is empty.");
                Validate(candidate);
                document = candidate;
            }
            guard = ReadGuard();
            if (document is null && guard is null) return new(null, null, "");
            if (document is null || guard is null || document.RegistrationId != guard.RegistrationId ||
                document.MachineId != guard.MachineId || document.OwnerSid != guard.OwnerSid ||
                document.RecoveryHash != guard.RecoveryHash)
                throw new InvalidDataException("Ownership metadata and its machine anchor do not agree.");
            if (!Eligible(document.OwnerSid))
                throw new InvalidDataException("The owner account is missing, disabled or no longer a Windows administrator.");
            return new(document, guard, "");
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException or
            ArgumentException or FormatException or NotSupportedException or InvalidOperationException or System.ComponentModel.Win32Exception or System.Security.SecurityException)
        {
            return new(document, guard, error.GetType().Name + ": " + error.Message);
        }
    }

    private static bool LegacyServerPresent()
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var service = machine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\sshd");
        var data = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        return service is not null || File.Exists(Path.Combine(data, "ssh", "sshd_config")) ||
            File.Exists(Path.Combine(data, "Fagomson", "SSHServerManager", "managed-fsrdp-keys.json"));
    }

    private static WindowsOwnershipSnapshot Snapshot(Loaded loaded, Actor actor)
    {
        var document = loaded.Document;
        var status = loaded.Error.Length > 0 ? WindowsOwnershipStatus.RecoveryRequired :
            document is null ? LegacyServerPresent() ? WindowsOwnershipStatus.MigrationRequired :
                WindowsOwnershipStatus.NewInstallation : WindowsOwnershipStatus.Ready;
        var owner = document?.OwnerSid ?? loaded.Guard?.OwnerSid ?? "";
        var role = status != WindowsOwnershipStatus.Ready ? WindowsPanelRole.None :
            owner == actor.Sid ? WindowsPanelRole.Owner :
            document!.Administrators.Any(a => a.Sid == actor.Sid) ? WindowsPanelRole.Administrator : WindowsPanelRole.None;
        return new(status, document?.Revision ?? 0, actor.Sid, actor.Name, role, owner, NameFor(owner),
            role == WindowsPanelRole.None ? [] : document!.Administrators.ToArray(),
            status == WindowsOwnershipStatus.Ready ? document!.PendingOwnerSid : "",
            status == WindowsOwnershipStatus.Ready ? document!.TransferExpires : null, loaded.Error);
    }

    public static WindowsOwnershipSnapshot Inspect()
    {
        var actor = CurrentActor();
        return Snapshot(Load(), actor);
    }

    internal static (string? Error, bool CanRepair) InspectStorage() =>
        WindowsProtectedStorage.InspectOwnershipStorage(Root);

    internal static WindowsProtectedStorage.ProgramDataOwnerRepair? PlanProgramDataOwnerRepair(WindowsOwnershipSnapshot state)
    {
        if (state.Status == WindowsOwnershipStatus.RecoveryRequired ||
            state.Status == WindowsOwnershipStatus.Ready && state.Role != WindowsPanelRole.Owner)
            return null;
        return WindowsProtectedStorage.PlanProgramDataOwnerRepair(Root, state.ActorSid);
    }

    internal static void ApplyProgramDataOwnerRepair(WindowsProtectedStorage.ProgramDataOwnerRepair plan)
    {
        using var lease = new Lease();
        var state = Inspect();
        if (PlanProgramDataOwnerRepair(state) != plan)
            throw new InvalidOperationException("The ProgramData repair plan is no longer current.");
        WindowsProtectedStorage.ApplyProgramDataOwnerRepair(Root, plan, state.ActorSid);
    }

    internal static void RepairStorage()
    {
        _ = CurrentActor();
        using var lease = new Lease();
        WindowsProtectedStorage.RepairOwnershipStorage(Root);
    }

    public static WindowsOwnershipSnapshot RequirePanelAccess() => RequireRole(Inspect(), ownerOnly: false);

    internal static WindowsOwnershipSnapshot RequireRole(WindowsOwnershipSnapshot state, bool ownerOnly)
    {
        if (state.Status != WindowsOwnershipStatus.Ready)
            throw Denied("Сначала завершите явный переход к модели владения или восстановление владельца.",
                "Complete the explicit ownership setup/migration or owner recovery first.");
        if (state.Role is not (WindowsPanelRole.Owner or WindowsPanelRole.Administrator))
            throw Denied("Вы администратор Windows, но владельцем не назначены администратором панели.",
                "You are a Windows administrator but the owner has not appointed you as a panel administrator.");
        if (ownerOnly && state.Role != WindowsPanelRole.Owner)
            throw Denied("Это действие доступно только владельцу панели.", "Only the panel owner can perform this action.");
        return state;
    }

    internal static void PublishClientKeyPolicy()
    {
        WindowsClientKeyPolicy.Publish(() =>
        {
            var document = CurrentDocument();
            return (document.RegistrationId, ManagedAccountsForClient(document)
                .Concat(WindowsManagedKeyRegistry.GetMonitoringKeys().Select(key => key.UserSid)).ToArray());
        });
    }

    internal static void TryPublishClientKeyPolicy()
    {
        try { PublishClientKeyPolicy(); }
        catch (Exception error) { WindowsManagerCrashLog.Write("manager.client-key-policy", error); }
    }

    private static IEnumerable<string> ManagedAccountsForClient(Document document) =>
        document.CreatedUsers.Keys.Concat(document.AdoptedUsers.Select(account => account.Sid))
            .Concat(document.Administrators.Select(grant => grant.Sid)).Append(document.OwnerSid);

    public static WindowsOwnershipSnapshot RequireOwner() => RequireRole(Inspect(), ownerOnly: true);

    public static WindowsPanelRole RoleFor(string sid)
    {
        var state = RequirePanelAccess();
        return sid == state.OwnerSid ? WindowsPanelRole.Owner :
            state.Administrators.Any(a => a.Sid == sid) ? WindowsPanelRole.Administrator : WindowsPanelRole.None;
    }

    public static string RoleLabel(string sid) => RoleFor(sid) switch
    {
        WindowsPanelRole.Owner => DeployLanguage.Text("Владелец панели", "Panel owner"),
        WindowsPanelRole.Administrator => DeployLanguage.Text("Администратор панели", "Panel administrator"),
        _ => DeployLanguage.Text("В панели не назначен", "Not appointed in the panel")
    };

    public static bool IsOwnerSid(string sid) => Inspect().OwnerSid == sid;

    public static void RequireAccountAccess(string sid)
    {
        var actor = CurrentActor();
        RequireActorAccountAccess(actor.Sid, sid);
    }

    internal static bool CanManageAccount(string sid)
    {
        try { RequireAccountAccess(sid); return true; }
        catch (UnauthorizedAccessException) { return false; }
    }

    // Only a verified helper may evaluate the controller's SID under SYSTEM.
    // Parent PID, token, process image, logon and pipe checks remain in the helpers.
    internal static void RequireActorAccountAccess(string actorSid, string targetSid)
    {
        _ = ValidSid(actorSid);
        _ = ValidSid(targetSid);
        using var identity = WindowsIdentity.GetCurrent();
        if (identity.User?.Value != actorSid && identity.User?.Value != "S-1-5-18")
            throw Denied("Помощник не подтверждён для этой административной учётки.",
                "The helper is not authorized for this administrator identity.");
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) || !Eligible(actorSid))
            throw Denied("Административная учётка больше не доступна или утратила права Windows.",
                "The administrator account is unavailable or has lost Windows administrator rights.");
        var loaded = Load();
        var state = Snapshot(loaded, new Actor(actorSid, NameFor(actorSid)));
        if (state.Status != WindowsOwnershipStatus.Ready || state.Role == WindowsPanelRole.None || loaded.Document is null)
            throw Denied("Полномочия панели отсутствуют, отозваны или требуют восстановления.",
                "Panel permissions are missing, revoked or require recovery.");
        if (state.Role == WindowsPanelRole.Owner) return;
        var document = loaded.Document;
        if (targetSid == document.OwnerSid ||
            document.Administrators.Any(a => a.Sid == targetSid && targetSid != actorSid))
            throw Denied("Учётки владельца и других администраторов панели защищены.",
                "The owner and other panel administrators are protected.");
        if (targetSid == actorSid) return;
        var grant = document.Administrators.Single(a => a.Sid == actorSid);
        if (!grant.AllUsers && !grant.UserSids.Contains(targetSid, StringComparer.OrdinalIgnoreCase) &&
            (!document.CreatedUsers.TryGetValue(targetSid, out var creator) || creator != actorSid))
            throw Denied("Владелец не разрешил управление этой учёткой.",
                "The owner has not delegated management of this account.");
    }

    public static void RequireAccountDeletion(string sid)
    {
        RequireAccountAccess(sid);
        if (IsOwnerSid(sid))
            throw Denied("До передачи владения удалить или отключить владельца нельзя.",
                "Transfer ownership before deleting or disabling the owner.");
    }

    private static void CheckRevision(Document document, long expected)
    {
        if (document.Revision != expected)
            throw new InvalidOperationException("Ownership permissions changed. Refresh and confirm the action again.");
    }

    private static Document CurrentDocument()
    {
        var loaded = Load();
        if (loaded.Error.Length > 0 || loaded.Document is null)
            throw new InvalidOperationException("A healthy ownership registration is required.");
        return loaded.Document;
    }

    private static void Append(Document document, string action, string actor, string target)
    {
        document.Revision = checked(document.Revision + 1);
        document.Events.Add(new(DateTimeOffset.UtcNow, action, actor, target, document.Revision));
        if (document.Events.Count > 256) document.Events.RemoveRange(0, document.Events.Count - 256);
    }

    private static void WriteState(byte[] bytes, bool updateGuard)
    {
        if (bytes.Length > MaximumBytes) throw new InvalidDataException("Ownership metadata is too large.");
        // Initialization and ownership changes must work for the new owner independently of the old anchor.
        WindowsProtectedStorage.EnsureDirectory(Root, allowRegisteredDataRootOwner: !updateGuard);
        var temporary = StatePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var output = WindowsProtectedStorage.CreateFile(temporary))
            {
                output.Write(bytes);
                output.Flush(true);
            }
            if (File.Exists(StatePath))
            {
                WindowsProtectedStorage.RequireFile(StatePath);
                File.Replace(temporary, StatePath, StatePath + ".before-" + Guid.NewGuid().ToString("N") + ".json");
            }
            else File.Move(temporary, StatePath);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    private static void WriteGuard(Guard guard)
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.CreateSubKey(GuardKey, true) ?? throw new IOException("Cannot create the ownership anchor.");
        key.SetValue("Registration", JsonSerializer.Serialize(guard), RegistryValueKind.String);
        key.Flush();
    }

    private static void Commit(Document document, bool updateGuard, string action, Actor actor, string target)
    {
        Validate(document);
        WindowsClientKeyPolicy.MarkManaged(ManagedAccountsForClient(document));
        var before = ReadStateBytes();
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var oldKey = machine.OpenSubKey(GuardKey);
        var oldGuardText = oldKey?.GetValue("Registration") as string;
        WriteState(JsonSerializer.SerializeToUtf8Bytes(document, Json), updateGuard);
        try
        {
            if (updateGuard)
                WriteGuard(new(Schema, document.RegistrationId, document.MachineId, document.OwnerSid, document.RecoveryHash));
        }
        catch (Exception error)
        {
            try
            {
                if (before is not null) WriteState(before, updateGuard);
                // A failed first initialization is retained as incomplete, never as a new installation.
                if (oldGuardText is not null)
                {
                    using var restore = machine.CreateSubKey(GuardKey, true) ??
                        throw new IOException("Cannot restore the ownership anchor.");
                    restore.SetValue("Registration", oldGuardText, RegistryValueKind.String);
                    restore.Flush();
                }
            }
            catch (Exception rollback) { throw new AggregateException("Ownership transition requires recovery.", error, rollback); }
            throw;
        }
        WindowsManagerAudit.Write(action, "success", actor.Name, target);
        if (updateGuard) TryPublishClientKeyPolicy();
    }

    private static string ExportRecovery(string destination, string registration, Actor actor)
    {
        if (!Path.IsPathFullyQualified(destination) || destination.StartsWith(@"\\", StringComparison.Ordinal))
            throw new ArgumentException("Choose a local absolute recovery-file path.");
        var full = Path.GetFullPath(destination);
        for (var parent = new DirectoryInfo(Path.GetDirectoryName(full)!); parent is not null; parent = parent.Parent)
        {
            if (!parent.Exists || (parent.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("The recovery destination must have existing non-linked directories.");
        }
        var secret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var security = new FileSecurity();
        security.SetAccessRuleProtection(true, false);
        security.SetOwner(new SecurityIdentifier(actor.Sid));
        foreach (var sid in new[] { actor.Sid, "S-1-5-18" })
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid),
                FileSystemRights.FullControl, AccessControlType.Allow));
        using var output = new FileInfo(full).Create(FileMode.CreateNew,
            FileSystemRights.Read | FileSystemRights.Write | FileSystemRights.Synchronize,
            FileShare.None, 4096, FileOptions.None, security);
        var text = "FSRDP Windows Manager recovery\nRegistration: " + registration +
            "\nMachine: " + MachineId() + "\nRecovery key: " + secret +
            "\nKeep offline. This is not an SSH private key or a Windows password.\n";
        output.Write(Encoding.UTF8.GetBytes(text));
        output.Flush(true);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));
    }

    public static WindowsOwnershipSnapshot Initialize(string expectedOwnerSid, string expectedState,
        string recoveryOutput, bool confirmed)
    {
        if (!confirmed) throw new InvalidOperationException("Explicit ownership confirmation is required.");
        var actor = CurrentActor();
        if (actor.Sid != expectedOwnerSid) throw Denied("Идентичность установщика изменилась.", "The setup administrator identity changed.");
        using var lease = new Lease();
        var state = Snapshot(Load(), actor);
        var kind = state.Status == WindowsOwnershipStatus.NewInstallation ? "new" :
            state.Status == WindowsOwnershipStatus.MigrationRequired ? "migration" : "";
        if (kind.Length == 0 || kind != expectedState)
            throw new InvalidOperationException("The installation state changed. Ownership was not initialized.");
        var document = new Document { RegistrationId = Guid.NewGuid().ToString("N"),
            MachineId = MachineId(), OwnerSid = actor.Sid, InitialAccountSetupPending = true };
        document.RecoveryHash = ExportRecovery(recoveryOutput, document.RegistrationId, actor);
        Append(document, "ownership.initialize." + kind, actor.Sid, actor.Sid);
        Commit(document, true, "ownership.initialize." + kind, actor, actor.Sid);
        return Inspect();
    }

    public static void GrantAdministrator(string userName, string expectedSid, long expectedRevision,
        bool allUsers, IEnumerable<string> users)
    {
        var actor = CurrentActor();
        using var lease = new Lease();
        RequireOwner();
        var document = CurrentDocument();
        CheckRevision(document, expectedRevision);
        var sid = WindowsAccountService.GetAccountSid(userName);
        if (sid != expectedSid || sid == document.OwnerSid || !Eligible(sid))
            throw new InvalidOperationException("Choose an enabled Windows administrator other than the owner.");
        var scope = users.Select(ValidSid).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (allUsers && scope.Length > 0) throw new ArgumentException("Choose all users or an explicit SID list, not both.");
        var inventory = WindowsAccountService.GetLocalAccounts();
        foreach (var target in scope)
            if (!inventory.Any(a => a.Sid == target && !a.ServiceAccount) || target == document.OwnerSid ||
                document.Administrators.Any(a => a.Sid == target && target != sid))
                throw new InvalidOperationException("The delegated account scope changed or includes a protected panel identity.");
        document.Administrators.RemoveAll(a => a.Sid == sid);
        document.Administrators.Add(new(sid, allUsers, scope));
        Append(document, "administrator.grant", actor.Sid, sid);
        Commit(document, false, "administrator.grant", actor, sid);
    }

    public static void RevokeAdministrator(string userName, string expectedSid, long expectedRevision)
    {
        var actor = CurrentActor();
        using var lease = new Lease();
        RequireOwner();
        var document = CurrentDocument();
        CheckRevision(document, expectedRevision);
        var sid = WindowsAccountService.GetAccountSid(userName);
        if (sid != expectedSid || sid == document.OwnerSid)
            throw new InvalidOperationException("The selected administrator identity changed or is the owner.");
        if (document.Administrators.RemoveAll(a => a.Sid == sid) == 0)
            throw new InvalidOperationException("This account is not an appointed panel administrator.");
        Append(document, "administrator.revoke", actor.Sid, sid);
        Commit(document, false, "administrator.revoke", actor, sid);
    }

    public static void RevokeAdministratorIdentity(string sid, long expectedRevision)
    {
        sid = ValidSid(sid);
        var actor = CurrentActor();
        using var lease = new Lease();
        RequireOwner();
        var document = CurrentDocument();
        CheckRevision(document, expectedRevision);
        if (sid == document.OwnerSid || document.Administrators.RemoveAll(a => a.Sid == sid) == 0)
            throw new InvalidOperationException("This SID is not an appointed administrator or is the owner.");
        Append(document, "administrator.revoke", actor.Sid, sid);
        Commit(document, false, "administrator.revoke", actor, sid);
    }

    public static bool IsAdoptedAccount(string sid)
    {
        RequirePanelAccess();
        return CurrentDocument().AdoptedUsers.Any(entry => entry.Sid.Equals(sid, StringComparison.OrdinalIgnoreCase));
    }

    private static WindowsAccountAdoptionPlan AdoptionTarget(string userName, string sid, Document document)
    {
        WindowsUserAccountActions.RequireTarget(userName, sid, protectAccount: true);
        if (sid == document.OwnerSid || document.Administrators.Any(grant => grant.Sid == sid))
            throw new InvalidOperationException("Panel identities are protected from account adoption.");
        if (WindowsAccountService.IsManagerCreatedAccount(userName) || document.AdoptedUsers.Any(entry => entry.Sid == sid))
            throw new InvalidOperationException("This account is already managed.");
        return new(userName, sid, WindowsAccountService.GetProfileDirectory(userName), document.Revision);
    }

    public static WindowsAccountAdoptionPlan PlanAccountAdoption(string userName, string sid)
    {
        using var lease = new Lease();
        RequireOwner();
        return AdoptionTarget(userName, ValidSid(sid), CurrentDocument());
    }

    public static void AdoptAccount(WindowsAccountAdoptionPlan plan, bool confirmed)
    {
        if (!confirmed) throw new InvalidOperationException("Explicit account adoption confirmation is required.");
        var actor = CurrentActor();
        using var lease = new Lease();
        RequireOwner();
        var document = CurrentDocument();
        CheckRevision(document, plan.Revision);
        var target = AdoptionTarget(plan.UserName, ValidSid(plan.Sid), document);
        if (!target.ProfileDirectory.Equals(plan.ProfileDirectory, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The selected profile changed. Review the account again.");
        document.AdoptedUsers.Add(new(target.Sid, target.UserName, actor.Sid, DateTimeOffset.UtcNow));
        Append(document, "account.adopted", actor.Sid, target.Sid);
        Commit(document, false, "account.adopted", actor, target.Sid);
    }

    private static WindowsBulkAdoptionPlan BulkAdoptionCandidates(Document document, Actor actor)
    {
        var panelIdentities = document.Administrators.Select(grant => grant.Sid).ToHashSet(StringComparer.OrdinalIgnoreCase);
        panelIdentities.Add(document.OwnerSid);
        panelIdentities.Add(actor.Sid);
        if (document.TransferExpires > DateTimeOffset.UtcNow) panelIdentities.Add(document.PendingOwnerSid);
        var managedSids = document.AdoptedUsers.Select(entry => entry.Sid)
            .Concat(document.CreatedUsers.Keys).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var serviceUsers = WindowsBulkAccountAdoption.ReadLocalServiceUsers();
        var interactiveUser = WindowsAccountService.GetInteractiveUserName();
        var candidates = WindowsAccountService.GetLocalAccounts()
            .Where(account => WindowsBulkAccountAdoption.CanConsider(account, interactiveUser, panelIdentities, managedSids, serviceUsers) &&
                !WindowsAccountService.IsManagerCreatedAccount(account.Name))
            .Select(account => new WindowsAccountAdoptionPlan(account.Name, account.Sid,
                WindowsFsrdpProfileService.ReadProfileDirectory(account.Sid), document.Revision))
            .ToList().AsReadOnly();
        return new(document.Revision, candidates);
    }

    public static WindowsBulkAdoptionPlan PlanBulkAccountAdoption()
    {
        using var lease = new Lease();
        var actor = RequireOwner();
        return BulkAdoptionCandidates(CurrentDocument(), new(actor.ActorSid, actor.ActorName));
    }

    internal static bool ShouldOfferInitialAccountSetup(bool recoverLegacyTransition)
    {
        using var lease = new Lease();
        RequireOwner();
        return EvaluateInitialAccountSetup(CurrentDocument(), recoverLegacyTransition,
            WindowsPersonalSshAccess.UsesSharedAdministratorKeys);
    }

    private static bool EvaluateInitialAccountSetup(Document document, bool recoverLegacyTransition, Func<bool> usesSharedKeys) =>
        document.InitialAccountSetupPending || recoverLegacyTransition && HasUnfinishedLegacyOffer(document) && usesSharedKeys();

    private static bool HasUnfinishedLegacyOffer(Document document) =>
        document.Events.Any(entry => entry.Action == "accounts.setup.offered") &&
        !document.Events.Any(entry => entry.Action == "accounts.setup.completed");

    internal static void CompleteInitialAccountSetup()
    {
        using var lease = new Lease();
        var owner = RequireOwner();
        var document = CurrentDocument();
        if (!document.InitialAccountSetupPending && !HasUnfinishedLegacyOffer(document)) return;
        document.InitialAccountSetupPending = false;
        var actor = new Actor(owner.ActorSid, owner.ActorName);
        Append(document, "accounts.setup.completed", actor.Sid, "");
        Commit(document, false, "accounts.setup.completed", actor, "");
    }

    public static int AdoptAccounts(WindowsBulkAdoptionPlan plan, IReadOnlyCollection<string> selectedSids, bool confirmed)
    {
        if (!confirmed)
            throw Denied("Подтвердите принятие выбранных учётных записей.", "Confirm acceptance of the selected accounts.");
        using var lease = new Lease();
        var owner = RequireOwner();
        var actor = new Actor(owner.ActorSid, owner.ActorName);
        var document = CurrentDocument();
        var targets = WindowsBulkAccountAdoption.ResolveSelection(plan, selectedSids, BulkAdoptionCandidates(document, actor));
        if (document.AdoptedUsers.Count + targets.Length > 4096)
            throw new InvalidOperationException(DeployLanguage.Text(
                "В реестре панели недостаточно места для выбранных учётных записей.",
                "The panel registry has insufficient space for the selected accounts."));
        var now = DateTimeOffset.UtcNow;
        foreach (var target in targets)
        {
            document.AdoptedUsers.Add(new(target.Sid, target.UserName, actor.Sid, now));
            Append(document, "account.adopted", actor.Sid, target.Sid);
        }
        Commit(document, false, "accounts.adopted", actor, "");
        return targets.Length;
    }

    public static void RegisterCreatedAccount(string userName, string sid)
    {
        var actor = CurrentActor();
        using var lease = new Lease();
        RequirePanelAccess();
        if (WindowsAccountService.GetAccountSid(userName) != sid ||
            !WindowsAccountService.IsManagerCreatedAccount(userName))
            throw new InvalidOperationException("The newly created account identity changed.");
        var document = CurrentDocument();
        if (document.CreatedUsers.ContainsKey(sid))
            throw new InvalidOperationException("The newly created account is already tracked.");
        document.CreatedUsers.Add(sid, actor.Sid);
        Append(document, "account.created", actor.Sid, sid);
        Commit(document, false, "account.created", actor, sid);
    }

    public static void BeginTransfer(string userName, string sid, long expectedRevision)
    {
        var actor = CurrentActor();
        using var lease = new Lease();
        RequireOwner();
        var document = CurrentDocument();
        CheckRevision(document, expectedRevision);
        if (WindowsAccountService.GetAccountSid(userName) != sid || sid == document.OwnerSid || !Eligible(sid))
            throw new InvalidOperationException("The proposed owner must be another enabled Windows administrator.");
        document.PendingOwnerSid = sid;
        document.TransferExpires = DateTimeOffset.UtcNow.AddHours(24);
        Append(document, "ownership.transfer.proposed", actor.Sid, sid);
        Commit(document, false, "ownership.transfer.proposed", actor, sid);
    }

    public static void CancelTransfer(long expectedRevision)
    {
        var actor = CurrentActor();
        using var lease = new Lease();
        RequireOwner();
        var document = CurrentDocument();
        CheckRevision(document, expectedRevision);
        document.PendingOwnerSid = "";
        document.TransferExpires = null;
        Append(document, "ownership.transfer.cancelled", actor.Sid, actor.Sid);
        Commit(document, false, "ownership.transfer.cancelled", actor, actor.Sid);
    }

    public static WindowsOwnershipSnapshot AcceptTransfer(long expectedRevision, string recoveryOutput)
    {
        var actor = CurrentActor();
        using var lease = new Lease();
        var state = Snapshot(Load(), actor);
        if (!state.CanAcceptTransfer) throw new UnauthorizedAccessException("There is no current transfer proposal for your Windows identity.");
        var document = CurrentDocument();
        CheckRevision(document, expectedRevision);
        document.RecoveryHash = ExportRecovery(recoveryOutput, document.RegistrationId, actor);
        document.OwnerSid = actor.Sid;
        document.Administrators.RemoveAll(a => a.Sid == actor.Sid);
        document.PendingOwnerSid = "";
        document.TransferExpires = null;
        Append(document, "ownership.transfer.accepted", actor.Sid, actor.Sid);
        Commit(document, true, "ownership.transfer.accepted", actor, actor.Sid);
        return Inspect();
    }

    private static bool MatchesRecovery(string secret, string hash)
    {
        if (secret.Length == 0 || hash.Length != 64) return false;
        return CryptographicOperations.FixedTimeEquals(
            SHA256.HashData(Encoding.UTF8.GetBytes(secret)), Convert.FromHexString(hash));
    }

    public static WindowsOwnershipSnapshot Recover(string recoveryKey, string recoveryOutput, bool confirmed)
    {
        if (!confirmed) throw new InvalidOperationException("Explicit recovery confirmation is required.");
        var actor = CurrentActor();
        using var lease = new Lease();
        var loaded = Load();
        if (Snapshot(loaded, actor).Status != WindowsOwnershipStatus.RecoveryRequired)
            throw new InvalidOperationException("Recovery cannot replace a healthy or uninitialized owner.");
        if (loaded.Error.StartsWith(nameof(NotSupportedException) + ":", StringComparison.Ordinal))
            throw new NotSupportedException("A newer manager is required; recovery cannot downgrade its schema.");
        var guard = loaded.Guard;
        var prior = loaded.Document;
        // A valid protected document remains a recovery proof if its registry anchor was lost.
        var registration = prior?.RegistrationId ?? guard?.RegistrationId;
        var previousOwner = prior?.OwnerSid ?? guard?.OwnerSid;
        if (registration is null || previousOwner is null ||
            !Guid.TryParseExact(registration, "N", out _))
            throw new InvalidDataException("No trusted recovery registration remains. Restore a protected backup; automatic adoption is refused.");
        if (Eligible(previousOwner) && previousOwner != actor.Sid)
            throw new UnauthorizedAccessException("The existing owner account is available. Its identity is required to repair its registration.");
        if (!(prior is not null && MatchesRecovery(recoveryKey, prior.RecoveryHash)) &&
            !(guard is not null && MatchesRecovery(recoveryKey, guard.RecoveryHash)))
            throw new UnauthorizedAccessException("The recovery key does not match this registration.");
        var document = new Document { RegistrationId = registration, MachineId = MachineId(),
            OwnerSid = actor.Sid, Revision = prior?.Revision ?? 0,
            CreatedUsers = prior?.CreatedUsers ?? new(StringComparer.OrdinalIgnoreCase),
            AdoptedUsers = prior?.AdoptedUsers ?? [],
            Events = prior?.Events ?? [] };
        document.RecoveryHash = ExportRecovery(recoveryOutput, registration, actor);
        Append(document, "ownership.recovered", actor.Sid, actor.Sid);
        // Deliberately do not resurrect old delegated roles or touch SSH credentials.
        Commit(document, true, "ownership.recovered", actor, actor.Sid);
        return Inspect();
    }
}
