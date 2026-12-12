using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text.Json;
using Fagomson.SshServer.Deploy.Core;
using Microsoft.Win32;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record WindowsPanelUninstallPlan(string Revision, string BackupDirectory, int Files, bool ProgramDataPermissions);

internal static partial class WindowsPersonalSshAccess
{
    private const string PanelProduct = "{040755B9-18DA-4238-8B71-B47E040B7C0D}";
    private const string RollbackReceipt = "panel-uninstall-rollback.json";
    private const string AppliedConfiguration = "panel-uninstall-applied-sshd_config";
    private const int MaximumReceipt = 8 * 1024 * 1024;
    private sealed record RollbackEntry(string Path, string? Sid, string? BackupFile, string? Before, string? After,
        string? OriginalPermissions, string? AppliedPermissions);
    private sealed record RollbackReceiptData(int Version, string Machine, string Daemon, RollbackEntry[] Files);
    private sealed record RestoreFile(RollbackEntry Entry, byte[]? Original, byte[]? Current);
    private sealed record RestorePlan(WindowsPanelUninstallPlan View, string Daemon, RestoreFile[] Files,
        WindowsProtectedStorage.ProgramDataRepairReceipt? ProgramData);

    private static string? Digest(byte[]? bytes) => bytes is null ? null : Convert.ToHexString(SHA256.HashData(bytes));

    private static void SaveUninstallRollback(string backup, string daemon, IReadOnlyDictionary<string, string?> manifest,
        Capture original, IReadOnlyDictionary<string, byte[]?> installed, IReadOnlyDictionary<string, string> permissions)
    {
        var entries = installed.Select(pair =>
        {
            var sid = original.Profiles.FirstOrDefault(profile => AccountKeyPath(profile.Value, pair.Key)).Key;
            var before = Digest(original.Files[pair.Key]);
            var originalAcl = permissions.GetValueOrDefault(pair.Key);
            if (before is not null && originalAcl is null)
                throw new InvalidDataException("Missing original file permissions for rollback: " + pair.Key);
            return new RollbackEntry(pair.Key, sid, manifest[pair.Key], before, Digest(pair.Value), originalAcl,
                WindowsKeyFileAccessScope.ReadFilePermissions(pair.Key));
        }).ToArray();
        using (var config = WindowsProtectedStorage.CreateFile(Path.Combine(backup, AppliedConfiguration)))
        {
            config.Write(installed[Config]!);
            config.Flush(true);
        }
        using var record = WindowsProtectedStorage.CreateFile(Path.Combine(backup, RollbackReceipt));
        JsonSerializer.Serialize(record, new RollbackReceiptData(1, Environment.MachineName, daemon, entries));
        record.Flush(true);
    }

    private static bool SamePath(string left, string right) => string.Equals(Path.GetFullPath(left), Path.GetFullPath(right),
        StringComparison.OrdinalIgnoreCase);

    private static bool AccountKeyPath(string profile, string path) =>
        SamePath(Path.Combine(profile, ".ssh", "authorized_keys"), path) ||
        SamePath(Path.Combine(profile, ".ssh", "authorized_keys2"), path);

    private static byte[] ReadProtectedBytes(string path)
    {
        using var source = WindowsProtectedStorage.OpenRead(path);
        if (source.Length > MaximumReceipt) throw new InvalidDataException("Rollback data exceeds its size limit.");
        using var output = new MemoryStream();
        source.CopyTo(output);
        return output.ToArray();
    }

    private static void RequireInstalledPanel()
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var marker = machine.OpenSubKey(@"SOFTWARE\Fagomson\SSHServerManager\Installation");
        if (!Equals(marker?.GetValue("Package"), "Fagomson.WindowsManager.MSI") || MsiQueryProductState(PanelProduct) != 5)
            throw new InvalidOperationException(T("Откат с удалением доступен для панели, установленной через Setup.",
                "Rollback with removal requires a panel installed through Setup."));
    }

    internal static WindowsPanelUninstallPlan InspectUninstallRollback() => ReadUninstallPlan().View;

    private static RestorePlan ReadUninstallPlan()
    {
        var owner = WindowsManagerOwnership.RequireOwner();
        RequireInstalledPanel();
        var ssh = WindowsOpenSshInstallationProbe.Inspect();
        if (ssh.Kind != OpenSshInstallationKind.ExternalOpenSsh)
            throw new InvalidOperationException(T("Этот режим предназначен для OpenSSH, установленного до панели.",
                "This operation requires OpenSSH installed independently of the panel."));
        WindowsProtectedStorage.RequireInstallationPayload(Path.GetDirectoryName(ssh.ServicePath)!, owner.ActorSid);
        var backupRoot = Path.Combine(StateRoot, "Backups");
        var backups = Directory.Exists(backupRoot) ? Directory.EnumerateDirectories(backupRoot, "personal-ssh-*")
            .Where(directory => File.Exists(Path.Combine(directory, "completed.json")) &&
                File.Exists(Path.Combine(directory, RollbackReceipt)) &&
                !File.Exists(Path.Combine(directory, "panel-uninstall-restored.json")))
            .Take(2).ToArray() : [];
        if (backups.Length != 1)
            throw new InvalidOperationException(T(
                backups.Length == 0 ? "Нет подтверждённой резервной копии для полного отката. Используйте исходный снимок или сохранённую копию."
                    : "Найдено несколько завершённых переходов. Нужен проверенный исходный снимок или ручное восстановление.",
                backups.Length == 0 ? "No verified uninstall rollback backup is available. Use the original snapshot or saved backup."
                    : "More than one completed migration was found. Restore from a verified original snapshot or recover manually."));
        var backup = backups[0];
        var receiptBytes = ReadProtectedBytes(Path.Combine(backup, RollbackReceipt));
        var receipt = JsonSerializer.Deserialize<RollbackReceiptData>(receiptBytes) ?? throw new InvalidDataException("Missing rollback receipt.");
        if (receipt.Version != 1 || receipt.Machine != Environment.MachineName || !SamePath(receipt.Daemon, ssh.ServicePath) ||
            receipt.Files is not { Length: > 0 and <= 8195 } ||
            receipt.Files.Select(item => item.Path).Distinct(StringComparer.OrdinalIgnoreCase).Count() != receipt.Files.Length ||
            receipt.Files.Count(item => SamePath(item.Path, Config)) != 1)
            throw new InvalidDataException("The rollback record does not describe this SSH installation.");
        var appliedConfig = ReadProtectedBytes(Path.Combine(backup, AppliedConfiguration));
        var configEntry = receipt.Files.Single(item => SamePath(item.Path, Config));
        if (Digest(appliedConfig) != configEntry.After || configEntry.Before is null)
            throw new InvalidDataException("The SSH configuration rollback receipt is incomplete.");
        var files = receipt.Files.Select(entry => LoadRestoreFile(backup, entry, appliedConfig)).ToArray();
        var acl = WindowsProtectedStorage.InspectProgramDataRepairForUninstall();
        using var revision = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        revision.AppendData(receiptBytes);
        foreach (var file in files) revision.AppendData(JsonSerializer.SerializeToUtf8Bytes(Digest(file.Current)));
        revision.AppendData(JsonSerializer.SerializeToUtf8Bytes(acl));
        return new(new(Convert.ToHexString(revision.GetHashAndReset()), backup, files.Length, acl is not null),
            ssh.ServicePath, files, acl);
    }

    private static RestoreFile LoadRestoreFile(string backup, RollbackEntry entry, byte[] appliedConfig)
    {
        var fixedPath = SamePath(entry.Path, Config) || SamePath(entry.Path, Shared) ||
            SamePath(entry.Path, WindowsManagedKeyRegistry.StoragePath);
        if (!fixedPath)
        {
            var account = WindowsAccountService.GetLocalAccounts().SingleOrDefault(a => a.Sid == entry.Sid);
            var profile = account is null ? "" : WindowsFsrdpProfileService.ReadProfileDirectory(account.Sid);
            if (profile.Length == 0 || !AccountKeyPath(profile, entry.Path))
                throw new InvalidOperationException("A recorded user profile has changed: " + entry.Path);
        }
        WindowsPackageStorage.RequirePlainPath(entry.Path);
        if (entry.BackupFile is not null && !RegexRestoreFileName(entry.BackupFile))
            throw new InvalidDataException("Invalid rollback file name.");
        var original = entry.BackupFile is null ? null : ReadProtectedBytes(Path.Combine(backup, entry.BackupFile));
        if (Digest(original) != entry.Before || (original is null) != (entry.OriginalPermissions is null))
            throw new InvalidDataException("Original contents or permissions are missing: " + entry.Path);
        var current = Read(entry.Path);
        var matches = Digest(current) == entry.After ||
            SamePath(entry.Path, Config) && MatchPasswordOnlyFollowUp(current, appliedConfig);
        if (!matches || WindowsKeyFileAccessScope.ReadFilePermissions(entry.Path) != entry.AppliedPermissions)
            throw new InvalidOperationException(T("После перехода изменились данные или права. Откат остановлен: ",
                "Contents or permissions changed since migration. Rollback was stopped: ") + entry.Path);
        return new(entry, original, current);
    }

    private static bool RegexRestoreFileName(string name) =>
        System.Text.RegularExpressions.Regex.IsMatch(name, @"\Abefore-[0-9]{1,5}\.bin\z");

    internal static bool MatchPasswordOnlyFollowUp(byte[]? current, byte[] appliedConfig)
    {
        if (current is null) return false;
        var applied = Utf8.GetString(appliedConfig);
        return current.AsSpan().SequenceEqual(Utf8.GetBytes(SshPasswordRecoveryPolicy.SetGlobalPasswordAccess(applied, false))) ||
            current.AsSpan().SequenceEqual(Utf8.GetBytes(SshPasswordRecoveryPolicy.SetGlobalPasswordAccess(applied, true)));
    }

    internal static async Task<string> RestoreAndStartPanelUninstallAsync(string revision, bool confirmed, CancellationToken token)
    {
        if (!confirmed) throw new InvalidOperationException("Explicit rollback and uninstall confirmation is required.");
        using var writer = WindowsPackageStorage.AcquireMutationLock();
        using var policy = new FileStream(Path.Combine(StateRoot, "ssh-password-access.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        using var maintenance = new FileStream(Path.Combine(StateRoot, "ssh-maintenance.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        if (File.Exists(Path.Combine(Path.GetDirectoryName(Config)!, "fsrdp-policy-active.token")))
            throw new InvalidOperationException("Finish the pending SSH policy change first.");
        var plan = ReadUninstallPlan();
        if (plan.View.Revision != revision) throw new InvalidOperationException("The rollback plan changed. Review it again.");

        var beforeService = await ServiceRunningForUninstall(token);
        var restoreDirectory = Path.Combine(plan.View.BackupDirectory, "before-panel-uninstall-" + Guid.NewGuid().ToString("N"));
        WindowsProtectedStorage.EnsureDirectory(restoreDirectory);
        var currentConfig = plan.Files.Single(file => SamePath(file.Entry.Path, Config));
        var originalPath = Path.Combine(plan.View.BackupDirectory, currentConfig.Entry.BackupFile!);
        var syntax = await WindowsSshdConfigCheck.RunAsync(plan.Daemon, ["-t", "-f", originalPath], TimeSpan.FromSeconds(30), token);
        if (syntax.ExitCode != 0) throw new InvalidOperationException("Original SSH configuration: " + syntax.CombinedOutput);
        var effective = await Effective(plan.Daemon, originalPath, WindowsManagerOwnership.RequireOwner().ActorName.Split('\\')[^1], token);

        var snapshots = plan.Files.Select((item, index) => new
        {
            item.Entry.Path, item.Entry.AppliedPermissions,
            File = item.Current is null ? null : "current-" + index + ".bin"
        }).ToArray();
        foreach (var (item, index) in plan.Files.Select((item, index) => (item, index)))
        {
            if (item.Current is not { } bytes) continue;
            using var copy = WindowsProtectedStorage.CreateFile(Path.Combine(restoreDirectory, snapshots[index].File!));
            copy.Write(bytes);
            copy.Flush(true);
        }
        using (var manifest = WindowsProtectedStorage.CreateFile(Path.Combine(restoreDirectory, "manifest.json")))
            JsonSerializer.Serialize(manifest, snapshots);

        token.ThrowIfCancellationRequested();
        var changed = new List<RestoreFile>();
        var rootRestored = false;
        var marker = Path.Combine(plan.View.BackupDirectory, "panel-uninstall-restored.json");
        try
        {
            using (var access = WindowsKeyFileAccessScope.Open(plan.Files.Select(file => file.Entry.Path), allowAtomicReplacement: true))
            {
                try
                {
                    var leasedPermissions = access.OriginalPermissions;
                    foreach (var item in plan.Files)
                        if (!EquivalentPermissions(leasedPermissions.GetValueOrDefault(item.Entry.Path), item.Entry.AppliedPermissions))
                            throw new IOException("The file permissions changed after the uninstall preview: " + item.Entry.Path);
                    foreach (var item in plan.Files.OrderBy(item => SamePath(item.Entry.Path, Config)))
                    {
                        WriteRestoreFile(item.Entry.Path, item.Original, item.Current);
                        changed.Add(item);
                    }
                }
                finally
                {
                    access.Restore(removedFiles: changed.Where(item => item.Original is null)
                        .Select(item => item.Entry.Path).ToHashSet(StringComparer.OrdinalIgnoreCase));
                }
            }
            foreach (var item in plan.Files)
            {
                if (item.Entry.OriginalPermissions is not null)
                    WindowsKeyFileAccessScope.RestoreFilePermissions(item.Entry.Path, item.Entry.OriginalPermissions);
                RequireUnchanged(item.Entry.Path, item.Original);
                if (!EquivalentPermissions(WindowsKeyFileAccessScope.ReadFilePermissions(item.Entry.Path), item.Entry.OriginalPermissions))
                    throw new IOException("Original permissions could not be verified: " + item.Entry.Path);
            }
            if (beforeService)
            {
                await RestartService();
                await SshMaintenancePolicy.VerifyListenersAsync(effective, CancellationToken.None);
            }
            using (var result = WindowsProtectedStorage.CreateFile(marker))
                JsonSerializer.Serialize(result, new { restoredUtc = DateTimeOffset.UtcNow, currentBackup = restoreDirectory });
            if (plan.ProgramData is { } root)
            {
                WindowsProtectedStorage.RestoreProgramDataRepairForUninstall(root, undo: false);
                rootRestored = true;
            }
            StartPanelMsiRemoval();
            return restoreDirectory;
        }
        catch (Exception error)
        {
            var failures = new List<Exception>();
            if (rootRestored && plan.ProgramData is { } root)
                try { WindowsProtectedStorage.RestoreProgramDataRepairForUninstall(root, undo: true); }
                catch (Exception rollback) { failures.Add(rollback); }
            try { File.Delete(marker); } catch (Exception rollback) { failures.Add(rollback); }
            try { RestoreAfterUninstallFailure(changed); } catch (Exception rollback) { failures.Add(rollback); }
            if (beforeService && changed.Any(file => SamePath(file.Entry.Path, Config)))
                try { await RestartService(); } catch (Exception rollback) { failures.Add(rollback); }
            if (failures.Count != 0)
                throw new AggregateException("Uninstall rollback could not be reversed completely. Backup: " + restoreDirectory,
                    failures.Prepend(error));
            throw new InvalidOperationException(error.Message + Environment.NewLine +
                T("Удаление не запущено. Состояние перед операцией восстановлено. Копия: ",
                    "Removal did not start. The previous state was restored. Backup: ") + restoreDirectory, error);
        }
    }

    private static async Task<bool> ServiceRunningForUninstall(CancellationToken token)
    {
        var state = await ProcessRunner.RunPowerShellAsync("$ErrorActionPreference='Stop'; (Get-Service sshd).Status",
            TimeSpan.FromSeconds(20), token);
        if (state.ExitCode != 0 || state.StandardOutput.Trim() is not ("Running" or "Stopped"))
            throw new InvalidOperationException("Cannot establish the OpenSSH service state.");
        return state.StandardOutput.Trim() == "Running";
    }

    private static void WriteRestoreFile(string path, byte[]? destination, byte[]? expected)
    {
        RequireUnchanged(path, expected);
        if (destination is not null) ReplaceBytes(path, destination, expected);
        else if (expected is not null) File.Delete(path);
    }

    private static bool EquivalentPermissions(string? left, string? right)
    {
        if (left is null || right is null) return left == right;
        static string Normalize(string descriptor)
        {
            var raw = new RawSecurityDescriptor(Convert.FromBase64String(descriptor), 0);
            raw.SetFlags(raw.ControlFlags & ~ControlFlags.DiscretionaryAclAutoInherited);
            return raw.GetSddlForm(AccessControlSections.Access | AccessControlSections.Owner | AccessControlSections.Group);
        }
        return Normalize(left) == Normalize(right);
    }

    private static void RestoreAfterUninstallFailure(List<RestoreFile> changed)
    {
        if (changed.Count == 0) return;
        using (var access = WindowsKeyFileAccessScope.Open(changed.Select(file => file.Entry.Path), allowAtomicReplacement: true))
        {
            var removed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (var item in changed.AsEnumerable().Reverse())
                {
                    WriteRestoreFile(item.Entry.Path, item.Current, item.Original);
                    if (item.Current is null) removed.Add(item.Entry.Path);
                }
            }
            finally { access.Restore(removedFiles: removed); }
        }
        foreach (var item in changed)
        {
            if (item.Entry.AppliedPermissions is not null)
                WindowsKeyFileAccessScope.RestoreFilePermissions(item.Entry.Path, item.Entry.AppliedPermissions);
            RequireUnchanged(item.Entry.Path, item.Current);
            if (!EquivalentPermissions(WindowsKeyFileAccessScope.ReadFilePermissions(item.Entry.Path), item.Entry.AppliedPermissions))
                throw new IOException("Pre-uninstall permissions could not be verified: " + item.Entry.Path);
        }
    }

    private static void StartPanelMsiRemoval()
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "msiexec.exe"))
        {
            UseShellExecute = false,
        };
        foreach (var argument in new[] { "/x", PanelProduct, "/passive", "/norestart" }) start.ArgumentList.Add(argument);
        using var process = Process.Start(start) ?? throw new IOException("Windows Installer did not start.");
    }

    [DllImport("msi.dll", EntryPoint = "MsiQueryProductStateW", CharSet = CharSet.Unicode)]
    private static extern int MsiQueryProductState(string productCode);
}
