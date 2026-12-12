using Microsoft.Win32;
using Fagomson.SshServer.Deploy.Core.Localization;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record PendingProfileCleanup(string Sid, string UserName, string Path, string LastError = "",
    string OperationId = "", string Category = "", string BlockedPath = "");

internal static class WindowsProfileCleanupService
{
    private const string ProfilesKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    private const string PendingKey = @"SOFTWARE\Fagomson\SSHServerManager\PendingProfileCleanup";
    private const string BackupKey = @"SOFTWARE\Fagomson\SSHServerManager\ProfileCleanupBackups";
    private sealed record ProfileRegistration(string Sid, string Path);
    public static void ValidateDeletion(string userName, string sid, string path) =>
        Validate(new PendingProfileCleanup(sid, userName, path), requireRegistration: true, requireInactiveOrphans: false);

    private static readonly object NoticeGate = new();
    private static readonly Queue<string> Notices = new();
    private static readonly object JournalGate = new();
    public static bool HasNotices { get { lock (NoticeGate) return Notices.Count > 0; } }
    public static string[] TakeNotices()
    {
        lock (NoticeGate) { var result = Notices.ToArray(); Notices.Clear(); return result; }
    }

    private sealed class QueueLease : IDisposable
    {
        private readonly Mutex _mutex = new(false, @"Global\Fagomson.SSHServerManager.ProfileCleanup");
        public QueueLease()
        {
            try
            {
                try
                {
                    if (!_mutex.WaitOne(TimeSpan.FromSeconds(10)))
                        throw new InvalidOperationException("Другая операция очистки ещё выполняется. Повторите позже.");
                }
                catch (AbandonedMutexException) { /* Revalidate the persistent queue below. */ }
            }
            catch { _mutex.Dispose(); throw; }
        }
        public void Dispose() { _mutex.ReleaseMutex(); _mutex.Dispose(); }
    }

    public static IReadOnlyList<PendingProfileCleanup> ReadPending()
    {
        using var lease = new QueueLease();
        var result = new List<PendingProfileCleanup>();
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var pending = hklm.OpenSubKey(PendingKey, writable: true);
        if (pending is null) return result;
        foreach (var sid in pending.GetSubKeyNames())
        {
            using var entry = pending.OpenSubKey(sid, writable: true);
            if (entry?.GetValue("Path") is not string path || entry.GetValue("UserName") is not string user) continue;
            var operationId = entry.GetValue("OperationId") as string;
            if (string.IsNullOrWhiteSpace(operationId))
            {
                operationId = Guid.NewGuid().ToString("N");
                entry.SetValue("OperationId", operationId);
                entry.Flush();
            }
            result.Add(new PendingProfileCleanup(sid, user, path, entry.GetValue("LastError") as string ?? "",
                operationId, entry.GetValue("Category") as string ?? "", entry.GetValue("BlockedPath") as string ?? ""));
        }
        return result.Where(item =>
        {
            try { return Reconcile(item) is null; }
            catch { return true; } // Incomplete evidence never authorizes file deletion or queue removal.
        }).ToArray();
    }

    public static PendingProfileCleanup Prepare(string userName, string sid, string path)
    {
        WindowsManagerOwnership.RequireAccountDeletion(sid);
        using var lease = new QueueLease();
        var item = new PendingProfileCleanup(sid, userName, Path.GetFullPath(path),
            OperationId: Guid.NewGuid().ToString("N"));
        Validate(item, requireRegistration: true, requireInactiveOrphans: false);
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var entry = hklm.CreateSubKey(PendingKey + "\\" + sid, writable: true);
        entry.SetValue("Path", item.Path);
        entry.SetValue("UserName", userName);
        entry.SetValue("OperationId", item.OperationId);
        entry.SetValue("CreatedUtc", DateTimeOffset.UtcNow.ToString("O"));
        foreach (var name in new[] { "LastError", "Category", "BlockedPath" })
            entry.DeleteValue(name, throwOnMissingValue: false);
        entry.Flush();
        Journal(item, "queued");
        return item;
    }

    public static void KeepFiles(string path)
    {
        using var lease = new QueueLease();
        var preserved = Path.GetFullPath(path);
        foreach (var pending in ReadPending())
            if (Path.IsPathFullyQualified(pending.Path) &&
                PathsOverlap(preserved, Path.GetFullPath(pending.Path)))
                Forget(pending);
    }

    private static bool Matches(RegistryKey? entry, PendingProfileCleanup item) =>
        entry is not null &&
        string.Equals(entry.GetValue("OperationId") as string ?? "", item.OperationId, StringComparison.Ordinal) &&
        entry.GetValue("Path") is string path && SamePath(Path.GetFullPath(path), Path.GetFullPath(item.Path)) &&
        string.Equals(entry.GetValue("UserName") as string, item.UserName, StringComparison.OrdinalIgnoreCase);

    private static bool IsCurrent(PendingProfileCleanup item)
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var entry = hklm.OpenSubKey(PendingKey + "\\" + new SecurityIdentifier(item.Sid).Value);
        return Matches(entry, item);
    }

    public static void Forget(PendingProfileCleanup item)
    {
        using var lease = new QueueLease();
        if (!IsCurrent(item)) return;
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        hklm.DeleteSubKeyTree(PendingKey + "\\" + item.Sid, throwOnMissingSubKey: false);
        Journal(item, "removed");
    }

    // Only queue metadata is reconciled here. A new account never inherits an old deletion consent.
    private static string? Reconcile(PendingProfileCleanup item)
    {
        if (!IsCurrent(item)) return DeployLanguage.Text("Задача уже снята или заменена; данные не изменены.",
            "The task was removed or replaced; no data was changed.");
        var accounts = WindowsAccountService.GetLocalAccounts();
        var domain = GetLocalAccountDomain(accounts.Select(account => account.Sid));
        var sid = new SecurityIdentifier(item.Sid);
        if (sid.AccountDomainSid?.Value != domain ||
            !uint.TryParse(item.Sid[(item.Sid.LastIndexOf('-') + 1)..], out var rid) || rid < 1000 ||
            accounts.Any(account => account.Sid.Equals(item.Sid, StringComparison.OrdinalIgnoreCase)))
            return null;
        if (!Path.IsPathFullyQualified(item.Path)) return null;
        var path = Path.GetFullPath(item.Path);
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var profiles = hklm.OpenSubKey(ProfilesKey)
            ?? throw new InvalidOperationException("Не найден список профилей Windows.");
        if (profiles.GetValue("ProfilesDirectory") is not string root ||
            !Inside(path, Path.GetFullPath(Environment.ExpandEnvironmentVariables(root)))) return null;
        var registrations = new List<ProfileRegistration>();
        foreach (var name in profiles.GetSubKeyNames())
        {
            using var entry = profiles.OpenSubKey(name);
            if (entry?.GetValue("ProfileImagePath") is string value && !string.IsNullOrWhiteSpace(value))
                registrations.Add(new ProfileRegistration(name,
                    Path.GetFullPath(Environment.ExpandEnvironmentVariables(value))));
        }
        var own = registrations.FirstOrDefault(r => r.Sid.Equals(item.Sid, StringComparison.OrdinalIgnoreCase));
        if (own is not null && !SamePath(own.Path, path)) return null;
        var overlaps = registrations.Where(r => PathsOverlap(r.Path, path)).ToArray();
        if (overlaps.Any(r => !SamePath(r.Path, path))) return null;
        var owners = overlaps.Where(r => !r.Sid.Equals(item.Sid, StringComparison.OrdinalIgnoreCase) &&
            accounts.Any(account => account.Sid.Equals(r.Sid, StringComparison.OrdinalIgnoreCase))).ToArray();
        if (owners.Length == 1)
        {
            var message = DeployLanguage.Text(
                "Предыдущая задача очистки отменена: папка используется новой учётной записью. Новый профиль не изменён.",
                "The previous cleanup task was cancelled: a new account uses this folder. The new profile is unchanged.");
            Forget(item);
            Journal(item, "cancelled-new-owner", currentOwnerSid: owners[0].Sid);
            Notify(item.UserName + ": " + message);
            return message;
        }
        if (owners.Length == 0 && own is null && overlaps.Length == 0 && !PathExists(path))
        {
            Forget(item);
            Journal(item, "already-completed");
            var message = DeployLanguage.Text("Очистка уже завершена; устаревшая запись снята.",
                "Cleanup was already completed; the stale queue entry was removed.");
            Notify(item.UserName + ": " + message);
            return message;
        }
        return null;
    }

    private static void Notify(string message)
    {
        lock (NoticeGate) { while (Notices.Count >= 20) Notices.Dequeue(); Notices.Enqueue(message); }
    }

    private static void Journal(PendingProfileCleanup item, string action, string? category = null,
        string? currentOwnerSid = null, string? blockedPath = null)
    {
        try
        {
            lock (JournalGate)
            {
                Directory.CreateDirectory(WindowsManagerAudit.DirectoryPath);
                var path = Path.Combine(WindowsManagerAudit.DirectoryPath, "profile-cleanup-" +
                    DateTime.UtcNow.ToString("yyyyMMdd") + ".jsonl");
                if (File.Exists(path) && new FileInfo(path).Length > 8 * 1024 * 1024)
                    path = Path.Combine(WindowsManagerAudit.DirectoryPath, "profile-cleanup-" +
                        DateTime.UtcNow.ToString("yyyyMMdd-HH") + ".jsonl");
                File.AppendAllText(path, JsonSerializer.Serialize(new { utc = DateTimeOffset.UtcNow,
                    operationId = item.OperationId, oldSid = item.Sid, path = item.Path,
                    action, category, currentOwnerSid, blockedPath }) + Environment.NewLine);
            }
        }
        catch { /* Diagnostics must not invalidate an otherwise safe cleanup decision. */ }
    }

    private sealed class CleanupBlockedException(string category, string message) : InvalidOperationException(message)
    {
        public string Category { get; } = category;
    }

    private sealed class CleanupFileException(string path, Exception inner) : IOException(inner.Message, inner)
    {
        public string FilePath { get; } = path;
    }

    public static string? TryFinish(PendingProfileCleanup item) => TryFinish(item, null);

    public static string? TryFinish(PendingProfileCleanup item, IProgress<string>? progress)
    {
        WindowsManagerOwnership.RequireAccountAccess(item.Sid);
        progress?.Report(DeployLanguage.Text("Очищаем профиль: ", "Cleaning profile: ") + item.UserName);
        var phase = "validate";
        try
        {
            using var lease = new QueueLease();
            var retired = Reconcile(item);
            if (retired is not null) return retired;
            Journal(item, "attempt");
            // A pending record authorizes only this explicit attempt, never a different account or path.
            if (AccountStillExists(item.Sid))
                throw new CleanupBlockedException("account-conflict", "Учётная запись с этим SID ещё существует; очистка не выполнялась.");
            Validate(item, requireRegistration: false);
            phase = "check-hives";
            using (var loaded = Registry.Users.OpenSubKey(item.Sid))
            using (var classes = Registry.Users.OpenSubKey(item.Sid + "_Classes"))
                if (loaded is not null || classes is not null)
                    throw new CleanupBlockedException("loaded-hive", "Windows ещё удерживает загруженную ветвь профиля.");
            phase = "check-processes";
            var snapshot = WindowsUserSessionService.Capture(WindowsAccountService.GetLocalAccounts(), new[] { item.Sid });
            if (!snapshot.Complete || !snapshot.Users.TryGetValue(item.Sid, out var activity))
                throw new CleanupBlockedException("unknown-activity", "Состояние сеансов и процессов не удалось подтвердить.");
            if (activity.HasActivity)
                throw new CleanupBlockedException("active-processes", "Остались сеансы или процессы удалённой учётной записи.");

            phase = "delete-profile";
            var apiSuccess = DeleteProfile(item.Sid, item.Path, null);
            var apiError = apiSuccess ? 0 : Marshal.GetLastWin32Error();
            phase = "validate";
            Validate(item, requireRegistration: false);
            phase = "delete-files";
            if (PathExists(item.Path)) DeleteTreeWithoutFollowingLinks(item.Path, item.Path);
            phase = "delete-profile";
            if (IsRegistered(item.Sid))
            {
                if (DeleteProfile(item.Sid, item.Path, null)) apiError = 0;
                else apiError = Marshal.GetLastWin32Error();
            }
            phase = "check-result";
            if (PathExists(item.Path) || IsRegistered(item.Sid))
            {
                if (apiError != 0) throw new Win32Exception(apiError);
                throw new InvalidOperationException("Очистка профиля Windows ещё не завершена.");
            }
            phase = "stale-registrations";
            RemoveStaleRegistrations(item);
            phase = "forget";
            Forget(item);
            Journal(item, "completed");
            return null;
        }
        catch (Exception error)
        {
            var code = GetWindowsErrorCode(error);
            var reason = error.Message + (code is null ? "" : " Код Windows: " + code.Value + ".");
            var category = error is CleanupBlockedException blocked ? blocked.Category :
                code is 32 or 33 ? "file-lock" : code == 5 || error is UnauthorizedAccessException ? "access-denied" :
                phase is "validate" or "stale-registrations" ? "identity-path-conflict" : "unknown";
            var blockedPath = error is CleanupFileException fileError ? fileError.FilePath : "";
            SaveFailureReason(item, reason, category, blockedPath);
            Journal(item, "failed", category, blockedPath: blockedPath);
            var advice = category switch
            {
                "loaded-hive" or "active-processes" or "file-lock" => DeployLanguage.Text(
                    "Откройте «Очистка профилей»: можно определить держателя файла или выбрать перезагрузку с продолжением.",
                    "Open Profile cleanup to identify file holders or restart and continue."),
                "account-conflict" or "identity-path-conflict" => DeployLanguage.Text(
                    "Принадлежность профиля не подтверждена. Данные не удаляются; перезагрузка не устраняет конфликт учёток.",
                    "Profile ownership is not confirmed. Data is protected; restarting does not resolve account conflicts."),
                "access-denied" => DeployLanguage.Text(
                    "Отказ в доступе не доказывает блокировку файла. Проверьте права на указанный путь.",
                    "Access denied does not prove a file lock. Review permissions on the indicated path."),
                _ => DeployLanguage.Text(
                    "Причина не подтверждена. Обновите сведения и изучите диагностический отчёт.",
                    "The cause is unconfirmed. Refresh the state and review the diagnostic report.")
            };
            var report = WindowsManagerCrashLog.WriteOperationFailure("profile.cleanup/" + phase, error);
            return DeployLanguage.Text("Профиль требует повторной очистки: ", "The profile requires another cleanup attempt: ") +
                item.Path + ". " + reason + Environment.NewLine +
                advice +
                (report.Length == 0 ? "" : Environment.NewLine +
                    DeployLanguage.Text("Диагностический отчёт: ", "Diagnostic report: ") + report);
        }
    }

    private static void SaveFailureReason(PendingProfileCleanup item, string reason, string category, string blockedPath)
    {
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var entry = hklm.OpenSubKey(PendingKey + "\\" + item.Sid, writable: true);
            if (!Matches(entry, item)) return;
            entry!.SetValue("LastError", reason.Length > 2000 ? reason[..2000] : reason);
            entry.SetValue("Category", category);
            entry.SetValue("BlockedPath", blockedPath);
            entry.Flush();
        }
        catch { /* Retaining a diagnostic must not hide the original cleanup failure. */ }
    }

    private static int? GetWindowsErrorCode(Exception error)
    {
        if (error.InnerException is not null) return GetWindowsErrorCode(error.InnerException);
        if (error is Win32Exception native) return native.NativeErrorCode;
        var hresult = unchecked((uint)error.HResult);
        return (hresult & 0xffff0000U) == 0x80070000U ? (int)(hresult & 0xffffU) : null;
    }

    private static IReadOnlyList<ProfileRegistration> Validate(PendingProfileCleanup item, bool requireRegistration, bool requireInactiveOrphans = true)
    {
        var sid = new SecurityIdentifier(item.Sid);
        if (!sid.IsAccountSid() || item.Sid == WindowsIdentity.GetCurrent().User?.Value ||
            item.Sid.EndsWith("-500", StringComparison.Ordinal))
            throw new InvalidOperationException("Защищённый SID профиля.");
        if (!Path.IsPathFullyQualified(item.Path))
            throw new InvalidOperationException("Путь профиля должен быть абсолютным.");
        var path = Path.GetFullPath(item.Path).TrimEnd(Path.DirectorySeparatorChar);
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var profiles = hklm.OpenSubKey(ProfilesKey)
            ?? throw new InvalidOperationException("Не найден список профилей Windows.");
        var profileRootValue = profiles.GetValue("ProfilesDirectory") as string;
        if (string.IsNullOrWhiteSpace(profileRootValue))
            throw new InvalidOperationException("Не определён системный каталог профилей.");
        var profileRoot = Path.GetFullPath(Environment.ExpandEnvironmentVariables(profileRootValue))
            .TrimEnd(Path.DirectorySeparatorChar);
        if (!Inside(path, profileRoot))
            throw new InvalidOperationException("Профиль вне системного каталога пользователей; автоматическая очистка запрещена.");

        foreach (var value in new[] { "Default", "Public", "ProgramData" })
        {
            if (profiles.GetValue(value) is string protectedPath &&
                PathsOverlap(path, Path.GetFullPath(Environment.ExpandEnvironmentVariables(protectedPath))))
                throw new InvalidOperationException("Путь пересекается с общим или системным профилем.");
        }
        var stale = new List<ProfileRegistration>();
        foreach (var name in profiles.GetSubKeyNames())
        {
            using var profile = profiles.OpenSubKey(name);
            if (profile?.GetValue("ProfileImagePath") is not string registered || string.IsNullOrWhiteSpace(registered)) continue;
            var other = Path.GetFullPath(Environment.ExpandEnvironmentVariables(registered));
            if (name.Equals(item.Sid, StringComparison.OrdinalIgnoreCase))
            {
                if (!SamePath(path, other))
                    throw new InvalidOperationException("Зарегистрированный путь профиля изменился.");
            }
            else if (PathsOverlap(path, other))
            {
                if (!SamePath(path, other))
                    throw new InvalidOperationException(
                        $"Каталог профиля пересекается с другим: SID {name}, путь {other}. Удаление запрещено.");
                stale.Add(new ProfileRegistration(name, other));
            }
        }
        if (requireRegistration && !IsRegistered(item.Sid))
            throw new InvalidOperationException("Привязка каталога к SID не подтверждена.");
        for (var current = path; current.Length > profileRoot.Length; current = Path.GetDirectoryName(current)!)
            if (PathExists(current) && (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Путь профиля содержит ссылку; автоматическая очистка запрещена.");
        if ((File.GetAttributes(profileRoot) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("Системный каталог профилей является ссылкой.");
        if (stale.Count > 0) RequireInactiveOrphans(stale, requireInactiveOrphans);
        return stale;
    }

    private static bool AccountStillExists(string sid)
    {
        // Failure to translate an SID is not proof that its account has been deleted.
        // Use the complete, unfiltered local inventory, including disabled accounts.
        var accounts = WindowsAccountService.GetLocalAccounts();
        var localDomain = GetLocalAccountDomain(accounts.Select(account => account.Sid));
        var identifier = new SecurityIdentifier(sid);
        if (!identifier.IsAccountSid() || identifier.AccountDomainSid?.Value != localDomain)
            return true;
        return accounts.Any(account => account.Sid.Equals(sid, StringComparison.OrdinalIgnoreCase));
    }

    private static string GetLocalAccountDomain(IEnumerable<string> accountSids)
    {
        var sids = accountSids.ToArray();
        var administrator = sids.SingleOrDefault(sid => sid.EndsWith("-500", StringComparison.Ordinal))
            ?? throw new InvalidOperationException("Не удалось подтвердить полный список локальных учётных записей.");
        var domain = new SecurityIdentifier(administrator).AccountDomainSid?.Value
            ?? throw new InvalidOperationException("Не удалось определить SID этого компьютера.");
        if (sids.Any(sid => new SecurityIdentifier(sid).AccountDomainSid?.Value != domain))
            throw new InvalidOperationException("Список локальных SID неоднозначен; очистка остановлена.");
        return domain;
    }

    private static InvalidOperationException Conflict(ProfileRegistration profile, string reason) =>
        new($"Конфликт профиля: SID {profile.Sid}, путь {profile.Path}. {reason}");

    private static void RequireInactiveOrphans(IReadOnlyList<ProfileRegistration> candidates, bool requireInactive)
    {
        if (candidates.Count == 0) return;
        var accounts = WindowsAccountService.GetLocalAccounts();
        var localDomain = GetLocalAccountDomain(accounts.Select(account => account.Sid));
        foreach (var candidate in candidates)
        {
            SecurityIdentifier sid;
            try { sid = new SecurityIdentifier(candidate.Sid); }
            catch (ArgumentException)
            {
                throw Conflict(candidate, "Запись не является обычным SID. Автоматическая очистка запрещена.");
            }
            if (!sid.IsAccountSid() || sid.AccountDomainSid?.Value != localDomain ||
                !uint.TryParse(candidate.Sid[(candidate.Sid.LastIndexOf('-') + 1)..], out var rid) || rid < 1000)
                throw Conflict(candidate, "Системный или неподтверждённый локальный SID. Автоматическая очистка запрещена.");
            if (accounts.Any(account => account.Sid.Equals(candidate.Sid, StringComparison.OrdinalIgnoreCase)))
                throw Conflict(candidate, "Учётная запись ещё существует, в том числе может быть отключена. Удаление запрещено.");
        }

        // Preflight protects account/path identity. Actual inactivity is required only before data cleanup.
        if (!requireInactive) return;
        var snapshot = WindowsUserSessionService.Capture(accounts, candidates.Select(profile => profile.Sid));
        if (!snapshot.Complete)
            throw new InvalidOperationException("Не удалось проверить сеансы старых профилей.");
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var profiles = hklm.OpenSubKey(ProfilesKey)
            ?? throw new InvalidOperationException("Не найден список профилей Windows.");
        using var users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64);
        foreach (var candidate in candidates)
        {
            if (!snapshot.Users.TryGetValue(candidate.Sid, out var activity) || activity.HasActivity)
                throw new InvalidOperationException("Старый профиль: остались сеансы или процессы либо их состояние неизвестно.");
            using var hive = users.OpenSubKey(candidate.Sid);
            using var classes = users.OpenSubKey(candidate.Sid + "_Classes");
            if (hive is not null || classes is not null)
                throw new InvalidOperationException("Windows ещё удерживает загруженный старый профиль.");
            using var profile = profiles.OpenSubKey(candidate.Sid)
                ?? throw Conflict(candidate, "Регистрация изменилась; повторите операцию.");
            if (profile.GetValue("ProfileImagePath") is not string registered ||
                !SamePath(candidate.Path, Path.GetFullPath(Environment.ExpandEnvironmentVariables(registered))))
                throw Conflict(candidate, "Путь регистрации изменился; очистка остановлена.");
            // A stale ProfileList RefCount is not proof that a deleted account is still loaded.
            // The complete OS session/process inventory and both loaded registry hives above
            // determine whether this orphan registration can be detached. Do not rewrite RefCount.
        }
    }

    private static void RemoveStaleRegistrations(PendingProfileCleanup item)
    {
        var stale = Validate(item, requireRegistration: false);
        if (stale.Count == 0) return;
        if (AccountStillExists(item.Sid) || IsRegistered(item.Sid) || PathExists(item.Path))
            throw new InvalidOperationException("Старые регистрации не очищены: удаление выбранного профиля ещё не завершено.");

        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var profiles = hklm.OpenSubKey(ProfilesKey, writable: true)
            ?? throw new InvalidOperationException("Не удалось открыть список профилей для очистки.");
        var backupPath = BackupKey + "\\" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N");
        using var backup = hklm.CreateSubKey(backupPath, writable: true)
            ?? throw new InvalidOperationException("Не удалось сохранить резервную копию регистраций.");
        backup.SetValue("TargetSid", item.Sid);
        backup.SetValue("TargetUserName", item.UserName);
        backup.SetValue("TargetPath", item.Path);
        backup.SetValue("CreatedUtc", DateTime.UtcNow.ToString("O"));
        using (var entries = backup.CreateSubKey("Registrations", writable: true)
            ?? throw new InvalidOperationException("Не удалось создать раздел резервной копии."))
        {
            var budget = 4096;
            foreach (var candidate in stale)
            {
                using var source = profiles.OpenSubKey(candidate.Sid)
                    ?? throw Conflict(candidate, "Регистрация изменилась до резервного копирования.");
                using var destination = entries.CreateSubKey(candidate.Sid, writable: true)
                    ?? throw new InvalidOperationException("Не удалось сохранить регистрацию " + candidate.Sid);
                CopyRegistryTree(source, destination, 0, ref budget);
            }
        }
        backup.Flush();

        // Revalidate every remaining registration immediately before detaching it.
        // Only registry metadata is removed here; no old SID can delete the shared directory.
        var allowed = stale.ToDictionary(profile => profile.Sid, StringComparer.OrdinalIgnoreCase);
        foreach (var candidate in stale)
        {
            var fresh = Validate(item, requireRegistration: false);
            if (fresh.Any(profile => !allowed.TryGetValue(profile.Sid, out var expected) ||
                                     !SamePath(profile.Path, expected.Path)))
                throw new InvalidOperationException("Список регистраций изменился. Очистка остановлена; резервная копия: HKLM\\" + backupPath);
            if (AccountStillExists(item.Sid) || IsRegistered(item.Sid) || PathExists(item.Path))
                throw new InvalidOperationException("Каталог или выбранная учётная запись появились вновь; очистка регистраций остановлена.");
            if (!fresh.Any(profile => profile.Sid.Equals(candidate.Sid, StringComparison.OrdinalIgnoreCase)))
                continue;
            profiles.DeleteSubKeyTree(candidate.Sid, throwOnMissingSubKey: false);
            backup.SetValue("LastDetachedSid", candidate.Sid);
        }
        profiles.Flush();
        backup.SetValue("CompletedUtc", DateTime.UtcNow.ToString("O"));
        backup.Flush();
    }

    private static void CopyRegistryTree(RegistryKey source, RegistryKey destination, int depth, ref int budget)
    {
        if (depth > 32 || --budget < 0)
            throw new InvalidOperationException("Неожиданная структура регистрации профиля; очистка остановлена.");
        foreach (var name in source.GetValueNames())
        {
            var value = source.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames)
                ?? throw new InvalidOperationException("Значение регистрации изменилось при резервном копировании.");
            destination.SetValue(name, value, source.GetValueKind(name));
        }
        foreach (var name in source.GetSubKeyNames())
        {
            using var child = source.OpenSubKey(name)
                ?? throw new InvalidOperationException("Раздел регистрации изменился при резервном копировании.");
            using var copy = destination.CreateSubKey(name, writable: true)
                ?? throw new InvalidOperationException("Не удалось сохранить подраздел регистрации.");
            CopyRegistryTree(child, copy, depth + 1, ref budget);
        }
        destination.Flush();
    }

    private static bool IsRegistered(string sid)
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = hklm.OpenSubKey(ProfilesKey + "\\" + sid);
        return key is not null;
    }

    private static bool SamePath(string a, string b) => string.Equals(a.TrimEnd('\\'), b.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
    private static bool Inside(string path, string root) => path.StartsWith(root.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
    private static bool PathsOverlap(string a, string b) => SamePath(a, b) || Inside(a, b) || Inside(b, a);

    private static bool PathExists(string path)
    {
        try { _ = File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    private static void DeleteTreeWithoutFollowingLinks(string path, string root)
    {
        try { DeleteTreeEntry(path, root); }
        catch (CleanupFileException) { throw; }
        catch (IOException error) { throw new CleanupFileException(path, error); }
        catch (UnauthorizedAccessException error) { throw new CleanupFileException(path, error); }
    }

    private static void DeleteTreeEntry(string path, string root)
    {
        var absolute = Path.GetFullPath(path);
        if (!SamePath(absolute, root) && !Inside(absolute, root))
            throw new InvalidOperationException("Очистка вышла за пределы выбранного профиля.");
        var attributes = File.GetAttributes(absolute);
        if ((attributes & FileAttributes.ReparsePoint) != 0)
        {
            // Delete only the link itself, never its target.
            if ((attributes & FileAttributes.Directory) != 0) Directory.Delete(absolute, false);
            else File.Delete(absolute);
            return;
        }
        if ((attributes & FileAttributes.Directory) != 0)
        {
            foreach (var entry in Directory.EnumerateFileSystemEntries(absolute))
                DeleteTreeWithoutFollowingLinks(entry, root);
            File.SetAttributes(absolute, attributes & ~FileAttributes.ReadOnly);
            Directory.Delete(absolute, false);
        }
        else
        {
            File.SetAttributes(absolute, attributes & ~FileAttributes.ReadOnly);
            File.Delete(absolute);
        }
    }

    [DllImport("userenv.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeleteProfile(string sid, string? path, string? computer);
}


