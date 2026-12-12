using Microsoft.Win32.SafeHandles;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record ProfileFileHolder(string File, int Pid, long Started, string Name, string Account,
    string Sid, string Service, bool CanClose);
internal sealed record ProfileLockReport(IReadOnlyList<ProfileFileHolder> Holders, string Details);

internal static class WindowsProfileLockDiagnostics
{
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    private static PendingProfileCleanup RequireCurrent(PendingProfileCleanup item)
    {
        var current = WindowsProfileCleanupService.ReadPending().SingleOrDefault(candidate =>
            candidate.Sid == item.Sid && candidate.OperationId == item.OperationId &&
            string.Equals(candidate.Path, item.Path, StringComparison.OrdinalIgnoreCase));
        return current ?? throw new InvalidOperationException(T(
            "Задача уже снята или заменена. Обновите список.", "The task was removed or replaced. Refresh the list."));
    }

    public static ProfileLockReport Inspect(PendingProfileCleanup item)
    {
        item = RequireCurrent(item);
        WindowsPackageStorage.RequirePlainPath(item.Path);
        var holders = new List<ProfileFileHolder>();
        var notes = new List<string>();
        var candidates = new[] { item.BlockedPath, Path.Combine(item.Path, "NTUSER.DAT"),
            Path.Combine(item.Path, @"AppData\Local\Microsoft\Windows\UsrClass.dat") };
        var currentSession = Process.GetCurrentProcess().SessionId;
        var checkedFiles = 0;
        foreach (var candidate in candidates.Where(path => !string.IsNullOrWhiteSpace(path))
                     .Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                var file = Path.GetFullPath(candidate);
                if (!file.StartsWith(Path.GetFullPath(item.Path).TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
                    continue;
                WindowsPackageStorage.RequirePlainPath(file);
                FileAttributes attributes;
                try { attributes = File.GetAttributes(file); }
                catch (FileNotFoundException) { continue; }
                catch (DirectoryNotFoundException) { continue; }
                if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0) continue;
                checkedFiles++;
                foreach (var native in ReadHolders(file))
                {
                    var pid = checked((int)native.Process.Id);
                    var started = ((long)native.Process.Started.dwHighDateTime << 32) |
                        (uint)native.Process.Started.dwLowDateTime;
                    var name = native.ApplicationName;
                    var account = T("учётка не определена", "account unknown");
                    var sid = "";
                    var verified = false;
                    var windowAvailable = false;
                    try
                    {
                        using var handle = OpenProcess(0x1000, false, pid);
                        if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                        verified = GetIdentity(handle, out sid, out var creationTime) && creationTime == started;
                        if (verified)
                        {
                            try { account = new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value; }
                            catch (IdentityNotMappedException) { account = sid + T(" (учётка удалена)", " (deleted account)"); }
                            using var process = Process.GetProcessById(pid);
                            name = process.ProcessName;
                            windowAvailable = process.MainWindowHandle != IntPtr.Zero;
                        }
                    }
                    catch { /* The RM observation remains useful, but closing is unavailable. */ }
                    var canClose = verified && windowAvailable && pid > 4 && pid != Environment.ProcessId &&
                        sid == item.Sid && native.SessionId != currentSession &&
                        native.ApplicationType == 1 && string.IsNullOrEmpty(native.ServiceName);
                    holders.Add(new ProfileFileHolder(file, pid, started, name, account,
                        sid, native.ServiceName, canClose));
                }
            }
            catch (Exception error)
            {
                notes.Add(candidate + ": " + error.Message);
            }
        }
        notes.Insert(0, T(
            $"Проверено конкретных файлов: {checkedFiles}. Это не полный обход профиля. Пустой результат не доказывает отсутствие блокировки.",
            $"Specific files checked: {checkedFiles}. This is not a full profile scan. An empty result does not prove there are no locks."));
        if (item.Category == "loaded-hive")
            notes.Add(T("Ветвь профиля загружена в реестр. Принудительная выгрузка не выполняется.",
                "The profile registry hive is loaded. It will not be forcibly unloaded."));
        if (holders.Count == 0)
            notes.Add(T("Подтверждённый держатель этих файлов не найден.", "No confirmed holder of these files was found."));
        return new ProfileLockReport(holders, string.Join(Environment.NewLine, notes));
    }

    // Sends a cooperative WM_CLOSE only. It never calls Kill, RmShutdown or closes foreign handles.
    public static string CloseApplication(PendingProfileCleanup item, ProfileFileHolder holder)
    {
        RequireCurrent(item);
        if (WindowsAccountService.GetLocalAccounts().Any(account => account.Sid == item.Sid))
            throw new InvalidOperationException(T("Учётка ещё существует; автоматическое закрытие запрещено.",
                "The account still exists; automatic closing is not allowed."));
        var fresh = Inspect(item).Holders.SingleOrDefault(candidate =>
            candidate.Pid == holder.Pid && candidate.Started == holder.Started &&
            candidate.File.Equals(holder.File, StringComparison.OrdinalIgnoreCase) && candidate.CanClose);
        if (fresh is null)
            throw new InvalidOperationException(T("Держатель изменился или его безопасное закрытие не подтверждено.",
                "The holder changed or safe closing could not be confirmed."));
        using var handle = OpenProcess(0x1000, false, holder.Pid);
        if (handle.IsInvalid || !GetIdentity(handle, out var sid, out var started) ||
            sid != item.Sid || started != holder.Started)
            throw new InvalidOperationException(T("Идентичность процесса изменилась.", "The process identity changed."));
        using var process = Process.GetProcessById(holder.Pid);
        if (process.SessionId == Process.GetCurrentProcess().SessionId || !process.CloseMainWindow())
            throw new InvalidOperationException(T("Приложению нельзя отправить безопасный запрос закрытия.",
                "A safe close request could not be sent to this application."));
        WindowsManagerAudit.Write("profile.cleanup.close-request", "sent", item.UserName, item.Sid, holder.Pid);
        return T("Приложению отправлен запрос закрытия. Оно может запросить сохранение или отказаться. Затем повторите очистку.",
            "A close request was sent. The application may ask to save work or refuse. Then retry cleanup.");
    }

    private static bool GetIdentity(SafeProcessHandle process, out string sid, out long started)
    {
        sid = ""; started = 0;
        if (!GetProcessTimes(process, out var created, out _, out _, out _)) return false;
        started = ((long)created.dwHighDateTime << 32) | (uint)created.dwLowDateTime;
        if (!OpenProcessToken(process, 8, out var token)) return false;
        using (token)
        using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
            sid = identity.User?.Value ?? "";
        return sid.Length > 0;
    }

    private static RmProcessInfo[] ReadHolders(string file)
    {
        var key = new StringBuilder(33);
        var code = RmStartSession(out var session, 0, key);
        if (code != 0) throw new Win32Exception((int)code);
        try
        {
            code = RmRegisterResources(session, 1, new[] { file }, 0, IntPtr.Zero, 0, null);
            if (code != 0) throw new Win32Exception((int)code);
            uint count = 0;
            code = RmGetList(session, out var needed, ref count, null, out _);
            for (var attempt = 0; code == 234 && attempt < 4; attempt++)
            {
                if (needed > 4096) throw new InvalidOperationException("Restart Manager process limit exceeded.");
                var processes = new RmProcessInfo[needed];
                count = needed;
                code = RmGetList(session, out needed, ref count, processes, out _);
                if (code == 0) return processes.Take((int)count).ToArray();
            }
            if (code != 0) throw new Win32Exception((int)code);
            return Array.Empty<RmProcessInfo>();
        }
        finally { RmEndSession(session); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RmUniqueProcess
    {
        public uint Id;
        public System.Runtime.InteropServices.ComTypes.FILETIME Started;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RmProcessInfo
    {
        public RmUniqueProcess Process;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string ApplicationName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string ServiceName;
        public int ApplicationType;
        public uint Status;
        public uint SessionId;
        [MarshalAs(UnmanagedType.Bool)] public bool Restartable;
    }
    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern uint RmStartSession(out uint session, uint flags, StringBuilder key);
    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern uint RmRegisterResources(uint session, uint fileCount, string[] files,
        uint applicationCount, IntPtr applications, uint serviceCount, string[]? services);
    [DllImport("rstrtmgr.dll")]
    private static extern uint RmGetList(uint session, out uint needed, ref uint count,
        [In, Out] RmProcessInfo[]? applications, out uint rebootReasons);
    [DllImport("rstrtmgr.dll")]
    private static extern uint RmEndSession(uint session);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int pid);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(SafeProcessHandle process,
        out System.Runtime.InteropServices.ComTypes.FILETIME created,
        out System.Runtime.InteropServices.ComTypes.FILETIME exited,
        out System.Runtime.InteropServices.ComTypes.FILETIME kernel,
        out System.Runtime.InteropServices.ComTypes.FILETIME user);
}
