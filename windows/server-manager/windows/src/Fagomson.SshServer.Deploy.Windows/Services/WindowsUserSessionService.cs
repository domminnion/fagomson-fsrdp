using System.IO;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static class WindowsUserSessionService
{
    public static IReadOnlyDictionary<string, WindowsUserActivity> Inspect(IEnumerable<string> userSids) =>
        Capture(WindowsAccountService.GetLocalAccounts(), userSids).Users;

    public static WindowsActivitySnapshot Capture(IReadOnlyList<WindowsLocalAccount> accounts,
        IEnumerable<string>? additionalSids = null)
    {
        var sids = accounts.Select(a => a.Sid).Concat(additionalSids ?? Array.Empty<string>())
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var sessions = new List<WindowsSessionEntry>();
        var processes = new List<WindowsProcessEntry>();
        var errors = new List<string>();
        string logWarning = "";
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            errors.Add(DeployLanguage.Text("Для полного списка нужны права администратора.", "Full inventory requires administrator rights."));
        else
        {
            try { processes.AddRange(ReadProcesses()); } catch (Exception error) { errors.Add(error.Message); }
            try { sessions.AddRange(ReadSessions(errors)); } catch (Exception error) { errors.Add(error.Message); }
            try
            {
                var ssh = WindowsSshConnectionService.Inspect(processes, accounts);
                sessions.AddRange(ssh.Sessions);
                logWarning = ssh.Warning;
            }
            catch (Exception error) { errors.Add("SSH/TCP: " + error.Message); }
        }
        var unknownSsh = sessions.Any(s => s.Ssh is not null && s.Sid.Length == 0);
        var warning = string.Join(Environment.NewLine, errors);
        if (unknownSsh)
            warning += (warning.Length > 0 ? Environment.NewLine : "") + DeployLanguage.Text(
                "Есть SSH-соединения без надёжной привязки к учётной записи. Их нельзя считать отсутствующими сеансами.",
                "Some SSH connections have no verified account association. They must not be treated as absent sessions.");
        if (logWarning.Length > 0) warning += (warning.Length > 0 ? Environment.NewLine : "") + logWarning;
        var users = sids.ToDictionary(sid => sid, sid => new WindowsUserActivity
        {
            Known = errors.Count == 0 && !unknownSsh,
            Error = warning,
            Sessions = sessions.Where(s => s.Sid.Equals(sid, StringComparison.OrdinalIgnoreCase)).ToArray(),
            Processes = processes.Where(p => p.Sid.Equals(sid, StringComparison.OrdinalIgnoreCase)).OrderBy(p => p.Id).ToArray(),
            SftpChannelCount = CountSftpChannels(sid, sessions, processes)
        }, StringComparer.OrdinalIgnoreCase);
        return new WindowsActivitySnapshot(users,
            sessions.Where(s => !users.ContainsKey(s.Sid)).ToArray(), errors.Count == 0, warning);
    }

    private static int CountSftpChannels(string sid, IReadOnlyList<WindowsSessionEntry> sessions,
        IReadOnlyList<WindowsProcessEntry> processes)
    {
        var connections = sessions.Where(session => session.Sid.Equals(sid, StringComparison.OrdinalIgnoreCase) &&
            session.Ssh is { State: 5, ProcessCreated: > 0 }).Select(session => session.Ssh!).ToArray();
        if (connections.Length == 0) return 0;
        var tree = processes.ToDictionary(process => process.Id);
        var external = processes.Count(process => process.Sid.Equals(sid, StringComparison.OrdinalIgnoreCase) &&
            process.Name.Equals("sftp-server.exe", StringComparison.OrdinalIgnoreCase) &&
            process.Created > 0 && process.ImagePath.Length > 0 && connections.Any(connection =>
                SftpBelongsToConnection(process, connection, tree)));
        return Math.Max(external, connections.Count(connection => connection.InternalSftpActive));
    }

    private static bool SftpBelongsToConnection(WindowsProcessEntry process, WindowsSshConnection connection,
        IReadOnlyDictionary<int, WindowsProcessEntry> tree)
    {
        if (connection.ProcessPath.Length == 0 || !tree.TryGetValue(connection.Pid, out var root) ||
            root.Created != connection.ProcessCreated ||
            !root.ImagePath.Equals(connection.ProcessPath, StringComparison.OrdinalIgnoreCase)) return false;
        var directory = Path.GetDirectoryName(connection.ProcessPath);
        if (string.IsNullOrEmpty(directory) ||
            !process.ImagePath.Equals(Path.Combine(directory, "sftp-server.exe"), StringComparison.OrdinalIgnoreCase))
            return false;
        var seen = new HashSet<int>();
        var current = process;
        for (var depth = 0; depth < 64 && seen.Add(current.Id); depth++)
        {
            if (!tree.TryGetValue(current.ParentId, out var parent) ||
                parent.Created <= 0 || parent.Created > current.Created) return false;
            if (parent.Id == root.Id) return parent.Created == connection.ProcessCreated;
            if (parent.Id == connection.AuthenticationPid && parent.Created == connection.AuthenticationCreated &&
                parent.ImagePath.Equals(connection.ProcessPath, StringComparison.OrdinalIgnoreCase)) return true;
            current = parent;
        }
        return false;
    }

    // Whole-account deletion/bulk actions remain protected. Individual remote sessions use their own guard.
    public static bool IsProtected(string userName, string sid)
    {
        using var identity = WindowsIdentity.GetCurrent();
        return sid == identity.User?.Value || sid.EndsWith("-500", StringComparison.Ordinal) ||
            userName.Equals(WindowsAccountService.GetInteractiveUserName(), StringComparison.OrdinalIgnoreCase);
    }

    public static async Task TerminateAsync(string userName, string expectedSid,
        WindowsSessionEntry? selectedSession = null, bool requireNoProcesses = true)
    {
        EnsureTarget(userName, expectedSid, selectedSession is null);
        var before = Capture(WindowsAccountService.GetLocalAccounts());
        if (!before.Users.TryGetValue(expectedSid, out var activity))
            throw new InvalidOperationException("Учётная запись изменилась. Обновите список.");
        if (selectedSession is null && !activity.Known)
            throw new InvalidOperationException("Полный список сеансов не подтверждён. Массовое завершение и удаление остановлены.");
        var targets = activity.Sessions.Where(s => selectedSession is null || s.Id == selectedSession.Id).ToArray();
        if (selectedSession is not null && targets.Length != 1)
            throw new InvalidOperationException("Выбранный сеанс уже завершён или изменился. Обновите список.");
        if (targets.Any(s => !s.CanEnd || s.Current))
            throw new InvalidOperationException("В списке есть защищённый или недоступный для безопасного завершения сеанс.");
        foreach (var target in targets)
        {
            EnsureTarget(userName, expectedSid, selectedSession is null);
            var fresh = Capture(WindowsAccountService.GetLocalAccounts());
            var session = fresh.Users.TryGetValue(expectedSid, out var state)
                ? state.Sessions.SingleOrDefault(s => s.Id == target.Id) : null;
            if (session is null)
            {
                if (!fresh.Complete) throw new InvalidOperationException("Не удалось повторно проверить владельца сеанса.");
                continue;
            }
            if (!session.CanEnd || session.Current)
                throw new InvalidOperationException("Сеанс защищён или его идентичность изменилась.");
            if (session.Ssh is not null)
                WindowsSshConnectionService.CloseConnection(session.Ssh);
            else if (session.WtsId is int id)
            {
                using var current = Process.GetCurrentProcess();
                if (id == current.SessionId || QuerySid(id) != expectedSid ||
                    session.LogonTime <= 0 || QueryLogonTime(id) != session.LogonTime)
                    throw new InvalidOperationException("Выбранный сеанс Windows изменился или защищён.");
                if (!WTSLogoffSession(IntPtr.Zero, id, false))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Не удалось завершить сеанс Windows " + id);
            }
        }
        for (var attempt = 0; attempt < 12; attempt++)
        {
            await Task.Delay(500).ConfigureAwait(false);
            EnsureTarget(userName, expectedSid, selectedSession is null);
            var current = Capture(WindowsAccountService.GetLocalAccounts());
            if (!current.Complete || !current.Users.TryGetValue(expectedSid, out var remaining)) continue;
            if (selectedSession is not null)
            {
                var all = current.Users.Values.SelectMany(v => v.Sessions).Concat(current.Unassigned);
                if (!all.Any(s => s.Id == selectedSession.Id)) return;
            }
            else if (remaining.Known && remaining.Sessions.Count == 0 &&
                (!requireNoProcesses || remaining.ProcessCount == 0)) return;
        }
        throw new InvalidOperationException(selectedSession is not null
            ? "Не удалось подтвердить завершение выбранного сеанса. Обновите состояние."
            : "Остались сеансы, фоновые процессы или непроверенные данные. Процессы принудительно не завершаются; удаление пользователя не продолжено.");
    }


    public static async Task<IReadOnlyList<string>> TerminateForDeletionAsync(string userName, string expectedSid)
    {
        EnsureTarget(userName, expectedSid, true);
        var warnings = new List<string>();
        var snapshot = Capture(WindowsAccountService.GetLocalAccounts());
        if (!snapshot.Users.TryGetValue(expectedSid, out var activity))
            throw new InvalidOperationException("Учётная запись изменилась. Обновите список.");
        if (!activity.Known)
            warnings.Add(DeployLanguage.Text(
                "Не все подключения удалось определить. Завершаются подтверждённые сеансы и процессы выбранного пользователя.",
                "Some connections could not be identified. Verified sessions and this user's processes are being ended."));
        foreach (var session in activity.Sessions)
        {
            try
            {
                EnsureTarget(userName, expectedSid, true);
                await TerminateAsync(userName, expectedSid, session, requireNoProcesses: false).ConfigureAwait(false);
            }
            catch (Exception error)
            {
                warnings.Add(DeployLanguage.Text("Завершение сеанса: ", "Ending session: ") + error.Message);
            }
        }
        EnsureTarget(userName, expectedSid, true);
        try { warnings.AddRange(WindowsProcessControlService.TerminateForAccountDeletion(userName, expectedSid)); }
        catch (Exception error)
        {
            warnings.Add(DeployLanguage.Text("Завершение процессов: ", "Ending processes: ") + error.Message);
        }
        // Files are only removed later, after a separate fresh inactivity check in profile cleanup.
        await Task.Delay(500).ConfigureAwait(false);
        return warnings.Distinct().ToArray();
    }

    private static void EnsureTarget(string userName, string sid, bool protectWholeAccount)
    {
        if (sid.Length == 0 || !WindowsAccountService.GetAccountSid(userName).Equals(sid, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("SID пользователя изменился. Обновите список.");
        if (protectWholeAccount && IsProtected(userName, sid))
            throw new InvalidOperationException("Массовое завершение и удаление текущей или встроенной административной учётной записи запрещены.");
    }

    private static IEnumerable<WindowsSessionEntry> ReadSessions(List<string> errors)
    {
        var result = new List<WindowsSessionEntry>();
        using var current = Process.GetCurrentProcess();
        if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out var buffer, out var count))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            for (var index = 0; index < count; index++)
            {
                var item = Marshal.PtrToStructure<SessionInfo>(IntPtr.Add(buffer, index * Marshal.SizeOf<SessionInfo>()));
                if (item.Id == 0 || item.State is 6 or 8 or 9) continue;
                try
                {
                    var user = QueryText(item.Id, 5);
                    if (user.Length == 0) continue;
                    var sid = QuerySid(item.Id);
                    var rdp = QueryProtocol(item.Id) == 2;
                    var time = QueryLogonTime(item.Id);
                    var own = item.Id == current.SessionId;
                    result.Add(new WindowsSessionEntry
                    {
                        Id = $"wts:{item.Id}:{sid}:{time}", Sid = sid, WtsId = item.Id, LogonTime = time,
                        Kind = rdp ? "RDP" : DeployLanguage.Text("Локальный", "Local"),
                        State = item.State == 4 ? DeployLanguage.Text("Отключён", "Disconnected")
                            : item.State == 0 ? DeployLanguage.Text("Активен", "Active") : DeployLanguage.Text("Открыт", "Open"),
                        Current = own, Disconnected = item.State == 4, CanEnd = !own && time > 0,
                        Source = rdp ? QueryClientAddress(item.Id) : DeployLanguage.Text("Локальная консоль", "Local console"),
                        Evidence = "ID " + item.Id + " | " + DeployLanguage.Text("Вход: ", "Logon: ") +
                            (time > 0 ? DateTime.FromFileTimeUtc(time).ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss")
                                : DeployLanguage.Text("не определён", "unknown")),
                        BlockReason = own ? DeployLanguage.Text("Текущий сеанс менеджера защищён.", "The manager's current session is protected.")
                            : time == 0 ? DeployLanguage.Text("Время входа не подтверждено; завершение заблокировано.", "Logon time unknown; ending is blocked.") : ""
                    });
                }
                catch (Exception error) { errors.Add("WTS " + item.Id + ": " + error.Message); }
            }
        }
        finally { WTSFreeMemory(buffer); }
        return result;
    }

    internal static IReadOnlyList<WindowsProcessEntry> ReadProcesses()
    {
        var parents = new Dictionary<int, (int Parent, string Name)>();
        var handle = CreateToolhelp32Snapshot(2, 0);
        if (handle == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var entry = new ProcessEntry32 { Size = (uint)Marshal.SizeOf<ProcessEntry32>() };
            if (!Process32First(handle, ref entry)) throw new Win32Exception(Marshal.GetLastWin32Error());
            do { parents[(int)entry.Id] = ((int)entry.ParentId, entry.Name); }
            while (Process32Next(handle, ref entry));
            var error = Marshal.GetLastWin32Error();
            if (error != 18) throw new Win32Exception(error);
        }
        finally { CloseHandle(handle); }
        if (!WTSEnumerateProcesses(IntPtr.Zero, 0, 1, out var buffer, out var count))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        var result = new List<WindowsProcessEntry>();
        try
        {
            for (var index = 0; index < count; index++)
            {
                var item = Marshal.PtrToStructure<ProcessInfo>(IntPtr.Add(buffer, index * Marshal.SizeOf<ProcessInfo>()));
                if (item.Sid == IntPtr.Zero || item.ProcessId <= 4) continue;
                var name = Marshal.PtrToStringUni(item.Name) ?? "";
                var parent = parents.TryGetValue(item.ProcessId, out var node) &&
                    node.Name.Equals(name, StringComparison.OrdinalIgnoreCase) ? node.Parent : 0;
                result.Add(new WindowsProcessEntry(item.ProcessId, new SecurityIdentifier(item.Sid).Value,
                    name, item.SessionId, parent));
            }
        }
        finally { WTSFreeMemory(buffer); }
        return WindowsProcessControlService.Describe(result);
    }

    private static string QuerySid(int id) =>
        ((SecurityIdentifier)new NTAccount(QueryText(id, 7), QueryText(id, 5)).Translate(typeof(SecurityIdentifier))).Value;
    private static string QueryText(int id, int kind)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, id, kind, out var buffer, out _))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try { return Marshal.PtrToStringUni(buffer) ?? ""; } finally { WTSFreeMemory(buffer); }
    }
    private static short QueryProtocol(int id)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, id, 16, out var buffer, out var length))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try { return length >= 2 ? Marshal.ReadInt16(buffer) : (short)0; } finally { WTSFreeMemory(buffer); }
    }
    private static long QueryLogonTime(int id)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, id, 24, out var buffer, out var length)) return 0;
        try
        {
            return length >= Marshal.SizeOf<WtsInfo>() ? Marshal.PtrToStructure<WtsInfo>(buffer).LogonTime : 0;
        }
        finally { WTSFreeMemory(buffer); }
    }
    private static string QueryClientAddress(int id)
    {
        if (WTSQuerySessionInformation(IntPtr.Zero, id, 14, out var buffer, out var length))
        {
            try
            {
                if (length >= 10 && Marshal.ReadInt32(buffer) == 2)
                {
                    var bytes = new byte[4]; Marshal.Copy(IntPtr.Add(buffer, 6), bytes, 0, 4);
                    if (bytes.Any(b => b != 0)) return new IPAddress(bytes).ToString();
                }
            }
            finally { WTSFreeMemory(buffer); }
        }
        return DeployLanguage.Text("Адрес источника недоступен", "Source address unavailable");
    }

    [StructLayout(LayoutKind.Sequential)] private struct SessionInfo { public int Id; public IntPtr Name; public int State; }
    [StructLayout(LayoutKind.Sequential)] private struct ProcessInfo { public int SessionId, ProcessId; public IntPtr Name, Sid; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct ProcessEntry32
    {
        public uint Size, Usage, Id; public UIntPtr Heap; public uint Module, Threads, ParentId;
        public int Priority; public uint Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct WtsInfo
    {
        public int State; public uint SessionId, IncomingBytes, OutgoingBytes, IncomingFrames, OutgoingFrames,
            IncomingCompressedBytes, OutgoingCompressedBytes;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string Station;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 17)] public string Domain;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 21)] public string User;
        public long ConnectTime, DisconnectTime, LastInputTime, LogonTime, CurrentTime;
    }
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr buffer, out int count);
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSEnumerateProcesses(IntPtr server, int reserved, int version, out IntPtr buffer, out int count);
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSQuerySessionInformation(IntPtr server, int id, int kind, out IntPtr buffer, out int bytes);
    [DllImport("wtsapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSLogoffSession(IntPtr server, int id, [MarshalAs(UnmanagedType.Bool)] bool wait);
    [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(IntPtr buffer);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32First(IntPtr snapshot, ref ProcessEntry32 entry);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32Next(IntPtr snapshot, ref ProcessEntry32 entry);
    [DllImport("kernel32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CloseHandle(IntPtr handle);
}

