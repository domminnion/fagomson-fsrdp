using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static class WindowsProcessControlService
{
    private sealed record Identity(long Created, string Sid, int Session, string Path);
    private static readonly HashSet<string> ProtectedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Registry", "Secure System", "Memory Compression", "smss.exe", "csrss.exe",
        "wininit.exe", "winlogon.exe", "lsass.exe", "lsaiso.exe", "services.exe", "svchost.exe",
        "dwm.exe", "fontdrvhost.exe", "LogonUI.exe", "sshd.exe", "sshd-session.exe", "sshd-auth.exe"
    };
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    public static IReadOnlyList<WindowsProcessEntry> Describe(IReadOnlyList<WindowsProcessEntry> entries)
    {
        var protectedIds = Ancestors(entries);
        return entries.Select(entry =>
        {
            var described = entry;
            try
            {
                using var process = Open(entry.Id, false);
                var identity = ReadIdentity(process.Handle);
                if (identity.Sid != entry.Sid || identity.Session != entry.SessionId ||
                    !Path.GetFileName(identity.Path).Equals(entry.Name, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException(T("Процесс изменился; обновите список.", "The process changed; refresh the list."));
                // Verified identity is useful for read-only SSH/SFTP correlation.
                // Recording it never grants permission to terminate a protected process.
                described = entry with { Created = identity.Created, ImagePath = identity.Path };
                if (protectedIds.Contains(entry.Id)) throw new InvalidOperationException(
                    T("Менеджер и запустившие его процессы защищены.", "The manager and its parent processes are protected."));
                Guard(entry.Id, identity);
                return described with { CanTerminate = true, BlockReason = "" };
            }
            catch (Exception error)
            {
                return described with { CanTerminate = false, BlockReason = error is InvalidOperationException ? error.Message :
                    T("Безопасное завершение недоступно: процесс завершён, защищён или не хватает прав.",
                        "Safe termination is unavailable: the process exited, is protected, or access is denied.") };
            }
        }).ToArray();
    }

    private static HashSet<int> Ancestors(IEnumerable<WindowsProcessEntry> entries)
    {
        var graph = entries.ToDictionary(p => p.Id);
        var protectedIds = new HashSet<int>();
        var id = Environment.ProcessId;
        while (id > 0 && protectedIds.Count < 64 && protectedIds.Add(id) && graph.TryGetValue(id, out var node))
            id = node.ParentId;
        return protectedIds;
    }

    public static void Terminate(string userName, string expectedSid, WindowsProcessEntry selected)
    {
        WindowsManagerOwnership.RequireAccountAccess(expectedSid);
        using var me = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator))
            throw new InvalidOperationException(T("Нужны права администратора.", "Administrator rights are required."));
        var account = WindowsAccountService.GetLocalAccounts().SingleOrDefault(a => a.Sid == expectedSid && a.Name == userName);
        if (account is null || account.ServiceAccount || selected.Sid != expectedSid || selected.Created <= 0 || !selected.CanTerminate)
            throw new InvalidOperationException(T("Пользователь или процесс изменился. Обновите список.",
                "The account or process changed. Refresh the list."));
        var current = WindowsUserSessionService.ReadProcesses();
        if (Ancestors(current).Contains(selected.Id))
            throw new InvalidOperationException(T("Процесс менеджера или его родитель защищён.", "The manager or its parent is protected."));
        var fresh = current.SingleOrDefault(p => p.Id == selected.Id && p.Created == selected.Created);
        if (fresh is null || !fresh.CanTerminate || fresh.Sid != expectedSid)
            throw new InvalidOperationException(T("Выбранный процесс завершён или изменился. Обновите список.",
                "The selected process exited or changed. Refresh the list."));
        using var process = Open(selected.Id, true);
        var identity = ReadIdentity(process.Handle);
        if (identity.Created != selected.Created || identity.Sid != expectedSid ||
            identity.Session != selected.SessionId || !identity.Path.Equals(selected.ImagePath, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException(T("Идентичность процесса изменилась. Завершение отменено.",
                "The process identity changed. Termination was cancelled."));
        Guard(selected.Id, identity);
        // All checks and termination use the same open handle; never kill a PID without its identity.
        if (!TerminateProcess(process.Handle, 1)) throw new Win32Exception(Marshal.GetLastWin32Error());
        if (WaitForSingleObject(process.Handle, 5000) != 0)
            throw new InvalidOperationException(T("Запрос отправлен, но завершение пока не подтверждено. Обновите список.",
                "Termination was requested but is not yet confirmed. Refresh the list."));
    }


    // Explicit account deletion is different from ending one selected application:
    // terminate only this SID's noncritical processes, including its background services.
    public static IReadOnlyList<string> TerminateForAccountDeletion(string userName, string expectedSid)
    {
        WindowsManagerOwnership.RequireAccountDeletion(expectedSid);
        using var me = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator) ||
            WindowsUserSessionService.IsProtected(userName, expectedSid))
            throw new InvalidOperationException(T("Текущая или системная учётная запись защищена.",
                "The current or system account is protected."));
        var account = WindowsAccountService.GetLocalAccounts().SingleOrDefault(a =>
            a.Sid.Equals(expectedSid, StringComparison.OrdinalIgnoreCase) &&
            a.Name.Equals(userName, StringComparison.OrdinalIgnoreCase));
        if (account is null || account.BuiltIn || account.ServiceAccount ||
            !WindowsAccountService.IsManagerCreatedAccount(userName))
            throw new InvalidOperationException(T("Учётная запись изменилась или не создана менеджером.",
                "The account changed or was not created by the manager."));
        var processes = WindowsUserSessionService.ReadProcesses();
        var protectedIds = Ancestors(processes);
        var warnings = new List<string>();
        foreach (var candidate in processes.Where(p => p.Sid.Equals(expectedSid, StringComparison.OrdinalIgnoreCase)))
        {
            try
            {
                if (candidate.Id <= 4 || protectedIds.Contains(candidate.Id))
                    throw new InvalidOperationException(T("Процесс менеджера или его родитель защищён.",
                        "The manager or its parent is protected."));
                using var process = Open(candidate.Id, true);
                if (WaitForSingleObject(process.Handle, 0) == 0) continue;
                var identity = ReadIdentity(process.Handle); // Also rejects critical Windows processes.
                if (!identity.Sid.Equals(expectedSid, StringComparison.OrdinalIgnoreCase)) continue;
                // Use the same verified handle; never kill a PID alone or follow another user's children.
                if (!TerminateProcess(process.Handle, 1)) throw new Win32Exception(Marshal.GetLastWin32Error());
                if (WaitForSingleObject(process.Handle, 2000) != 0)
                    throw new InvalidOperationException(T("Завершение пока не подтверждено.", "Termination is not yet confirmed."));
            }
            catch (Win32Exception error) when (error.NativeErrorCode is 87 or 1168) { /* Process exited. */ }
            catch (Exception error)
            {
                warnings.Add(T($"Процесс {candidate.Name}, PID {candidate.Id}: {error.Message}",
                    $"Process {candidate.Name}, PID {candidate.Id}: {error.Message}"));
            }
        }
        return warnings;
    }

    private static void Guard(int pid, Identity identity)
    {
        if (pid <= 4 || pid == Environment.ProcessId || !identity.Sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) ||
            ProtectedNames.Contains(Path.GetFileName(identity.Path)) ||
            Path.GetFileName(identity.Path).StartsWith("Fagomson.SSH.Server.", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException(T("Системный или защищённый процесс: только просмотр.", "System or protected process: read-only."));
    }

    private static Identity ReadIdentity(IntPtr handle)
    {
        if (WaitForSingleObject(handle, 0) != 258 || !GetProcessTimes(handle, out var created, out _, out _, out _) || created <= 0)
            throw new InvalidOperationException(T("Процесс уже завершён или его время запуска неизвестно.",
                "The process exited or its start time is unknown."));
        bool critical;
        try
        {
            if (!IsProcessCritical(handle, out critical)) throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        catch (EntryPointNotFoundException)
        {
            // Windows 7: documented ProcessBreakOnTermination query. Unknown means read-only.
            if (NtQueryInformationProcess(handle, 29, out var flag, 4, out var returned) != 0 || returned != 4)
                throw new InvalidOperationException(T("Не удалось проверить критичность процесса.", "Could not determine whether the process is critical."));
            critical = flag != 0;
        }
        if (critical) throw new InvalidOperationException(T("Критический процесс Windows защищён.", "Critical Windows process is protected."));
        var path = new StringBuilder(32768); var length = path.Capacity;
        if (!QueryFullProcessImageName(handle, 0, path, ref length)) throw new Win32Exception(Marshal.GetLastWin32Error());
        if (!OpenProcessToken(handle, 8, out var token)) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            GetTokenInformation(token, 1, IntPtr.Zero, 0, out var size);
            if (size <= 0 || size > 65536) throw new Win32Exception(Marshal.GetLastWin32Error());
            var buffer = Marshal.AllocHGlobal(size);
            string sid;
            try
            {
                if (!GetTokenInformation(token, 1, buffer, size, out _)) throw new Win32Exception(Marshal.GetLastWin32Error());
                sid = new SecurityIdentifier(Marshal.ReadIntPtr(buffer)).Value;
            }
            finally { Marshal.FreeHGlobal(buffer); }
            var sessionBuffer = Marshal.AllocHGlobal(4);
            try
            {
                if (!GetTokenInformation(token, 12, sessionBuffer, 4, out _)) throw new Win32Exception(Marshal.GetLastWin32Error());
                return new Identity(created, sid, Marshal.ReadInt32(sessionBuffer), path.ToString());
            }
            finally { Marshal.FreeHGlobal(sessionBuffer); }
        }
        finally { CloseHandle(token); }
    }
    private sealed class ProcessHandle : IDisposable
    {
        public IntPtr Handle { get; }
        public ProcessHandle(IntPtr handle) => Handle = handle;
        public void Dispose() => CloseHandle(Handle);
    }
    private static ProcessHandle Open(int id, bool terminate)
    {
        var handle = OpenProcess(0x100400u | (terminate ? 1u : 0u), false, id);
        if (handle == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        return new ProcessHandle(handle);
    }
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int id);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(IntPtr process, out long created, out long exit, out long kernel, out long user);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder path, ref int length);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsProcessCritical(IntPtr process, [MarshalAs(UnmanagedType.Bool)] out bool critical);
    [DllImport("ntdll.dll")] private static extern int NtQueryInformationProcess(IntPtr process, int kind, out uint value, int size, out int returned);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr buffer, int length, out int returned);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TerminateProcess(IntPtr process, uint exitCode);
    [DllImport("kernel32.dll")] private static extern uint WaitForSingleObject(IntPtr process, uint timeout);
    [DllImport("kernel32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CloseHandle(IntPtr handle);
}
