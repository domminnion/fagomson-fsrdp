using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static class WindowsProfileCleanupResumeService
{
    private const string ResumeKey = @"Software\Fagomson\SSHServerManager\ProfileCleanupResume";
    private const string TaskSource = "Fagomson.SSHServerManager.ProfileCleanup.Resume";
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);
    public static bool Requested
    {
        get
        {
            using var key = Registry.CurrentUser.OpenSubKey(ResumeKey);
            return key?.GetValue("Requested") is int value && value == 1;
        }
    }

    public static void Arm(bool automaticLaunch)
    {
        if (WindowsProfileCleanupService.ReadPending().Count == 0)
            throw new InvalidOperationException(T("Незавершённой очистки нет.", "No cleanup is pending."));
        RemoveOwnedTask();
        using var key = Registry.CurrentUser.CreateSubKey(ResumeKey, true);
        key.SetValue("Requested", 1);
        key.SetValue("RequestedUtc", DateTimeOffset.UtcNow.ToString("O"));
        key.Flush();
        if (!automaticLaunch) return;
        var exe = Environment.ProcessPath ?? throw new InvalidOperationException("Executable path is unavailable.");
        if (!Path.IsPathFullyQualified(exe) || !File.Exists(exe))
            throw new InvalidOperationException("Portable executable is unavailable.");
        var sid = WindowsIdentity.GetCurrent().User?.Value
            ?? throw new InvalidOperationException("Current administrator identity is unavailable.");
        var name = "Fagomson-ProfileCleanup-" + Guid.NewGuid().ToString("N");
        var shell = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
            @"WindowsPowerShell\v1.0\powershell.exe");
        if (!File.Exists(shell)) throw new FileNotFoundException("Windows PowerShell is unavailable.", shell);
        // The task is deliberately NOT elevated. The normal UAC prompt protects a portable EXE
        // that may have been moved or replaced since this explicit opt-in.
        var script = "try { Start-Process -FilePath '" + exe.Replace("'", "''") +
            "' -ArgumentList '--resume-profile-cleanup' -Verb RunAs } finally { " +
            "$s=New-Object -ComObject Schedule.Service; $s.Connect(); $f=$s.GetFolder('\\'); " +
            "$t=$f.GetTask('" + name + "'); if($t.Definition.RegistrationInfo.Source -eq '" + TaskSource +
            "') { $f.DeleteTask('" + name + "',0) } }";
        var arguments = "-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand " +
            Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        dynamic scheduler = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")
            ?? throw new InvalidOperationException("Task Scheduler is unavailable."))!;
        try
        {
            scheduler.Connect();
            dynamic folder = scheduler.GetFolder(@"\");
            dynamic definition = scheduler.NewTask(0);
            definition.RegistrationInfo.Source = TaskSource;
            definition.RegistrationInfo.Description = T(
                "Одноразовое открытие очистки профилей по запросу администратора. Удаление данных автоматически не выполняется.",
                "Open profile cleanup once at the administrator's request. No data is deleted automatically.");
            definition.Principal.UserId = sid;
            definition.Principal.LogonType = 3; // InteractiveToken; no password is stored.
            definition.Principal.RunLevel = 0; // LUA, not Highest.
            definition.Settings.Enabled = true;
            definition.Settings.Hidden = false;
            definition.Settings.DisallowStartIfOnBatteries = false;
            definition.Settings.StopIfGoingOnBatteries = false;
            definition.Settings.ExecutionTimeLimit = "PT5M";
            definition.Settings.MultipleInstances = 2;
            definition.Settings.DeleteExpiredTaskAfter = "PT1H";
            dynamic trigger = definition.Triggers.Create(9); // Logon
            trigger.UserId = sid;
            trigger.EndBoundary = DateTime.Now.AddDays(7).ToString("yyyy-MM-dd'T'HH:mm:ss");
            dynamic action = definition.Actions.Create(0); // Exec
            action.Path = shell;
            action.Arguments = arguments;
            key.SetValue("TaskName", name);
            key.SetValue("Executable", exe);
            key.Flush();
            folder.RegisterTaskDefinition(name, definition, 2, sid, null, 3,
                "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + sid + ")");
        }
        finally { if (Marshal.IsComObject(scheduler)) Marshal.FinalReleaseComObject(scheduler); }
    }

    private static void RemoveOwnedTask()
    {
        using var key = Registry.CurrentUser.OpenSubKey(ResumeKey, writable: true);
        if (key?.GetValue("TaskName") is not string name) return;
        if (!name.StartsWith("Fagomson-ProfileCleanup-", StringComparison.Ordinal) ||
            !Guid.TryParseExact(name["Fagomson-ProfileCleanup-".Length..], "N", out _))
            throw new InvalidOperationException("Unexpected resume task identity.");
        dynamic scheduler = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")
            ?? throw new InvalidOperationException("Task Scheduler is unavailable."))!;
        try
        {
            scheduler.Connect();
            dynamic folder = scheduler.GetFolder(@"\");
            try
            {
                dynamic task = folder.GetTask(name);
                if ((string)task.Definition.RegistrationInfo.Source != TaskSource)
                    throw new InvalidOperationException("Resume task ownership could not be confirmed.");
                folder.DeleteTask(name, 0);
            }
            catch (Exception error) when (IsMissingTask(error))
            {
                WindowsManagerAudit.Write("profile-cleanup.resume.task", "already-absent");
            }
            key.DeleteValue("TaskName", false);
        }
        finally { if (Marshal.IsComObject(scheduler)) Marshal.FinalReleaseComObject(scheduler); }
    }

    internal static bool IsMissingTask(Exception error) => error.HResult == unchecked((int)0x80070002);

    public static void Consume()
    {
        RemoveOwnedTask();
        using var key = Registry.CurrentUser.OpenSubKey(ResumeKey, writable: true);
        key?.DeleteValue("Requested", false);
    }

    public static void ClearIfCompleted()
    {
        if (WindowsProfileCleanupService.ReadPending().Count == 0) Consume();
    }

    public static void Restart()
    {
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, out var token))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        using (token)
        {
            if (!LookupPrivilegeValue(null, "SeShutdownPrivilege", out var luid))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            var privilege = new TokenPrivileges { Count = 1, Luid = luid, Attributes = 2 };
            if (!AdjustTokenPrivileges(token, false, ref privilege, Marshal.SizeOf<TokenPrivileges>(),
                    out var previous, out _))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            var error = Marshal.GetLastWin32Error();
            try
            {
                if (error != 0) throw new Win32Exception(error);
                // No FORCE or FORCEIFHUNG: applications may ask to save or cancel shutdown.
                if (!ExitWindowsEx(2, 0x80040000))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            finally { RestoreTokenPrivileges(token, false, ref previous, 0, IntPtr.Zero, IntPtr.Zero); }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid { public uint Low; public int High; }
    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivileges { public uint Count; public Luid Luid; public uint Attributes; }
    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupPrivilegeValue(string? system, string name, out Luid luid);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle token, [MarshalAs(UnmanagedType.Bool)] bool disableAll,
        ref TokenPrivileges privileges, int length, out TokenPrivileges previous, out int returned);
    [DllImport("advapi32.dll", EntryPoint = "AdjustTokenPrivileges", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool RestoreTokenPrivileges(SafeAccessTokenHandle token, [MarshalAs(UnmanagedType.Bool)] bool disableAll,
        ref TokenPrivileges privileges, int length, IntPtr previous, IntPtr returned);
    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ExitWindowsEx(uint flags, uint reason);
}
