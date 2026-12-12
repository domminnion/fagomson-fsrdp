using System.IO;
using System.Runtime.InteropServices;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static class WindowsAdminPanelShortcutService
{
    internal const string ShortcutFileName = "Fagomson - \u041f\u0430\u043d\u0435\u043b\u044c \u0430\u0434\u043c\u0438\u043d\u0438\u0441\u0442\u0440\u0430\u0442\u043e\u0440\u0430.lnk";
    internal sealed record ShortcutResult(string Path, bool Updated);

    public static ShortcutResult CreateOrUpdateOnDesktop()
    {
        var executable = Environment.ProcessPath ?? throw new InvalidOperationException("Manager executable is unavailable.");
        return CreateOrUpdate(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), executable);
    }

    internal static ShortcutResult CreateOrUpdate(string desktop, string executable)
    {
        if (string.IsNullOrWhiteSpace(desktop) || !Directory.Exists(desktop))
            throw new DirectoryNotFoundException("Desktop folder is unavailable.");
        executable = Path.GetFullPath(executable);
        if (!IsManagerName(executable) || !File.Exists(executable))
            throw new InvalidOperationException("Run the published GUI manager to create its shortcut.");
        var path = Path.Combine(Path.GetFullPath(desktop), ShortcutFileName);
        var updated = File.Exists(path);
        if (updated && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("The existing shortcut is a reparse point.");
        var temporary = Path.Combine(Path.GetFullPath(desktop), ".fagomson-panel-" + Guid.NewGuid().ToString("N") + ".lnk");
        object? shell = null, link = null;
        try
        {
            var type = Type.GetTypeFromProgID("WScript.Shell") ?? throw new InvalidOperationException("Windows shortcut service is unavailable.");
            shell = Activator.CreateInstance(type) ?? throw new InvalidOperationException("Windows shortcut service could not start.");
            if (updated)
            {
                link = ((dynamic)shell).CreateShortcut(path);
                var target = (string)((dynamic)link).TargetPath;
                var arguments = (string)((dynamic)link).Arguments;
                if (!IsManagerName(target) || !string.Equals(arguments.Trim(), "--admin-panel", StringComparison.OrdinalIgnoreCase))
                    throw new IOException("An unrelated shortcut already uses this name; it was not changed.");
                Marshal.FinalReleaseComObject(link);
                link = null;
            }
            link = ((dynamic)shell).CreateShortcut(temporary);
            ((dynamic)link).TargetPath = executable;
            ((dynamic)link).Arguments = "--admin-panel";
            ((dynamic)link).WorkingDirectory = Path.GetDirectoryName(executable)!;
            ((dynamic)link).IconLocation = executable + ",0";
            ((dynamic)link).Description = "Fagomson: users, keys, access and sessions";
            ((dynamic)link).WindowStyle = 1;
            ((dynamic)link).Save();
            Marshal.FinalReleaseComObject(link);
            link = null;
            if (updated) File.Replace(temporary, path, null);
            else File.Move(temporary, path);
            return new ShortcutResult(path, updated);
        }
        finally
        {
            if (link is not null) Marshal.FinalReleaseComObject(link);
            if (shell is not null) Marshal.FinalReleaseComObject(shell);
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }

    private static bool IsManagerName(string path)
        => Path.GetFileName(path).Equals("Fagomson.SSH.Server.Manager.exe", StringComparison.OrdinalIgnoreCase) ||
           Path.GetFileName(path).Equals("Fagomson.SSH.Server.Deploy.exe", StringComparison.OrdinalIgnoreCase);
}
