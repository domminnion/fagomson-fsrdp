using Fagomson.SshServer.Deploy.Windows.Services;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;

namespace Fagomson.WindowsManager.Setup;

internal sealed class ManagerIsRunningException : InvalidOperationException { }

internal static class RunningManager
{
    private static readonly string[] PanelNames = { "Fagomson.SSH.Server.Manager", "Fagomson.SSH.Server.Deploy" };
    private static readonly string[] ComponentNames = PanelNames.Concat(new[]
        { "Fagomson.SSH.Server.Manager.Cli", "Fagomson.SSH.Server.ShadowHost" }).ToArray();

    internal static bool IsRunning()
    {
        if (HasRunningComponents()) return true;
        try
        {
            using var gate = EnterOperationGate();
            return false;
        }
        catch (ManagerIsRunningException) { return true; }
    }

    internal static bool HasRunningComponents()
    {
        foreach (var name in ComponentNames)
        {
            var processes = Process.GetProcessesByName(name);
            foreach (var process in processes) process.Dispose();
            if (processes.Length != 0) return true;
        }
        return false;
    }

    internal static WindowsManagerOperationGate EnterOperationGate()
    {
        WindowsManagerOperationGate gate;
        try { gate = new WindowsManagerOperationGate(); }
        catch (UnauthorizedAccessException) { throw new ManagerIsRunningException(); }
        if (gate.IsAcquired) return gate;
        gate.Dispose();
        throw new ManagerIsRunningException();
    }

    internal static bool RequestClose()
    {
        using var current = Process.GetCurrentProcess();
        var requested = false;
        foreach (var name in PanelNames)
        foreach (var process in Process.GetProcessesByName(name))
        {
            using (process)
                requested |= TryClosePanel(process, current.SessionId);
        }
        return requested;
    }

    private static bool TryClosePanel(Process process, int session)
    {
        try
        {
            if (process.SessionId != session) return false;
            var path = process.MainModule?.FileName;
            return path is not null &&
                string.Equals(FileVersionInfo.GetVersionInfo(path).ProductName, "Fagomson SSH Server Manager",
                    StringComparison.Ordinal) && process.CloseMainWindow();
        }
        catch (Win32Exception) { return false; }
        catch (InvalidOperationException) { return false; }
        catch (FileNotFoundException) { return false; }
    }
}
