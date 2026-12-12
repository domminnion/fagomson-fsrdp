using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace Fagomson.RdpOverSsh.Services;

internal static class BitviseProfilePasswordBridge
{
    private const uint WmCommand = 0x0111;
    private const uint WmLButtonDown = 0x0201;
    private const uint WmLButtonUp = 0x0202;
    private const uint BmClick = 0x00F5;
    private const uint CbGetCount = 0x0146;
    private const uint CbSetCurSel = 0x014E;
    private const int CurrentUserAccessibilityIndex = 1;
    public static bool IsAvailable => BitviseKeyImporter.FindClientDirectory() != null;

    public static string TryRead(string sourcePath, Func<string, string> readConvertedPassword, out string notice)
    {
        notice = "";
        var clientDirectory = BitviseKeyImporter.FindClientDirectory();
        if (clientDirectory == null) return "";

        var executable = Path.Combine(clientDirectory, "BvSsh.exe");
        var tempRoot = Path.Combine(Path.GetTempPath(), "ipline-bitvise-import-" + Guid.NewGuid().ToString("N"));
        var convertedPath = Path.Combine(tempRoot, Path.GetFileName(sourcePath));
        Process? process = null;
        try
        {
            Directory.CreateDirectory(tempRoot);
            File.Copy(sourcePath, convertedPath, true);
            process = Process.Start(new ProcessStartInfo
            {
                FileName = executable,
                Arguments = "-noRegistry -profile=\"" + convertedPath + "\"",
                WorkingDirectory = clientDirectory,
                UseShellExecute = false
            }) ?? throw new InvalidOperationException("Не удалось запустить обработчик профиля Bitvise.");

            var mainWindow = WaitForTopWindow(process,
                title => title.IndexOf("Bitvise SSH Client", StringComparison.OrdinalIgnoreCase) >= 0, 12000);
            var tabs = WaitForDescendant(mainWindow, handle =>
                GetClass(handle).Equals("SysTabControl32", StringComparison.OrdinalIgnoreCase) && GetDlgCtrlID(handle) == 1021, 5000);
            Click(tabs, 70, 10);

            var accessibility = WaitForDescendant(mainWindow, handle =>
                GetClass(handle).Equals("ComboBox", StringComparison.OrdinalIgnoreCase) && GetDlgCtrlID(handle) == 1203 &&
                SendMessage(handle, CbGetCount, IntPtr.Zero, IntPtr.Zero).ToInt32() == 4, 5000);
            SendMessage(accessibility, CbSetCurSel, new IntPtr(CurrentUserAccessibilityIndex), IntPtr.Zero);
            NotifySelectionToAncestors(accessibility, mainWindow);

            var exitButton = WaitForDescendant(mainWindow, handle =>
                GetClass(handle).Equals("Button", StringComparison.OrdinalIgnoreCase) && GetDlgCtrlID(handle) == 1141, 5000);
            SendMessage(mainWindow, WmCommand, new IntPtr(1141), exitButton);

            var saveDialog = WaitForTopWindowOrExit(process,
                title => title.Equals("Profile Changed", StringComparison.OrdinalIgnoreCase), 6000);
            if (saveDialog != IntPtr.Zero)
            {
                var saveButton = WaitForDescendant(saveDialog, handle =>
                    GetClass(handle).Equals("Button", StringComparison.OrdinalIgnoreCase) && GetDlgCtrlID(handle) == 6, 5000);
                SendMessage(saveButton, BmClick, IntPtr.Zero, IntPtr.Zero);
                if (!process.WaitForExit(12000)) throw new TimeoutException("Bitvise не завершил сохранение временного профиля.");
            }

            var protectedPassword = WaitForConvertedPassword(convertedPath, readConvertedPassword, 8000);
            if (!string.IsNullOrEmpty(protectedPassword)) notice = "Пароль RDP перенесён средствами установленного Bitvise.";
            return protectedPassword;
        }
        catch (Exception exception)
        {
            notice = "Автоматический перенос пароля средствами Bitvise не удался: " + exception.Message;
            return "";
        }
        finally
        {
            if (process != null)
            {
                try { if (!process.HasExited) process.Kill(); } catch { }
                process.Dispose();
            }
            try { if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, true); } catch { }
        }
    }

    private static void NotifySelectionToAncestors(IntPtr combo, IntPtr mainWindow)
    {
        for (var target = GetParent(combo); target != IntPtr.Zero; target = GetParent(target))
        {
            SendMessage(target, WmCommand, new IntPtr((9 << 16) | 1203), combo);
            SendMessage(target, WmCommand, new IntPtr((1 << 16) | 1203), combo);
            if (target == mainWindow) break;
        }
    }

    private static IntPtr WaitForTopWindow(Process process, Func<string, bool> titlePredicate, int timeoutMs)
    {
        var until = Environment.TickCount + timeoutMs;
        do
        {
            if (process.HasExited) throw new InvalidOperationException("Bitvise завершился до чтения профиля.");
            var result = IntPtr.Zero;
            EnumWindows((handle, ignored) =>
            {
                GetWindowThreadProcessId(handle, out var processId);
                if (processId == process.Id && titlePredicate(GetText(handle))) { result = handle; return false; }
                return true;
            }, IntPtr.Zero);
            if (result != IntPtr.Zero) return result;
            Thread.Sleep(80);
        } while (unchecked(Environment.TickCount - until) < 0);
        throw new TimeoutException("Bitvise не открыл временный профиль.");
    }

    private static IntPtr WaitForTopWindowOrExit(Process process, Func<string, bool> titlePredicate, int timeoutMs)
    {
        var until = Environment.TickCount + timeoutMs;
        do
        {
            if (process.HasExited) return IntPtr.Zero;
            var result = IntPtr.Zero;
            EnumWindows((handle, ignored) =>
            {
                GetWindowThreadProcessId(handle, out var processId);
                if (processId == process.Id && titlePredicate(GetText(handle))) { result = handle; return false; }
                return true;
            }, IntPtr.Zero);
            if (result != IntPtr.Zero) return result;
            Thread.Sleep(80);
        } while (unchecked(Environment.TickCount - until) < 0);
        throw new TimeoutException("Bitvise не предложил сохранить временный профиль.");
    }

    private static IntPtr WaitForDescendant(IntPtr parent, Func<IntPtr, bool> predicate, int timeoutMs)
    {
        var until = Environment.TickCount + timeoutMs;
        do
        {
            var result = IntPtr.Zero;
            EnumChildWindows(parent, (handle, ignored) =>
            {
                if (predicate(handle)) { result = handle; return false; }
                return true;
            }, IntPtr.Zero);
            if (result != IntPtr.Zero) return result;
            Thread.Sleep(80);
        } while (unchecked(Environment.TickCount - until) < 0);
        throw new TimeoutException("Bitvise изменил структуру окна профиля.");
    }

    private static string WaitForConvertedPassword(string path, Func<string, string> reader, int timeoutMs)
    {
        var until = Environment.TickCount + timeoutMs;
        do
        {
            try
            {
                var value = reader(path);
                if (!string.IsNullOrEmpty(value)) return value;
            }
            catch (IOException) { }
            Thread.Sleep(80);
        } while (unchecked(Environment.TickCount - until) < 0);
        return "";
    }

    private static void Click(IntPtr handle, int x, int y)
    {
        var point = new IntPtr((y << 16) | (x & 0xFFFF));
        SendMessage(handle, WmLButtonDown, new IntPtr(1), point);
        SendMessage(handle, WmLButtonUp, IntPtr.Zero, point);
    }

    private static string GetText(IntPtr handle)
    {
        var value = new StringBuilder(Math.Max(2, GetWindowTextLength(handle) + 2));
        GetWindowText(handle, value, value.Capacity);
        return value.ToString();
    }

    private static string GetClass(IntPtr handle)
    {
        var value = new StringBuilder(128);
        GetClassName(handle, value, value.Capacity);
        return value.ToString();
    }

    private delegate bool EnumWindowsDelegate(IntPtr handle, IntPtr parameter);

    [DllImport("user32.dll")] private static extern bool EnumWindows(EnumWindowsDelegate callback, IntPtr parameter);
    [DllImport("user32.dll")] private static extern bool EnumChildWindows(IntPtr parent, EnumWindowsDelegate callback, IntPtr parameter);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr handle, out int processId);
    [DllImport("user32.dll")] private static extern int GetDlgCtrlID(IntPtr handle);
    [DllImport("user32.dll")] private static extern IntPtr GetParent(IntPtr handle);
    [DllImport("user32.dll")] private static extern int GetWindowTextLength(IntPtr handle);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowText(IntPtr handle, StringBuilder value, int maximum);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetClassName(IntPtr handle, StringBuilder value, int maximum);
    [DllImport("user32.dll")] private static extern IntPtr SendMessage(IntPtr handle, uint message, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")] private static extern bool ShowWindow(IntPtr handle, int command);
}
