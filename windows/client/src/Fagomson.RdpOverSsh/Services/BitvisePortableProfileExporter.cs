using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

public static class BitvisePortableProfileExporter
{
    private const uint WmClose = 0x0010;
    private const uint WmCommand = 0x0111;
    private const uint WmLButtonDown = 0x0201;
    private const uint WmLButtonUp = 0x0202;
    private const uint BmClick = 0x00F5;
    private const uint EmSetSel = 0x00B1;
    private const uint EmReplaceSel = 0x00C2;
    private const uint CbGetCount = 0x0146;
    private const uint CbSetCurSel = 0x014E;
    private const uint LvmGetItemCount = 0x1004;

    public static Task ExportAsync(ConnectionProfile profile, string outputPath, string rdpPassword)
    {
        return Task.Run(() => Export(profile, outputPath, rdpPassword));
    }

    private static void Export(ConnectionProfile profile, string outputPath, string rdpPassword)
    {
        var clientDirectory = BitviseKeyImporter.FindClientDirectory();
        if (clientDirectory == null)
            throw new InvalidOperationException("Для создания автономного профиля .bscp нужен установленный Bitvise SSH Client. Подключения FSRDP продолжают работать без него.");

        var keySource = PortableStorage.ResolvePath(profile.PrivateKeyPath);
        if (string.IsNullOrWhiteSpace(keySource) || !File.Exists(keySource))
            throw new FileNotFoundException("Не найден выбранный закрытый SSH-ключ.", keySource);

        var tempRoot = Path.Combine(Path.GetTempPath(), "ipline-bitvise-export-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        Process? process = null;
        try
        {
            var templatePath = Path.Combine(tempRoot, "template.bscp");
            var preparedPath = Path.Combine(tempRoot, "profile.bscp");
            var importKeyPath = Path.Combine(tempRoot, "client-key.ppk");
            File.WriteAllBytes(templatePath, BitvisePortableTemplate.GetBytes());
            BitviseProfileImporter.ExportFromTemplate(profile, templatePath, preparedPath, rdpPassword);
            BitviseKeyImporter.WriteUnencryptedPuttyKey(keySource, profile.PrivateKeyPassphrase, importKeyPath);

            var executable = Path.Combine(clientDirectory, "BvSsh.exe");
            var startInfo = new ProcessStartInfo
            {
                FileName = executable,
                Arguments = "-noRegistry -profile=\"" + preparedPath + "\"",
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden
            };
            startInfo.EnvironmentVariables["BVSSH_NOREGISTRY"] = "1";
            process = Process.Start(startInfo) ?? throw new InvalidOperationException("Не удалось запустить Bitvise для упаковки профиля.");

            var mainWindow = WaitForTopWindow(process, title => title.IndexOf("Bitvise SSH Client", StringComparison.OrdinalIgnoreCase) >= 0, 12000,
                "Bitvise не открыл окно профиля.");
            var mainTabs = WaitForDescendant(mainWindow,
                handle => IsWindowVisible(handle) && GetControlId(handle) == 1021 && GetClass(handle).Equals("SysTabControl32", StringComparison.OrdinalIgnoreCase),
                5000, "В Bitvise не найдены вкладки профиля.");
            Click(mainTabs, 25, 10);
            Thread.Sleep(250);
            var keyManagerLink = WaitForDescendant(mainWindow,
                handle => IsWindowVisible(handle) && GetControlId(handle) == 1201 && GetClass(handle).Equals("Static", StringComparison.OrdinalIgnoreCase),
                5000, "В Bitvise не найдена ссылка менеджера ключей.");
            PhysicalClick(keyManagerLink);

            var keyManager = WaitForTopWindow(process, title => title.StartsWith("Bitvise Client Key Management", StringComparison.OrdinalIgnoreCase), 8000,
                "Bitvise не открыл менеджер ключей.");
            var importButton = WaitForDescendant(keyManager,
                handle => GetControlId(handle) == 1019 && GetClass(handle).Equals("Button", StringComparison.OrdinalIgnoreCase),
                5000, "В менеджере Bitvise не найдена кнопка импорта.");
            PhysicalClick(importButton);

            var fileDialog = WaitForTopWindow(process, title => title.IndexOf("Select Client Key Import File", StringComparison.OrdinalIgnoreCase) >= 0, 8000,
                "Bitvise не открыл выбор файла ключа.");
            var fileNameEdit = WaitForDescendant(fileDialog,
                handle => GetControlId(handle) == 1148 && GetClass(handle).Equals("Edit", StringComparison.OrdinalIgnoreCase),
                5000, "В диалоге Bitvise не найдено поле имени ключа.");
            SendMessage(fileNameEdit, EmSetSel, IntPtr.Zero, new IntPtr(-1));
            SendMessageString(fileNameEdit, EmReplaceSel, new IntPtr(1), importKeyPath);
            var openButton = WaitForDescendant(fileDialog,
                handle => GetControlId(handle) == 1 && GetClass(handle).Equals("Button", StringComparison.OrdinalIgnoreCase),
                5000, "В диалоге Bitvise не найдена кнопка открытия ключа.");
            SendMessage(openButton, BmClick, IntPtr.Zero, IntPtr.Zero);

            var importDialog = WaitForTopWindow(process, title => title.Equals("Import Client Key", StringComparison.OrdinalIgnoreCase), 10000,
                "Bitvise не смог прочитать выбранный закрытый ключ.");
            var confirmImport = WaitForDescendant(importDialog,
                handle => GetControlId(handle) == 1 && GetClass(handle).Equals("Button", StringComparison.OrdinalIgnoreCase),
                5000, "В Bitvise не найдена кнопка подтверждения импорта ключа.");
            SendMessage(confirmImport, BmClick, IntPtr.Zero, IntPtr.Zero);
            WaitForWindowToClose(importDialog, process, 8000, "Bitvise не завершил импорт ключа.");

            var list = WaitForDescendant(keyManager,
                handle => GetClass(handle).Equals("SysListView32", StringComparison.OrdinalIgnoreCase),
                5000, "В менеджере Bitvise не найден список ключей.");
            if (SendMessage(list, LvmGetItemCount, IntPtr.Zero, IntPtr.Zero).ToInt32() < 1)
                throw new InvalidOperationException("Bitvise не поместил ключ в Profile 1.");
            PostMessage(keyManager, WmClose, IntPtr.Zero, IntPtr.Zero);
            WaitForWindowToClose(keyManager, process, 5000, "Не удалось закрыть менеджер ключей Bitvise.");

            // The key manager persists Profile 1 immediately. Current Bitvise builds
            // also reserialize the whole profile at this point, including conversion
            // of sensitive data to the selected cross-computer representation.
            Thread.Sleep(400);
            var savedAfterKeyImport = File.ReadAllBytes(preparedPath);
            if (IsCompletePortableProfile(savedAfterKeyImport))
            {
                CopyResult(preparedPath, outputPath);
                return;
            }

            // Force a full save in the portable accessibility mode. This also converts
            // the RDP password from this account's temporary DPAPI blob into Bitvise's
            // cross-computer representation.
            Click(mainTabs, 70, 10);
            var accessibility = WaitForDescendant(mainWindow,
                handle => IsWindowVisible(handle) && GetControlId(handle) == 1203 && GetClass(handle).Equals("ComboBox", StringComparison.OrdinalIgnoreCase) &&
                          SendMessage(handle, CbGetCount, IntPtr.Zero, IntPtr.Zero).ToInt32() == 4,
                5000, "В Bitvise не найдена настройка переносимости профиля.");
            SetComboSelection(accessibility, 1, 1203);
            Thread.Sleep(250);
            SetComboSelection(accessibility, 3, 1203);
            Thread.Sleep(250);

            PostMessage(mainWindow, WmClose, IntPtr.Zero, IntPtr.Zero);
            var changedDialog = WaitForTopWindowOrExit(process,
                title => title.Equals("Profile Changed", StringComparison.OrdinalIgnoreCase), 5000);
            if (changedDialog != IntPtr.Zero)
            {
                var saveButton = WaitForDescendant(changedDialog,
                    handle => GetControlId(handle) == 6 && GetClass(handle).Equals("Button", StringComparison.OrdinalIgnoreCase),
                    5000, "В Bitvise не найдена кнопка сохранения профиля.");
                PostMessage(saveButton, BmClick, IntPtr.Zero, IntPtr.Zero);
                if (!process.WaitForExit(12000))
                    throw new TimeoutException("Bitvise не завершил сохранение автономного профиля.");
            }

            var finalBytes = File.ReadAllBytes(preparedPath);
            if (ContainsDpapiBlob(finalBytes))
                throw new InvalidDataException("Bitvise оставил в профиле данные, привязанные к текущей учётной записи Windows.");
            if (finalBytes.Length <= BitvisePortableTemplate.GetBytes().Length)
                throw new InvalidDataException("В экспортированном профиле Bitvise не найден встроенный закрытый ключ.");

            CopyResult(preparedPath, outputPath);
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

    private static void SetComboSelection(IntPtr combo, int index, int controlId)
    {
        SendMessage(combo, CbSetCurSel, new IntPtr(index), IntPtr.Zero);
        var command = new IntPtr((1 << 16) | (controlId & 0xFFFF));
        SendMessage(GetParent(combo), WmCommand, command, combo);
    }

    private static bool ContainsDpapiBlob(byte[] bytes)
    {
        var marker = new byte[] { 1, 0, 0, 0, 0xD0, 0x8C, 0x9D, 0xDF, 1, 0x15, 0xD1, 0x11, 0x8C, 0x7A, 0, 0xC0, 0x4F, 0xC2, 0x97, 0xEB };
        for (var i = 0; i <= bytes.Length - marker.Length; i++)
        {
            var matches = true;
            for (var j = 0; j < marker.Length; j++)
                if (bytes[i + j] != marker[j]) { matches = false; break; }
            if (matches) return true;
        }
        return false;
    }

    private static bool IsCompletePortableProfile(byte[] bytes)
    {
        return bytes.Length > BitvisePortableTemplate.GetBytes().Length && !ContainsDpapiBlob(bytes);
    }

    private static void CopyResult(string preparedPath, string outputPath)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outputPath))!);
        File.Copy(preparedPath, outputPath, true);
    }

    private static void Click(IntPtr handle, int x, int y)
    {
        if (handle == IntPtr.Zero) throw new InvalidOperationException("Bitvise изменил структуру окна: элемент управления не найден.");
        var point = new IntPtr((y << 16) | (x & 0xFFFF));
        SendMessage(handle, WmLButtonDown, new IntPtr(1), point);
        SendMessage(handle, WmLButtonUp, IntPtr.Zero, point);
    }

    private static void PhysicalClick(IntPtr handle)
    {
        if (!GetWindowRect(handle, out var rectangle))
            throw new InvalidOperationException("Bitvise изменил структуру окна: невозможно определить положение элемента.");
        GetCursorPos(out var previous);
        var root = GetAncestor(handle, 2);
        if (root != IntPtr.Zero) SetForegroundWindow(root);
        SetCursorPos(rectangle.Left + Math.Max(2, (rectangle.Right - rectangle.Left) / 2),
            rectangle.Top + Math.Max(2, (rectangle.Bottom - rectangle.Top) / 2));
        MouseEvent(0x0002, 0, 0, 0, UIntPtr.Zero);
        MouseEvent(0x0004, 0, 0, 0, UIntPtr.Zero);
        Thread.Sleep(120);
        SetCursorPos(previous.X, previous.Y);
    }

    private static IntPtr WaitForTopWindow(Process process, Func<string, bool> predicate, int timeoutMs, string error)
    {
        var until = Environment.TickCount + timeoutMs;
        do
        {
            if (process.HasExited) throw new InvalidOperationException(error + " Процесс Bitvise завершился раньше времени.");
            var found = FindTopWindow(process.Id, predicate);
            if (found != IntPtr.Zero) return found;
            Thread.Sleep(100);
        } while (unchecked(Environment.TickCount - until) < 0);
        throw new TimeoutException(error + " Открытые окна процесса: " + DescribeTopWindows(process.Id));
    }

    private static IntPtr WaitForTopWindowOrExit(Process process, Func<string, bool> predicate, int timeoutMs)
    {
        var until = Environment.TickCount + timeoutMs;
        do
        {
            if (process.HasExited) return IntPtr.Zero;
            var found = FindTopWindow(process.Id, predicate);
            if (found != IntPtr.Zero) return found;
            Thread.Sleep(100);
        } while (unchecked(Environment.TickCount - until) < 0);
        throw new TimeoutException("Bitvise не завершил сохранение профиля. Открытые окна процесса: " + DescribeTopWindows(process.Id));
    }

    private static void WaitForWindowToClose(IntPtr window, Process process, int timeoutMs, string error)
    {
        var until = Environment.TickCount + timeoutMs;
        do
        {
            if (process.HasExited || !IsWindow(window)) return;
            Thread.Sleep(100);
        } while (unchecked(Environment.TickCount - until) < 0);
        throw new TimeoutException(error);
    }

    private static IntPtr WaitForDescendant(IntPtr parent, Func<IntPtr, bool> predicate, int timeoutMs, string error)
    {
        var until = Environment.TickCount + timeoutMs;
        do
        {
            var found = FindDescendant(parent, predicate);
            if (found != IntPtr.Zero) return found;
            Thread.Sleep(100);
        } while (unchecked(Environment.TickCount - until) < 0);
        throw new TimeoutException(error);
    }

    private static IntPtr FindTopWindow(int processId, Func<string, bool> predicate)
    {
        var result = IntPtr.Zero;
        EnumWindows((handle, ignored) =>
        {
            GetWindowThreadProcessId(handle, out var pid);
            if (pid == processId && IsWindowVisible(handle) && predicate(GetText(handle)))
            {
                result = handle;
                return false;
            }
            return true;
        }, IntPtr.Zero);
        return result;
    }

    private static string DescribeTopWindows(int processId)
    {
        var titles = new List<string>();
        EnumWindows((handle, ignored) =>
        {
            GetWindowThreadProcessId(handle, out var pid);
            if (pid == processId && IsWindowVisible(handle))
            {
                var title = GetText(handle);
                titles.Add(string.IsNullOrWhiteSpace(title) ? "<без заголовка>" : title);
            }
            return true;
        }, IntPtr.Zero);
        return titles.Count == 0 ? "<нет>" : string.Join("; ", titles);
    }

    private static IntPtr FindDescendant(IntPtr parent, int? controlId, string? className, string? text)
    {
        return FindDescendant(parent, handle =>
            (!controlId.HasValue || GetControlId(handle) == controlId.Value) &&
            (className == null || GetClass(handle).Equals(className, StringComparison.OrdinalIgnoreCase)) &&
            (text == null || GetText(handle).Equals(text, StringComparison.OrdinalIgnoreCase)));
    }

    private static IntPtr FindDescendant(IntPtr parent, Func<IntPtr, bool> predicate)
    {
        var result = IntPtr.Zero;
        EnumChildWindows(parent, (handle, ignored) =>
        {
            if (predicate(handle))
            {
                result = handle;
                return false;
            }
            return true;
        }, IntPtr.Zero);
        return result;
    }

    private static string GetText(IntPtr handle)
    {
        var length = GetWindowTextLength(handle);
        var builder = new StringBuilder(Math.Max(2, length + 2));
        GetWindowText(handle, builder, builder.Capacity);
        return builder.ToString();
    }

    private static string GetClass(IntPtr handle)
    {
        var builder = new StringBuilder(128);
        GetClassName(handle, builder, builder.Capacity);
        return builder.ToString();
    }

    private static int GetControlId(IntPtr handle) => GetDlgCtrlID(handle);

    private delegate bool EnumWindowsDelegate(IntPtr handle, IntPtr parameter);

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeRectangle { public int Left; public int Top; public int Right; public int Bottom; }
    [StructLayout(LayoutKind.Sequential)]
    private struct NativePoint { public int X; public int Y; }

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsDelegate callback, IntPtr parameter);
    [DllImport("user32.dll")]
    private static extern bool EnumChildWindows(IntPtr parent, EnumWindowsDelegate callback, IntPtr parameter);
    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr handle, out int processId);
    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr handle);
    [DllImport("user32.dll")]
    private static extern bool IsWindow(IntPtr handle);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowText(IntPtr handle, StringBuilder text, int maximum);
    [DllImport("user32.dll")]
    private static extern int GetWindowTextLength(IntPtr handle);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassName(IntPtr handle, StringBuilder className, int maximum);
    [DllImport("user32.dll")]
    private static extern int GetDlgCtrlID(IntPtr handle);
    [DllImport("user32.dll")]
    private static extern IntPtr GetParent(IntPtr handle);
    [DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr handle, uint message, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "SendMessageW")]
    private static extern IntPtr SendMessageString(IntPtr handle, uint message, IntPtr wParam, string lParam);
    [DllImport("user32.dll")]
    private static extern bool PostMessage(IntPtr handle, uint message, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr handle, out NativeRectangle rectangle);
    [DllImport("user32.dll")]
    private static extern bool GetCursorPos(out NativePoint point);
    [DllImport("user32.dll")]
    private static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr handle);
    [DllImport("user32.dll")]
    private static extern IntPtr GetAncestor(IntPtr handle, uint flags);
    [DllImport("user32.dll", EntryPoint = "mouse_event")]
    private static extern void MouseEvent(uint flags, uint dx, uint dy, uint data, UIntPtr extraInfo);
}
