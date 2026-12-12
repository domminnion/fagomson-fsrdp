using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Interop;
using Fagomson.SshServer.Deploy.Windows.Services;

namespace Fagomson.SshServer.Deploy.Windows.Controls;

// Only the window of an mstsc process created by this workspace is hosted.
// There are no mouse hooks, input broadcasting, or process-name based cleanup.
internal sealed class ShadowClientHost : HwndHost
{
    private IntPtr _container, _client;
    private bool _destroyed, _notifyingGeometry;
    private Process? _process;
    private Rect? _lastPosition;
    internal event Action? GeometryChanging;
    public bool IsAttached => _process is not null && ShadowClientWindows.BelongsTo(_client, _process);
    public bool IsReady => _container != IntPtr.Zero && !_destroyed &&
        ShadowClientWindows.GetClientRect(_container, out var bounds) &&
        bounds.Right - bounds.Left > 1 && bounds.Bottom - bounds.Top > 1;
    internal IntPtr DiagnosticContainer => _container;

    public ShadowClientHost()
    {
        Focusable = false;
        IsVisibleChanged += (_, _) =>
        {
            if (_client != IntPtr.Zero) ShadowClientWindows.ShowWindowAsync(_client, IsVisible ? 4 : 0);
        };
    }

    protected override HandleRef BuildWindowCore(HandleRef parent)
    {
        _container = ShadowClientWindows.CreateWindowEx(0, "static", "",
            0x40000000 | 0x10000000 | 0x02000000, 0, 0, 1, 1,
            parent.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        if (_container == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        return new HandleRef(this, _container);
    }

    public async Task AttachAsync(Process process, IntPtr client, bool hideFromTaskbar = false)
    {
        if (!IsReady || !ShadowClientWindows.BelongsTo(client, process))
            throw new InvalidOperationException("Shadow client window is no longer available.");
        var parent = _container;
        // Cross-process window operations must not block the WPF dispatcher.
        var attach = Task.Run(() => ShadowClientWindows.Embed(process, client, parent, hideFromTaskbar));
        if (await Task.WhenAny(attach, Task.Delay(5000)) != attach)
        {
            _ = attach.ContinueWith(t => { _ = t.Exception; },
                TaskContinuationOptions.OnlyOnFaulted);
            throw new TimeoutException("Windows did not attach the Shadow window in time.");
        }
        await attach;
        if (_destroyed || _container != parent || !ShadowClientWindows.BelongsTo(client, process))
            throw new InvalidOperationException("Shadow client closed during attachment.");
        _process = process;
        _client = client;
        ResizeClient();
        ShadowClientWindows.ShowWindowAsync(client, IsVisible ? 4 : 0);
    }

    protected override void OnWindowPositionChanged(Rect bounds)
    {
        if (_lastPosition != bounds) { NotifyGeometryChanging(); _lastPosition = bounds; }
        base.OnWindowPositionChanged(bounds);
        ResizeClient();
    }

    private void NotifyGeometryChanging()
    {
        if (_notifyingGeometry) return;
        _notifyingGeometry = true;
        try { GeometryChanging?.Invoke(); }
        finally { _notifyingGeometry = false; }
    }

    private bool BoundsMatch()
    {
        if (!ShadowClientWindows.GetWindowRect(_container, out var host) ||
            !ShadowClientWindows.GetWindowRect(_client, out var client) ||
            !ShadowClientWindows.GetClientRect(_container, out var hostClient) ||
            !ShadowClientWindows.GetClientRect(_client, out var viewerClient)) return false;
        return host.Left == client.Left && host.Top == client.Top &&
            host.Right == client.Right && host.Bottom == client.Bottom &&
            hostClient.Right - hostClient.Left == viewerClient.Right - viewerClient.Left &&
            hostClient.Bottom - hostClient.Top == viewerClient.Bottom - viewerClient.Top;
    }

    internal bool RefreshLayout(Process process)
    {
        if (!IsAttached || !ShadowClientWindows.BelongsTo(_client, process) ||
            !ShadowClientWindows.IsChildOf(_client, _container) || BoundsMatch()) return false;
        ResizeClient();
        return true;
    }

    private void ResizeClient()
    {
        if (!IsAttached || _container == IntPtr.Zero ||
            !ShadowClientWindows.IsChildOf(_client, _container) || BoundsMatch()) return;
        if (ShadowClientWindows.GetClientRect(_container, out var rect) &&
            rect.Right - rect.Left > 1 && rect.Bottom - rect.Top > 1)
        {
            // Release coordinate-sensitive input before queuing a native repair, not afterwards.
            NotifyGeometryChanging();
            ShadowClientWindows.SetWindowPos(_client, IntPtr.Zero, 0, 0,
                rect.Right - rect.Left, rect.Bottom - rect.Top, 0x4000 | 0x0010 | 0x0004 | 0x0020);
        }
    }

    protected override void DestroyWindowCore(HandleRef hwnd)
    {
        NotifyGeometryChanging();
        _destroyed = true;
        _process = null;
        _container = _client = IntPtr.Zero;
        ShadowClientWindows.DestroyWindow(hwnd.Handle);
    }
}

internal static class ShadowClientWindows
{
    internal static bool BelongsTo(IntPtr hwnd, Process process)
    {
        try
        {
            if (hwnd == IntPtr.Zero || process.HasExited || !IsWindow(hwnd)) return false;
            GetWindowThreadProcessId(hwnd, out var pid);
            return pid == (uint)process.Id;
        }
        catch { return false; }
    }

    internal sealed record WindowInfo(IntPtr Handle, string ClassName, string RdpChild, bool Visible, IntPtr Parent)
    {
        internal bool IsViewer => RdpChild.Length > 0;
        internal string Diagnostic => "hwnd=0x" + Handle.ToInt64().ToString("X") +
            ";class=" + ClassName + ";rdp=" + RdpChild + ";visible=" + Visible +
            ";parent=0x" + Parent.ToInt64().ToString("X");
    }

    // Shadow can use a different outer window from an ordinary RDP connection.
    // Identify the actual RDP child, not a localized title or an arbitrary dialog.
    internal static IReadOnlyList<WindowInfo> Inspect(Process process)
    {
        var windows = new List<WindowInfo>();
        EnumWindows((hwnd, _) =>
        {
            if (!BelongsTo(hwnd, process)) return true;
            var rdpChild = "";
            EnumChildWindows(hwnd, (child, _) =>
            {
                if (!BelongsTo(child, process)) return true;
                var name = ClassName(child);
                if (name is not ("TscShellAxHostClass" or "UIContainerClass" or "UIMainClass")) return true;
                rdpChild = name;
                return false;
            }, IntPtr.Zero);
            windows.Add(new WindowInfo(hwnd, ClassName(hwnd), rdpChild, IsWindowVisible(hwnd), GetParent(hwnd)));
            return windows.Count < 32;
        }, IntPtr.Zero);
        return windows;
    }

    internal static IntPtr Find(Process process) => Find(Inspect(process));

    internal static IntPtr Find(IReadOnlyList<WindowInfo> windows)
    {
        // Ambiguity is not permission to adopt some other window.
        var candidates = windows.Where(window => window.IsViewer).Take(2).ToArray();
        return candidates.Length == 1 ? candidates[0].Handle : IntPtr.Zero;
    }


    // An RDP child HWND can exist before negotiation and initial desktop sizing finish.
    // Reparenting its 200x200 placeholder lets later top-level placement run as child placement.
    internal static string? ReadyGeometry(Process process, IntPtr viewer, IntPtr container, out string reason)
    {
        reason = "viewer-or-host-not-ready";
        if (!BelongsTo(viewer, process) || !IsWindowVisible(viewer) || IsIconic(viewer) ||
            !GetWindowRect(viewer, out var outer) || !GetClientRect(viewer, out var outerClient) ||
            !GetWindowRect(container, out var host) || !GetClientRect(container, out var hostClient) ||
            outerClient.Right - outerClient.Left <= 1 || outerClient.Bottom - outerClient.Top <= 1 ||
            hostClient.Right - hostClient.Left <= 1 || hostClient.Bottom - hostClient.Top <= 1)
            return null;

        var controls = new Dictionary<string, List<IntPtr>>();
        EnumChildWindows(viewer, (child, _) =>
        {
            if (!BelongsTo(child, process)) return true;
            var name = ClassName(child);
            if (name is not ("UIMainClass" or "IHWindowClass" or "OPWindowClass")) return true;
            if (!controls.TryGetValue(name, out var handles)) controls[name] = handles = new List<IntPtr>();
            handles.Add(child);
            return true;
        }, IntPtr.Zero);
        static string Describe(string name, IntPtr hwnd, RECT rect, RECT client) =>
            name + "=0x" + hwnd.ToInt64().ToString("X") + ":" +
            rect.Left + "," + rect.Top + "," + rect.Right + "," + rect.Bottom + ":" +
            (client.Right - client.Left) + "x" + (client.Bottom - client.Top);
        var parts = new List<string> { Describe("viewer", viewer, outer, outerClient),
            Describe("host", container, host, hostClient) };
        var sizes = new Dictionary<string, (int Width, int Height)>();
        foreach (var name in new[] { "UIMainClass", "IHWindowClass", "OPWindowClass" })
        {
            reason = "rdp-control-pending:" + name;
            if (!controls.TryGetValue(name, out var handles) || handles.Count != 1) return null;
            var child = handles[0];
            if (!GetWindowRect(child, out var rect) || !GetClientRect(child, out var client)) return null;
            var width = client.Right - client.Left;
            var height = client.Bottom - client.Top;
            if (width <= 1 || height <= 1) return null;
            if (width == 200 && height == 200)
            {
                reason = "rdp-placeholder:" + name;
                return null;
            }
            sizes[name] = (width, height);
            parts.Add(Describe(name, child, rect, client));
        }
        reason = "rdp-input-render-size-mismatch";
        if (sizes["IHWindowClass"] != sizes["OPWindowClass"]) return null;
        reason = "geometry-settling";
        return string.Join("|", parts);
    }

    private static string ClassName(IntPtr hwnd)
    {
        var name = new StringBuilder(128);
        GetClassName(hwnd, name, name.Capacity);
        return name.ToString();
    }

    internal static IReadOnlyList<string> SurfaceDiagnostics(Process process, IntPtr viewer)
    {
        if (!BelongsTo(viewer, process)) return new[] { "viewer-unavailable" };
        var controls = new Dictionary<string, List<IntPtr>>();
        var visited = 0;
        EnumChildWindows(viewer, (child, _) =>
        {
            if (++visited > 256) return false;
            if (!BelongsTo(child, process)) return true;
            var name = ClassName(child);
            if (name is not ("UIMainClass" or "IHWindowClass" or "OPWindowClass")) return true;
            if (!controls.TryGetValue(name, out var handles)) controls[name] = handles = new();
            handles.Add(child);
            return true;
        }, IntPtr.Zero);
        var result = new List<string>();
        foreach (var name in new[] { "UIMainClass", "IHWindowClass", "OPWindowClass" })
        {
            var count = controls.TryGetValue(name, out var handles) ? handles.Count : 0;
            if (count != 1) { result.Add("role=" + name + ";count=" + count); continue; }
            var child = handles![0];
            var rectKnown = GetWindowRect(child, out var rect);
            var sizeKnown = GetClientRect(child, out var bounds);
            result.Add("role=" + name + ";hwnd=0x" + child.ToInt64().ToString("X") +
                ";visible=" + IsWindowVisible(child) + ";boundsKnown=" + (rectKnown && sizeKnown) +
                ";rect=" + rect.Left + "," + rect.Top + "," + rect.Right + "," + rect.Bottom +
                ";client=" + (bounds.Right - bounds.Left) + "x" + (bounds.Bottom - bounds.Top));
        }
        return result;
    }

    internal static void Embed(Process process, IntPtr client, IntPtr parent, bool hideFromTaskbar = false)
    {
        if (!BelongsTo(client, process) || !IsWindow(parent))
            throw new InvalidOperationException("Shadow window changed.");
        if (hideFromTaskbar)
        {
            // W7 calls this only after confirming that its owned viewer is hidden.
            // Keep native styles for separate windows and all modern callers.
            var extended = GetLong(client, -20);
            SetLong(client, -20, (extended | 0x00000080L) & ~0x00040000L);
        }
        var style = GetLong(client, -16);
        // WS_CHILD, without popup, caption, frame, minimize/maximize or system menu.
        SetLong(client, -16, (style | 0x40000000L) & ~0xA1CF0000L);
        SetParent(client, parent);
        if (GetParent(client) != parent)
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot host the Shadow window.");
        PostMessage(client, 0x0128, new IntPtr(3), IntPtr.Zero); // WM_UPDATEUISTATE / UIS_INITIALIZE
    }

    internal static void Activate(Process process, IntPtr hwnd)
    {
        if (!BelongsTo(hwnd, process)) return;
        ShowWindowAsync(hwnd, 9);
        SetForegroundWindow(hwnd);
    }

    internal static bool IsChildOf(IntPtr child, IntPtr parent) => parent != IntPtr.Zero && GetParent(child) == parent;

    // Inspect the real rendered surface after SetParent/WM_SIZE. Backing buffers are not screen rectangles.
    internal static string? HostedGeometry(Process process, IntPtr viewer, IntPtr container, out string reason)
    {
        reason = "hosted-parent-pending";
        if (!BelongsTo(viewer, process) || !IsChildOf(viewer, container) ||
            !GetWindowRect(container, out var hostBounds) || !GetWindowRect(viewer, out var viewerBounds)) return null;
        static ShadowViewportLayout.PixelRect Pixels(RECT value) => new(value.Left, value.Top, value.Right, value.Bottom);
        var host = Pixels(hostBounds);
        var frame = Pixels(viewerBounds);
        reason = "hosted-viewer-bounds-pending";
        if (!ShadowViewportLayout.SameBounds(host, frame)) return null;
        reason = "hosted-desktop-pending";
        if (!DesktopSize(process, viewer, out var width, out var height)) return null;
        reason = "hosted-image-pending";
        if (!InputRect(process, viewer, out var imageBounds)) return null;
        var image = Pixels(imageBounds);
        reason = "hosted-image-layout-pending";
        if (!ShadowViewportLayout.ImageMatches(host, image, width, height)) return null;
        reason = "hosted-layout-settling";
        return $"desktop={width}x{height};host={host};viewer={frame};image={image};no-session-resize";
    }

    internal static bool DesktopSize(Process process, IntPtr viewer, out int width, out int height) =>
        LegacyDesktopSize(process, viewer, out width, out height);

    // Native smart sizing keeps desktop-sized input/render backing windows.
    // Their size is used only to fit the host's aspect, never as screen coordinates.
    internal static bool LegacyDesktopSize(Process process, IntPtr viewer, out int width, out int height)
    {
        width = height = 0;
        if (!BelongsTo(viewer, process)) return false;
        var inputs = new List<IntPtr>();
        var outputs = new List<IntPtr>();
        var visited = 0;
        EnumChildWindows(viewer, (child, _) =>
        {
            if (++visited > 256) return false;
            if (!BelongsTo(child, process)) return true;
            var name = ClassName(child);
            if (name == "IHWindowClass") inputs.Add(child);
            else if (name == "OPWindowClass") outputs.Add(child);
            return true;
        }, IntPtr.Zero);
        if (visited > 256 || inputs.Count != 1 || outputs.Count != 1 ||
            !GetClientRect(inputs[0], out var input) || !GetClientRect(outputs[0], out var output))
            return false;
        var inputWidth = input.Right - input.Left;
        var inputHeight = input.Bottom - input.Top;
        if (inputWidth <= 1 || inputHeight <= 1 ||
            inputWidth == 200 && inputHeight == 200 ||
            inputWidth != output.Right - output.Left || inputHeight != output.Bottom - output.Top)
            return false;
        width = inputWidth;
        height = inputHeight;
        return true;
    }

    internal static bool InputRect(Process process, IntPtr viewer, out RECT rect)
    {
        rect = default;
        if (!BelongsTo(viewer, process) || !IsWindowVisible(viewer) || IsIconic(viewer)) return false;
        var outputs = new List<IntPtr>();
        EnumChildWindows(viewer, (child, _) =>
        {
            if (BelongsTo(child, process) && ClassName(child) == "UIMainClass") outputs.Add(child);
            return true;
        }, IntPtr.Zero);
        if (outputs.Count != 1 || !GetWindowRect(outputs[0], out rect) || !GetClientRect(outputs[0], out var client)) return false;
        return client.Right > 1 && client.Bottom > 1 && rect.Right - rect.Left == client.Right && rect.Bottom - rect.Top == client.Bottom;
    }

    private static long GetLong(IntPtr hwnd, int index) => IntPtr.Size == 8
        ? GetWindowLongPtr(hwnd, index).ToInt64() : GetWindowLong(hwnd, index);

    private static void SetLong(IntPtr hwnd, int index, long value)
    {
        ClearLastError(0);
        var previous = IntPtr.Size == 8 ? SetWindowLongPtr(hwnd, index, new IntPtr(value))
            : new IntPtr(SetWindowLong(hwnd, index, unchecked((int)value)));
        var error = Marshal.GetLastWin32Error();
        if (previous == IntPtr.Zero && error != 0) throw new Win32Exception(error);
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct RECT { internal int Left, Top, Right, Bottom; }
    private delegate bool WindowCallback(IntPtr hwnd, IntPtr data);
    [DllImport("user32.dll")] private static extern bool EnumWindows(WindowCallback callback, IntPtr data);
    [DllImport("user32.dll")] private static extern bool EnumChildWindows(IntPtr parent, WindowCallback callback, IntPtr data);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] private static extern bool IsIconic(IntPtr hwnd);
    [DllImport("user32.dll")] internal static extern bool GetWindowRect(IntPtr hwnd, out RECT rect);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetClassName(IntPtr hwnd, StringBuilder name, int size);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll")] internal static extern bool IsWindow(IntPtr hwnd);
    [DllImport("user32.dll")] internal static extern bool ShowWindowAsync(IntPtr hwnd, int command);
    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr hwnd);
    [DllImport("user32.dll", SetLastError = true)] private static extern IntPtr SetParent(IntPtr child, IntPtr parent);
    [DllImport("user32.dll")] private static extern IntPtr GetParent(IntPtr hwnd);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongW")] private static extern int GetWindowLong(IntPtr hwnd, int index);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")] private static extern IntPtr GetWindowLongPtr(IntPtr hwnd, int index);
    [DllImport("user32.dll", EntryPoint = "SetWindowLongW", SetLastError = true)] private static extern int SetWindowLong(IntPtr hwnd, int index, int value);
    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW", SetLastError = true)] private static extern IntPtr SetWindowLongPtr(IntPtr hwnd, int index, IntPtr value);
    [DllImport("kernel32.dll", EntryPoint = "SetLastError")] private static extern void ClearLastError(uint code);
    [DllImport("user32.dll")] internal static extern bool PostMessage(IntPtr hwnd, uint message, IntPtr wparam, IntPtr lparam);
    [DllImport("user32.dll")] internal static extern bool GetClientRect(IntPtr hwnd, out RECT rect);
    [DllImport("user32.dll")] internal static extern bool SetWindowPos(IntPtr hwnd, IntPtr after, int x, int y, int width, int height, uint flags);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    internal static extern IntPtr CreateWindowEx(int extendedStyle, string className, string name, int style,
        int x, int y, int width, int height, IntPtr parent, IntPtr menu, IntPtr instance, IntPtr parameter);
    [DllImport("user32.dll")] internal static extern bool DestroyWindow(IntPtr hwnd);
}
