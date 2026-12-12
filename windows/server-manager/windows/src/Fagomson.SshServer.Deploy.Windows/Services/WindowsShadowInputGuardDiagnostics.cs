using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Fagomson.SshServer.Deploy.Windows.Controls;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed class ShadowInputGeometryProbe(IntPtr viewer, IntPtr host, ShadowGuardBounds target)
{
    internal IntPtr Viewer { get; } = viewer;
    internal IntPtr Host { get; } = host;
    internal ShadowGuardBounds Target { get; } = target;
    internal bool? Legacy, ProcessDpiAware, PhysicalScope;
    internal ShadowClientWindows.RECT? Image, HostClient, HostScreen;
    internal uint ViewerDpi, HostDpi;
    internal string Reason = "pending";
}

// Bounded, read-only snapshots for explicit guard setup only. No polling, input
// hooks/injection, titles, keystrokes, screenshots or raw exception messages.
internal static class WindowsShadowInputGuardDiagnostics
{
    internal static void State(ShadowClientSession session, string attempt, string phase, string data)
    {
        try
        {
            if (!WindowsManagerSettingsStore.Current.LoggingEnabled) return;
            var count = Math.Max(1, (data.Length + 79) / 80);
            for (var i = 0; i < Math.Min(count, 8); i++)
            {
                var offset = i * 80;
                var fragment = data.Substring(offset, Math.Min(80, data.Length - offset));
                WindowsShadowWorkspace.Audit(session, "inputguard.diagnostic",
                    "id=" + attempt + ";phase=" + phase + ";part=" + (i + 1) + "/" + count + ";" + fragment);
            }
        }
        catch { }
    }

    internal static void Failure(ShadowClientSession session, string attempt, string phase, Exception error) =>
        State(session, attempt, phase, "failed;type=" + error.GetType().Name +
            ";hresult=0x" + error.HResult.ToString("X8") +
            (error is Win32Exception native ? ";win32=" + native.NativeErrorCode : ""));

    internal static void Geometry(ShadowClientSession session, string attempt, string phase, ShadowInputGeometryProbe probe)
    {
        try
        {
            if (!WindowsManagerSettingsStore.Current.LoggingEnabled) return;
            State(session, attempt, phase, "result=" + probe.Reason);
            State(session, attempt, "dpi-state", "legacy=" + probe.Legacy +
                ";processAware=" + probe.ProcessDpiAware + ";physicalScope=" + probe.PhysicalScope +
                ";viewerDpi=" + probe.ViewerDpi + ";hostDpi=" + probe.HostDpi);
            var target = probe.Target;
            State(session, attempt, "target", FormattableString.Invariant(
                $"left={target.Left};top={target.Top};width={target.Width};height={target.Height};monitors={target.Monitors}"));
            State(session, attempt, "image", Rect(probe.Image));
            State(session, attempt, "host-client", Rect(probe.HostClient));
            State(session, attempt, "host-screen", Rect(probe.HostScreen));
            if (probe.Image is { } image && target.Width > 1 && target.Height > 1)
            {
                var width = image.Right - image.Left; var height = image.Bottom - image.Top;
                State(session, attempt, "proportions", FormattableString.Invariant(
                    $"imageSize={width},{height};scaleX={(double)width / target.Width:F8};scaleY={(double)height / target.Height:F8};delta={Math.Abs((long)width * target.Height - (long)height * target.Width)};tolerance={Math.Max(target.Width, target.Height) * 2L}"));
            }
            State(session, attempt, "native-scope",
                "read-only-native-snapshot;caller-dpi-context;not-used-for-input;os=" + Environment.OSVersion.Version);
            Window(session, attempt, "viewer", probe.Viewer);
            Window(session, attempt, "host", probe.Host);
            if (session.Process is not { } process || !ShadowClientWindows.BelongsTo(probe.Viewer, process)) return;
            var count = 0;
            EnumChildWindows(probe.Viewer, (window, _) =>
            {
                GetWindowThreadProcessId(window, out var pid);
                if (pid != (uint)process.Id) return true;
                var name = ClassName(window);
                if (name is "UIMainClass" or "UIContainerClass" or "IHWindowClass" or "OPWindowClass")
                    Window(session, attempt, "child-" + (++count), window);
                return count < 12;
            }, IntPtr.Zero);
        }
        catch (Exception error) { State(session, attempt, "snapshot-unavailable", "type=" + error.GetType().Name); }
    }

    private static void Window(ShadowClientSession session, string attempt, string role, IntPtr window)
    {
        if (window == IntPtr.Zero || !ShadowClientWindows.IsWindow(window))
        {
            State(session, attempt, role, "hwnd=" + Hex(window) + ";valid=False");
            return;
        }
        GetWindowThreadProcessId(window, out var pid);
        State(session, attempt, role, "hwnd=" + Hex(window) + ";pid=" + pid + ";class=" + ClassName(window) +
            ";parent=" + Hex(GetParent(window)) + ";visible=" + IsWindowVisible(window));
        var outerOk = GetWindowRect(window, out var outer);
        var clientOk = GetClientRect(window, out var client);
        var origin = new Point();
        var originOk = ClientToScreen(window, ref origin);
        State(session, attempt, role + "-outer", outerOk ? Rect(outer) : "unavailable");
        State(session, attempt, role + "-client", clientOk ? Rect(client) : "unavailable");
        State(session, attempt, role + "-origin", originOk ? origin.X + "," + origin.Y : "unavailable");
    }

    private static string ClassName(IntPtr window)
    {
        var name = new StringBuilder(64);
        GetClassNameW(window, name, name.Capacity);
        return name.ToString();
    }
    private static string Hex(IntPtr value) => "0x" + value.ToInt64().ToString("X");
    private static string Rect(ShadowClientWindows.RECT? value) => value is { } rect
        ? FormattableString.Invariant($"left={rect.Left};top={rect.Top};right={rect.Right};bottom={rect.Bottom};width={(long)rect.Right - rect.Left};height={(long)rect.Bottom - rect.Top}")
        : "not-measured";
    [StructLayout(LayoutKind.Sequential)] private struct Point { public int X, Y; }
    private delegate bool EnumWindowCallback(IntPtr window, IntPtr parameter);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] private static extern bool EnumChildWindows(IntPtr window, EnumWindowCallback callback, IntPtr parameter);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetClassNameW(IntPtr window, StringBuilder name, int length);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] private static extern IntPtr GetParent(IntPtr window);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr window);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr window, out ShadowClientWindows.RECT rect);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] private static extern bool GetClientRect(IntPtr window, out ShadowClientWindows.RECT rect);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] private static extern bool ClientToScreen(IntPtr window, ref Point point);
}
