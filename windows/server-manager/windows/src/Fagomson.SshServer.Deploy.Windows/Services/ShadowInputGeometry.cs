using System.Diagnostics;
using System.Runtime.InteropServices;
using Fagomson.SshServer.Deploy.Windows.Controls;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// A single physical-screen snapshot drives both hit testing and pointer mapping.
// Internal RDP backing surfaces and WPF device-independent units are not input bounds.
internal sealed record ShadowInputGeometry(
    int Left, int Top, int Width, int Height,
    int ClipLeft, int ClipTop, int ClipRight, int ClipBottom,
    uint ViewerDpi, uint HostDpi, ShadowGuardBounds Target)
{
    private const int AbsoluteMaximum = 65535;

    internal static bool TryCapture(Process process, IntPtr viewer, IntPtr host,
        ShadowGuardBounds target, out ShadowInputGeometry geometry,
        Action<ShadowInputGeometryProbe>? report = null)
    {
        geometry = null!;
        var probe = report is null ? null : new ShadowInputGeometryProbe(viewer, host, target);
        if (host == IntPtr.Zero) return Report(probe, report, "host-handle-missing");
        if (target.Monitors != 1) return Report(probe, report, "target-monitor-count");
        if (target.Width <= 1 || target.Height <= 1) return Report(probe, report, "target-size-invalid");

        // Preserve the existing physical-coordinate scope and every safety condition.
        try
        {
            var legacy = WindowsLegacyShadowService.IsLegacy;
            if (probe is not null) probe.Legacy = legacy;
            if (legacy)
            {
                var aware = IsProcessDPIAware();
                if (probe is not null) probe.ProcessDpiAware = aware;
                if (!aware) return Report(probe, report, "legacy-process-not-dpi-aware");
            }
            var previous = legacy ? IntPtr.Zero : SetThreadDpiAwarenessContext(new IntPtr(-3));
            if (probe is not null) probe.PhysicalScope = legacy || previous != IntPtr.Zero;
            if (!legacy && previous == IntPtr.Zero) return Report(probe, report, "physical-dpi-scope-unavailable");
            try
            {
                if (!ShadowClientWindows.InputRect(process, viewer, out var image))
                    return Report(probe, report, "rdp-input-rectangle-unavailable");
                if (probe is not null) probe.Image = image;
                if (!GetClientRect(host, out var client))
                    return Report(probe, report, "host-client-rectangle-unavailable");
                if (probe is not null) probe.HostClient = client;
                var first = new Point { X = client.Left, Y = client.Top };
                var last = new Point { X = client.Right, Y = client.Bottom };
                if (!ClientToScreen(host, ref first))
                    return Report(probe, report, "host-origin-unavailable");
                if (!ClientToScreen(host, ref last))
                    return Report(probe, report, "host-end-unavailable");
                if (probe is not null) probe.HostScreen = new ShadowClientWindows.RECT
                    { Left = first.X, Top = first.Y, Right = last.X, Bottom = last.Y };

                var width = image.Right - image.Left;
                var height = image.Bottom - image.Top;
                var viewerDpi = legacy ? SystemDpi() : GetDpiForWindow(viewer);
                var hostDpi = legacy ? viewerDpi : GetDpiForWindow(host);
                if (probe is not null) { probe.ViewerDpi = viewerDpi; probe.HostDpi = hostDpi; }
                if (width <= 1 || height <= 1) return Report(probe, report, "rdp-input-size-invalid");
                if (viewerDpi == 0 || hostDpi == 0) return Report(probe, report, "dpi-unavailable");
                if (first.X >= last.X || first.Y >= last.Y) return Report(probe, report, "host-screen-size-invalid");
                if (Math.Max(image.Left, first.X) >= Math.Min(image.Right, last.X) ||
                    Math.Max(image.Top, first.Y) >= Math.Min(image.Bottom, last.Y))
                    return Report(probe, report, "rdp-image-outside-host");
                if (Math.Abs((long)width * target.Height - (long)height * target.Width) >
                    Math.Max(target.Width, target.Height) * 2L)
                    return Report(probe, report, "desktop-proportions-mismatch");

                geometry = new(image.Left, image.Top, width, height,
                    first.X, first.Y, last.X, last.Y, viewerDpi, hostDpi, target);
                Report(probe, report, "accepted");
                return true;
            }
            finally { if (!legacy) SetThreadDpiAwarenessContext(previous); }
        }
        catch (EntryPointNotFoundException) { return Report(probe, report, "native-api-unavailable"); }
    }

    private static bool Report(ShadowInputGeometryProbe? probe,
        Action<ShadowInputGeometryProbe>? report, string reason)
    {
        if (probe is not null && report is not null)
        {
            probe.Reason = reason;
            try { report(probe); } catch { }
        }
        return false;
    }

    internal bool Contains(int x, int y) =>
        x >= Left && (long)x < (long)Left + Width &&
        y >= Top && (long)y < (long)Top + Height &&
        x >= ClipLeft && x < ClipRight && y >= ClipTop && y < ClipBottom;

    // Clip only decides whether input is accepted. Never scale a partially clipped
    // image to the entire desktop. Captured drags clamp to the original image edges.
    internal (int X, int Y) Normalize(int x, int y) =>
        (NormalizeAxis(x, Left, Width), NormalizeAxis(y, Top, Height));

    private static int NormalizeAxis(int position, int origin, int length)
    {
        var offset = Math.Clamp((long)position - origin, 0L, length - 1L);
        return (int)((offset * AbsoluteMaximum + (length - 1L) / 2) / (length - 1L));
    }

    // Moving a window is safe with a fresh origin; a scale/DPI/desktop change is not.
    internal bool HasSameScaleAs(ShadowInputGeometry other) =>
        Width == other.Width && Height == other.Height &&
        ViewerDpi == other.ViewerDpi && HostDpi == other.HostDpi && Target == other.Target;

    internal string Description => FormattableString.Invariant(
        $"source=UIMainClass;space=physical-screen;image={Left},{Top},{Width},{Height};clip={ClipLeft},{ClipTop},{ClipRight},{ClipBottom};dpi={ViewerDpi}/{HostDpi};target={Target.Left},{Target.Top},{Target.Width},{Target.Height};absolute=0..65535");

    private static uint SystemDpi()
    {
        var dc = GetDC(IntPtr.Zero);
        if (dc == IntPtr.Zero) return 0;
        try { return checked((uint)GetDeviceCaps(dc, 88)); }
        finally { ReleaseDC(IntPtr.Zero, dc); }
    }
    [DllImport("user32.dll")] private static extern bool IsProcessDPIAware();
    [DllImport("user32.dll")] private static extern IntPtr GetDC(IntPtr window);
    [DllImport("user32.dll")] private static extern int ReleaseDC(IntPtr window, IntPtr dc);
    [DllImport("gdi32.dll")] private static extern int GetDeviceCaps(IntPtr dc, int index);
    [StructLayout(LayoutKind.Sequential)] private struct Point { public int X, Y; }
    [DllImport("user32.dll")] private static extern bool GetClientRect(IntPtr window, out ShadowClientWindows.RECT rect);
    [DllImport("user32.dll")] private static extern bool ClientToScreen(IntPtr window, ref Point point);
    [DllImport("user32.dll")] private static extern uint GetDpiForWindow(IntPtr window);
    [DllImport("user32.dll")] private static extern IntPtr SetThreadDpiAwarenessContext(IntPtr context);
}
