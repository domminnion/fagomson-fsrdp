using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using Fagomson.SshServer.Deploy.Windows.Controls;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// Only the manager's own window messages. No mouse/keyboard hooks or external session changes.
internal static class ShadowViewportWindowTracking
{
    internal static void Attach(Window window, Action beforeGeometryChange)
    {
        HwndSource? source = null;
        IntPtr Hook(IntPtr hwnd, int message, IntPtr wparam, IntPtr lparam, ref bool handled)
        {
            var changing = message is 0x0231 or 0x02E0; // WM_ENTERSIZEMOVE / WM_DPICHANGED
            if (message == 0x0046 && lparam != IntPtr.Zero &&
                ShadowClientWindows.GetWindowRect(hwnd, out var current))
            {
                var next = Marshal.PtrToStructure<WindowPosition>(lparam);
                changing = ChangesBounds(next.Flags, next.X, next.Y, next.Width, next.Height,
                    new(current.Left, current.Top, current.Right, current.Bottom));
            }
            if (changing)
            {
                try { beforeGeometryChange(); }
                catch (Exception error) { Debug.WriteLine("Shadow geometry release: " + error); }
            }
            return IntPtr.Zero;
        }
        HwndSourceHook hook = Hook;
        void Connect(object? sender, EventArgs args)
        {
            if (source is not null) return;
            source = HwndSource.FromHwnd(new WindowInteropHelper(window).Handle);
            source?.AddHook(hook);
        }
        window.SourceInitialized += Connect;
        window.Closed += (_, _) =>
        {
            window.SourceInitialized -= Connect;
            if (source is { IsDisposed: false }) source.RemoveHook(hook);
            source = null;
        };
        if (new WindowInteropHelper(window).Handle != IntPtr.Zero) Connect(null, EventArgs.Empty);
    }

    internal static bool ChangesBounds(uint flags, int x, int y, int width, int height,
        ShadowViewportLayout.PixelRect current) =>
        (flags & 0x0002) == 0 && (current.Left != x || current.Top != y) ||
        (flags & 0x0001) == 0 && (current.Width != width || current.Height != height);

    [StructLayout(LayoutKind.Sequential)]
    private struct WindowPosition
    {
        internal IntPtr Window, InsertAfter;
        internal int X, Y, Width, Height;
        internal uint Flags;
    }
}
