using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// Hooks only the manager's own WPF window, never the observed session or mstsc's children.
internal sealed class ShadowWindowAspectController : IDisposable
{
    private readonly Window _window;
    private readonly Action _beforeResize;
    private readonly double _minimumWidth, _minimumHeight;
    private HwndSource? _source;
    private Action<string>? _audit;
    private bool _active, _sizing, _applying, _queued, _disposed;
    private int _desktopWidth, _desktopHeight;
    private double _chromeWidthDip, _chromeHeightDip;
    private string _lastAudit = "";
    private const int EnterSizeMove = 0x0231, ExitSizeMove = 0x0232, Sizing = 0x0214,
        GetMinMaxInfo = 0x0024, DpiChanged = 0x02E0;

    internal ShadowWindowAspectController(Window window, Action beforeResize)
    {
        _window = window; _beforeResize = beforeResize;
        _minimumWidth = window.MinWidth; _minimumHeight = window.MinHeight;
        window.SourceInitialized += SourceInitialized;
        window.StateChanged += StateChanged;
        window.Closed += Closed;
        InstallHook();
    }

    internal void Clear() { _active = false; _audit = null; _lastAudit = ""; }

    internal bool TryFit(int desktopWidth, int desktopHeight, double viewportWidthDip,
        double viewportHeightDip, Action<string> audit)
    {
        if (_disposed || !_window.IsVisible || _window.WindowState == WindowState.Minimized ||
            desktopWidth <= 1 || desktopHeight <= 1 || !double.IsFinite(viewportWidthDip) ||
            !double.IsFinite(viewportHeightDip) || viewportWidthDip <= 1 || viewportHeightDip <= 1 ||
            !TryNative(out var current, out _, out var dpiX, out var dpiY)) return false;
        var chromeWidth = current.Width / dpiX - viewportWidthDip;
        var chromeHeight = current.Height / dpiY - viewportHeightDip;
        if (chromeWidth < -1 || chromeHeight < -1) return false; // A WPF layout boundary is still pending.
        _desktopWidth = desktopWidth; _desktopHeight = desktopHeight;
        _chromeWidthDip = Math.Max(0, chromeWidth); _chromeHeightDip = Math.Max(0, chromeHeight);
        _audit = audit; _active = true;
        return _sizing || ApplyCurrent();
    }

    private void SourceInitialized(object? sender, EventArgs e) => InstallHook();
    private void InstallHook()
    {
        if (_disposed || _source is not null) return;
        var handle = new WindowInteropHelper(_window).Handle;
        if (handle == IntPtr.Zero || HwndSource.FromHwnd(handle) is not { } source) return;
        _source = source; source.AddHook(WindowMessage);
    }
    private void StateChanged(object? sender, EventArgs e) => QueueFit();
    private void QueueFit()
    {
        if (_disposed || _queued || !_active) return;
        _queued = true;
        _window.Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(() =>
        {
            _queued = false;
            if (!_disposed && _active && !_sizing) ApplyCurrent();
        }));
    }

    private ShadowWindowAspectLayout.Frame Frame(ShadowViewportLayout.PixelRect work, double dpiX, double dpiY) =>
        new(_chromeWidthDip * dpiX, _chromeHeightDip * dpiY,
            Math.Min(_minimumWidth * dpiX, work.Width), Math.Min(_minimumHeight * dpiY, work.Height),
            _desktopWidth, _desktopHeight);

    private bool ApplyCurrent()
    {
        if (_disposed || !_active || _applying || !_window.IsVisible || _window.WindowState == WindowState.Minimized ||
            !TryNative(out var current, out var work, out var dpiX, out var dpiY)) return false;
        var frame = Frame(work, dpiX, dpiY);
        var maximized = _window.WindowState == WindowState.Maximized;
        var plan = ShadowWindowAspectLayout.Fit(current, work, frame, maximized);
        if (plan is null) return false;
        var minimumWidth = Math.Min(_minimumWidth, work.Width / dpiX);
        var minimumHeight = Math.Min(_minimumHeight, work.Height / dpiY);
        var minimumChanged = Math.Abs(_window.MinWidth - minimumWidth) > .001 ||
            Math.Abs(_window.MinHeight - minimumHeight) > .001;
        var moved = !ShadowViewportLayout.SameBounds(current, plan.Bounds, 1);
        if (!moved && !minimumChanged)
        {
            Report(FormattableString.Invariant($"desktop={_desktopWidth}x{_desktopHeight};window={current};chromePixels={frame.ChromeWidth:0.###}x{frame.ChromeHeight:0.###};mode={(maximized ? "maximized" : "normal")};proportional={plan.Proportional};no-session-resize;no-crop;no-stretch"));
            return true;
        }
        _applying = true;
        try
        {
            // Release coordinate-sensitive input BEFORE altering the outer observer window.
            _beforeResize();
            _window.SetCurrentValue(Window.MinWidthProperty, minimumWidth);
            _window.SetCurrentValue(Window.MinHeightProperty, minimumHeight);
            var bounds = plan.Bounds;
            if (!SetWindowPos(_source!.Handle, IntPtr.Zero, bounds.Left, bounds.Top, (int)bounds.Width,
                    (int)bounds.Height, 0x0004 | 0x0010 | 0x0200))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            _window.UpdateLayout();
            Report(FormattableString.Invariant($"desktop={_desktopWidth}x{_desktopHeight};before={current};requested={bounds};mode={(maximized ? "maximized" : "normal")};proportional={plan.Proportional};layout-pending;no-session-resize"));
            return false; // The caller must measure the newly arranged viewport on its next pass.
        }
        catch (Exception error)
        {
            Report("window-fit-failed;type=" + error.GetType().Name + ";hresult=" + error.HResult);
            return false;
        }
        finally { _applying = false; }
    }

    private IntPtr WindowMessage(IntPtr hwnd, int message, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (_disposed) return IntPtr.Zero;
        if (message == EnterSizeMove) _sizing = true;
        if (message == ExitSizeMove) { _sizing = false; QueueFit(); }
        if (message == DpiChanged) QueueFit();
        if (!_active || lParam == IntPtr.Zero || message is not (Sizing or GetMinMaxInfo)) return IntPtr.Zero;
        try
        {
            if (!TryNative(out var current, out var work, out var dpiX, out var dpiY)) return IntPtr.Zero;
            var frame = Frame(work, dpiX, dpiY);
            if (message == Sizing)
            {
                var proposed = Marshal.PtrToStructure<NativeRect>(lParam).Pixels;
                var plan = ShadowWindowAspectLayout.Resize(proposed, current, work, frame, unchecked((int)wParam.ToInt64()));
                if (plan is null) return IntPtr.Zero;
                _beforeResize();
                Marshal.StructureToPtr(new NativeRect(plan.Bounds), lParam, false);
                handled = true;
                return new IntPtr(1);
            }
            var fit = ShadowWindowAspectLayout.Fit(current, work, frame, true);
            if (fit is null || !TryMonitor(hwnd, out var monitor)) return IntPtr.Zero;
            var limits = Marshal.PtrToStructure<MinMaxInfo>(lParam);
            limits.MaxPosition = new() { X = fit.Bounds.Left - monitor.Monitor.Left, Y = fit.Bounds.Top - monitor.Monitor.Top };
            limits.MaxSize = new() { X = (int)fit.Bounds.Width, Y = (int)fit.Bounds.Height };
            limits.MinTrackSize = new() { X = (int)Math.Ceiling(frame.MinWidth), Y = (int)Math.Ceiling(frame.MinHeight) };
            Marshal.StructureToPtr(limits, lParam, false);
            handled = true;
        }
        catch (Exception error) { Report("window-message-failed;type=" + error.GetType().Name + ";hresult=" + error.HResult); }
        return IntPtr.Zero;
    }

    private bool TryNative(out ShadowViewportLayout.PixelRect current, out ShadowViewportLayout.PixelRect work,
        out double dpiX, out double dpiY)
    {
        current = work = default; dpiX = dpiY = 1;
        if (_source is not { IsDisposed: false } source || !GetWindowRect(source.Handle, out var bounds) ||
            !TryMonitor(source.Handle, out var monitor) || source.CompositionTarget is not { } target) return false;
        var transform = target.TransformToDevice;
        dpiX = transform.M11; dpiY = transform.M22;
        current = bounds.Pixels; work = monitor.Work.Pixels;
        return current.HasArea && work.HasArea && double.IsFinite(dpiX) && double.IsFinite(dpiY) && dpiX > 0 && dpiY > 0;
    }

    private static bool TryMonitor(IntPtr hwnd, out MonitorInfo info)
    {
        info = new() { Size = Marshal.SizeOf<MonitorInfo>() };
        var monitor = MonitorFromWindow(hwnd, 2);
        return monitor != IntPtr.Zero && GetMonitorInfo(monitor, ref info);
    }
    private void Report(string detail)
    {
        if (_lastAudit == detail) return;
        _lastAudit = detail;
        try { _audit?.Invoke(detail); } catch { /* Diagnostics must not break a native window message. */ }
    }
    private void Closed(object? sender, EventArgs e) => Dispose();
    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true; Clear();
        _window.SourceInitialized -= SourceInitialized; _window.StateChanged -= StateChanged; _window.Closed -= Closed;
        if (_source is { IsDisposed: false }) _source.RemoveHook(WindowMessage);
        _source = null;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeRect
    {
        internal int Left, Top, Right, Bottom;
        internal NativeRect(ShadowViewportLayout.PixelRect rect) { Left = rect.Left; Top = rect.Top; Right = rect.Right; Bottom = rect.Bottom; }
        internal readonly ShadowViewportLayout.PixelRect Pixels => new(Left, Top, Right, Bottom);
    }
    [StructLayout(LayoutKind.Sequential)] private struct NativePoint { internal int X, Y; }
    [StructLayout(LayoutKind.Sequential)] private struct MinMaxInfo { internal NativePoint Reserved, MaxSize, MaxPosition, MinTrackSize, MaxTrackSize; }
    [StructLayout(LayoutKind.Sequential)] private struct MonitorInfo { internal int Size; internal NativeRect Monitor, Work; internal uint Flags; }
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetWindowRect(IntPtr hwnd, out NativeRect rect);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWindowPos(IntPtr hwnd, IntPtr after, int x, int y, int width, int height, uint flags);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] private static extern IntPtr MonitorFromWindow(IntPtr hwnd, uint flags);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", EntryPoint = "GetMonitorInfoW", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetMonitorInfo(IntPtr monitor, ref MonitorInfo info);
}
