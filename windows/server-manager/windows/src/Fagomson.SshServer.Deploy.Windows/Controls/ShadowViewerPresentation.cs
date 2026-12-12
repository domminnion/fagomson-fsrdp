using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Threading;

namespace Fagomson.SshServer.Deploy.Windows.Controls;

// Stage only the owned desktop viewer. W7 also stages positively identified
// connection-progress dialogs; credentials, consent, and errors remain native.
// Listen for its creation/show events instead of waiting for the workspace poll.
// Temporary opacity keeps native sizing alive without relying on cross-process
// DWM cloaking. Remove only the layering bit we added, after hosting or reveal.
internal sealed class ShadowViewerPresentation : IDisposable
{
    private readonly Process _process;
    private readonly object _gate = new();
    private readonly Dispatcher? _dispatcher;
    private readonly WindowEventCallback _windowEvent;
    private GCHandle _callbackRoot;
    private IntPtr _eventHook, _staged;
    private bool _released, _restored, _handlingEvent;
    private string? _fallbackReason;
    private readonly bool _hideFromTaskbarWhileStaged;
    private readonly Func<IntPtr, bool>? _inputRestrictedViewer;
    private const long TaskbarStyles = 0x00040080L; // WS_EX_APPWINDOW | WS_EX_TOOLWINDOW
    private long _originalTaskbarStyles;
    private readonly Dictionary<IntPtr, long> _legacyProgress = new();
    private bool _legacyProgressOnly;

    internal ShadowViewerPresentation(Process process, bool hideFromTaskbarWhileStaged = false,
        Func<IntPtr, bool>? inputRestrictedViewer = null)
    {
        _process = process;
        _hideFromTaskbarWhileStaged = hideFromTaskbarWhileStaged;
        _inputRestrictedViewer = inputRestrictedViewer;
        _windowEvent = WindowEvent;
        _dispatcher = Application.Current?.Dispatcher;
        if (_dispatcher is null || _dispatcher.HasShutdownStarted) return;
        if (_dispatcher.CheckAccess()) StartWatching();
        else _dispatcher.BeginInvoke(DispatcherPriority.Send, new Action(StartWatching));
    }

    internal string Prepare(IReadOnlyList<ShadowClientWindows.WindowInfo> windows, IntPtr viewer)
    {
        lock (_gate)
        {
            if (_released) return _fallbackReason ?? "native-revealed";
            StageLegacyProgress(windows);
            if (viewer == IntPtr.Zero || !ShadowClientWindows.BelongsTo(viewer, _process))
            {
                // An early-created viewer may not have its RDP surface yet.
                // Keep it transparent while the normal classifier waits for readiness.
                if (_staged == IntPtr.Zero || !CanStage(windows, _staged) ||
                    !IsSoleViewer(windows, _staged)) RestorePresentation();
                return "viewer-pending-or-ambiguous";
            }
            if (_staged != IntPtr.Zero && _staged != viewer) RestorePresentation();
            if (!CanStage(windows, viewer))
            {
                // A temporary native prompt must not permanently disable staging.
                RestorePresentation();
                ShadowClientWindows.ShowWindowAsync(viewer, 4);
                return "native-prompt-visible";
            }
            try
            {
                if (_staged != viewer)
                {
                    var result = StageTransparent(viewer);
                    if (result < 0)
                    {
                        return UseNative(viewer, "hr=0x" + result.ToString("X8"));
                    }
                }
                // Restore native layout only after staging, including a viewer
                // already captured by an early event. Never reveal a dialog here.
                if (!_restored)
                {
                    ShadowClientWindows.ShowWindowAsync(viewer, 4);
                    _restored = true;
                }
                return "viewer-staged:opacity";
            }
            catch (Exception error) when (error is Win32Exception or DllNotFoundException or EntryPointNotFoundException)
            {
                return UseNative(viewer, error is Win32Exception native
                    ? "win32=" + native.NativeErrorCode
                    : error.GetType().Name);
            }
        }
    }

    internal void Reveal()
    {
        lock (_gate)
        {
            _released = true; _legacyProgressOnly = false;
            RestorePresentation();
            RestoreLegacyProgress(reveal: true);
        }
        StopWatchingOnOwner();
    }

    // Legacy staging must stop before hiding and reparenting the W7 viewer.
    // Keep transparency until the caller confirms that the top-level HWND is hidden.
    internal void PauseLegacyStaging()
    {
        if (!_hideFromTaskbarWhileStaged)
            throw new InvalidOperationException("Only the legacy transit presentation may pause staging.");
        lock (_gate) { _released = true; _legacyProgressOnly = true; }
        // Keep the process-scoped hook for connecting-progress windows only.
        // The viewer itself must not be staged again after reparenting.
    }

    internal void CompleteLegacyStaging()
    {
        if (!_hideFromTaskbarWhileStaged)
            throw new InvalidOperationException("Only legacy transit may retain progress staging.");
        lock (_gate)
        {
            _released = true; _legacyProgressOnly = true;
            RestorePresentation();
        }
    }

    internal void CloseLegacyStaging()
    {
        if (!_hideFromTaskbarWhileStaged) { Reveal(); return; }
        lock (_gate)
        {
            _released = true; _legacyProgressOnly = false;
            if (ShadowClientWindows.BelongsTo(_staged, _process) && GetAncestor(_staged, 2) == _staged)
                ShadowClientWindows.ShowWindowAsync(_staged, 0);
            RestorePresentation();
            // The caller is closing this exact transport, not revealing a prompt.
            // Restore styles while hidden so shutdown does not flash a progress dialog.
            RestoreLegacyProgress(reveal: false);
        }
        StopWatchingOnOwner();
    }

    // Modern workspaces call this after AttachAsync. W7 completes while the
    // viewer is hidden and still top-level: W7 has no layered child support.
    internal void Complete() => Reveal();

    public void Dispose() => Reveal();

    private void StartWatching()
    {
        lock (_gate)
        {
            if (_released || _eventHook != IntPtr.Zero) return;
            try
            {
                if (_process.HasExited) return;
                _callbackRoot = GCHandle.Alloc(_windowEvent);
                // Out-of-context, restricted to this launched process. Register
                // on the WPF dispatcher thread, which provides the message loop.
                _eventHook = SetWinEventHook(0x8000, 0x8002, IntPtr.Zero, _windowEvent,
                    (uint)_process.Id, 0, 0); // CREATE, DESTROY, SHOW
                if (_eventHook == IntPtr.Zero)
                {
                    _callbackRoot.Free();
                    return; // Existing workspace polling remains available.
                }
                // Cover a window created between process launch and subscription.
                var windows = ShadowClientWindows.Inspect(_process);
                StageLegacyProgress(windows);
                foreach (var window in windows) StageEarly(windows, window.Handle);
            }
            catch (Exception error)
            {
                StopWatching();
                Debug.WriteLine("Shadow viewer event monitoring unavailable: " + error.Message);
            }
        }
    }

    private void WindowEvent(IntPtr hook, uint eventType, IntPtr window, int objectId,
        int childId, uint eventThread, uint eventTime)
    {
        lock (_gate)
        {
            if ((_released && !_legacyProgressOnly) || _handlingEvent || window == IntPtr.Zero || objectId != 0 || childId != 0) return;
            _handlingEvent = true;
            try
            {
                if (eventType == 0x8001) // DESTROY: do not query a destroyed HWND.
                {
                    if (_staged == window) { _staged = IntPtr.Zero; _restored = false; }
                    _legacyProgress.Remove(window);
                    return;
                }
                if (!ShadowClientWindows.BelongsTo(window, _process)) return;
                var root = GetAncestor(window, 2);
                if (root == IntPtr.Zero || !ShadowClientWindows.BelongsTo(root, _process)) return;
                if (!_hideFromTaskbarWhileStaged && root != window) return;
                var windows = ShadowClientWindows.Inspect(_process);
                StageLegacyProgress(windows);
                if (_legacyProgressOnly) return;
                // Authentication and errors are not connection-progress dialogs.
                // Keep them usable and never adopt their windows into the host.
                if (eventType == 0x8002 && _staged != IntPtr.Zero &&
                    root != _staged && IsWindowVisible(root) && !IsLegacyProgress(root))
                    RestorePresentation();
                StageEarly(windows, root);
            }
            catch (Exception error)
            {
                // Managed exceptions must not cross the native callback boundary.
                _released = true; _legacyProgressOnly = false;
                _fallbackReason = "native-fallback:opacity-event:" + error.GetType().Name;
                RestorePresentation();
                RestoreLegacyProgress(reveal: true);
                StopWatching();
                Debug.WriteLine("Shadow viewer event monitoring stopped: " + error.Message);
            }
            finally { _handlingEvent = false; }
        }
    }

    private void StageEarly(IReadOnlyList<ShadowClientWindows.WindowInfo> windows, IntPtr viewer)
    {
        if (!ShadowClientWindows.BelongsTo(viewer, _process) ||
            GetAncestor(viewer, 2) != viewer || ClassName(viewer) != "TscShellContainerClass") return;
        if (!IsSoleViewer(windows, viewer) || !CanStage(windows, viewer))
        {
            RestorePresentation();
            return;
        }
        if (_staged == viewer) return;
        if (_staged != IntPtr.Zero) RestorePresentation();
        // Stage before restoring a minimized viewer. Leave native dialogs and
        // the desktop geometry alone while the readiness poll completes.
        var result = StageTransparent(viewer);
        if (result < 0) UseNative(viewer, "hr=0x" + result.ToString("X8"));
    }

    private bool IsSoleViewer(IReadOnlyList<ShadowClientWindows.WindowInfo> windows, IntPtr viewer)
    {
        var candidates = windows.Where(window =>
            ShadowClientWindows.BelongsTo(window.Handle, _process) &&
            GetAncestor(window.Handle, 2) == window.Handle &&
            ClassName(window.Handle) == "TscShellContainerClass")
            .Select(window => window.Handle).Distinct().Take(2).ToArray();
        return candidates.Length == 1 && candidates[0] == viewer;
    }

    private bool CanStage(IReadOnlyList<ShadowClientWindows.WindowInfo> windows, IntPtr viewer) =>
        ShadowClientWindows.BelongsTo(viewer, _process) &&
        (IsWindowEnabled(viewer) || _hideFromTaskbarWhileStaged &&
            (windows.Any(window => IsLegacyProgress(window.Handle)) ||
                _inputRestrictedViewer?.Invoke(viewer) == true)) &&
        !windows.Any(window => window.Handle != viewer && window.Visible && !IsLegacyProgress(window.Handle));

    internal bool IsLegacyProgressForTaskbar(IntPtr window) => IsLegacyProgress(window);

    private bool IsLegacyProgress(IntPtr window)
    {
        if (!_hideFromTaskbarWhileStaged || !ShadowClientWindows.BelongsTo(window, _process) ||
            GetAncestor(window, 2) != window || ClassName(window) != "#32770") return false;
        var progress = false;
        var input = false;
        var buttons = 0;
        var visited = 0;
        EnumChildWindows(window, (child, _) =>
        {
            if (++visited > 128) { input = true; return false; }
            if (!ShadowClientWindows.BelongsTo(child, _process)) { input = true; return false; }
            var name = ClassName(child);
            progress |= name.Equals("msctls_progress32", StringComparison.OrdinalIgnoreCase);
            buttons += name.Equals("Button", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
            input |= name.Equals("Edit", StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith("RichEdit", StringComparison.OrdinalIgnoreCase) ||
                name.Contains("Credential", StringComparison.OrdinalIgnoreCase);
            return true;
        }, IntPtr.Zero);
        // A connecting dialog has a progress bar and a single cancel button.
        // Do not classify from its localized caption or an arbitrary PID/name.
        return progress && buttons == 1 && !input;
    }

    private void StageLegacyProgress(IReadOnlyList<ShadowClientWindows.WindowInfo> windows)
    {
        if (!_hideFromTaskbarWhileStaged) return;
        foreach (var window in windows)
        {
            var handle = window.Handle;
            if (!IsLegacyProgress(handle))
            {
                // A reused/mutated HWND is not permission to alter another dialog.
                RestoreLegacyProgressWindow(handle, reveal: true);
                continue;
            }
            if (_legacyProgress.ContainsKey(handle)) continue;
            var style = ExtendedStyle(handle);
            if ((style & LayeredStyle) != 0) continue;
            _legacyProgress.Add(handle, style & TaskbarStyles);
            SetExtendedStyle(handle, (style | LayeredStyle | 0x80L) & ~0x00040000L);
            if (!SetLayeredWindowAttributes(handle, 0, 0, 2))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }
    }

    private void RestoreLegacyProgress(bool reveal)
    {
        foreach (var handle in _legacyProgress.Keys.ToArray())
            RestoreLegacyProgressWindow(handle, reveal);
    }

    private void RestoreLegacyProgressWindow(IntPtr handle, bool reveal)
    {
        if (!_legacyProgress.Remove(handle, out var original)) return;
        if (!ShadowClientWindows.BelongsTo(handle, _process)) return;
        try
        {
            var visible = IsWindowVisible(handle);
            if (!reveal) ShadowClientWindows.ShowWindowAsync(handle, 0);
            var style = ExtendedStyle(handle);
            SetLayeredWindowAttributes(handle, 0, 255, 2);
            SetExtendedStyle(handle, (style & ~(LayeredStyle | TaskbarStyles)) | original);
            ShadowClientWindows.SetWindowPos(handle, IntPtr.Zero, 0, 0, 0, 0,
                0x4000 | 0x0020 | 0x0010 | 0x0004 | 0x0002 | 0x0001);
            if (reveal && visible) ShadowClientWindows.ShowWindowAsync(handle, 4);
        }
        catch (Win32Exception error)
        {
            if (ShadowClientWindows.BelongsTo(handle, _process))
                SetLayeredWindowAttributes(handle, 0, 255, 2);
            Debug.WriteLine("Legacy progress presentation restore failed: " + error.Message);
        }
    }

    private const long LayeredStyle = 0x00080000L; // WS_EX_LAYERED

    private int StageTransparent(IntPtr viewer)
    {
        if (!ShadowClientWindows.BelongsTo(viewer, _process))
            return unchecked((int)0x80070006); // Invalid handle.
        var style = ExtendedStyle(viewer);
        // An existing layered renderer may use UpdateLayeredWindow. Do not replace
        // its opacity mode or change attributes we cannot safely restore.
        if ((style & LayeredStyle) != 0)
            return unchecked((int)0x80070032); // Unsupported existing presentation.
        _originalTaskbarStyles = style & TaskbarStyles;
        SetExtendedStyle(viewer, _hideFromTaskbarWhileStaged
            ? (style | LayeredStyle | 0x80L) & ~0x00040000L
            : style | LayeredStyle);
        _staged = viewer;
        _restored = false;
        if (SetLayeredWindowAttributes(viewer, 0, 0, 2))
        {
            // Only legacy transit opts in. Polling restores native layout
            // under zero opacity, without an unusable taskbar entry.
            if (_hideFromTaskbarWhileStaged) ShadowClientWindows.ShowWindowAsync(viewer, 0);
            return 0; // LWA_ALPHA
        }

        var error = Marshal.GetLastWin32Error();
        RestorePresentation();
        return error == 0 ? unchecked((int)0x80004005)
            : unchecked((int)(0x80070000u | ((uint)error & 0xFFFFu)));
    }

    private string UseNative(IntPtr viewer, string reason)
    {
        _released = true; _legacyProgressOnly = false;
        _fallbackReason = "native-fallback:opacity:" + reason;
        RestorePresentation();
        RestoreLegacyProgress(reveal: true);
        StopWatchingOnOwner();
        if (ShadowClientWindows.BelongsTo(viewer, _process))
            ShadowClientWindows.ShowWindowAsync(viewer, 4);
        return _fallbackReason;
    }

    private void RestorePresentation()
    {
        var viewer = _staged;
        if (!ShadowClientWindows.BelongsTo(viewer, _process))
        {
            _staged = IntPtr.Zero;
            _restored = false;
            return;
        }
        try
        {
            // Preserve all unrelated extended-style changes made by mstsc.
            var style = ExtendedStyle(viewer);
            var topLevel = GetAncestor(viewer, 2) == viewer;
            var visible = IsWindowVisible(viewer);
            if (_hideFromTaskbarWhileStaged && topLevel) ShadowClientWindows.ShowWindowAsync(viewer, 0);
            var restored = style & ~LayeredStyle;
            if (_hideFromTaskbarWhileStaged)
                restored = (restored & ~TaskbarStyles) | _originalTaskbarStyles;
            if (restored != style) SetExtendedStyle(viewer, restored);
            _staged = IntPtr.Zero;
            _restored = false;
            _originalTaskbarStyles = 0;
            // Refresh cached styles without moving, resizing or activating it.
            ShadowClientWindows.SetWindowPos(viewer, IntPtr.Zero, 0, 0, 0, 0,
                0x4000 | 0x0020 | 0x0010 | 0x0004 | 0x0002 | 0x0001);
            if (_hideFromTaskbarWhileStaged && topLevel && visible)
                ShadowClientWindows.ShowWindowAsync(viewer, 4);
        }
        catch (Win32Exception error)
        {
            // A closing HWND can race the ownership check. If it still exists,
            // make it visible and retain the handle for a later restore attempt.
            if (ShadowClientWindows.BelongsTo(viewer, _process))
                SetLayeredWindowAttributes(viewer, 0, 255, 2);
            else _staged = IntPtr.Zero;
            _restored = false;
            Debug.WriteLine("Shadow viewer presentation restore failed: " + error.Message);
        }
    }

    private static long ExtendedStyle(IntPtr window)
    {
        ClearLastError(0);
        var style = IntPtr.Size == 8 ? GetWindowLongPtrW(window, -20).ToInt64()
            : GetWindowLongW(window, -20); // GWL_EXSTYLE
        var error = Marshal.GetLastWin32Error();
        if (style == 0 && error != 0) throw new Win32Exception(error);
        return style;
    }

    private static void SetExtendedStyle(IntPtr window, long style)
    {
        ClearLastError(0);
        var previous = IntPtr.Size == 8 ? SetWindowLongPtrW(window, -20, new IntPtr(style))
            : new IntPtr(SetWindowLongW(window, -20, unchecked((int)style)));
        var error = Marshal.GetLastWin32Error();
        if (previous == IntPtr.Zero && error != 0) throw new Win32Exception(error);
    }

    private void StopWatchingOnOwner()
    {
        if (_dispatcher is null || _dispatcher.HasShutdownFinished) return;
        if (_dispatcher.CheckAccess()) StopWatching();
        else if (!_dispatcher.HasShutdownStarted)
            _dispatcher.BeginInvoke(DispatcherPriority.Send, new Action(StopWatching));
    }

    private void StopWatching()
    {
        lock (_gate)
        {
            // Unhook on the same thread that registered the hook. Keep the
            // callback rooted if Windows has not confirmed its removal.
            if (_eventHook != IntPtr.Zero && !UnhookWinEvent(_eventHook)) return;
            _eventHook = IntPtr.Zero;
            if (_callbackRoot.IsAllocated) _callbackRoot.Free();
        }
    }

    private static string ClassName(IntPtr window)
    {
        var name = new StringBuilder(128);
        return GetClassNameW(window, name, name.Capacity) > 0 ? name.ToString() : "";
    }

    private delegate bool EnumChildCallback(IntPtr window, IntPtr parameter);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumChildWindows(IntPtr parent, EnumChildCallback callback, IntPtr parameter);

    private delegate void WindowEventCallback(IntPtr hook, uint eventType, IntPtr window,
        int objectId, int childId, uint eventThread, uint eventTime);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SetWinEventHook(uint eventMin, uint eventMax, IntPtr module,
        WindowEventCallback callback, uint processId, uint threadId, uint flags);
    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UnhookWinEvent(IntPtr hook);
    [DllImport("user32.dll")]
    private static extern IntPtr GetAncestor(IntPtr window, uint flags);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int GetClassNameW(IntPtr window, StringBuilder name, int capacity);
    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetLayeredWindowAttributes(IntPtr hwnd, uint colorKey, byte alpha, uint flags);
    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern int GetWindowLongW(IntPtr hwnd, int index);
    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr GetWindowLongPtrW(IntPtr hwnd, int index);
    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern int SetWindowLongW(IntPtr hwnd, int index, int value);
    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr SetWindowLongPtrW(IntPtr hwnd, int index, IntPtr value);
    [DllImport("kernel32.dll", EntryPoint = "SetLastError")]
    private static extern void ClearLastError(uint code);
    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowEnabled(IntPtr hwnd);
    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowVisible(IntPtr hwnd);
}
