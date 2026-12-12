using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;

namespace Fagomson.SshServer.Deploy.Windows.Controls;

// Changes Shell registration only. Never hides, minimizes, reparents or closes
// an RDP window. The caller supplies the exact process it launched for its tab.
internal sealed class ShadowTaskbarController : IDisposable
{
    private sealed record Target(IntPtr Handle, string Role, string Class);
    private sealed record Outcome(Target Target, int Deleted, int? Unregistered);
    private readonly Process _process;
    private readonly Dispatcher _dispatcher;
    private readonly Func<IntPtr, bool> _isProgress;
    private readonly Action<string> _audit;
    private readonly DispatcherTimer _poll;
    private readonly WindowEvent _windowEvent;
    private readonly HwndSource? _ownerSource;
    private readonly IntPtr _workspaceHandle;
    private readonly uint _workspaceProcessId;
    private readonly DateTime _processCreatedUtc;
    private readonly int _processSessionId = -1;
    private readonly bool _allowPopupShells;
    private readonly uint _taskbarCreated;
    private readonly Dictionary<IntPtr, Target> _deleted = new();
    private readonly Dictionary<string, string> _lastResults = new();
    private readonly Dictionary<IntPtr, string> _windowSnapshots = new();
    private readonly Stopwatch _heartbeat = Stopwatch.StartNew();
    private readonly Stopwatch _eventBudget = Stopwatch.StartNew();
    private long _inspections, _deleteCalls, _unregisterCalls, _nativeSkips, _events, _eventsDropped;
    private int _eventsThisMinute;
    private DateTime _nativeStartedUtc, _nativeCompletedUtc;
    private GCHandle _callbackRoot;
    private IntPtr _hook, _viewer;
    private volatile Target[] _targets = Array.Empty<Target>();
    private volatile bool _disposed;
    private bool _queued, _nativeBusy;

    internal ShadowTaskbarController(Process process, Window owner,
        Func<IntPtr, bool> isProgress, Action<string> audit)
    {
        _process = process; _dispatcher = owner.Dispatcher;
        _dispatcher.VerifyAccess();
        _isProgress = isProgress; _audit = audit;
        _windowEvent = OnWindowEvent;
        _poll = new DispatcherTimer(DispatcherPriority.Background, _dispatcher)
            { Interval = TimeSpan.FromSeconds(2) };
        _poll.Tick += (_, _) => RequestRefresh();
        _workspaceHandle = new WindowInteropHelper(owner).EnsureHandle();
        _workspaceProcessId = (uint)Environment.ProcessId;
        _ownerSource = HwndSource.FromHwnd(_workspaceHandle);
        var version = Environment.OSVersion.Version;
        _allowPopupShells = version.Major == 6 && version.Minor == 1;
        if (_allowPopupShells)
        {
            try
            {
                _processCreatedUtc = process.StartTime.ToUniversalTime();
                _processSessionId = process.SessionId;
            }
            catch (Exception error)
            {
                _allowPopupShells = false;
                Emit(Error("popup-shell-identity", error));
            }
        }
        _taskbarCreated = RegisterWindowMessageW("TaskbarCreated");
        if (_taskbarCreated != 0) _ownerSource?.AddHook(OwnerMessage);
        _callbackRoot = GCHandle.Alloc(_windowEvent);
        _hook = SetWinEventHook(0x8000, 0x800F, IntPtr.Zero, _windowEvent,
            (uint)process.Id, 0, 0);
        if (_hook == IntPtr.Zero)
        {
            var error = Marshal.GetLastWin32Error();
            _callbackRoot.Free();
            Emit("operation=hook;win32=" + error);
        }
        Emit("operation=controller-start;pid=" + _process.Id +
            ";" + ProcessStamp() + ";workspace=" + Hex(_ownerSource?.Handle ?? IntPtr.Zero) +
            ";hook=" + Hex(_hook) + ";pollSeconds=2;diagnosticFormat=3;popupShells=" + _allowPopupShells);
        _poll.Start();
        RequestRefresh();
    }

    internal bool BindViewer(IntPtr viewer)
    {
        _dispatcher.VerifyAccess();
        if (_disposed || !ShadowClientWindows.BelongsTo(viewer, _process) ||
            viewer == _ownerSource?.Handle)
        {
            Emit("operation=bind-blocked;reason=not-owned-viewer");
            return false;
        }
        if (_viewer != viewer)
            Emit("operation=viewer-bind;pid=" + _process.Id + ";previous=" + Hex(_viewer) +
                ";hwnd=" + Hex(viewer), dedupKey: "viewer-bind");
        _viewer = viewer;
        RequestRefresh();
        return true;
    }

    internal void RequestRefresh()
    {
        if (_disposed || _dispatcher.HasShutdownStarted) return;
        if (!_dispatcher.CheckAccess())
        {
            _dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(RequestRefresh));
            return;
        }
        if (_queued) return;
        _queued = true;
        _dispatcher.BeginInvoke(DispatcherPriority.ContextIdle, new Action(Reconcile));
    }

    private void Reconcile()
    {
        _queued = false;
        if (_disposed) return;
        try
        {
            ++_inspections;
            var windows = ShadowClientWindows.Inspect(_process);
            if (!ShadowClientWindows.BelongsTo(_viewer, _process))
                _viewer = ShadowClientWindows.Find(windows);
            var next = new Dictionary<IntPtr, Target>();
            if (ShadowClientWindows.BelongsTo(_viewer, _process) && _viewer != _ownerSource?.Handle)
                next[_viewer] = new(_viewer, "viewer", ClassName(_viewer));
            foreach (var window in windows)
            {
                if (_isProgress(window.Handle))
                    next[window.Handle] = new(window.Handle, "progress", ClassName(window.Handle));
                else if (window.ClassName == "TSC_POPUP_PARENT_WNDCLASS" && IsHiddenPopupShell(window.Handle))
                    next[window.Handle] = new(window.Handle, "popup-shell", window.ClassName);
            }
            _targets = next.Values.ToArray();
            try { AuditWindows(windows, next); WriteHeartbeat(windows.Count); }
            catch (Exception error) { Emit(Error("diagnostic-inventory", error)); }
            var released = _deleted.Values.Where(target => !next.ContainsKey(target.Handle)).ToArray();
            foreach (var target in released)
            {
                Emit("operation=target-released;pid=" + _process.Id + ";role=" + target.Role +
                    ";hwnd=" + Hex(target.Handle) + ";stillOwned=" +
                    ShadowClientWindows.BelongsTo(target.Handle, _process),
                    dedupKey: "target-released:" + Hex(target.Handle));
                _deleted.Remove(target.Handle);
            }
            if (released.Length > 0) _ = RestoreAsync(released);
            if (!_nativeBusy && _targets.Length > 0) ApplyAsync(_targets);
        }
        catch (Exception error) { Emit(Error("inspect", error)); }
    }

    private bool Authorized(Target target)
    {
        if (_disposed || !_targets.Any(item => item == target) ||
            !ShadowClientWindows.BelongsTo(target.Handle, _process) ||
            ClassName(target.Handle) != target.Class) return false;
        // Reclassify immediately before a Shell call: a credential, error or
        // renderer window must never inherit the permissions of an old HWND.
        return target.Role switch
        {
            "progress" => _isProgress(target.Handle),
            "popup-shell" => IsHiddenPopupShell(target.Handle),
            _ => true
        };
    }

    private bool ProcessIdentityMatches()
    {
        if (!_allowPopupShells || _processSessionId < 0) return false;
        try
        {
            if (_process.HasExited) return false;
            using var current = Process.GetProcessById(_process.Id);
            return !current.HasExited && current.SessionId == _processSessionId &&
                current.StartTime.ToUniversalTime() == _processCreatedUtc;
        }
        catch { return false; }
    }

    private bool HasEmbeddedViewer()
    {
        var viewer = _viewer;
        if (!ShadowClientWindows.BelongsTo(viewer, _process) ||
            ClassName(viewer) != "TscShellContainerClass" ||
            (WindowStyle(viewer, -16) & 0x40000000L) == 0 ||
            _workspaceHandle == IntPtr.Zero || GetAncestor(viewer, 2) != _workspaceHandle)
            return false;
        var parent = GetParent(viewer);
        GetWindowThreadProcessId(parent, out var parentPid);
        return parent != IntPtr.Zero && parentPid == _workspaceProcessId;
    }

    private bool IsHiddenPopupShell(IntPtr window)
    {
        if (!ProcessIdentityMatches() || !HasEmbeddedViewer() ||
            !ShadowClientWindows.BelongsTo(window, _process) ||
            ClassName(window) != "TSC_POPUP_PARENT_WNDCLASS" ||
            IsWindowVisible(window) || GetParent(window) != IntPtr.Zero ||
            GetWindow(window, 4) != IntPtr.Zero || GetAncestor(window, 2) != window ||
            (WindowStyle(window, -16) & 0x40000000L) != 0 ||
            !GetClientRect(window, out var client) ||
            client.Right != client.Left || client.Bottom != client.Top)
            return false;

        // Only the observed zero-size native popup parent is eligible. Never
        // alter its visibility, styles, owner, input or lifetime.
        var excludedChild = false;
        var visited = 0;
        EnumChildWindows(window, (child, _) =>
        {
            try
            {
                if (++visited > 256 || !ShadowClientWindows.BelongsTo(child, _process))
                { excludedChild = true; return false; }
                var name = ClassName(child);
                if (name.StartsWith("Tsc", StringComparison.OrdinalIgnoreCase) ||
                    name.StartsWith("Rdp", StringComparison.OrdinalIgnoreCase) ||
                    name is "UIContainerClass" or "UIMainClass" or "IHWindowClass" or "OPWindowClass")
                { excludedChild = true; return false; }
                return true;
            }
            catch { excludedChild = true; return false; }
        }, IntPtr.Zero);
        return !excludedChild;
    }

    private async void ApplyAsync(Target[] targets)
    {
        _nativeBusy = true;
        _nativeStartedUtc = DateTime.UtcNow;
        try
        {
            var outcomes = await ShellThread.Shared.InvokeAsync(api =>
            {
                var results = new List<Outcome>();
                foreach (var target in targets)
                    if (Authorized(target))
                    {
                        int? unregistered = null;
                        if (target.Role != "popup-shell")
                        {
                            Interlocked.Increment(ref _unregisterCalls);
                            unregistered = api.Unregister(target.Handle);
                        }
                        // UnregisterTab handles registered thumbnail tabs; DeleteTab
                        // handles ordinary taskbar entries. Neither alters the HWND.
                        if (Authorized(target))
                        {
                            Interlocked.Increment(ref _deleteCalls);
                            results.Add(new(target, api.Delete(target.Handle), unregistered));
                        }
                        else TraceGuardSkip(target, "before-delete");
                    }
                    else TraceGuardSkip(target, target.Role == "popup-shell" ? "before-delete" : "before-unregister");
                return results;
            });
            if (_disposed) return;
            foreach (var outcome in outcomes)
            {
                if (!_targets.Contains(outcome.Target)) continue;
                if (outcome.Deleted >= 0) _deleted[outcome.Target.Handle] = outcome.Target;
                Emit("operation=delete;role=" + outcome.Target.Role +
                    ";hwnd=0x" + outcome.Target.Handle.ToInt64().ToString("X") +
                    ";hr=0x" + outcome.Deleted.ToString("X8") +
                    ";unregister=" + (outcome.Unregistered.HasValue
                        ? "0x" + outcome.Unregistered.Value.ToString("X8") : "unsupported") +
                    ";viewerPid=" + _process.Id + ";" + DescribeWindow(outcome.Target.Handle));
            }
        }
        catch (Exception error) { if (!_disposed) Emit(Error("delete", error)); }
        finally { _nativeBusy = false; _nativeCompletedUtc = DateTime.UtcNow; }
    }

    private async Task RestoreAsync(Target[] targets)
    {
        try
        {
            var restored = await ShellThread.Shared.InvokeAsync(api =>
            {
                var results = new List<string>();
                foreach (var target in targets)
                {
                    if (target.Role == "popup-shell" ||
                        _targets.Any(item => item.Handle == target.Handle) ||
                        !ShadowClientWindows.BelongsTo(target.Handle, _process) ||
                        ClassName(target.Handle) != target.Class ||
                        GetAncestor(target.Handle, 2) != target.Handle || !IsWindowVisible(target.Handle)) continue;
                    var style = WindowStyle(target.Handle, -16);
                    var extended = WindowStyle(target.Handle, -20);
                    // Only a normal visible top-level native window can be restored.
                    // Embedded viewers, hidden shutdown windows and foreign owners stay excluded.
                    if ((style & 0x40000000L) != 0 || (extended & 0x80L) != 0 ||
                        (GetWindow(target.Handle, 4) != IntPtr.Zero && (extended & 0x40000L) == 0)) continue;
                    var hr = api.Add(target.Handle);
                    results.Add("operation=restore;hwnd=0x" + target.Handle.ToInt64().ToString("X") +
                        ";hr=0x" + hr.ToString("X8"));
                }
                return results;
            });
            foreach (var result in restored) Emit(result, afterRelease: true);
        }
        catch (Exception error) { Emit(Error("restore", error), afterRelease: true); }
    }

    internal void Stop(bool restoreNative)
    {
        _dispatcher.VerifyAccess();
        if (_disposed) return;
        var restore = _deleted.Values.Concat(_targets).DistinctBy(target => target.Handle).ToArray();
        Emit("operation=controller-stop;pid=" + _process.Id + ";restoreNative=" + restoreNative +
            ";tracked=" + _windowSnapshots.Count + ";targets=" + _targets.Length +
            ";deleteCalls=" + Interlocked.Read(ref _deleteCalls) + ";nativeBusy=" + _nativeBusy);
        _disposed = true;
        _targets = Array.Empty<Target>();
        _poll.Stop();
        try { _ownerSource?.RemoveHook(OwnerMessage); } catch (InvalidOperationException) { }
        if (_hook != IntPtr.Zero)
        {
            if (UnhookWinEvent(_hook))
            {
                _hook = IntPtr.Zero;
                if (_callbackRoot.IsAllocated) _callbackRoot.Free();
            }
            // A failed unhook must retain its rooted callback. Disposed callbacks
            // do nothing; Windows removes the hook when its owner thread exits.
        }
        if (restoreNative && restore.Length > 0) _ = RestoreAsync(restore);
        _deleted.Clear();
    }

    public void Dispose() => Stop(restoreNative: true);

    private void OnWindowEvent(IntPtr hook, uint kind, IntPtr window, int objectId,
        int childId, uint thread, uint time)
    {
        if (_disposed || window == IntPtr.Zero || objectId != 0 || childId != 0 ||
            kind is not (0x8000 or 0x8001 or 0x8002 or 0x8003 or 0x800F)) return;
        try
        {
            if (_dispatcher.CheckAccess()) AuditWindowEvent(window, kind);
            else if (!_dispatcher.HasShutdownStarted)
                _dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(() => AuditWindowEvent(window, kind)));
        }
        catch { /* Never let a managed exception cross a native callback. */ }
    }

    private IntPtr OwnerMessage(IntPtr window, int message, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if ((uint)message == _taskbarCreated)
        {
            Emit("operation=explorer-restart;pid=" + _process.Id + ";workspace=" + Hex(window));
            RequestRefresh();
        }
        return IntPtr.Zero;
    }

    private void Emit(string detail, bool afterRelease = false, string? dedupKey = null)
    {
        if (_dispatcher.HasShutdownStarted || _disposed && !afterRelease) return;
        if (!_dispatcher.CheckAccess())
        {
            _dispatcher.BeginInvoke(DispatcherPriority.Background,
                new Action(() => Emit(detail, afterRelease, dedupKey)));
            return;
        }
        var resultIndex = detail.IndexOf(";hr=", StringComparison.Ordinal);
        var key = dedupKey ?? (detail.Contains(";hwnd=") && resultIndex >= 0 ? detail[..resultIndex] :
            detail.Split(';')[0]);
        if (_lastResults.TryGetValue(key, out var previous) && previous == detail) return;
        _lastResults[key] = detail;
        if (detail.Length <= 150)
        {
            _audit(detail);
            return;
        }

        // The shared audit store limits fields to 200 characters. Keep the
        // callback prefix plus each correlated part below that unchanged cap.
        var group = Guid.NewGuid().ToString("N");
        var parts = new List<string>();
        for (var offset = 0; offset < detail.Length;)
        {
            var length = Math.Min(40, detail.Length - offset);
            if (offset + length < detail.Length &&
                char.IsHighSurrogate(detail[offset + length - 1]) &&
                char.IsLowSurrogate(detail[offset + length]))
                length--;
            parts.Add(detail.Substring(offset, length));
            offset += length;
        }
        for (var index = 0; index < parts.Count; index++)
            _audit("operation=diagnostic-part;group=" + group +
                ";part=" + (index + 1) + ";parts=" + parts.Count + ";data=" + parts[index]);
    }


    // Observation only: unknown windows do not become eligible for Shell calls.
    // No captions, control text, file names or desktop content are read.
    private void AuditWindows(IReadOnlyList<ShadowClientWindows.WindowInfo> windows,
        IReadOnlyDictionary<IntPtr, Target> targets)
    {
        var seen = new HashSet<IntPtr>();
        void Observe(IntPtr handle, string rdpChild, bool enumerated)
        {
            if (!seen.Add(handle) || !ShadowClientWindows.BelongsTo(handle, _process)) return;
            var classification = targets.TryGetValue(handle, out var target)
                ? target.Role switch
                {
                    "viewer" => "bound-viewer",
                    "popup-shell" => "confirmed-hidden-popup-shell",
                    _ => "confirmed-progress"
                }
                : handle == _ownerSource?.Handle ? "workspace-protected"
                : rdpChild.Length > 0 ? "rdp-child-present-but-unbound" : "unclassified-owned-window";
            var description = "operation=window-inventory;hwnd=" + Hex(handle) + ";pid=" + _process.Id +
                ";source=" + (enumerated ? "top-level-enumeration" : "bound-viewer") +
                ";classification=" + classification + ";decision=" + (targets.ContainsKey(handle) ? "delete" : "preserve") +
                ";rdpChild=" + rdpChild + ";" + DescribeWindow(handle) + ";" + DescribeChildren(handle);
            if (_windowSnapshots.TryGetValue(handle, out var previous) && previous == description) return;
            _windowSnapshots[handle] = description;
            Emit(description, dedupKey: "inventory:" + Hex(handle));
        }
        foreach (var window in windows) Observe(window.Handle, window.RdpChild, true);
        if (ShadowClientWindows.BelongsTo(_viewer, _process)) Observe(_viewer, "", false);
        foreach (var handle in _windowSnapshots.Keys.Where(handle => !seen.Contains(handle)).ToArray())
        {
            var previous = _windowSnapshots[handle];
            Emit("operation=window-left-census;pid=" + _process.Id + ";hwnd=" + Hex(handle) +
                ";stillOwned=" + ShadowClientWindows.BelongsTo(handle, _process) +
                ";last=[" + previous + "]", dedupKey: "left-census:" + Hex(handle));
            _windowSnapshots.Remove(handle);
            _lastResults.Remove("inventory:" + Hex(handle));
            _lastResults.Remove("event:" + Hex(handle));
        }
    }

    private void WriteHeartbeat(int enumerated)
    {
        if (_heartbeat.Elapsed < TimeSpan.FromSeconds(30)) return;
        _heartbeat.Restart();
        var busyFor = _nativeBusy ? Math.Max(0, (DateTime.UtcNow - _nativeStartedUtc).TotalMilliseconds) : 0;
        Emit("operation=heartbeat;pid=" + _process.Id + ";inspections=" + _inspections +
            ";topLevelCount=" + enumerated + ";atEnumerationLimit=" + (enumerated >= 32) +
            ";tracked=" + _windowSnapshots.Count + ";targets=" + _targets.Length +
            ";viewer=" + Hex(_viewer) + ";viewerOwned=" + ShadowClientWindows.BelongsTo(_viewer, _process) +
            ";nativeBusy=" + _nativeBusy + ";nativeBusyMs=" + (long)busyFor +
            ";nativeCompletedUtc=" + (_nativeCompletedUtc == default ? "none" : _nativeCompletedUtc.ToString("O")) +
            ";deleteCalls=" + Interlocked.Read(ref _deleteCalls) +
            ";unregisterCalls=" + Interlocked.Read(ref _unregisterCalls) +
            ";nativeSkips=" + Interlocked.Read(ref _nativeSkips) +
            ";windowEvents=" + _events + ";eventsDropped=" + _eventsDropped);
    }

    private void TraceGuardSkip(Target target, string stage)
    {
        Interlocked.Increment(ref _nativeSkips);
        Emit("operation=delete-skipped;pid=" + _process.Id + ";hwnd=" + Hex(target.Handle) +
            ";role=" + target.Role + ";stage=" + stage + ";targetCurrent=" + _targets.Contains(target) +
            ";stillOwned=" + ShadowClientWindows.BelongsTo(target.Handle, _process) +
            ";expectedClass=" + target.Class + ";class=" + ClassName(target.Handle),
            dedupKey: "skip:" + Hex(target.Handle) + ":" + stage);
    }

    private void AuditWindowEvent(IntPtr window, uint kind)
    {
        if (_disposed) return;
        RequestRefresh();
        try
        {
            var owned = ShadowClientWindows.BelongsTo(window, _process);
            var known = _windowSnapshots.TryGetValue(window, out var previous);
            if (!known && (!owned || GetAncestor(window, 2) != window) && window != _viewer) return;
            ++_events;
            if (_eventBudget.Elapsed >= TimeSpan.FromMinutes(1))
            { _eventBudget.Restart(); _eventsThisMinute = 0; }
            if (++_eventsThisMinute <= 64)
            {
                var name = kind switch
                { 0x8000 => "create", 0x8001 => "destroy", 0x8002 => "show", 0x8003 => "hide", _ => "parent-change" };
                Emit("operation=window-event;pid=" + _process.Id + ";hwnd=" + Hex(window) +
                    ";event=" + name + ";stillOwned=" + owned +
                    (owned ? ";" + DescribeWindow(window) : ";last=[" + (previous ?? "not-observed") + "]"),
                    dedupKey: "event:" + Hex(window));
            }
            else ++_eventsDropped;
            RequestRefresh();
        }
        catch (Exception error) { Emit(Error("window-event", error)); }
    }

    private string ProcessStamp()
    {
        try { return "processCreated=" + _process.StartTime.ToFileTimeUtc() + ";session=" + _process.SessionId; }
        catch (Exception error) { return "processIdentity=unavailable;identityError=" + error.GetType().Name; }
    }

    private static string Hex(IntPtr value) => "0x" + value.ToInt64().ToString("X");

    private static string DescribeWindow(IntPtr window)
    {
        var thread = GetWindowThreadProcessId(window, out var pid);
        var style = WindowStyle(window, -16);
        var extended = WindowStyle(window, -20);
        var parent = GetParent(window);
        var owner = GetWindow(window, 4);
        GetWindowThreadProcessId(parent, out var parentPid);
        GetWindowThreadProcessId(owner, out var ownerPid);
        var visible = IsWindowVisible(window);
        var child = (style & 0x40000000L) != 0;
        var tool = (extended & 0x80L) != 0;
        var app = (extended & 0x40000L) != 0;
        var shellHint = child ? "child" : !visible ? "hidden" : tool ? "toolwindow"
            : owner != IntPtr.Zero && !app ? "owned-without-appwindow" : "possible-taskbar-window";
        var rectKnown = GetWindowRect(window, out var rect);
        var clientKnown = GetClientRect(window, out var client);
        var alpha = "";
        if ((extended & 0x80000L) != 0 &&
            GetLayeredWindowAttributes(window, out _, out var opacity, out var layeredFlags))
            alpha = ";layeredAlpha=" + opacity + ";layeredFlags=0x" + layeredFlags.ToString("X");
        return "windowPid=" + pid + ";thread=" + thread + ";class=" + ClassName(window) +
            ";parent=" + Hex(parent) + ";parentPid=" + parentPid + ";owner=" + Hex(owner) +
            ";ownerPid=" + ownerPid + ";root=" + Hex(GetAncestor(window, 2)) +
            ";rootOwner=" + Hex(GetAncestor(window, 3)) +
            ";visible=" + visible + ";enabled=" + IsWindowEnabled(window) + ";iconic=" + IsIconic(window) +
            ";style=0x" + unchecked((uint)style).ToString("X8") +
            ";ex=0x" + unchecked((uint)extended).ToString("X8") + ";shellHint=" + shellHint +
            ";rectKnown=" + rectKnown + ";rect=" + rect.Left + "," + rect.Top + "," + rect.Right + "," + rect.Bottom +
            ";clientKnown=" + clientKnown + ";client=" + (client.Right - client.Left) + "x" + (client.Bottom - client.Top) + alpha;
    }

    private string DescribeChildren(IntPtr window)
    {
        var classes = new Dictionary<string, int>(StringComparer.Ordinal);
        var visited = 0;
        var foreign = 0;
        var truncated = false;
        EnumChildWindows(window, (child, _) =>
        {
            try
            {
                if (++visited > 96) { truncated = true; return false; }
                if (!ShadowClientWindows.BelongsTo(child, _process)) { ++foreign; return true; }
                var name = ClassName(child);
                classes[name] = classes.TryGetValue(name, out var count) ? count + 1 : 1;
                return true;
            }
            catch { truncated = true; return false; }
        }, IntPtr.Zero);
        return "childClasses=" + string.Join(",", classes.OrderBy(pair => pair.Key).Take(16)
            .Select(pair => pair.Key + ":" + pair.Value)) +
            ";childClassCount=" + classes.Count + ";childrenVisited=" + visited +
            ";foreignChildren=" + foreign + ";childrenTruncated=" + truncated;
    }

    private static string Error(string operation, Exception error) =>
        "operation=" + operation + ";error=" + error.GetType().Name + ";hr=0x" + error.HResult.ToString("X8");

    private sealed class ShellThread
    {
        internal static readonly ShellThread Shared = new();
        private readonly TaskCompletionSource<Dispatcher> _ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private ShellApi? _api;
        private ShellThread()
        {
            var thread = new Thread(() =>
            {
                var dispatcher = Dispatcher.CurrentDispatcher;
                _ready.TrySetResult(dispatcher);
                try { Dispatcher.Run(); }
                finally { _api?.Dispose(); }
            }) { IsBackground = true, Name = "Fagomson Shadow taskbar STA" };
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            if (Application.Current is { } app)
                app.Exit += (_, _) =>
                {
                    if (_ready.Task.IsCompletedSuccessfully)
                        _ready.Task.Result.BeginInvokeShutdown(DispatcherPriority.Background);
                };
        }
        internal async Task<T> InvokeAsync<T>(Func<ShellApi, T> action)
        {
            var dispatcher = await _ready.Task.ConfigureAwait(false);
            return await dispatcher.InvokeAsync(() =>
            {
                _api ??= new ShellApi();
                return action(_api);
            }, DispatcherPriority.Background).Task.ConfigureAwait(false);
        }
    }

    private sealed class ShellApi : IDisposable
    {
        private readonly object _instance;
        private readonly ITaskbarList _list;
        private readonly ITaskbarList3? _tabs;
        internal ShellApi()
        {
            _instance = Activator.CreateInstance(Type.GetTypeFromCLSID(
                new Guid("56FDF344-FD6D-11D0-958A-006097C9A090"), throwOnError: true)!)!;
            try
            {
                _list = (ITaskbarList)_instance;
                Marshal.ThrowExceptionForHR(_list.HrInit());
                _tabs = _instance as ITaskbarList3;
            }
            catch { Marshal.ReleaseComObject(_instance); throw; }
        }
        internal int Delete(IntPtr window) => _list.DeleteTab(window);
        internal int Add(IntPtr window) => _list.AddTab(window);
        internal int? Unregister(IntPtr window) => _tabs?.UnregisterTab(window);
        public void Dispose() => Marshal.ReleaseComObject(_instance);
    }

    [ComImport, Guid("56FDF342-FD6D-11D0-958A-006097C9A090"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface ITaskbarList
    {
        [PreserveSig] int HrInit();
        [PreserveSig] int AddTab(IntPtr window);
        [PreserveSig] int DeleteTab(IntPtr window);
        [PreserveSig] int ActivateTab(IntPtr window);
        [PreserveSig] int SetActiveAlt(IntPtr window);
    }

    // Redeclare inherited slots explicitly so the COM vtable matches the SDK.
    // Only UnregisterTab is used beyond ITaskbarList.
    [ComImport, Guid("EA1AFB91-9E28-4B86-90E9-9E9F8A5EEFAF"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface ITaskbarList3
    {
        [PreserveSig] int HrInit();
        [PreserveSig] int AddTab(IntPtr window);
        [PreserveSig] int DeleteTab(IntPtr window);
        [PreserveSig] int ActivateTab(IntPtr window);
        [PreserveSig] int SetActiveAlt(IntPtr window);
        [PreserveSig] int MarkFullscreenWindow(IntPtr window, [MarshalAs(UnmanagedType.Bool)] bool fullscreen);
        [PreserveSig] int SetProgressValue(IntPtr window, ulong completed, ulong total);
        [PreserveSig] int SetProgressState(IntPtr window, uint state);
        [PreserveSig] int RegisterTab(IntPtr tab, IntPtr owner);
        [PreserveSig] int UnregisterTab(IntPtr tab);
    }

    private static string ClassName(IntPtr window)
    {
        var buffer = new StringBuilder(128);
        return GetClassNameW(window, buffer, buffer.Capacity) > 0 ? buffer.ToString() : "";
    }
    private static long WindowStyle(IntPtr window, int index) => IntPtr.Size == 8
        ? GetWindowLongPtrW(window, index).ToInt64() : GetWindowLongW(window, index);
    private delegate void WindowEvent(IntPtr hook, uint kind, IntPtr window, int objectId,
        int childId, uint thread, uint time);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32), DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SetWinEventHook(uint first, uint last, IntPtr module,
        WindowEvent callback, uint process, uint thread, uint flags);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32), DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool UnhookWinEvent(IntPtr hook);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32), DllImport("user32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint RegisterWindowMessageW(string message);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32), DllImport("user32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int GetClassNameW(IntPtr window, StringBuilder text, int size);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32), DllImport("user32.dll")]
    private static extern IntPtr GetAncestor(IntPtr window, uint flags);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32), DllImport("user32.dll")]
    private static extern IntPtr GetWindow(IntPtr window, uint command);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32), DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool IsWindowVisible(IntPtr window);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32), DllImport("user32.dll", ExactSpelling = true)]
    private static extern IntPtr GetWindowLongPtrW(IntPtr window, int index);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32), DllImport("user32.dll", ExactSpelling = true)]
    private static extern int GetWindowLongW(IntPtr window, int index);

    [StructLayout(LayoutKind.Sequential)]
    private struct Rect { public int Left, Top, Right, Bottom; }
    private delegate bool ChildWindow(IntPtr window, IntPtr data);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32), DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32), DllImport("user32.dll")]
    private static extern IntPtr GetParent(IntPtr window);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32), DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool IsWindowEnabled(IntPtr window);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32), DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool IsIconic(IntPtr window);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32), DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetWindowRect(IntPtr window, out Rect rect);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32), DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetClientRect(IntPtr window, out Rect rect);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32), DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetLayeredWindowAttributes(
        IntPtr window, out uint colorKey, out byte alpha, out uint flags);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32), DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool EnumChildWindows(
        IntPtr window, ChildWindow callback, IntPtr data);
}
