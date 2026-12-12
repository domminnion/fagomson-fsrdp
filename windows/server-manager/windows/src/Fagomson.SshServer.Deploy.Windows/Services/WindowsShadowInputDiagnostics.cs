using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Fagomson.SshServer.Deploy.Windows.Controls;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// Read-only, best-effort diagnostics. No hooks, input injection, focus/capture changes,
// window titles, screenshots, keyboard keys, credentials, or remote desktop contents.
internal sealed class WindowsShadowInputDiagnostics : IDisposable
{
    private sealed record Context(IntPtr Viewer, IntPtr Host, IntPtr Workspace, bool? Selected, bool? Visible);
    private sealed record Marker(DateTimeOffset Utc, string Reason, Context Context);
    private sealed record Gui(bool Ok, uint Thread, uint Flags, string Active, string Focus, string Capture, int Error);
    private sealed record Sample(long Sequence, long Milliseconds, DateTimeOffset Utc, bool CursorOk,
        int X, int Y, int? PhysicalX, int? PhysicalY, int? ClientX, int? ClientY, int Buttons,
        string Foreground, uint ForegroundPid, string UnderCursor, uint UnderCursorPid,
        Gui? ClientGui, Gui ForegroundGui, Gui? WorkspaceGui, string? Clip, bool Related);

    private static readonly object FileSync = new();
    private readonly object _gate = new();
    private readonly Process _process;
    private readonly int _clientPid;
    private readonly string _target, _probe = Guid.NewGuid().ToString("N");
    private readonly bool _dispatcher;
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private readonly System.Threading.Timer _timer;
    private readonly ConcurrentQueue<Marker> _markers = new();
    private readonly Queue<Sample> _before = new();
    private readonly List<string> _pending = new();
    private Context _context;
    private Sample? _previous;
    private IntPtr _viewer;
    private long _sequence, _lastWritten, _nextDiscovery, _nextGeometry, _nextHeartbeat, _nextFlush, _burstUntil;
    private string _geometry = "";
    private int _busy, _disposed;
    private const int MaxSegmentBytes = 4 * 1024 * 1024;

    private WindowsShadowInputDiagnostics(ShadowClientSession session, bool dispatcher)
    {
        _process = session.Process!;
        _clientPid = _process.Id;
        _target = Convert.ToString(session.Target.WtsId, System.Globalization.CultureInfo.InvariantCulture) ?? "";
        _dispatcher = dispatcher;
        _context = new(IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, dispatcher ? false : null, null);
        _markers.Enqueue(new(DateTimeOffset.UtcNow, "start;sample=25ms;buttons=physical-left/right/middle;polling-not-input-events", _context));
        _timer = new System.Threading.Timer(Tick, null, Timeout.Infinite, Timeout.Infinite);
        _timer.Change(0, 25);
    }

    internal static WindowsShadowInputDiagnostics? Start(ShadowClientSession session, bool dispatcher)
    {
        try
        {
            if (!WindowsManagerSettingsStore.Current.LoggingEnabled || session.Process is null) return null;
            return new(session, dispatcher);
        }
        catch (Exception error)
        {
            WindowsShadowWorkspace.Audit(session, "inputdiag-unavailable", "initialization", error);
            return null;
        }
    }

    internal void UpdateContext(IntPtr viewer, IntPtr host, IntPtr workspace, bool selected, bool visible, string reason)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        var context = new Context(viewer, host, workspace, selected, visible);
        Volatile.Write(ref _context, context);
        if (_markers.Count < 32) _markers.Enqueue(new(DateTimeOffset.UtcNow, reason, context));
    }

    private void Tick(object? state)
    {
        if (Interlocked.Exchange(ref _busy, 1) != 0) return;
        try
        {
            lock (_gate)
            {
                if (Volatile.Read(ref _disposed) != 0) return;
                if (!WindowsManagerSettingsStore.Current.LoggingEnabled)
                {
                    _before.Clear(); _pending.Clear(); _previous = null;
                    while (_markers.TryDequeue(out _)) { }
                    return;
                }
                if (_process.HasExited) { Add("stop", new { reason = "client-exited" }); Flush(); Dispose(); return; }
                var now = _clock.ElapsedMilliseconds;
                var context = Volatile.Read(ref _context);
                if (context.Viewer != IntPtr.Zero && ShadowClientWindows.BelongsTo(context.Viewer, _process))
                    _viewer = context.Viewer;
                else if (!ShadowClientWindows.BelongsTo(_viewer, _process))
                {
                    _viewer = IntPtr.Zero;
                    if (now >= _nextDiscovery)
                    {
                        _nextDiscovery = now + 1000;
                        _viewer = ShadowClientWindows.Find(_process);
                    }
                }

                var sample = Capture(context, now);
                string? trigger = null;
                while (_markers.TryDequeue(out var marker))
                {
                    Add("context", new
                    {
                        marker.Utc, marker.Reason, viewer = Hex(marker.Context.Viewer),
                        host = Hex(marker.Context.Host), workspace = Hex(marker.Context.Workspace),
                        marker.Context.Selected, marker.Context.Visible
                    });
                    trigger = "context";
                    _nextGeometry = 0;
                }
                if (_previous is { } old)
                {
                    var related = sample.Related || old.Related;
                    if (related && sample.Buttons != old.Buttons) trigger = "mouse-button-state";
                    else if (related && (sample.Foreground != old.Foreground || sample.ClientGui != old.ClientGui ||
                        sample.ForegroundGui != old.ForegroundGui || sample.WorkspaceGui != old.WorkspaceGui ||
                        sample.Clip != old.Clip || sample.Related != old.Related)) trigger = "focus-capture-or-clip";
                    else if (related && sample.CursorOk && old.CursorOk && now - old.Milliseconds < 150 &&
                        (Math.Abs((long)sample.X - old.X) >= 96 || Math.Abs((long)sample.Y - old.Y) >= 96))
                        trigger = "large-cursor-delta";
                }

                if (now >= _nextGeometry)
                {
                    _nextGeometry = now + 500;
                    var geometry = new
                    {
                        context.Selected, context.Visible,
                        viewer = Describe(_viewer), host = Describe(context.Host), workspace = Describe(context.Workspace),
                        rdpChildren = DescribeRdpChildren(),
                        virtualScreen = new[] { GetSystemMetrics(76), GetSystemMetrics(77), GetSystemMetrics(78), GetSystemMetrics(79) },
                        swappedButtons = GetSystemMetrics(23),
                        observerDpi = ObserverDpi()
                    };
                    var signature = JsonSerializer.Serialize(geometry);
                    if (signature != _geometry)
                    {
                        _geometry = signature;
                        Add("geometry", geometry);
                        trigger ??= "geometry";
                    }
                }
                if (now >= _nextHeartbeat)
                {
                    _nextHeartbeat = now + 10000;
                    Add("heartbeat", new { viewer = Hex(_viewer), context.Selected, context.Visible });
                    Emit(sample); // Idle heartbeats do not start a 600ms input burst.
                }
                if (trigger is not null)
                {
                    foreach (var before in _before) Emit(before);
                    Add("trigger", new { reason = trigger, sequence = sample.Sequence });
                    _burstUntil = now + 600;
                }
                if (now <= _burstUntil) Emit(sample);
                _before.Enqueue(sample);
                while (_before.Count > 12) _before.Dequeue();
                _previous = sample;
                if (now >= _nextFlush || _pending.Count >= 128) { _nextFlush = now + 500; Flush(); }
            }
        }
        catch (Exception error)
        {
            // Diagnostics must not break an observer or its UI.
            try { lock (_gate) { Add("error", new { type = error.GetType().Name }); Flush(); } } catch { }
            Dispose();
        }
        finally { Volatile.Write(ref _busy, 0); }
    }

    private Sample Capture(Context context, long now)
    {
        var cursorOk = GetCursorPos(out var cursor);
        var physicalOk = GetPhysicalCursorPos(out var physical);
        var local = cursor;
        var localOk = cursorOk && _viewer != IntPtr.Zero && ScreenToClient(_viewer, ref local);
        var foreground = GetForegroundWindow();
        GetWindowThreadProcessId(foreground, out var foregroundPid);
        var under = cursorOk ? WindowFromPoint(cursor) : IntPtr.Zero;
        GetWindowThreadProcessId(under, out var underPid);
        var thread = _viewer == IntPtr.Zero ? 0 : GetWindowThreadProcessId(_viewer, out _);
        var workspaceThread = context.Workspace == IntPtr.Zero ? 0 : GetWindowThreadProcessId(context.Workspace, out _);
        var buttons = (GetAsyncKeyState(1) < 0 ? 1 : 0) | (GetAsyncKeyState(2) < 0 ? 2 : 0) |
            (GetAsyncKeyState(4) < 0 ? 4 : 0);
        return new(++_sequence, now, DateTimeOffset.UtcNow, cursorOk, cursor.X, cursor.Y,
            physicalOk ? physical.X : null, physicalOk ? physical.Y : null,
            localOk ? local.X : null, localOk ? local.Y : null, buttons,
            Hex(foreground), foregroundPid, Hex(under), underPid,
            thread == 0 ? null : ReadGui(thread), ReadGui(0),
            workspaceThread == 0 ? null : ReadGui(workspaceThread),
            GetClipCursor(out var clip) ? RectText(clip) : null,
            foregroundPid == (uint)_clientPid || underPid == (uint)_clientPid ||
            context.Selected == true && foregroundPid == (uint)Environment.ProcessId);
    }

    private void Emit(Sample sample)
    {
        if (sample.Sequence <= _lastWritten) return;
        _lastWritten = sample.Sequence;
        Add("input", sample);
    }

    private void Add(string kind, object data)
    {
        _pending.Add(JsonSerializer.Serialize(new
        {
            utc = DateTimeOffset.UtcNow, build = "hf18-inputready-1", managerPid = Environment.ProcessId,
            clientPid = _clientPid, targetSession = _target, probe = _probe, dispatcher = _dispatcher, kind, data
        }));
    }

    private void Flush()
    {
        if (_pending.Count == 0) return;
        var text = string.Join(Environment.NewLine, _pending) + Environment.NewLine;
        _pending.Clear();
        if (!WindowsManagerSettingsStore.Current.LoggingEnabled) return;
        lock (FileSync)
        {
            var directory = WindowsManagerAudit.DirectoryPath;
            Directory.CreateDirectory(directory);
            var path = Path.Combine(directory, $"shadow-input-{DateTime.UtcNow:yyyyMMdd}-{Environment.ProcessId}.jsonl");
            var size = File.Exists(path) ? new FileInfo(path).Length : 0;
            var bytes = Encoding.UTF8.GetByteCount(text);
            if (bytes > MaxSegmentBytes)
            {
                WindowsManagerAudit.Write("session.shadow.inputdiag-oversize", "single-batch-exceeds-4MiB", pid: _clientPid);
                return;
            }
            if (size + bytes > MaxSegmentBytes)
            {
                // Only this manager process/date pair is rotated. Previous captures are not touched.
                var previous = Path.Combine(directory,
                    $"shadow-input-{DateTime.UtcNow:yyyyMMdd}-{Environment.ProcessId}.previous.jsonl");
                if (File.Exists(previous)) File.Delete(previous);
                if (File.Exists(path)) File.Move(path, previous);
                WindowsManagerAudit.Write("session.shadow.inputdiag-rotate", "two-4MiB-segments", pid: _clientPid);
            }
            File.AppendAllText(path, text, new UTF8Encoding(false));
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _timer.Dispose();
        // Never wait for file I/O on the WPF dispatcher.
        _ = Task.Run(() =>
        {
            try { lock (_gate) { Add("stop", new { reason = "observer-disposed" }); Flush(); } } catch { }
        });
    }

    private static string Hex(IntPtr value) => "0x" + value.ToInt64().ToString("X");
    private static string RectText(RECT r) => $"{r.Left},{r.Top},{r.Right},{r.Bottom}";

    private static Gui ReadGui(uint thread)
    {
        var info = new GUITHREADINFO { Size = (uint)Marshal.SizeOf<GUITHREADINFO>() };
        var ok = GetGUIThreadInfo(thread, ref info);
        var error = ok ? 0 : Marshal.GetLastWin32Error();
        return new(ok, thread, info.Flags, Hex(info.Active), Hex(info.Focus), Hex(info.Capture), error);
    }

    private static object? Describe(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero || !ShadowClientWindows.IsWindow(hwnd)) return null;
        var thread = GetWindowThreadProcessId(hwnd, out var pid);
        var name = new StringBuilder(128);
        GetClassName(hwnd, name, name.Capacity);
        var rectOk = GetWindowRect(hwnd, out var rect);
        var clientOk = GetClientRect(hwnd, out var client);
        var origin = new POINT();
        var originOk = ClientToScreen(hwnd, ref origin);
        uint? dpi = null;
        int? awareness = null;
        try { dpi = GetDpiForWindow(hwnd); awareness = GetAwarenessFromDpiAwarenessContext(GetWindowDpiAwarenessContext(hwnd)); }
        catch (EntryPointNotFoundException) { }
        return new
        {
            hwnd = Hex(hwnd), pid, thread, className = name.ToString(), parent = Hex(GetParent(hwnd)),
            root = Hex(GetAncestor(hwnd, 2)), visible = IsWindowVisible(hwnd), enabled = IsWindowEnabled(hwnd),
            rect = rectOk ? RectText(rect) : null, client = clientOk ? RectText(client) : null,
            origin = originOk ? $"{origin.X},{origin.Y}" : null, dpi, awareness,
            style = GetStyle(hwnd, -16), extendedStyle = GetStyle(hwnd, -20)
        };
    }

    private object?[] DescribeRdpChildren()
    {
        var children = new List<object?>();
        if (_viewer == IntPtr.Zero) return children.ToArray();
        EnumChildWindows(_viewer, (hwnd, _) =>
        {
            GetWindowThreadProcessId(hwnd, out var pid);
            if (pid != (uint)_clientPid) return true;
            var name = new StringBuilder(128);
            GetClassName(hwnd, name, name.Capacity);
            if (name.ToString() is "UIMainClass" or "UIContainerClass" or "IHWindowClass" or "OPWindowClass")
                children.Add(Describe(hwnd));
            return children.Count < 16;
        }, IntPtr.Zero);
        return children.ToArray();
    }

    private static int? ObserverDpi()
    {
        try { return GetAwarenessFromDpiAwarenessContext(GetThreadDpiAwarenessContext()); }
        catch (EntryPointNotFoundException) { return null; }
    }

    private static string GetStyle(IntPtr hwnd, int index) =>
        "0x" + (IntPtr.Size == 8 ? GetWindowLongPtr(hwnd, index).ToInt64() : GetWindowLong(hwnd, index)).ToString("X");

    [StructLayout(LayoutKind.Sequential)] private struct POINT { public int X, Y; }
    [StructLayout(LayoutKind.Sequential)] private struct RECT { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)]
    private struct GUITHREADINFO
    {
        public uint Size, Flags;
        public IntPtr Active, Focus, Capture, MenuOwner, MoveSize, Caret;
        public RECT CaretRect;
    }
    private delegate bool EnumWindowCallback(IntPtr hwnd, IntPtr parameter);
    [DllImport("user32.dll")] private static extern bool EnumChildWindows(IntPtr parent, EnumWindowCallback callback, IntPtr parameter);
    [DllImport("user32.dll")] private static extern bool GetCursorPos(out POINT point);
    [DllImport("user32.dll")] private static extern bool GetPhysicalCursorPos(out POINT point);
    [DllImport("user32.dll")] private static extern bool GetClipCursor(out RECT rect);
    [DllImport("user32.dll")] private static extern short GetAsyncKeyState(int key);
    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] private static extern IntPtr WindowFromPoint(POINT point);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool GetGUIThreadInfo(uint thread, ref GUITHREADINFO info);
    [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr hwnd, out RECT rect);
    [DllImport("user32.dll")] private static extern bool GetClientRect(IntPtr hwnd, out RECT rect);
    [DllImport("user32.dll")] private static extern bool ScreenToClient(IntPtr hwnd, ref POINT point);
    [DllImport("user32.dll")] private static extern bool ClientToScreen(IntPtr hwnd, ref POINT point);
    [DllImport("user32.dll")] private static extern IntPtr GetParent(IntPtr hwnd);
    [DllImport("user32.dll")] private static extern IntPtr GetAncestor(IntPtr hwnd, uint flags);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] private static extern bool IsWindowEnabled(IntPtr hwnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetClassName(IntPtr hwnd, StringBuilder name, int count);
    [DllImport("user32.dll")] private static extern uint GetDpiForWindow(IntPtr hwnd);
    [DllImport("user32.dll")] private static extern IntPtr GetWindowDpiAwarenessContext(IntPtr hwnd);
    [DllImport("user32.dll")] private static extern IntPtr GetThreadDpiAwarenessContext();
    [DllImport("user32.dll")] private static extern int GetAwarenessFromDpiAwarenessContext(IntPtr context);
    [DllImport("user32.dll")] private static extern int GetSystemMetrics(int index);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongW")] private static extern int GetWindowLong(IntPtr hwnd, int index);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")] private static extern IntPtr GetWindowLongPtr(IntPtr hwnd, int index);
}
