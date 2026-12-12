using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;
using Fagomson.SshServer.Deploy.Windows.Controls;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// Administrator-session hooks route only the active owned viewport to the agent.
// They do not identify user-vs-Shadow injection flags in the target session.
internal sealed class WindowsShadowInputGuard : IDisposable
{
    private readonly ShadowClientSession _session;
    private readonly ShadowClientHost _host;
    private readonly IntPtr _owner;
    private readonly ShadowGuardChannel _channel;
    private readonly Hook _mouseCallback, _keyboardCallback;
    private readonly DispatcherTimer _watch = new(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(200) };
    private readonly HashSet<int> _keys = new();
    private readonly HashSet<int> _buttons = new();
    private IntPtr _mouse, _keyboard;
    private bool _focused, _disposed;
    private long _lastMove;
    private ShadowInputGeometry? _armedGeometry;
    private readonly string _diagnosticId;
    private string _diagnosticPhase = "geometry";
    internal bool IsArmed { get; private set; }

    private WindowsShadowInputGuard(ShadowClientSession session, ShadowClientHost host, Window owner, ShadowGuardChannel channel, string diagnosticId)
    {
        _session = session; _host = host; _owner = new WindowInteropHelper(owner).Handle; _channel = channel;
        _diagnosticId = diagnosticId;
        _mouseCallback = Mouse; _keyboardCallback = Keyboard;
        _channel.Ended += reason => Application.Current.Dispatcher.BeginInvoke(new Action(() => Release(reason)));
        _watch.Tick += (_, _) =>
        {
            if (!_session.IsRunning || !_host.IsVisible || !_host.IsAttached || !_channel.IsAlive || !Geometry(out _)) Release("observer-or-geometry-changed");
        };
    }

    internal static async Task<WindowsShadowInputGuard> StartAsync(ShadowClientSession session,
        ShadowClientHost host, Window owner, string? diagnosticId = null)
    {
        var attempt = Guid.TryParseExact(diagnosticId, "N", out _) ? diagnosticId! : Guid.NewGuid().ToString("N");
        WindowsShadowInputGuardDiagnostics.State(session, attempt, "channel-start", "requested");
        ShadowGuardChannel channel;
        try { channel = await ShadowGuardChannel.StartAsync(session); }
        catch (Exception error)
        {
            WindowsShadowInputGuardDiagnostics.Failure(session, attempt, "channel-start", error);
            throw;
        }
        var guard = new WindowsShadowInputGuard(session, host, owner, channel, attempt);
        var phase = "geometry-preflight";
        try
        {
            WindowsShadowInputGuardDiagnostics.State(session, attempt, phase,
                "hostVisible=" + host.IsVisible + ";hostAttached=" + host.IsAttached);
            if (!host.IsVisible || !guard.Geometry(out var geometry, phase))
                throw new InvalidOperationException("The native viewport cannot be mapped safely to the target desktop. Use a single monitor and matching desktop proportions.");
            guard._armedGeometry = geometry;
            phase = "hooks-install";
            var module = GetModuleHandleW(null);
            guard._mouse = SetWindowsHookExW(14, guard._mouseCallback, module, 0);
            guard._keyboard = SetWindowsHookExW(13, guard._keyboardCallback, module, 0);
            if (guard._mouse == IntPtr.Zero || guard._keyboard == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            phase = "agent-arm";
            WindowsShadowInputGuardDiagnostics.State(session, attempt, phase, "requested");
            await channel.ArmAsync();
            phase = "geometry-after-arm";
            WindowsShadowInputGuardDiagnostics.State(session, attempt, phase,
                "disposed=" + guard._disposed + ";hostVisible=" + host.IsVisible + ";viewerRunning=" + session.IsRunning);
            if (guard._disposed || !host.IsVisible || !session.IsRunning || !guard.Geometry(out _, phase))
                throw new IOException("Input guard closed or viewport scale changed during setup.");
            guard.IsArmed = true;
            guard._watch.Start();
            WindowsShadowWorkspace.Audit(session, "input-geometry", geometry.Description);
            WindowsShadowInputGuardDiagnostics.State(session, attempt, "armed", "leaseSeconds=5;maxSeconds=300");
            return guard;
        }
        catch (Exception error)
        {
            WindowsShadowInputGuardDiagnostics.Failure(session, attempt, phase, error);
            guard.Dispose(); throw;
        }
    }

    private bool Foreground() => GetAncestor(GetForegroundWindow(), 2) == _owner;

    private bool Geometry(out ShadowInputGeometry geometry, string? diagnosticPhase = null)
    {
        geometry = null!;
        if (_session.Process is not { } process)
        {
            if (diagnosticPhase is not null)
                WindowsShadowInputGuardDiagnostics.State(_session, _diagnosticId, diagnosticPhase, "viewer-process-missing");
            return false;
        }
        if (diagnosticPhase is not null) _diagnosticPhase = diagnosticPhase;
        Action<ShadowInputGeometryProbe>? report = diagnosticPhase is null ? null : DiagnoseGeometry;
        if (!ShadowInputGeometry.TryCapture(process, _session.ClientWindow, _host.DiagnosticContainer,
            _channel.Bounds, out geometry, report)) return false;
        if (_armedGeometry is null || geometry.HasSameScaleAs(_armedGeometry)) return true;
        if (diagnosticPhase is not null)
        {
            WindowsShadowInputGuardDiagnostics.State(_session, _diagnosticId, diagnosticPhase, "armed-scale-changed");
            WindowsShadowInputGuardDiagnostics.State(_session, _diagnosticId, "armed-reference", _armedGeometry.Description);
        }
        return false;
    }

    private void DiagnoseGeometry(ShadowInputGeometryProbe probe) =>
        WindowsShadowInputGuardDiagnostics.Geometry(_session, _diagnosticId, _diagnosticPhase, probe);

    private IntPtr Mouse(int code, IntPtr message, IntPtr data)
    {
        if (code < 0 || !IsArmed || _disposed || !_host.IsVisible || !Foreground())
            return CallNextHookEx(_mouse, code, message, data);
        if (!Geometry(out var geometry))
        {
            RequestRelease("viewport-scale-or-geometry-changed");
            return CallNextHookEx(_mouse, code, message, data);
        }
        var packet = Marshal.PtrToStructure<MousePacket>(data);
        var inside = geometry.Contains(packet.Point.X, packet.Point.Y);
        var action = message.ToInt64() switch
        {
            0x201 => 0, 0x202 => 1, 0x204 => 2, 0x205 => 3, 0x207 => 4, 0x208 => 5,
            0x20B => 6, 0x20C => 7, 0x20A => 8, 0x20E => 9, _ => -1
        };
        if (!inside && _buttons.Count == 0)
        {
            if (action is 0 or 2 or 4 or 6) _focused = false;
            return CallNextHookEx(_mouse, code, message, data);
        }
        var (x, y) = geometry.Normalize(packet.Point.X, packet.Point.Y);
        if (action >= 0 || Environment.TickCount64 - _lastMove >= 20)
        {
            _lastMove = Environment.TickCount64;
            if (!_channel.Send(new("move", x, y))) RequestRelease("input-channel-closed");
        }
        if (action >= 0)
        {
            if (action < 8)
            {
                if ((action & 1) == 0) { _buttons.Add(action); _focused = true; }
                else _buttons.Remove(action - 1);
            }
            var mouseData = action is 8 or 9 ? unchecked((short)(packet.Data >> 16)) : action is 6 or 7 ? (int)(packet.Data >> 16) : 0;
            if (!_channel.Send(new("mouse", Code: action, Data: mouseData))) RequestRelease("input-channel-closed");
            return new IntPtr(1);
        }
        // Keep the administrator's local cursor free. Native target input is
        // blocked there; authoritative target movement comes from the agent.
        return CallNextHookEx(_mouse, code, message, data);
    }

    private IntPtr Keyboard(int code, IntPtr message, IntPtr data)
    {
        if (code < 0 || _disposed) return CallNextHookEx(_keyboard, code, message, data);
        var packet = Marshal.PtrToStructure<KeyPacket>(data);
        var up = (packet.Flags & 0x80) != 0;
        if (up) _keys.Remove((int)packet.Key); else _keys.Add((int)packet.Key);
        if (IsArmed && !up && packet.Key == 0x7B && _keys.Any(key => key is 17 or 162 or 163) && _keys.Any(key => key is 16 or 160 or 161))
        {
            RequestRelease("emergency-hotkey");
            return new IntPtr(1);
        }
        if (!IsArmed || !_focused || !_host.IsVisible || !Foreground()) return CallNextHookEx(_keyboard, code, message, data);
        if (!Geometry(out _))
        {
            RequestRelease("viewport-scale-or-geometry-changed");
            return new IntPtr(1);
        }
        if (!_channel.Send(new("key", Code: (int)packet.Key, Scan: (int)packet.Scan, Flags: (up ? 2 : 0) | ((packet.Flags & 1) != 0 ? 1 : 0))))
            RequestRelease("input-channel-closed");
        return new IntPtr(1);
    }

    private void RequestRelease(string reason) => Application.Current.Dispatcher.BeginInvoke(new Action(() => Release(reason)));

    private void Release(string reason)
    {
        if (_disposed) return;
        Dispose();
        WindowsShadowWorkspace.Audit(_session, "input-guard-released", reason);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true; IsArmed = false; _watch.Stop();
        if (_mouse != IntPtr.Zero) UnhookWindowsHookEx(_mouse);
        if (_keyboard != IntPtr.Zero) UnhookWindowsHookEx(_keyboard);
        _mouse = _keyboard = IntPtr.Zero;
        _channel.Dispose();
    }

    private delegate IntPtr Hook(int code, IntPtr message, IntPtr data);
    [StructLayout(LayoutKind.Sequential)] private struct Point { public int X, Y; }
    [StructLayout(LayoutKind.Sequential)] private struct MousePacket { public Point Point; public uint Data, Flags, Time; public UIntPtr Extra; }
    [StructLayout(LayoutKind.Sequential)] private struct KeyPacket { public uint Key, Scan, Flags, Time; public UIntPtr Extra; }
    [DllImport("user32.dll", SetLastError = true)] private static extern IntPtr SetWindowsHookExW(int kind, Hook callback, IntPtr module, uint thread);
    [DllImport("user32.dll")] private static extern bool UnhookWindowsHookEx(IntPtr hook);
    [DllImport("user32.dll")] private static extern IntPtr CallNextHookEx(IntPtr hook, int code, IntPtr message, IntPtr data);
    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] private static extern IntPtr GetAncestor(IntPtr hwnd, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr GetModuleHandleW(string? name);
}
