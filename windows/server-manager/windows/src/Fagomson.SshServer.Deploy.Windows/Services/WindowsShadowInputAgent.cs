using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record ShadowGuardJob(string ActorSid, int ParentPid, long ParentStarted, int OriginSession,
    long OriginLogon, string TargetSid, int TargetSession, long TargetLogon, int ViewerPid, long ViewerStarted);
internal sealed record ShadowGuardBounds(int Left, int Top, int Width, int Height, int Monitors);
internal sealed record ShadowGuardMessage(string State, int Pid = 0, long Started = 0, ShadowGuardBounds? Bounds = null, string? Error = null);
internal sealed record ShadowGuardCommand(string Kind, int X = 0, int Y = 0, int Code = 0, int Scan = 0, int Flags = 0, int Data = 0);

// Single local authenticated channel; no listener on TCP, stored input, passwords or startup trigger.
internal sealed class ShadowGuardChannel : IDisposable
{
    private readonly NamedPipeServerStream _pipe;
    private readonly CancellationTokenSource _stop = new();
    private readonly BlockingCollection<ShadowGuardCommand> _commands = new(128);
    private readonly TaskCompletionSource<bool> _armed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _disposed;
    internal ShadowGuardBounds Bounds { get; }
    internal bool IsAlive => Volatile.Read(ref _disposed) == 0;
    internal event Action<string>? Ended;
    private ShadowGuardChannel(NamedPipeServerStream pipe, ShadowGuardBounds bounds) { _pipe = pipe; Bounds = bounds; }

    internal static async Task<ShadowGuardChannel> StartAsync(ShadowClientSession session)
    {
        using var identity = WindowsIdentity.GetCurrent();
        using var parent = Process.GetCurrentProcess();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("Input guard requires an elevated Windows administrator panel.");
        WindowsShadowInputAgent.RequireTrustedPayload(identity.User!.Value);
        var origin = WindowsLegacyShadowBridge.ReadSessions().Single(item => item.Id == parent.SessionId);
        if (session.Process is null || session.Target.WtsId is not > 0 || origin.State != 0)
            throw new InvalidOperationException("The administrator or target session is not active.");
        var job = new ShadowGuardJob(identity.User.Value, parent.Id, parent.StartTime.ToUniversalTime().Ticks,
            parent.SessionId, origin.LogonTime, session.Sid, session.Target.WtsId.Value, session.Target.LogonTime,
            session.Process.Id, session.Process.StartTime.ToUniversalTime().Ticks);
        WindowsShadowInputAgent.ValidateJob(job);
        var name = "Fagomson.InputGuard." + Guid.NewGuid().ToString("N");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        using var registration = await Task.Run(() => WindowsShadowInputAgent.RegisterBroker(name, job));
        int child;
        long childStarted;
        using (var broker = WindowsLegacyShadowBridge.NewPipe(name))
        {
            registration.Start();
            await broker.WaitForConnectionAsync(deadline.Token);
            WindowsShadowInputAgent.CheckSystemPeer(broker, 0);
            await WindowsLegacyShadowBridge.Send(broker, job, deadline.Token);
            var response = await WindowsLegacyShadowBridge.Receive<ShadowGuardMessage>(broker, deadline.Token);
            if (response.State != "agent-started" || response.Pid <= 0 || response.Started <= 0)
                throw new IOException(response.Error ?? "The input agent was not started.");
            child = response.Pid; childStarted = response.Started;
        }
        var pipe = WindowsLegacyShadowBridge.NewPipe(name);
        try
        {
            await pipe.WaitForConnectionAsync(deadline.Token);
            var peer = WindowsShadowInputAgent.CheckSystemPeer(pipe, job.TargetSession);
            if (peer != child || !WindowsLegacyShadowBridge.IsAlive(child, childStarted))
                throw new UnauthorizedAccessException("Input agent process identity changed.");
            await WindowsLegacyShadowBridge.Send(pipe, job, deadline.Token);
            var ready = await WindowsLegacyShadowBridge.Receive<ShadowGuardMessage>(pipe, deadline.Token);
            if (ready.State != "ready" || ready.Bounds is not { Monitors: 1, Width: > 1, Height: > 1 } bounds)
                throw new IOException(ready.Error ?? "Only an unambiguous single-monitor desktop is supported by the input guard.");
            var channel = new ShadowGuardChannel(pipe, bounds);
            channel.StartPumps();
            return channel;
        }
        catch { pipe.Dispose(); throw; }
    }

    internal async Task ArmAsync()
    {
        if (!Send(new("arm"))) throw new IOException("Input guard channel closed before arming.");
        await _armed.Task.WaitAsync(TimeSpan.FromSeconds(5));
    }

    internal bool Send(ShadowGuardCommand command)
    {
        if (!IsAlive) return false;
        try { if (_commands.TryAdd(command)) return true; }
        catch (InvalidOperationException) { }
        Stop("input-queue-full-or-closed");
        return false;
    }

    private void StartPumps()
    {
        _ = Task.Run(async () =>
        {
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    using var write = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
                    write.CancelAfter(TimeSpan.FromSeconds(2));
                    await WindowsLegacyShadowBridge.Send(_pipe, new ShadowGuardCommand("heartbeat"), write.Token);
                    var until = Environment.TickCount64 + 250;
                    while (Environment.TickCount64 < until && !_stop.IsCancellationRequested)
                    {
                        if (_commands.TryTake(out var command, 10))
                            await WindowsLegacyShadowBridge.Send(_pipe, command, write.Token);
                    }
                }
            }
            catch (Exception error) { Stop(error.Message); }
        });
        _ = Task.Run(async () =>
        {
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    using var read = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
                    read.CancelAfter(TimeSpan.FromSeconds(5));
                    var message = await WindowsLegacyShadowBridge.Receive<ShadowGuardMessage>(_pipe, read.Token);
                    if (message.State == "armed") _armed.TrySetResult(true);
                    else if (message.State is "released" or "error") { Stop(message.Error ?? message.State); return; }
                }
            }
            catch (Exception error) { Stop(error.Message); }
        });
    }

    private void Stop(string reason)
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _armed.TrySetException(new IOException(reason));
        _stop.Cancel();
        _commands.CompleteAdding();
        _pipe.Dispose();
        Ended?.Invoke(reason);
    }

    public void Dispose() => Stop("administrator-released");
}

internal static class WindowsShadowInputAgent
{
    private const string SystemSid = "S-1-5-18";

    internal sealed class BrokerRegistration : IDisposable
    {
        private readonly string _name;
        internal BrokerRegistration(string name) => _name = name;
        internal void Start()
        {
            dynamic scheduler = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")!)!;
            dynamic? folder = null, task = null, running = null;
            try { scheduler.Connect(); folder = scheduler.GetFolder("\\"); task = folder.GetTask(_name); running = task.Run(null); }
            finally { Release(running, task, folder, scheduler); }
        }
        public void Dispose()
        {
            dynamic scheduler = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")!)!;
            dynamic? folder = null;
            try { scheduler.Connect(); folder = scheduler.GetFolder("\\"); folder.DeleteTask(_name, 0); }
            catch { /* No trigger exists; the broker and its agent have independent deadlines. */ }
            finally { Release(folder, scheduler); }
        }
    }

    internal static BrokerRegistration RegisterBroker(string pipe, ShadowGuardJob job)
    {
        var name = "Fagomson-InputGuard-" + pipe["Fagomson.InputGuard.".Length..];
        dynamic scheduler = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")!)!;
        dynamic? folder = null, definition = null, task = null, action = null;
        try
        {
            scheduler.Connect(); folder = scheduler.GetFolder("\\"); definition = scheduler.NewTask(0);
            definition.RegistrationInfo.Description = "Temporary Fagomson input guard broker. No triggers. No stored credentials.";
            definition.Principal.UserId = SystemSid; definition.Principal.LogonType = 5; definition.Principal.RunLevel = 1;
            definition.Settings.Enabled = true; definition.Settings.AllowDemandStart = true;
            definition.Settings.DisallowStartIfOnBatteries = false; definition.Settings.StopIfGoingOnBatteries = false;
            definition.Settings.ExecutionTimeLimit = "PT10M";
            action = definition.Actions.Create(0); action.Path = WindowsLegacyShadowBridge.HelperPath;
            action.WorkingDirectory = AppContext.BaseDirectory;
            action.Arguments = "--input-broker " + pipe + " " + job.ParentPid + " " + job.ParentStarted;
            task = folder.RegisterTaskDefinition(name, definition, 2, SystemSid, null, 5, "D:P(A;;FA;;;SY)(A;;FA;;;BA)");
            return new BrokerRegistration(name);
        }
        finally { Release(action, task, definition, folder, scheduler); }
    }

    private static void Release(params object?[] values)
    {
        foreach (var value in values) if (value is not null && Marshal.IsComObject(value)) Marshal.FinalReleaseComObject(value);
    }

    internal static void RequireTrustedPayload(string actorSid)
    {
        WindowsProtectedStorage.RequireInstallationPayload(AppContext.BaseDirectory, actorSid);
        if (!File.Exists(WindowsLegacyShadowBridge.HelperPath)) throw new FileNotFoundException("ShadowHost is missing.");
    }

    internal static void ValidateJob(ShadowGuardJob job)
    {
        WindowsManagerOwnership.RequireActorAccountAccess(job.ActorSid, job.TargetSid);
        if (job.TargetSession <= 0 || job.TargetSession == job.OriginSession || job.TargetLogon <= 0 || job.OriginLogon <= 0 ||
            !WindowsLegacyShadowBridge.IsAlive(job.ParentPid, job.ParentStarted) ||
            !WindowsLegacyShadowBridge.IsAlive(job.ViewerPid, job.ViewerStarted))
            throw new UnauthorizedAccessException("Input guard controller or observer identity changed.");
        var sessions = WindowsLegacyShadowBridge.ReadSessions();
        var actor = sessions.SingleOrDefault(item => item.Id == job.OriginSession);
        var target = sessions.SingleOrDefault(item => item.Id == job.TargetSession);
        using var viewer = Process.GetProcessById(job.ViewerPid);
        if (actor is not { State: 0 } || actor.Sid != job.ActorSid || actor.LogonTime != job.OriginLogon ||
            target is not { State: 0 } || target.Sid != job.TargetSid || target.LogonTime != job.TargetLogon ||
            viewer.SessionId != job.OriginSession || ProcessSid(job.ParentPid) != job.ActorSid ||
            !(ProcessPath(job.ParentPid).Equals(Path.Combine(AppContext.BaseDirectory, "Fagomson.SSH.Server.Manager.exe"), StringComparison.OrdinalIgnoreCase) ||
              ProcessPath(job.ParentPid).Equals(Path.Combine(AppContext.BaseDirectory, "Fagomson.SSH.Server.Deploy.exe"), StringComparison.OrdinalIgnoreCase)) ||
            !ProcessPath(job.ViewerPid).Equals(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "mstsc.exe"), StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Input guard requires the original active administrator, user logon and owned native observer.");
    }

    internal static int CheckSystemPeer(NamedPipeServerStream pipe, int session)
    {
        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out var pid)) throw new Win32Exception(Marshal.GetLastWin32Error());
        using var process = Process.GetProcessById(checked((int)pid));
        if (process.SessionId != session || ProcessSid(process.Id) != SystemSid ||
            !ProcessPath(process.Id).Equals(WindowsLegacyShadowBridge.HelperPath, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Unexpected input guard peer.");
        return process.Id;
    }

    internal static string ProcessSid(int pid)
    {
        using var process = Process.GetProcessById(pid);
        if (!OpenProcessToken(process.Handle, 8, out var token)) throw new Win32Exception(Marshal.GetLastWin32Error());
        try { using var identity = new WindowsIdentity(token); return identity.User!.Value; }
        finally { CloseHandle(token); }
    }

    internal static string ProcessPath(int pid)
    {
        var process = OpenProcess(0x1000, false, pid);
        if (process == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var path = new StringBuilder(32768); var size = path.Capacity;
            if (!QueryFullProcessImageNameW(process, 0, path, ref size)) throw new Win32Exception(Marshal.GetLastWin32Error());
            return path.ToString();
        }
        finally { CloseHandle(process); }
    }

    internal static int Run(string[] args)
    {
        if (args.Length != 4 || !args[1].StartsWith("Fagomson.InputGuard.", StringComparison.Ordinal) ||
            !Guid.TryParseExact(args[1]["Fagomson.InputGuard.".Length..], "N", out _) ||
            !int.TryParse(args[2], out var parent) || !long.TryParse(args[3], out var started)) return 2;
        using var identity = WindowsIdentity.GetCurrent();
        if (identity.User?.Value != SystemSid) return 3;
        using var pipe = new NamedPipeClientStream(".", args[1], PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            pipe.ConnectAsync(15000, timeout.Token).GetAwaiter().GetResult();
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out var server) || server != parent ||
                !WindowsLegacyShadowBridge.IsAlive(parent, started)) throw new UnauthorizedAccessException("Unexpected input guard controller.");
            var job = WindowsLegacyShadowBridge.Receive<ShadowGuardJob>(pipe, timeout.Token).GetAwaiter().GetResult();
            if (job.ParentPid != parent || job.ParentStarted != started) throw new UnauthorizedAccessException("Input guard job changed.");
            ValidateJob(job);
            if (args[0] == "--input-broker")
            {
                RequireTrustedPayload(job.ActorSid);
                var agent = CreateAgent(args, job.TargetSession);
                WindowsLegacyShadowBridge.Send(pipe, agent, timeout.Token).GetAwaiter().GetResult();
                return 0;
            }
            using var own = Process.GetCurrentProcess();
            if (own.SessionId != job.TargetSession) throw new UnauthorizedAccessException("Input guard agent started in another session.");
            return ServeAgent(pipe, job);
        }
        catch (Exception error)
        {
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(1));
                WindowsLegacyShadowBridge.Send(pipe, new ShadowGuardMessage("error", Error: error.Message), timeout.Token).GetAwaiter().GetResult();
            }
            catch { }
            return 1;
        }
    }

internal static ShadowGuardMessage CreateAgent(string[] args, int session, string role = "--input-agent", Action<string>? diagnostic = null)
    {
        diagnostic?.Invoke("token-open");
        using var self = Process.GetCurrentProcess();
        if (!OpenProcessToken(self.Handle, 0xF01FF, out var token)) throw new Win32Exception(Marshal.GetLastWin32Error());
        IntPtr primary = IntPtr.Zero;
        try
        {
            foreach (var privilege in new[] { "SeTcbPrivilege", "SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege" })
            { diagnostic?.Invoke("privilege-" + privilege); EnablePrivilege(token, privilege); }
            diagnostic?.Invoke("token-duplicate-and-session");
            if (!DuplicateTokenEx(token, 0xF01FF, IntPtr.Zero, 2, 1, out primary) ||
                !SetTokenInformation(primary, 12, ref session, sizeof(int))) throw new Win32Exception(Marshal.GetLastWin32Error());
            diagnostic?.Invoke("process-create");
            var startup = new Startup { Size = Marshal.SizeOf<Startup>(), Desktop = @"winsta0\default" };
            if (role is not ("--input-agent" or "--record-agent")) throw new ArgumentException("Unknown helper role.");
            var command = new StringBuilder("\"" + WindowsLegacyShadowBridge.HelperPath + "\" " + role + " " + args[1] + " " + args[2] + " " + args[3]);
            if (!CreateProcessAsUserW(primary, WindowsLegacyShadowBridge.HelperPath, command, IntPtr.Zero, IntPtr.Zero, false,
                0x01000000 | 0x08000000, IntPtr.Zero, AppContext.BaseDirectory, ref startup, out var process))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not start the selected-session input agent.");
            try
            {
                diagnostic?.Invoke("process-identity");
                using var child = Process.GetProcessById(process.Pid);
                return new("agent-started", child.Id, child.StartTime.ToUniversalTime().Ticks);
            }
            finally { CloseHandle(process.Thread); CloseHandle(process.Process); }
        }
        finally { if (primary != IntPtr.Zero) CloseHandle(primary); CloseHandle(token); }
    }

    private static void EnablePrivilege(IntPtr token, string name)
    {
        if (!LookupPrivilegeValueW(null, name, out var luid)) throw new Win32Exception(Marshal.GetLastWin32Error());
        var privilege = new TokenPrivilege { Count = 1, Luid = luid, Attributes = 2 };
        if (!AdjustTokenPrivileges(token, false, ref privilege, 0, IntPtr.Zero, IntPtr.Zero) || Marshal.GetLastWin32Error() != 0)
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Required input guard privilege is unavailable.");
    }

    private static ShadowGuardBounds DesktopBounds() => new(GetSystemMetrics(76), GetSystemMetrics(77), GetSystemMetrics(78), GetSystemMetrics(79), GetSystemMetrics(80));

    private static bool DefaultDesktop()
    {
        var desktop = OpenInputDesktop(0, false, 1);
        if (desktop == IntPtr.Zero) return false;
        try
        {
            var name = new StringBuilder(128);
            return GetUserObjectInformationW(desktop, 2, name, name.Capacity * 2, out _) && name.ToString().Equals("Default", StringComparison.OrdinalIgnoreCase);
        }
        finally { CloseDesktop(desktop); }
    }

    private static int ServeAgent(NamedPipeClientStream pipe, ShadowGuardJob job)
    {
        using var gate = new Mutex(false, @"Global\Fagomson.Shadow.InputGuard." + job.TargetSession);
        var held = false;
        try { held = gate.WaitOne(0); } catch (AbandonedMutexException) { held = true; }
        if (!held) throw new IOException("This target session already has an input guard.");
        using var stop = new CancellationTokenSource();
        using var commands = new BlockingCollection<ShadowGuardCommand>(128);
        var bounds = DesktopBounds();
        if (bounds.Monitors != 1 || bounds.Width <= 1 || bounds.Height <= 1 || !DefaultDesktop())
        { gate.ReleaseMutex(); throw new IOException("The input guard requires one monitor and the default interactive desktop."); }
        long heartbeat = Environment.TickCount64;
        long progress = heartbeat;
        var done = 0;
        var blocked = false;
        var keys = new Dictionary<int, ShadowGuardCommand>();
        var buttons = new HashSet<(int Code, int Data)>();
        var reader = Task.Run(async () =>
        {
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    var command = await WindowsLegacyShadowBridge.Receive<ShadowGuardCommand>(pipe, stop.Token);
                    if (command.Kind == "heartbeat") Volatile.Write(ref heartbeat, Environment.TickCount64);
                    else if (!commands.TryAdd(command)) throw new IOException("Input command queue overflow.");
                }
            }
            catch { commands.CompleteAdding(); }
        });
        // A different thread cannot undo BlockInput. If the blocking thread hangs,
        // exit this owned helper so Windows releases the blocking thread's lease.
        _ = Task.Run(async () =>
        {
            while (Volatile.Read(ref done) == 0)
            {
                await Task.Delay(250);
                if (Volatile.Read(ref done) == 0 && (Environment.TickCount64 - Volatile.Read(ref heartbeat) > 5000 ||
                    Environment.TickCount64 - Volatile.Read(ref progress) > 5000 || !WindowsLegacyShadowBridge.IsAlive(job.ParentPid, job.ParentStarted)))
                    Environment.Exit(24);
            }
        });
        try
        {
            Reply(new("ready", Bounds: bounds));
            var begin = Environment.TickCount64;
            long checkedAt = 0, repliedAt = 0;
            while (!commands.IsCompleted && Environment.TickCount64 - begin < 300000 &&
                Environment.TickCount64 - Volatile.Read(ref heartbeat) <= 5000)
            {
                Volatile.Write(ref progress, Environment.TickCount64);
                if (Environment.TickCount64 - checkedAt >= 500)
                {
                    ValidateJob(job);
                    if (DesktopBounds() != bounds || !DefaultDesktop()) break;
                    checkedAt = Environment.TickCount64;
                }
                if (commands.TryTake(out var command, 50))
                {
                    if (command.Kind == "arm")
                    {
                        if (blocked) throw new IOException("Input guard already armed.");
                        if (!BlockInput(true)) throw new Win32Exception(Marshal.GetLastWin32Error(), "Windows did not grant input blocking.");
                        blocked = true;
                        Reply(new("armed"));
                    }
                    else if (command.Kind == "release") break;
                    else if (blocked) Inject(command, keys, buttons);
                    else throw new IOException("Input was sent before the guard was armed.");
                }
                if (Environment.TickCount64 - repliedAt >= 500) { Reply(new("alive")); repliedAt = Environment.TickCount64; }
            }
            return 0;
        }
        finally
        {
            // All SendInput calls and unblocking execute on this same thread.
            if (blocked)
            {
                try
                {
                    foreach (var key in keys.Values.ToArray()) Inject(key with { Flags = key.Flags | 2 }, keys, buttons);
                    foreach (var button in buttons.ToArray()) Inject(new("mouse", Code: button.Code + 1, Data: button.Data), keys, buttons);
                }
                finally { BlockInput(false); }
            }
            Volatile.Write(ref done, 1);
            stop.Cancel();
            try { Reply(new("released")); } catch { }
            gate.ReleaseMutex();
        }

        void Reply(ShadowGuardMessage message)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            WindowsLegacyShadowBridge.Send(pipe, message, timeout.Token).GetAwaiter().GetResult();
        }
    }

    private static void Inject(ShadowGuardCommand command, Dictionary<int, ShadowGuardCommand> keys, HashSet<(int Code, int Data)> buttons)
    {
        var input = new Input();
        if (command.Kind == "key")
        {
            if (command.Code is < 1 or > 254 || command.Scan is < 0 or > 65535 || (command.Flags & ~3) != 0)
                throw new IOException("Invalid input key packet.");
            input.Type = 1;
            input.Data.Keyboard = new KeyboardInput
            {
                VirtualKey = command.Scan == 0 ? (ushort)command.Code : (ushort)0, Scan = (ushort)command.Scan,
                Flags = (uint)command.Flags | (command.Scan == 0 ? 0u : 8u)
            };
            if ((command.Flags & 2) != 0) keys.Remove(command.Code); else keys[command.Code] = command;
        }
        else if (command.Kind == "move")
        {
            if (command.X is < 0 or > 65535 || command.Y is < 0 or > 65535) throw new IOException("Invalid input pointer packet.");
            input.Data.Mouse = new MouseInput { X = command.X, Y = command.Y, Flags = 0x8000 | 0x4000 | 1 };
        }
        else if (command.Kind == "mouse")
        {
            var flags = command.Code switch { 0 => 2u, 1 => 4u, 2 => 8u, 3 => 16u, 4 => 32u, 5 => 64u,
                6 => 128u, 7 => 256u, 8 => 0x800u, 9 => 0x1000u, _ => throw new IOException("Invalid input mouse packet.") };
            if (command.Code is 6 or 7 && command.Data is not (1 or 2)) throw new IOException("Invalid X button.");
            input.Data.Mouse = new MouseInput { Flags = flags, Data = unchecked((uint)command.Data) };
            if (command.Code < 8)
            {
                var data = command.Code is 6 or 7 ? command.Data : 0;
                if ((command.Code & 1) == 0) buttons.Add((command.Code, data));
                else buttons.Remove((command.Code - 1, data));
            }
        }
        else throw new IOException("Unknown input command.");
        if (SendInput(1, [input], Marshal.SizeOf<Input>()) != 1) throw new Win32Exception(Marshal.GetLastWin32Error(), "Input injection failed.");
    }

    [StructLayout(LayoutKind.Sequential)] private struct Luid { public uint Low; public int High; }
    [StructLayout(LayoutKind.Sequential)] private struct TokenPrivilege { public int Count; public Luid Luid; public uint Attributes; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct Startup
    {
        public int Size; public string? Reserved, Desktop, Title; public int X, Y, Width, Height, XChars, YChars;
        public uint Fill, Flags; public ushort Show, ReservedBytes; public IntPtr ReservedData, Input, Output, Error;
    }
    [StructLayout(LayoutKind.Sequential)] private struct ProcessInfo { public IntPtr Process, Thread; public int Pid, Tid; }
    [StructLayout(LayoutKind.Sequential)] private struct Input { public uint Type; public InputData Data; }
    [StructLayout(LayoutKind.Explicit)] private struct InputData
    {
        [FieldOffset(0)] public MouseInput Mouse;
        [FieldOffset(0)] public KeyboardInput Keyboard;
    }
    [StructLayout(LayoutKind.Sequential)] private struct MouseInput { public int X, Y; public uint Data, Flags, Time; public UIntPtr Extra; }
    [StructLayout(LayoutKind.Sequential)] private struct KeyboardInput { public ushort VirtualKey, Scan; public uint Flags, Time; public UIntPtr Extra; }
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetNamedPipeClientProcessId(IntPtr pipe, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetNamedPipeServerProcessId(IntPtr pipe, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, StringBuilder path, ref int size);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr attributes, int level, int type, out IntPtr primary);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool SetTokenInformation(IntPtr token, int kind, ref int value, int length);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool LookupPrivilegeValueW(string? system, string name, out Luid luid);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool AdjustTokenPrivileges(IntPtr token, bool disable, ref TokenPrivilege state, int length, IntPtr previous, IntPtr returned);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool CreateProcessAsUserW(IntPtr token, string application, StringBuilder command,
        IntPtr processAttributes, IntPtr threadAttributes, bool inherit, uint flags, IntPtr environment, string directory, ref Startup startup, out ProcessInfo process);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool BlockInput([MarshalAs(UnmanagedType.Bool)] bool block);
    [DllImport("user32.dll", SetLastError = true)] private static extern uint SendInput(uint count, Input[] inputs, int size);
    [DllImport("user32.dll")] private static extern int GetSystemMetrics(int index);
    [DllImport("user32.dll", SetLastError = true)] private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool GetUserObjectInformationW(IntPtr handle, int index, StringBuilder value, int length, out int required);
    [DllImport("user32.dll")] private static extern bool CloseDesktop(IntPtr desktop);
}
