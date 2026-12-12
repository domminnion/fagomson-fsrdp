using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// No startup trigger, password, TCP listener, or automatic restart.
// Continuing after manager exit requires an authenticated explicit detach command.
internal static class WindowsSessionRecorder
{
    private const string SystemSid = "S-1-5-18";
    internal static WindowsShadowInputAgent.BrokerRegistration RegisterBroker(string pipe, ObservationJob job)
    {
        var name = "Fagomson-Recording-" + job.Id;
        var diagnostic = new RecordingDiagnosticAttempt("start", "registration", job.Id, job.User, job.TargetSid);
        dynamic? scheduler = null, folder = null, definition = null, action = null, task = null;
        try
        {
            diagnostic.Mark("scheduler.connect");
            scheduler = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")!)!;
            scheduler.Connect();
            diagnostic.Mark("scheduler.root");
            folder = scheduler.GetFolder("\\");
            diagnostic.Mark("scheduler.definition");
            definition = scheduler.NewTask(0);
            definition.RegistrationInfo.Description = "Temporary Fagomson recording broker. No triggers or credentials.";
            diagnostic.Mark("scheduler.principal");
            definition.Principal.UserId = SystemSid; definition.Principal.LogonType = 5; definition.Principal.RunLevel = 1;
            diagnostic.Mark("scheduler.settings");
            definition.Settings.Enabled = true; definition.Settings.AllowDemandStart = true;
            definition.Settings.DisallowStartIfOnBatteries = false; definition.Settings.StopIfGoingOnBatteries = false;
            definition.Settings.ExecutionTimeLimit = "PT2M";
            diagnostic.Mark("scheduler.action");
            action = definition.Actions.Create(0); action.Path = WindowsLegacyShadowBridge.HelperPath;
            action.WorkingDirectory = AppContext.BaseDirectory;
            action.Arguments = "--record-broker " + pipe + " " + job.ParentPid + " " + job.ParentStarted;
            diagnostic.Mark("scheduler.register");
            task = folder.RegisterTaskDefinition(name, definition, 2, SystemSid, null, 5, "D:P(A;;FA;;;SY)(A;;FA;;;BA)");
            diagnostic.Mark("scheduler.handle");
            return new WindowsShadowInputAgent.BrokerRegistration(name);
        }
        catch (Exception error) { throw diagnostic.Fail(error); }
        finally
        {
            foreach (var value in new object?[] { task, action, definition, folder, scheduler })
                if (value is not null && Marshal.IsComObject(value)) Marshal.FinalReleaseComObject(value);
        }
    }

    internal static int Run(string[] args)
    {
        ObservationJob? job = null;
        if (args.Length != 4 || args[0] is not ("--record-broker" or "--record-agent") ||
            !args[1].StartsWith("Fagomson.Recording.", StringComparison.Ordinal) ||
            !Guid.TryParseExact(args[1]["Fagomson.Recording.".Length..], "N", out _) ||
            !int.TryParse(args[2], out var parent) || !long.TryParse(args[3], out var started)) return 2;
        var diagnostic = new RecordingDiagnosticAttempt("start",
            args[0] == "--record-broker" ? "helper-broker" : "helper-agent",
            args[1]["Fagomson.Recording.".Length..]);
        diagnostic.Mark("helper.validate-system");
        using var ownIdentity = WindowsIdentity.GetCurrent();
        if (ownIdentity.User?.Value != SystemSid) return 3;
        diagnostic.Mark("helper.pipe-create");
        using var pipe = new NamedPipeClientStream(".", args[1], PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
            diagnostic.Mark("helper.pipe-connect");
            pipe.ConnectAsync(20000, timeout.Token).GetAwaiter().GetResult();
            diagnostic.Mark("helper.pipe-identity");
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out var server) ||
                server != parent || !WindowsLegacyShadowBridge.IsAlive(parent, started))
                throw new UnauthorizedAccessException("Unexpected recording controller.");
            diagnostic.Mark("helper.pipe-bootstrap");
            job = WindowsLegacyShadowBridge.Receive<ObservationJob>(pipe, timeout.Token).GetAwaiter().GetResult();
            diagnostic.Target(job.User, job.TargetSid);
            WindowsRecordingDiagnostics.EnvironmentDetails(diagnostic);
            if (job.ParentPid != parent || job.ParentStarted != started ||
                args[1] != "Fagomson.Recording." + job.Id) throw new UnauthorizedAccessException("Recording job changed.");
            diagnostic.Mark("helper.validate-bootstrap");
            ValidateBootstrap(job);
            diagnostic.Mark("helper.payload-check");
            WindowsShadowInputAgent.RequireTrustedPayload(job.ActorSid);
            if (args[0] == "--record-broker")
            {
                diagnostic.Mark("helper.agent-create");
                var agent = WindowsShadowInputAgent.CreateAgent(args, job.TargetSession, "--record-agent",
                    stage => diagnostic.Mark("helper.agent." + stage));
                diagnostic.Mark("helper.agent-created");
                WindowsLegacyShadowBridge.Send(pipe, agent, timeout.Token).GetAwaiter().GetResult();
                return 0;
            }
            using var own = Process.GetCurrentProcess();
            if (own.SessionId != job.TargetSession) throw new UnauthorizedAccessException("Recording agent is in another session.");
            diagnostic.Mark("helper.agent-session");
            return Serve(pipe, job, diagnostic);
        }
        catch (Exception error)
        {
            var failure = WindowsRecordingDiagnostics.Encode(diagnostic.Fail(error).Info);
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                if (args[0] == "--record-broker")
                    WindowsLegacyShadowBridge.Send(pipe, new ShadowGuardMessage("error", Error: failure), timeout.Token).GetAwaiter().GetResult();
                else if (job is not null)
                {
                    using var own = Process.GetCurrentProcess();
                    WindowsLegacyShadowBridge.Send(pipe, new ObservationState(job, own.Id,
                        own.StartTime.ToUniversalTime().Ticks, "failed", false, DateTimeOffset.UtcNow, 0, 0,
                        failure), timeout.Token).GetAwaiter().GetResult();
                }
            }
            catch { }
            WindowsLegacyShadowBridge.HelperFailure(error, "recording");
            return 1;
        }
    }

    private static void ValidateBootstrap(ObservationJob job)
    {
        if (!Guid.TryParseExact(job.Id, "N", out _) || job.TargetSession <= 0 ||
            job.TargetSession == job.OriginSession || job.TargetLogon <= 0 || job.OriginLogon <= 0 ||
            !job.ConsentGranted || !WindowsLegacyShadowBridge.IsAlive(job.ParentPid, job.ParentStarted))
            throw new UnauthorizedAccessException("Recording authorization is incomplete.");
        var sessions = WindowsLegacyShadowBridge.ReadSessions();
        var origin = sessions.SingleOrDefault(item => item.Id == job.OriginSession);
        if (origin is not { State: 0 } || origin.Sid != job.ActorSid || origin.LogonTime != job.OriginLogon)
            throw new UnauthorizedAccessException("The original administrator session changed.");
        RequireController(job.ParentPid, job.ActorSid);
        RequireTarget(job, sessions);
    }

    private static WindowsLegacyShadowBridge.Session RequireTarget(ObservationJob job,
        IReadOnlyList<WindowsLegacyShadowBridge.Session>? sessions = null)
    {
        WindowsManagerOwnership.RequireActorAccountAccess(job.ActorSid, job.TargetSid);
        sessions ??= WindowsLegacyShadowBridge.ReadSessions();
        var target = sessions.SingleOrDefault(item => item.Id == job.TargetSession);
        var policy = WindowsShadowPolicyService.ReadEffectiveValue();
        if (target is null || target.Sid != job.TargetSid || target.LogonTime != job.TargetLogon ||
            policy == 0 || !WindowsShadowPolicyService.IsValid(policy) || job.NoConsent && policy is not (2 or 4))
            throw new UnauthorizedAccessException("Target logon or recording policy changed.");
        return target;
    }

    private static void RequireController(int pid, string actorSid)
    {
        var path = WindowsShadowInputAgent.ProcessPath(pid);
        if (WindowsShadowInputAgent.ProcessSid(pid) != actorSid ||
            !(path.Equals(Path.Combine(AppContext.BaseDirectory, "Fagomson.SSH.Server.Manager.exe"), StringComparison.OrdinalIgnoreCase) ||
              path.Equals(Path.Combine(AppContext.BaseDirectory, "Fagomson.SSH.Server.Deploy.exe"), StringComparison.OrdinalIgnoreCase)))
            throw new UnauthorizedAccessException("Unexpected recording administrator.");
        using var process = Process.GetProcessById(pid);
        // IsInRole duplicates a primary token before checking enabled group membership.
        var tokenAccess = TokenAccessLevels.Query | TokenAccessLevels.Duplicate;
        if (!OpenProcessToken(process.Handle, (uint)tokenAccess, out var token))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            using var identity = new WindowsIdentity(token);
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                throw new UnauthorizedAccessException("Recording control requires elevation.");
        }
        finally { CloseHandle(token); }
    }

    private static int Serve(NamedPipeClientStream startup, ObservationJob job, RecordingDiagnosticAttempt diagnostic)
    {
        diagnostic.Mark("helper.agent.mutex-create");
        using var gate = new Mutex(false, @"Global\Fagomson.Recording.Single");
        diagnostic.Mark("helper.agent.mutex-acquire");
        var held = false;
        try { held = gate.WaitOne(0); } catch (AbandonedMutexException) { held = true; }
        if (!held) throw new IOException("Another recording is already active.");
        using var own = Process.GetCurrentProcess();
        var directory = WindowsSessionRecording.DirectoryFor(job.Id);
        diagnostic.Mark("helper.storage-create");
        WindowsProtectedStorage.EnsureDirectory(directory);
        using var stop = new ManualResetEventSlim();
        var finished = new TaskCompletionSource<ObservationState>(TaskCreationOptions.RunContinuationsAsynchronously);
        var sync = new object();
        var current = new ObservationState(job, own.Id, own.StartTime.ToUniversalTime().Ticks,
            "paused-session", false, DateTimeOffset.UtcNow, 0, 0);
        var detached = 0;
        long progress = Environment.TickCount64;
        var done = 0;
        void Save(string state, long bytes, int segments, string error = "")
        {
            lock (sync)
            {
                current = current with { State = state, Detached = Volatile.Read(ref detached) != 0,
                    CheckedAt = DateTimeOffset.UtcNow, Bytes = bytes, Segments = segments, Error = error };
                var temporary = Path.Combine(directory, "status-" + Guid.NewGuid().ToString("N") + ".tmp");
                using (var output = WindowsProtectedStorage.CreateFile(temporary))
                    JsonSerializer.Serialize(output, current);
                File.Move(temporary, Path.Combine(directory, "status.json"), true);
            }
        }
        ObservationState Snapshot() { lock (sync) return current; }
        diagnostic.Mark("helper.command.pipe-create");
        var control = WindowsLegacyShadowBridge.NewPipe(WindowsSessionRecording.PipeFor(job.Id), job.ActorSid);
        var controlTask = Task.Run(() => ControlLoop(control, job, Snapshot,
            () => { ValidateBootstrap(job); Volatile.Write(ref detached, 1); var value = Snapshot(); Save(value.State, value.Bytes, value.Segments); },
            stop, finished));
        _ = Task.Run(async () =>
        {
            while (Volatile.Read(ref done) == 0)
            {
                await Task.Delay(1000);
                if (Volatile.Read(ref done) == 0 && Environment.TickCount64 - Volatile.Read(ref progress) > 15000)
                    Environment.Exit(81);
            }
        });
        WindowsRecordingAvi? segment = null;
        DesktopRecordingCapture? capture = null;
        StreamWriter? timeline = null;
        long bytes = 0, startedAt = 0, checkedAt = 0, statusAt = 0;
        int segments = 0;
        DateTimeOffset segmentStart = default, segmentEnd = default;
        string video = "", stateName = "paused-session", errorName = "";
        try
        {
            diagnostic.Mark("helper.status-initial");
            Save(stateName, 0, 0);
            diagnostic.Mark("helper.pipe-ready");
            using (var ready = new CancellationTokenSource(TimeSpan.FromSeconds(3)))
                WindowsLegacyShadowBridge.Send(startup, Snapshot(), ready.Token).GetAwaiter().GetResult();
            while (!stop.IsSet)
            {
                Volatile.Write(ref progress, Environment.TickCount64);
                var now = Environment.TickCount64;
                if (now - checkedAt >= 1000)
                {
                    diagnostic.Mark("helper.validate-active-target", false);
                    var target = RequireTarget(job);
                    if (Volatile.Read(ref detached) == 0)
                    {
                        if (!WindowsLegacyShadowBridge.IsAlive(job.ParentPid, job.ParentStarted)) break;
                        var origin = WindowsLegacyShadowBridge.ReadSessions().SingleOrDefault(item => item.Id == job.OriginSession);
                        if (origin is null || origin.Sid != job.ActorSid || origin.LogonTime != job.OriginLogon || origin.State != 0) break;
                    }
                    stateName = target.State == 0 && DesktopRecordingCapture.IsDefaultDesktop() ? "recording" : "paused-session";
                    if (stateName == "recording" && DesktopRecordingCapture.IdleMilliseconds() >= 60000) stateName = "paused-idle";
                    checkedAt = now;
                }
                if (stateName != "recording")
                {
                    FinishSegment();
                    capture?.Dispose(); capture = null;
                }
                else
                {
                    // Recheck the interactive desktop immediately before every capture.
                    if (!DesktopRecordingCapture.IsDefaultDesktop()) { stateName = "paused-session"; continue; }
                    diagnostic.Mark("helper.capture-open", false);
                    capture ??= new DesktopRecordingCapture();
                    if (segment is not null && (now - startedAt >= 300000 || segment.Length >= 256L * 1024 * 1024 ||
                        !capture.GeometryUnchanged())) { FinishSegment(); capture.Dispose(); capture = new DesktopRecordingCapture(); }
                    diagnostic.Mark("helper.storage-space", false);
                    if (bytes >= 16L * 1024 * 1024 * 1024 ||
                        new DriveInfo(Path.GetPathRoot(directory)!).AvailableFreeSpace < 1024L * 1024 * 1024)
                        throw new IOException("Recording storage limit reached.");
                    diagnostic.Mark("helper.capture-frame", false);
                    var jpeg = capture.Frame();
                    if (segment is null)
                    {
                        segments++;
                        video = Path.Combine(directory, "segment-" + segments.ToString("D6") + ".avi");
                        diagnostic.Mark("helper.storage-segment", false);
                        segment = new WindowsRecordingAvi(video, capture.Width, capture.Height, 5);
                        timeline = new StreamWriter(WindowsProtectedStorage.CreateFile(Path.Combine(directory,
                            "segment-" + segments.ToString("D6") + ".frames.jsonl")), new UTF8Encoding(false));
                        segmentStart = DateTimeOffset.UtcNow; startedAt = now;
                    }
                    segmentEnd = DateTimeOffset.UtcNow;
                    diagnostic.Mark("helper.storage-frame", false);
                    segment.Append(jpeg);
                    timeline!.WriteLine(JsonSerializer.Serialize(new { frame = segment.Frames - 1, utc = segmentEnd }));
                    if (segment.Frames % 5 == 0) timeline.Flush();
                }
                if (now - statusAt >= 2000)
                {
                    diagnostic.Mark("helper.status-update", false);
                    Save(stateName, bytes + (segment?.Length ?? 0), segments); statusAt = now;
                }
                stop.Wait((int)Math.Clamp(200 - (Environment.TickCount64 - now), 0, 200));
            }
        }
        catch (Exception error) { errorName = WindowsRecordingDiagnostics.Encode(diagnostic.Fail(error).Info); }
        finally
        {
            try { FinishSegment(); }
            catch (Exception error) { errorName = WindowsRecordingDiagnostics.Encode(diagnostic.Fail(error).Info); }
            capture?.Dispose();
            try { Save(errorName.Length == 0 ? "stopped" : "failed", bytes, segments, errorName); }
            catch (Exception error) { diagnostic.Mark("helper.status-final", false); _ = diagnostic.Fail(error); }
            Volatile.Write(ref done, 1);
            finished.TrySetResult(Snapshot());
            // Explicit Stop must receive its finalized acknowledgement before Main exits.
            if (stop.IsSet) { try { controlTask.Wait(TimeSpan.FromSeconds(5)); } catch { } }
            gate.ReleaseMutex();
        }
        return errorName.Length == 0 ? 0 : 1;

        void FinishSegment()
        {
            if (segment is null) return;
            diagnostic.Mark("helper.storage-finalize", false);
            var completed = segment; segment = null;
            try { completed.Dispose(); }
            finally { timeline?.Dispose(); timeline = null; }
            bytes += new FileInfo(video).Length;
            string hash;
            diagnostic.Mark("helper.storage-metadata", false);
            using (var stream = WindowsProtectedStorage.OpenRead(video))
                hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(stream));
            var metadata = new { job, file = Path.GetFileName(video), startUtc = segmentStart,
                endUtc = segmentEnd, completed.Frames, fps = 5, codec = "MJPG", audio = false, sha256 = hash,
                pauseThresholdSeconds = 60 };
            var metadataPath = Path.ChangeExtension(video, ".json");
            using var output = WindowsProtectedStorage.CreateFile(metadataPath);
            JsonSerializer.Serialize(output, metadata);
        }
    }

    private static void ControlLoop(NamedPipeServerStream first, ObservationJob job, Func<ObservationState> state,
        Action detach, ManualResetEventSlim stop, TaskCompletionSource<ObservationState> finished)
    {
        var pipe = first;
        while (!stop.IsSet && !finished.Task.IsCompleted)
        {
            try
            {
                using (pipe)
                {
                    pipe.WaitForConnection();
                    if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out var pid))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    RequireController(checked((int)pid), job.ActorSid);
                    using var request = new CancellationTokenSource(TimeSpan.FromSeconds(8));
                    var command = WindowsLegacyShadowBridge.Receive<ObservationCommand>(pipe, request.Token).GetAwaiter().GetResult();
                    ObservationState reply;
                    if (command.Kind == "detach") { detach(); reply = state(); }
                    else if (command.Kind == "stop")
                    {
                        stop.Set();
                        reply = finished.Task.WaitAsync(TimeSpan.FromSeconds(25)).GetAwaiter().GetResult();
                    }
                    else if (command.Kind == "status") reply = state();
                    else throw new UnauthorizedAccessException("Unknown recorder command.");
                    using var response = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                    WindowsLegacyShadowBridge.Send(pipe, reply, response.Token).GetAwaiter().GetResult();
                }
            }
            catch { pipe.Dispose(); }
            if (!stop.IsSet && !finished.Task.IsCompleted)
                pipe = WindowsLegacyShadowBridge.NewPipe(WindowsSessionRecording.PipeFor(job.Id), job.ActorSid);
        }
        pipe.Dispose();
    }

    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetNamedPipeServerProcessId(IntPtr pipe, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetNamedPipeClientProcessId(IntPtr pipe, out uint pid);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
}
