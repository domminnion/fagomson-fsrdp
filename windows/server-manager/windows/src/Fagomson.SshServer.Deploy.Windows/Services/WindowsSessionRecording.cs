using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record ObservationJob(string Id, string ActorSid, int ParentPid, long ParentStarted,
    int OriginSession, long OriginLogon, string User, string TargetSid, int TargetSession, long TargetLogon,
    bool NoConsent, bool ConsentGranted);
internal sealed record ObservationState(ObservationJob Job, int Pid, long Started, string State,
    bool Detached, DateTimeOffset CheckedAt, long Bytes, int Segments, string Error = "");
internal sealed record ObservationCommand(string Kind);

internal static class WindowsSessionRecording
{
    internal static string Root => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "Fagomson", "SSHServerManager", "Recordings");
    internal static string DirectoryFor(string id)
    {
        if (!Guid.TryParseExact(id, "N", out _)) throw new ArgumentException("Invalid observation identity.");
        return Path.Combine(Root, id);
    }
    internal static string PipeFor(string id) => "Fagomson.Recording.Control." + Path.GetFileName(DirectoryFor(id));
    private static readonly SemaphoreSlim Operations = new(1, 1);
    internal static Task<IReadOnlyList<ObservationState>> GetJobsAsync() => Task.Run(GetJobs);

    private static IReadOnlyList<ObservationState> GetJobs()
    {
        var diagnostic = new RecordingDiagnosticAttempt("list");
        try
        {
            WindowsManagerOwnership.RequirePanelAccess();
            diagnostic.Mark("manager.list.storage", false);
            if (!Directory.Exists(Root)) return [];
            WindowsProtectedStorage.EnsureDirectory(Root);
            using var actor = WindowsIdentity.GetCurrent();
            var results = new List<ObservationState>();
            diagnostic.Mark("manager.list.status-files", false);
            foreach (var directory in Directory.EnumerateDirectories(Root).Take(128))
            {
                if (!Guid.TryParseExact(Path.GetFileName(directory), "N", out _)) continue;
                var path = Path.Combine(directory, "status.json");
                if (!File.Exists(path)) continue;
                WindowsProtectedStorage.RequireFile(path);
                if (new FileInfo(path).Length > 65536) throw new IOException("Invalid observation status size.");
                using var input = WindowsProtectedStorage.OpenRead(path, allowAtomicReplacement: true);
                var state = JsonSerializer.Deserialize<ObservationState>(input);
                if (state is null || state.Job.ActorSid != actor.User?.Value ||
                    !DirectoryFor(state.Job.Id).Equals(directory, StringComparison.OrdinalIgnoreCase)) continue;
                if (state.State == "failed") WindowsRecordingDiagnostics.ReportStored(state);
                if (state.State is "stopped" or "failed" || !WindowsLegacyShadowBridge.IsAlive(state.Pid, state.Started)) continue;
                diagnostic.Mark("manager.list.process-identity", false);
                using var process = Process.GetProcessById(state.Pid);
                if (process.SessionId != state.Job.TargetSession ||
                    WindowsShadowInputAgent.ProcessSid(state.Pid) != "S-1-5-18" ||
                    !WindowsShadowInputAgent.ProcessPath(state.Pid).Equals(WindowsLegacyShadowBridge.HelperPath,
                        StringComparison.OrdinalIgnoreCase)) continue;
                results.Add(state);
            }
            return results;
        }
        catch (Exception error) { throw diagnostic.Fail(error); }
    }

    internal static async Task StartAsync(string user, string sid, WindowsSessionEntry selected, bool noConsent,
        RecordingDiagnosticAttempt? diagnostic = null)
    {
        diagnostic ??= new RecordingDiagnosticAttempt("start", user: user, sid: sid);
        diagnostic.Mark("manager.operation-gate");
        await Operations.WaitAsync();
        try
        {
            WindowsRecordingDiagnostics.EnvironmentDetails(diagnostic);
            diagnostic.Detail("selection", "session=" + selected.WtsId + ";logon=" + selected.LogonTime + ";noConsent=" + noConsent);
            diagnostic.Mark("manager.list-active");
            if ((await GetJobsAsync()).Count > 0)
                throw new InvalidOperationException("Stop the current observation before starting another one.");
            diagnostic.Mark("manager.validate-administrator");
            using var identity = WindowsIdentity.GetCurrent();
            using var parent = Process.GetCurrentProcess();
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                throw new UnauthorizedAccessException("An elevated administrator is required.");
            diagnostic.Mark("manager.payload-check");
            WindowsShadowInputAgent.RequireTrustedPayload(identity.User!.Value);
            diagnostic.Mark("manager.validate-target");
            var target = await Task.Run(() => WindowsSessionShadowService.ValidateTarget(user, sid, selected, false, noConsent));
            diagnostic.Mark("manager.consent");
            var approved = noConsent || await Task.Run(() => RequestConsent(user, target.WtsId!.Value));
            if (!approved) throw new OperationCanceledException("The user declined recording or did not answer.");
            diagnostic.Mark("manager.validate-target-after-consent");
            target = await Task.Run(() => WindowsSessionShadowService.ValidateTarget(user, sid, selected, false, noConsent));
            diagnostic.Mark("manager.validate-origin");
            var origin = WindowsLegacyShadowBridge.ReadSessions().Single(item => item.Id == parent.SessionId);
            var job = new ObservationJob(diagnostic.Id, identity.User.Value, parent.Id,
                parent.StartTime.ToUniversalTime().Ticks, parent.SessionId, origin.LogonTime,
                user, sid, target.WtsId!.Value, target.LogonTime, noConsent, approved);
            var name = "Fagomson.Recording." + job.Id;
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            diagnostic.Mark("manager.scheduler-register");
            using var registration = await Task.Run(() => WindowsSessionRecorder.RegisterBroker(name, job));
            ShadowGuardMessage agent;
            diagnostic.Mark("manager.pipe-broker-create");
            using (var pipe = WindowsLegacyShadowBridge.NewPipe(name))
            {
                diagnostic.Mark("manager.scheduler-start");
                registration.Start();
                diagnostic.Mark("manager.pipe-broker-connect");
                await pipe.WaitForConnectionAsync(deadline.Token);
                diagnostic.Mark("manager.pipe-broker-identity");
                WindowsShadowInputAgent.CheckSystemPeer(pipe, 0);
                diagnostic.Mark("manager.pipe-broker-bootstrap");
                await WindowsLegacyShadowBridge.Send(pipe, job, deadline.Token);
                agent = await WindowsLegacyShadowBridge.Receive<ShadowGuardMessage>(pipe, deadline.Token);
                if (agent.State != "agent-started")
                    throw diagnostic.Remote(agent.Error ?? "RecorderFailure");
            }
            diagnostic.Mark("manager.pipe-agent-create");
            using (var pipe = WindowsLegacyShadowBridge.NewPipe(name))
            {
                diagnostic.Mark("manager.pipe-agent-connect");
                await pipe.WaitForConnectionAsync(deadline.Token);
                diagnostic.Mark("manager.pipe-agent-identity");
                var pid = WindowsShadowInputAgent.CheckSystemPeer(pipe, job.TargetSession);
                if (pid != agent.Pid || !WindowsLegacyShadowBridge.IsAlive(pid, agent.Started))
                    throw new UnauthorizedAccessException("Recorder process identity changed.");
                diagnostic.Mark("manager.pipe-agent-bootstrap");
                await WindowsLegacyShadowBridge.Send(pipe, job, deadline.Token);
                var ready = await WindowsLegacyShadowBridge.Receive<ObservationState>(pipe, deadline.Token);
                if (ready.State is not ("recording" or "paused-idle" or "paused-session"))
                    throw diagnostic.Remote(ready.Error.Length > 0 ? ready.Error : "RecorderFailure");
            }
            diagnostic.Mark("manager.ready");
            WindowsManagerAudit.Write("observation.start", "session=" + job.TargetSession + ";idleSeconds=60;id=" + job.Id, user, sid);
        }
        catch (Exception error) { throw diagnostic.Fail(error); }
        finally { Operations.Release(); }
    }

    internal static async Task<ObservationState> CommandAsync(ObservationState state, string kind)
    {
        if (kind is not ("status" or "stop" or "detach")) throw new ArgumentException("Invalid recorder command.");
        var diagnostic = new RecordingDiagnosticAttempt(kind, id: state.Job.Id, user: state.Job.User, sid: state.Job.TargetSid);
        try
        {
            WindowsManagerOwnership.RequireAccountAccess(state.Job.TargetSid);
            diagnostic.Mark("manager.command.process-identity");
            if (!WindowsLegacyShadowBridge.IsAlive(state.Pid, state.Started)) return state with { State = "stopped" };
            diagnostic.Mark("manager.command.pipe-create");
            using var pipe = new NamedPipeClientStream(".", PipeFor(state.Job.Id), PipeDirection.InOut, PipeOptions.Asynchronous);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(kind == "stop" ? 30 : 8));
            diagnostic.Mark("manager.command.pipe-connect");
            await pipe.ConnectAsync(5000, deadline.Token);
            diagnostic.Mark("manager.command.pipe-identity");
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out var pid) ||
                pid != state.Pid || !WindowsLegacyShadowBridge.IsAlive(state.Pid, state.Started))
                throw new UnauthorizedAccessException("The observation controller changed.");
            diagnostic.Mark("manager.command.pipe-response");
            await WindowsLegacyShadowBridge.Send(pipe, new ObservationCommand(kind), deadline.Token);
            var reply = await WindowsLegacyShadowBridge.Receive<ObservationState>(pipe, deadline.Token);
            if (reply.Job != state.Job || reply.Pid != state.Pid || reply.Started != state.Started ||
                kind == "detach" && !reply.Detached || kind == "stop" && reply.State is not ("stopped" or "failed"))
                throw new IOException("The recorder did not confirm the requested state.");
            if (reply.State == "failed") WindowsRecordingDiagnostics.ReportStored(reply);
            WindowsManagerAudit.Write("observation." + kind, reply.State, state.Job.User, state.Job.TargetSid, state.Pid);
            return reply;
        }
        catch (Exception error) { throw diagnostic.Fail(error); }
    }

    internal static async Task PrepareExitAsync(bool continueRecording, IReadOnlyList<ObservationState> jobs)
    {
        foreach (var job in jobs) await CommandAsync(job, continueRecording ? "detach" : "stop");
    }

    private static bool RequestConsent(string user, int session)
    {
        var title = "Fagomson: observation and recording";
        var message = "An administrator requests video recording of your desktop session (" + user +
            "). No audio is recorded. Recording pauses after one minute without keyboard or mouse activity. Allow recording?";
        return WTSSendMessageW(IntPtr.Zero, session, title, title.Length * 2, message, message.Length * 2,
            0x00000004 | 0x00000020 | 0x00000100, 30, out var response, true) && response == 6;
    }

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WTSSendMessageW(IntPtr server, int session, string title, int titleLength,
        string message, int messageLength, uint style, int timeout, out int response,
        [MarshalAs(UnmanagedType.Bool)] bool wait);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(IntPtr pipe, out uint pid);
}
