using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// A local RDP transport for legacy shadow. Neither RDPCheck nor its security downgrades are used.
internal static class WindowsLegacyShadowBridge
{
    internal const string TerminalPath = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
    internal const string HelperName = "Fagomson.SSH.Server.ShadowHost.exe";
    private static readonly SemaphoreSlim Preparation = new(1, 1);
    private static int _activeConnections;
    internal static bool HasOpenConnection => Volatile.Read(ref _activeConnections) > 0;
    internal static string HelperPath => Path.Combine(AppContext.BaseDirectory, HelperName);
    internal static string T(string ru, string en) => DeployLanguage.Text(ru, en);
    internal sealed record Session(int Id, int State, int Protocol, string Sid, long LogonTime);
    internal sealed record Job(string UserName, string TargetSid, WindowsSessionEntry Target, bool Control,
        bool NoConsent, string ActorSid, int ParentPid, long ParentStarted, int OriginSession,
        int HelperSession = 0, long HelperLogon = 0, bool OwnHelperSession = true);
    internal sealed record Notice(string State, string? Error = null);
    internal sealed record ViewerPresentation(Action<Process, bool> Started, Action Poll,
        Action TransitReady, Func<Task> ShadowReady, Action Stop);
    internal sealed record Configuration(int Port, int? SingleSession, int? InitialProgram);
    private static string JournalDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Fagomson", "SSHServerManager", "ShadowBridge");
    private static string JournalPath => Path.Combine(JournalDirectory, "pending.json");
    private sealed record Recovery(int Pid, long Started, string TaskName, int? Single, int? Initial,
        Session? Owned = null, string? ActorSid = null, bool SettingsRestored = false, bool CanLogoff = true);

    internal static Configuration ReadConfiguration()
    {
        if (Environment.OSVersion.Version.Major != 6 || Environment.OSVersion.Version.Minor != 1)
            throw new InvalidOperationException(T("Этот режим предназначен только для Windows 7.", "This mode is for Windows 7 only."));
        using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var service = root.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\TermService\Parameters");
        var library = Environment.ExpandEnvironmentVariables(service?.GetValue("ServiceDll") as string ?? "");
        if (!Path.GetFileName(library).Equals("rdpwrap.dll", StringComparison.OrdinalIgnoreCase) || !File.Exists(library))
            throw new InvalidOperationException(T(
                "Для Shadow из локальной консоли Windows 7 требуется установленный RDP Wrapper. Менеджер его не устанавливает.",
                "Local-console Shadow on Windows 7 requires an installed RDP Wrapper. The manager does not install it."));
        using var policy = root.OpenSubKey(WindowsShadowPolicyService.PolicyPath);
        if (ReadDword(policy, "fSingleSessionPerUser") is not (null or 0))
            throw new InvalidOperationException(T("Групповая политика запрещает параллельные сеансы одной учётной записи.",
                "Group Policy restricts this account to a single session."));
        if (ReadDword(policy, "fInheritInitialProgram") is 0)
            throw new InvalidOperationException(T("Групповая политика задаёт другую программу при входе RDP.",
                "Group Policy overrides the RDP initial program."));
        using var terminal = root.OpenSubKey(TerminalPath);
        if (ReadDword(terminal, "fDenyTSConnections") != 0)
            throw new InvalidOperationException(T("Вход RDP на этом компьютере отключён.", "RDP logon is disabled on this computer."));
        using var listener = root.OpenSubKey(TerminalPath + @"\WinStations\RDP-Tcp");
        var port = ReadDword(listener, "PortNumber");
        if (port is not (>= 1 and <= 65535)) throw new InvalidOperationException("Unknown RDP listener port.");
        var single = ReadDword(terminal, "fSingleSessionPerUser");
        var initial = ReadDword(terminal, "HonorLegacySettings");
        if (single is not (null or 0 or 1) || initial is not (null or 0 or 1))
            throw new InvalidOperationException("Unknown legacy RDP settings.");
        if ((single != 0 || initial != 1) && !WindowsShadowPolicyService.Inspect().CanEdit)
            throw new InvalidOperationException(T("Настройки управляются внешней политикой; автоматическое изменение недоступно.",
                "Settings are externally managed; automatic changes are unavailable."));
        if (!File.Exists(HelperPath)) throw new FileNotFoundException(T(
            "Служебный файл ShadowHost отсутствует. Распакуйте всю сборку менеджера в одну папку.",
            "ShadowHost is missing. Extract the complete manager release into one directory."), HelperPath);
        return new(port.Value, single, initial);
    }

    internal static string Availability()
    {
        try
        {
            using var process = Process.GetCurrentProcess();
            if (!Environment.UserInteractive || process.SessionId <= 0)
                return T("Запустите Shadow из интерактивной панели администратора, не из SSH.",
                    "Start Shadow from the interactive administrator panel, not SSH.");
            ReadConfiguration();
            return "";
        }
        catch (Exception error) { return error.Message; }
    }

    internal static int? ReadDword(RegistryKey? key, string name)
    {
        var value = key?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        if (value is null) return null;
        if (key!.GetValueKind(name) != RegistryValueKind.DWord || value is not int number)
            throw new InvalidOperationException("Unknown registry value type: " + name);
        return number;
    }

    internal static Job CreateJob(string user, string sid, WindowsSessionEntry selected, bool control, bool noConsent)
    {
        using var identity = WindowsIdentity.GetCurrent();
        using var process = Process.GetCurrentProcess();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("Administrator rights are required.");
        return new(user, sid, selected, control, noConsent, identity.User!.Value,
            process.Id, process.StartTime.ToUniversalTime().Ticks, process.SessionId);
    }

    internal static string BuildRdp(string markerDirectory, string account, int port, int width, int height, string initialProgram = "",
        bool useSavedCredentials = false, bool redirectClipboard = true)
    {
        if (port is < 1 or > 65535 || markerDirectory.IndexOfAny(['\r', '\n']) >= 0 || account.IndexOfAny(['\r', '\n']) >= 0 || initialProgram.IndexOfAny(['\r', '\n']) >= 0)
            throw new ArgumentException("Invalid RDP parameters.");
        return string.Join("\r\n", new[] {
            "full address:s:127.0.0.2:" + port, "username:s:" + account, "screen mode id:i:1",
            "desktopwidth:i:" + Math.Clamp(width, 800, 3840), "desktopheight:i:" + Math.Clamp(height, 600, 2160),
            "session bpp:i:32", "smart sizing:i:1", "displayconnectionbar:i:1", "use multimon:i:0",
            "prompt for credentials:i:" + (useSavedCredentials ? "0" : "1"), "authentication level:i:2", "enablecredsspsupport:i:1",
            "autoreconnection enabled:i:0", "redirectclipboard:i:" + (redirectClipboard ? "1" : "0"), "redirectprinters:i:0",
            "redirectcomports:i:0", "redirectsmartcards:i:0", "drivestoredirect:s:", "audiomode:i:2",
            "alternate shell:s:" + initialProgram, "shell working directory:s:" + markerDirectory, ""
        });
    }

    // The launch hook permits isolated integration tests to use a non-visible RDP ActiveX client.
    internal static async Task RunAsync(Job job, Action<string> status, CancellationToken cancellation,
        Func<string, IDisposable?>? launch = null, ViewerPresentation? presentation = null)
    {
        if (launch is null && !Environment.UserInteractive) throw new InvalidOperationException("Interactive desktop required.");
        using var gate = new Mutex(false, @"Global\Fagomson.LegacyShadowBridge");
        var held = false;
        var preparationHeld = false;
        Interlocked.Increment(ref _activeConnections);
        Lease? lease = null;
        Session? owned = null;
        IDisposable? viewer = null;
        string? rdp = null;
        string? markerDirectory = null;
        Exception? failure = null;
        var cleanup = new List<string>();
        var helperCleanupComplete = true;
        System.Windows.Window? bridgeDialog = null;
        System.Windows.WindowState? dialogState = null;
        var phase = "prepare";
        var elapsed = Stopwatch.StartNew();
        var viewerWindowObserved = false;
        var shadowEstablished = false;
        var ownsHelperSession = false;
        string? lastDiscovery = null;
        long nextDiscoveryLog = 0;
        void ReportPhase(string value)
        {
            phase = value;
            WindowsManagerAudit.Write("session.shadow.bridge.phase", value + ";elapsedMs=" + elapsed.ElapsedMilliseconds,
                job.UserName, job.TargetSid, job.ParentPid);
        }
        void CleanupError(string step, Exception error)
        {
            cleanup.Add(error.Message);
            WindowsManagerCrashLog.WriteOperationFailure("shadow.bridge.cleanup." + step, error);
            var native = error is Win32Exception win32 ? ";win32=" + win32.NativeErrorCode : "";
            WindowsManagerAudit.Write("session.shadow.bridge.cleanup.step",
                "step=" + step + ";helper=" + (owned?.Id ?? 0) + ";hresult=" + error.HResult + native,
                job.UserName, job.TargetSid, job.ParentPid, error.GetType().Name);
        }
        void CheckViewer()
        {
            presentation?.Poll();
            if (shadowEstablished || viewer is not Process nativeViewer) return;
            nativeViewer.Refresh();
            if (nativeViewer.HasExited)
            {
                // A process that handed the launch to another mstsc instance is
                // not proof of a closed viewer. Only track an observed window.
                if (!viewerWindowObserved) return;
                throw new IOException(T(
                    "Служебное окно RDP закрылось до подключения Shadow. Этап сбоя записан в журнал менеджера.",
                    "The helper RDP window closed before Shadow connected. The failed phase was recorded in the manager log."));
            }
            viewerWindowObserved |= nativeViewer.MainWindowHandle != IntPtr.Zero;
        }
        try
        {
            ReportPhase("prepare-wait");
            status(T("Ожидаем подготовку транзитного входа...", "Waiting to prepare transit logon..."));
            await Preparation.WaitAsync(cancellation);
            preparationHeld = true;
            var gateWait = Stopwatch.StartNew();
            while (!held)
            {
                cancellation.ThrowIfCancellationRequested();
                try { held = gate.WaitOne(0); } catch (AbandonedMutexException) { held = true; }
                if (held) break;
                if (gateWait.Elapsed >= TimeSpan.FromMinutes(3))
                    throw new TimeoutException(T("Другой менеджер ещё подготавливает транзитный вход W7.",
                        "Another manager is still preparing W7 transit logon."));
                await Task.Delay(150, cancellation);
            }
            ReportPhase("prepare");
            Recover();
            var config = ReadConfiguration();
            var useSavedCredentials = launch is null && WindowsLegacyTransitCredentialStore.CanAutoLogin(config.Port);
            var initialSessions = ReadSessions().ToArray();
            var existing = initialSessions.Select(s => s.Id).ToHashSet();
            var born = DateTime.UtcNow.ToFileTimeUtc();
            var token = "Fagomson.Shadow." + Guid.NewGuid().ToString("N");
            var taskName = "Fagomson-Shadow-" + token.Substring("Fagomson.Shadow.".Length);
            lease = new Lease(config, taskName);
            using var worker = NewPipe(token + ".worker");
            using var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            connectTimeout.CancelAfter(TimeSpan.FromMinutes(3));
            var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Fagomson", "SSHServerManager", "ShadowConnections");
            PrivateDirectory(directory, job.ActorSid);
            rdp = Path.Combine(directory, "Shadow-" + Guid.NewGuid().ToString("N") + ".rdp");
            markerDirectory = Path.Combine(directory, "Session-" + Guid.NewGuid().ToString("N"));
            PrivateDirectory(markerDirectory, job.ActorSid);
            using var identity = WindowsIdentity.GetCurrent();
            // Keep the normal administrator desktop, as in the working W7 transit path.
            // ShadowHost must not replace the RDP logon shell.
            File.WriteAllText(rdp, BuildRdp(markerDirectory, identity.Name, config.Port, 1280, 800,
                useSavedCredentials: useSavedCredentials, redirectClipboard: job.Control), Encoding.Unicode);
            status(useSavedCredentials ? T("Запускаем транзитный RDP-сеанс с сохранёнными данными...",
                "Starting the transit RDP session with saved credentials...") :
                T("Войдите в открывшемся окне RDP под учётной записью администратора: ",
                    "Sign in to the RDP window as administrator: ") + identity.Name);
            ReportPhase("viewer-start");
            viewer = launch is null ? Process.Start(new ProcessStartInfo(
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "mstsc.exe"), "\"" + rdp + "\"")
                { UseShellExecute = false, WindowStyle = useSavedCredentials ? ProcessWindowStyle.Hidden : ProcessWindowStyle.Normal }) : launch(rdp);
            if (launch is null && viewer is Process startedViewer) presentation?.Started(startedViewer, useSavedCredentials);
            ReportPhase("login-wait");
            while (owned is null)
            {
                connectTimeout.Token.ThrowIfCancellationRequested();
                CheckViewer();
                var sessions = ReadSessions();
                if (launch is not null)
                {
                    // Preserve the isolated integration hook; production never guesses by username.
                    var candidates = sessions.Where(item => IsNewHelper(item, job, existing, born) &&
                        HasSessionMarker(item.Id, markerDirectory)).ToArray();
                    if (candidates.Length > 1) throw new IOException("More than one RDP session has this connection marker.");
                    owned = candidates.SingleOrDefault();
                    ownsHelperSession = owned is not null;
                }
                else if (viewer is Process transitViewer)
                {
                    // W7 leaves WTSWorkingDirectory empty for a normal Explorer logon.
                    // Correlate the server-side session endpoint with this exact mstsc TCP socket.
                    var flows = WindowsLegacyTransitConnection.ReadViewerFlows(transitViewer, config.Port);
                    var eligible = sessions.Where(item => item.Id > 0 && item.Id != job.OriginSession &&
                        item.Id != job.Target.WtsId && item.Protocol == 2 && item.State == 0 &&
                        item.Sid == job.ActorSid && item.LogonTime > 0).ToArray();
                    var matches = new List<Session>();
                    var queryErrors = new List<string>();
                    foreach (var candidate in eligible)
                    {
                        if (WindowsLegacyTransitConnection.TryReadSessionEndpoint(candidate.Id, out var endpoint, out var reason))
                        {
                            if (flows.Any(flow => flow.Client == endpoint)) matches.Add(candidate);
                        }
                        else queryErrors.Add(candidate.Id + ":" + reason);
                    }
                    var discovery = "viewerPid=" + transitViewer.Id + ";flows=" + flows.Count +
                        ";eligible=" + eligible.Length + ";matches=" + matches.Count +
                        ";queryErrors=" + string.Join(",", queryErrors.Take(4));
                    if (discovery != lastDiscovery || elapsed.ElapsedMilliseconds >= nextDiscoveryLog)
                    {
                        WindowsManagerAudit.Write("session.shadow.bridge.discovery", discovery,
                            job.UserName, job.TargetSid, job.ParentPid);
                        lastDiscovery = discovery;
                        nextDiscoveryLog = elapsed.ElapsedMilliseconds + 5000;
                    }
                    if (matches.Count > 1)
                        throw new IOException("More than one administrator session matches the owned RDP transport.");
                    owned = matches.SingleOrDefault();
                    if (owned is not null)
                    {
                        var existed = initialSessions.Any(item => item.Id == owned.Id &&
                            item.Sid == owned.Sid && item.LogonTime == owned.LogonTime);
                        // Reconnect may retain an old ID. Bind its transport, but never claim its desktop for logoff.
                        ownsHelperSession = !existed && owned.LogonTime >= born - TimeSpan.FromSeconds(10).Ticks;
                    }
                }
                if (owned is null) await Task.Delay(300, connectTimeout.Token);
            }
            ReportPhase("session-bind");
            WindowsManagerAudit.Write("session.shadow.bridge.logon", "verified;helperSession=" + owned.Id +
                ";proof=" + (launch is null ? "owned-tcp-endpoint" : "integration-marker") +
                ";cleanup=" + (ownsHelperSession ? "logoff-new-helper" : "preserve-existing-desktop"),
                job.UserName, job.TargetSid, job.ParentPid);
            lease.BindSession(owned, job.ActorSid, ownsHelperSession);
            job = job with { HelperSession = owned.Id, HelperLogon = owned.LogonTime, OwnHelperSession = ownsHelperSession };
            // The requested login has completed: restore global settings immediately, not at the end of shadow.
            lease.RestoreSettings();
            // Only logon preparation changes global RDP settings. Established
            // transits have independent recovery records and can remain open.
            gate.ReleaseMutex(); held = false;
            Preparation.Release(); preparationHeld = false;
            presentation?.TransitReady();
            status(T("Вспомогательный сеанс создан. Подключаем Shadow...", "Helper session created. Connecting Shadow..."));
            ReportPhase("worker-start");
            StartTask(taskName, job.ActorSid, owned.Id, token, job);
            ReportPhase("worker-wait");
            var workerConnection = worker.WaitForConnectionAsync(connectTimeout.Token);
            while (!workerConnection.IsCompleted)
            {
                connectTimeout.Token.ThrowIfCancellationRequested();
                CheckViewer();
                await Task.Delay(300, connectTimeout.Token);
            }
            await workerConnection;
            var workerPeer = Peer(worker);
            if (workerPeer.SessionId != owned.Id) throw new IOException("Helper started in an unexpected session.");
            ReportPhase("worker-bind");
            await Send(worker, job, connectTimeout.Token);
            ReportPhase("shadow-wait");
            for (;;)
            {
                CheckViewer();
                using var heartbeat = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
                heartbeat.CancelAfter(TimeSpan.FromSeconds(15));
                var notice = await Receive<Notice>(worker, heartbeat.Token);
                if (notice.State == "error") throw new InvalidOperationException(notice.Error);
                if (notice.State == "ended") { ReportPhase("ended"); break; }
                if (notice.State == "shadowing")
                {
                    shadowEstablished = true;
                    if (phase != "shadow-active")
                    {
                        if (presentation is not null) await presentation.ShadowReady();
                        ReportPhase("shadow-active");
                    }
                    if (presentation is null && bridgeDialog is null && System.Windows.Application.Current is { } application)
                    {
                        bridgeDialog = application.Windows.OfType<LegacyShadowBridgeWindow>().FirstOrDefault(window => window.IsLoaded);
                        if (bridgeDialog is not null)
                        {
                            dialogState = bridgeDialog.WindowState;
                            bridgeDialog.WindowState = System.Windows.WindowState.Minimized;
                        }
                    }
                    status(T("Shadow подключён. Для возврата: Ctrl+Shift+F12. Для полного выхода закройте окно RDP.",
                        "Shadow connected. Return: Ctrl+Shift+F12. To exit, close the RDP window."));
                }
                else if (notice.State == "starting")
                    status(T("Windows запускает Shadow; при необходимости ожидается согласие пользователя.",
                        "Windows is starting Shadow; user consent may be pending."));
            }
        }
        catch (Exception error)
        {
            failure = error;
            if (error is not OperationCanceledException || !cancellation.IsCancellationRequested)
                WindowsManagerCrashLog.WriteOperationFailure("shadow.bridge." + phase, error);
            var outcome = error is OperationCanceledException && cancellation.IsCancellationRequested ? "cancelled" : "failed";
            WindowsManagerAudit.Write("session.shadow.bridge.failure", outcome + ";phase=" + phase +
                ";elapsedMs=" + elapsed.ElapsedMilliseconds + ";hresult=" + error.HResult,
                job.UserName, job.TargetSid, job.ParentPid, error.GetType().Name);
        }
        finally
        {
            try { presentation?.Stop(); } catch (Exception e) { CleanupError("viewer-close", e); }
            if (bridgeDialog?.IsLoaded == true && dialogState.HasValue &&
                bridgeDialog.WindowState == System.Windows.WindowState.Minimized) bridgeDialog.WindowState = dialogState.Value;
            if (owned is not null && ownsHelperSession)
            {
                try
                {
                    await Task.Run(() => LogoffOwned(owned, job.ActorSid));
                    WindowsManagerAudit.Write("session.shadow.bridge.cleanup.step",
                        "step=helper-logoff;helper=" + owned.Id + ";completed-or-already-absent",
                        job.UserName, job.TargetSid, job.ParentPid);
                }
                catch (Exception e)
                {
                    // The worker may already have completed this same owned logoff.
                    // Suppress a closing-race error only after WTS confirms absence.
                    try { helperCleanupComplete = !SessionExists(owned.Id); }
                    catch { helperCleanupComplete = false; }
                    if (!helperCleanupComplete) CleanupError("helper-logoff", e);
                    else WindowsManagerAudit.Write("session.shadow.bridge.cleanup.step",
                        "step=helper-logoff;helper=" + owned.Id + ";already-absent-after-race",
                        job.UserName, job.TargetSid, job.ParentPid);
                }
            }
            if (lease is not null)
            {
                try { lease.Complete(helperCleanupComplete); } catch (Exception e) { CleanupError("lease-release", e); }
            }
            if (rdp is not null)
            {
                try { File.Delete(rdp); } catch (Exception e) { CleanupError("rdp-file", e); }
            }
            if (markerDirectory is not null)
            {
                try { Directory.Delete(markerDirectory, false); } catch (DirectoryNotFoundException) { }
                catch (Exception e) { CleanupError("marker-directory", e); }
            }
            viewer?.Dispose(); // Never terminate an arbitrary mstsc process.
            WindowsManagerAudit.Write("session.shadow.bridge.cleanup", cleanup.Count == 0 ? "restored" : "incomplete",
                job.UserName, job.TargetSid, job.ParentPid);
            Interlocked.Decrement(ref _activeConnections);
            if (held) gate.ReleaseMutex();
            if (preparationHeld) Preparation.Release();
        }
        if (cleanup.Count > 0) throw new InvalidOperationException(T(
            "Shadow завершён не полностью. Проверьте вспомогательный сеанс и восстановление настроек: ",
            "Shadow cleanup is incomplete. Check the helper session and settings: ") + string.Join("; ", cleanup), failure);
        if (failure is not null)
        {
            if (failure is OperationCanceledException && cancellation.IsCancellationRequested) return;
            if (failure is OperationCanceledException)
                throw new TimeoutException(T("Не получено подтверждение этапа Shadow: ",
                    "No confirmation of the Shadow phase: ") + phase + T(
                    ". Подробности записаны в журнал менеджера.",
                    ". Details were recorded in the manager log."), failure);
            throw failure;
        }
    }

    internal static bool IsNewHelper(Session session, Job job, ISet<int> existing, long born) =>
        session.Id > 0 && session.Id != job.OriginSession && session.Id != job.Target.WtsId &&
        !existing.Contains(session.Id) && session.Protocol == 2 && session.State == 0 &&
        session.Sid == job.ActorSid && session.LogonTime >= born - TimeSpan.FromSeconds(10).Ticks;

    internal static bool HasSessionMarker(int id, string expected)
    {
        try { return string.Equals(QueryText(id, 2).TrimEnd('\\'), expected.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase); }
        catch (Win32Exception) { return false; }
    }

    internal static string InitialWorkingDirectory(int id) => QueryText(id, 2);
    internal static void RequireBootstrapDirectory(string path) => NoReparse(path);

    internal static NamedPipeServerStream NewPipe(string name, string? allowedSid = null)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var descriptor = IntPtr.Zero;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            "D:P(A;;GA;;;SY)(A;;GA;;;" + identity.User!.Value + ")" +
            (allowedSid is null ? "" : "(A;;GA;;;" + new SecurityIdentifier(allowedSid).Value + ")") +
            "S:(ML;;NW;;;ME)", 1, out descriptor, out _))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var security = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(), Descriptor = descriptor };
            var handle = CreateNamedPipeW(@"\\.\pipe\" + name, 0x40080003, 8, 1, 32768, 32768, 0, ref security);
            if (handle.IsInvalid) { var error = Marshal.GetLastWin32Error(); handle.Dispose(); throw new Win32Exception(error); }
            return new NamedPipeServerStream(PipeDirection.InOut, true, false, handle);
        }
        finally { if (descriptor != IntPtr.Zero) LocalFree(descriptor); }
    }

    internal static (int Id, int SessionId) Peer(NamedPipeServerStream pipe)
    {
        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out var pid))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        using var process = Process.GetProcessById(checked((int)pid));
        if (!string.Equals(process.MainModule?.FileName, HelperPath, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Unexpected Shadow helper executable.");
        return (process.Id, process.SessionId);
    }

    internal static async Task<int> RunHelperAsync(string[] args)
    {
        if (args.Length != 4 || args[0] != "--worker" ||
            !args[1].StartsWith("Fagomson.Shadow.", StringComparison.Ordinal) ||
            !Guid.TryParseExact(args[1].Substring("Fagomson.Shadow.".Length), "N", out _) ||
            !int.TryParse(args[2], out var parent) || !long.TryParse(args[3], out var started))
        {
            HelperFailure(new ArgumentException("Invalid helper startup arguments; count=" + args.Length), "startup");
            return 2;
        }
        const string role = "worker";
        Job? job = null;
        using var pipe = new NamedPipeClientStream(".", args[1] + "." + role,
            PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            await pipe.ConnectAsync(20000, timeout.Token);
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out var server) ||
                server != parent || !IsAlive(parent, started)) throw new UnauthorizedAccessException("Unexpected Shadow controller.");
            job = await Receive<Job>(pipe, timeout.Token);
            using var process = Process.GetCurrentProcess();
            using var identity = WindowsIdentity.GetCurrent();
            var own = ReadSessions().Single(s => s.Id == process.SessionId);
            if (job.ParentPid != parent || job.ParentStarted != started || job.ActorSid != identity.User?.Value ||
                own.Id != job.HelperSession || own.LogonTime != job.HelperLogon || own.Protocol != 2 ||
                own.Id == job.OriginSession || own.Id == job.Target.WtsId)
                throw new UnauthorizedAccessException("Unexpected Shadow session identity.");
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                throw new UnauthorizedAccessException("The Shadow helper is not elevated.");
            var launch = Task.Run(() =>
            {
                HelperProgress("worker-shadow-native-start");
                WindowsSessionShadowService.StartLegacyBridgeWorker(job);
                HelperProgress("worker-shadow-native-returned");
            });
            var seen = false;
            var shadowSamples = 0;
            var begin = DateTime.UtcNow;
            while (IsAlive(parent, started))
            {
                WindowsManagerOwnership.RequireActorAccountAccess(job.ActorSid, job.TargetSid);
                var current = ReadSessions().SingleOrDefault(s => s.Id == own.Id);
                if (launch.IsFaulted || launch.IsCanceled)
                {
                    // Before readiness, or while still shadowing, a native
                    // error is a real connection failure. After a verified
                    // Shadow has ended, preserve it as teardown diagnostics.
                    if (!seen || current is { State: 3 }) await launch;
                    HelperProgress("worker-shadow-native-ended", error: launch.Exception?.GetBaseException());
                    break;
                }
                if (current is null || current.LogonTime != own.LogonTime || current.State == 4) break;
                // The native call may remain pending during active control.
                // Confirm the bound helper's Shadow state twice rather than
                // waiting for the control call to return.
                shadowSamples = current.State == 3 ? shadowSamples + 1 : 0;
                var shadowing = shadowSamples >= 2;
                if (shadowing && !seen) HelperProgress("worker-shadow-active-confirmed");
                seen |= shadowing;
                await Send(pipe, new Notice(shadowing ? "shadowing" : "starting"), CancellationToken.None);
                if (seen && current.State == 0) break;
                if (!seen && DateTime.UtcNow - begin > TimeSpan.FromSeconds(120))
                    throw new TimeoutException(T("Windows не подтвердила запуск Shadow. Проверьте согласие пользователя и политику.",
                        "Windows did not confirm Shadow startup. Check user consent and policy."));
                await Task.Delay(500);
            }
            await Send(pipe, new Notice("ended"), CancellationToken.None);
            return 0;
        }
        catch (Exception error)
        {
            HelperFailure(error, role);
            try { if (pipe.IsConnected) await Send(pipe, new Notice("error", error.Message), CancellationToken.None); } catch { }
            return 1;
        }
        finally
        {
            if (job is not null)
            {
                // A helper may end only its own job-bound session, never the target or original desktop.
                using var process = Process.GetCurrentProcess();
                if (job.OwnHelperSession && process.SessionId == job.HelperSession &&
                    job.HelperSession != job.Target.WtsId && job.HelperSession != job.OriginSession)
                {
                    try { LogoffOwned(new(job.HelperSession, 0, 2, job.ActorSid, job.HelperLogon), job.ActorSid); }
                    catch (Exception error) { HelperProgress("worker-cleanup-error", error: error); }
                }
            }
        }
    }

    internal static void HelperProgress(string phase, int argumentCount = -1, Exception? error = null)
    {
        if (Environment.OSVersion.Version.Major != 6 || Environment.OSVersion.Version.Minor != 1) return;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            using var process = Process.GetCurrentProcess();
            var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Fagomson", "SSHServerManager", "ShadowConnections");
            PrivateDirectory(directory, identity.User!.Value);
            var path = Path.Combine(directory, "helper-bootstrap-trace.jsonl");
            if (File.Exists(path) && new FileInfo(path).Length >= 256 * 1024) return;
            // Phase names, counts and error codes only. Never log credentials,
            // connection tokens, command lines or untrusted error messages here.
            var entry = new { utc = DateTimeOffset.UtcNow, phase, pid = process.Id, session = process.SessionId,
                argumentCount, errorType = error?.GetType().Name, hresult = error?.HResult };
            File.AppendAllText(path, JsonSerializer.Serialize(entry) + Environment.NewLine, new UTF8Encoding(false));
        }
        catch { }
    }

    internal static void HelperFailure(Exception error, string role)
    {
        HelperProgress("error-" + (role is "bootstrap" or "worker" ? role : "startup"), error: error);
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Fagomson", "SSHServerManager", "ShadowConnections");
            PrivateDirectory(directory, identity.User!.Value);
            var label = role is "bootstrap" or "worker" ? role : "startup";
            File.WriteAllText(Path.Combine(directory, "helper-" + label + "-error.txt"),
                DateTime.UtcNow.ToString("O") + Environment.NewLine + error, Encoding.UTF8);
        }
        catch { }
    }

    internal static async Task Send<TValue>(Stream stream, TValue value, CancellationToken token)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(value);
        if (bytes.Length > 32768) throw new IOException("Shadow message is too large.");
        await stream.WriteAsync(BitConverter.GetBytes(bytes.Length), token);
        await stream.WriteAsync(bytes, token);
        await stream.FlushAsync(token);
    }
    internal static async Task<TValue> Receive<TValue>(Stream stream, CancellationToken token)
    {
        var header = new byte[4]; await stream.ReadExactlyAsync(header, token);
        var size = BitConverter.ToInt32(header);
        if (size is < 1 or > 32768) throw new IOException("Invalid Shadow message size.");
        var bytes = new byte[size]; await stream.ReadExactlyAsync(bytes, token);
        return JsonSerializer.Deserialize<TValue>(bytes) ?? throw new IOException("Invalid Shadow message.");
    }

    internal static IReadOnlyList<Session> ReadSessions()
    {
        if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out var buffer, out var count))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        var result = new List<Session>();
        try
        {
            for (var i = 0; i < count; i++)
            {
                var item = Marshal.PtrToStructure<SessionInfo>(IntPtr.Add(buffer, i * Marshal.SizeOf<SessionInfo>()));
                try
                {
                    var user = QueryText(item.Id, 5);
                    if (user.Length == 0) continue;
                    var sid = ((SecurityIdentifier)new NTAccount(QueryText(item.Id, 7), user).Translate(typeof(SecurityIdentifier))).Value;
                    result.Add(new(item.Id, item.State, QueryProtocol(item.Id), sid, QueryLogon(item.Id)));
                }
                catch { if (item.Id > 0 && item.State is 0 or 3 or 4) throw; }
            }
        }
        finally { WTSFreeMemory(buffer); }
        return result;
    }
    internal static int QueryProtocol(int id) => Query(id, 16, (p, bytes) =>
        bytes >= 2 ? Marshal.ReadInt16(p) : throw new IOException("WTS returned an incomplete protocol."));
    private static string QueryText(int id, int kind) => Query(id, kind, (p, _) => Marshal.PtrToStringUni(p) ?? "");
    private static long QueryLogon(int id) => Query(id, 24, (p, bytes) =>
        bytes >= Marshal.SizeOf<WtsInfo>() ? Marshal.PtrToStructure<WtsInfo>(p).LogonTime :
        throw new IOException("WTS returned incomplete session identity."));
    private static TValue Query<TValue>(int id, int kind, Func<IntPtr, int, TValue> read)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, id, kind, out var buffer, out var bytes))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try { return read(buffer, bytes); } finally { if (buffer != IntPtr.Zero) WTSFreeMemory(buffer); }
    }
    internal static void LogoffOwned(Session own, string sid)
    {
        if (own.Id <= 0 || own.LogonTime <= 0 || own.Sid != sid)
            throw new InvalidOperationException("Invalid helper cleanup identity.");
        // Parent and worker serialize cleanup for this exact logon only.
        // A worker logging off its own session may abandon the mutex; the next
        // caller still rechecks the WTS identity and never logs off a reused ID.
        using var gate = new Mutex(false, @"Global\Fagomson.LegacyShadowCleanup." +
            own.Id + "." + own.LogonTime);
        var held = false;
        try
        {
            try { held = gate.WaitOne(TimeSpan.FromSeconds(5)); }
            catch (AbandonedMutexException) { held = true; }
            if (!held) throw new TimeoutException("Another controller is closing this helper session.");
            // Native Shadow teardown and the worker's finally block can overlap.
            // Wait read-only for the SAME SID/logon to settle; never adopt a reused id.
            var current = LegacyShadowCleanupGate.WaitForMatch(
                () => ReadCleanupSession(own.Id),
                value => LegacyShadowCleanupGate.Matches(own.Id, sid, own.LogonTime,
                    value.Id, value.Sid, value.LogonTime, value.State, value.Protocol),
                TimeSpan.FromSeconds(3));
            if (current is null) return;
            if (!WTSLogoffSession(IntPtr.Zero, own.Id, true))
            {
                var code = Marshal.GetLastWin32Error();
                if (code is 7007 or 7022)
                {
                    // "Closing" is not the same as absent. Preserve recovery
                    // if WTS still lists the session after its bounded close wait.
                    var wait = Stopwatch.StartNew();
                    while (SessionExists(own.Id) && wait.Elapsed < TimeSpan.FromSeconds(2))
                        Thread.Sleep(100);
                    if (!SessionExists(own.Id)) return;
                }
                throw new Win32Exception(code);
            }
        }
        finally { if (held) gate.ReleaseMutex(); }
    }

    private static int? CleanupSessionState(int id)
    {
        if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out var buffer, out var count))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            for (var i = 0; i < count; i++)
            {
                var item = Marshal.PtrToStructure<SessionInfo>(IntPtr.Add(buffer, i * Marshal.SizeOf<SessionInfo>()));
                if (item.Id == id) return item.State;
            }
            return null;
        }
        finally { if (buffer != IntPtr.Zero) WTSFreeMemory(buffer); }
    }

    private static bool SessionExists(int id) => CleanupSessionState(id).HasValue;

    private static Session? ReadCleanupSession(int id)
    {
        // Do not query unrelated sessions while other tabs are also closing.
        var state = CleanupSessionState(id);
        if (!state.HasValue) return null;
        try
        {
            var user = QueryText(id, 5);
            if (user.Length == 0) throw new IOException("Helper ownership is unavailable during cleanup.");
            var sid = ((SecurityIdentifier)new NTAccount(QueryText(id, 7), user).Translate(typeof(SecurityIdentifier))).Value;
            return new Session(id, state.Value, QueryProtocol(id), sid, QueryLogon(id));
        }
        catch
        {
            if (!SessionExists(id)) return null;
            throw;
        }
    }
    internal static bool IsAlive(int pid, long start)
    {
        try { using var process = Process.GetProcessById(pid); return !process.HasExited && process.StartTime.ToUniversalTime().Ticks == start; }
        catch { return false; }
    }

    private static void StartTask(string name, string sid, int session, string token, Job job)
    {
        dynamic scheduler = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")!)!;
        dynamic? folder = null, definition = null, task = null, running = null;
        try
        {
            scheduler.Connect();
            folder = scheduler.GetFolder("\\");
            definition = scheduler.NewTask(0);
            definition.RegistrationInfo.Description = "Temporary Fagomson Windows 7 Shadow helper. No automatic triggers.";
            definition.Principal.UserId = sid;
            definition.Principal.LogonType = 3;
            definition.Principal.RunLevel = 1;
            definition.Settings.Enabled = true;
            definition.Settings.AllowDemandStart = true;
            definition.Settings.DisallowStartIfOnBatteries = false;
            definition.Settings.StopIfGoingOnBatteries = false;
            definition.Settings.ExecutionTimeLimit = "PT4H";
            dynamic action = definition.Actions.Create(0);
            try
            {
                action.Path = HelperPath;
                action.Arguments = "--worker " + token + " " + job.ParentPid + " " + job.ParentStarted;
                action.WorkingDirectory = AppContext.BaseDirectory;
            }
            finally { Marshal.FinalReleaseComObject(action); }
            task = folder.RegisterTaskDefinition(name, definition, 2, sid, null, 3,
                "D:P(A;;FA;;;SY)(A;;FA;;;BA)");
            running = task.RunEx(null, 4, session, null);
        }
        finally
        {
            foreach (object? item in new object?[] { running, task, definition, folder, scheduler })
                if (item is not null && Marshal.IsComObject(item)) Marshal.FinalReleaseComObject(item);
        }
    }
    private static void DeleteTask(string name)
    {
        if (!name.StartsWith("Fagomson-Shadow-", StringComparison.Ordinal) ||
            !Guid.TryParseExact(name.Substring("Fagomson-Shadow-".Length), "N", out _))
            throw new IOException("Invalid recovery task name.");
        dynamic scheduler = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")!)!;
        dynamic? folder = null;
        try
        {
            scheduler.Connect(); folder = scheduler.GetFolder("\\");
            try { folder.DeleteTask(name, 0); }
            catch (Exception e) when (e.HResult == unchecked((int)0x80070002)) { }
        }
        finally
        {
            if (folder is not null) Marshal.FinalReleaseComObject(folder);
            Marshal.FinalReleaseComObject(scheduler);
        }
    }

    private sealed class Lease : IDisposable
    {
        private Recovery _saved;
        private readonly string _path;
        private bool _restored;
        internal Lease(Configuration config, string task)
        {
            using var process = Process.GetCurrentProcess();
            _saved = new(process.Id, process.StartTime.ToUniversalTime().Ticks, task, config.SingleSession, config.InitialProgram);
            _path = Path.Combine(JournalDirectory, "pending-" + task["Fagomson-Shadow-".Length..] + ".json");
            WindowsProtectedStorage.EnsureDirectory(JournalDirectory);
            if (File.Exists(_path)) throw new IOException("A previous Shadow recovery record still exists.");
            using (var stream = WindowsProtectedStorage.CreateFile(_path))
            {
                JsonSerializer.Serialize(stream, _saved);
                stream.Flush(true);
            }
            try
            {
                using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
                using var key = root.OpenSubKey(TerminalPath, true) ?? throw new IOException("Terminal settings unavailable.");
                if (ReadDword(key, "fSingleSessionPerUser") != config.SingleSession ||
                    ReadDword(key, "HonorLegacySettings") != config.InitialProgram)
                    throw new IOException("RDP settings changed before opening the helper session.");
                if (config.SingleSession != 0) key.SetValue("fSingleSessionPerUser", 0, RegistryValueKind.DWord);
                if (config.InitialProgram != 1) key.SetValue("HonorLegacySettings", 1, RegistryValueKind.DWord);
                key.Flush();
            }
            catch { Restore(_saved); File.Delete(_path); throw; }
        }
        internal void BindSession(Session session, string sid, bool canLogoff)
        {
            _saved = _saved with { Owned = session, ActorSid = sid, CanLogoff = canLogoff };
            SaveRecovery(_path, _saved);
        }
        internal void RestoreSettings()
        {
            if (_restored) return;
            Restore(_saved);
            _saved = _saved with { SettingsRestored = true };
            SaveRecovery(_path, _saved);
            _restored = true;
        }
        internal void Complete(bool helperCleanupComplete)
        {
            RestoreSettings();
            DeleteTask(_saved.TaskName);
            // A failed owned-helper logoff must remain recoverable after restart.
            if (helperCleanupComplete) File.Delete(_path);
        }
        public void Dispose() => Complete(true);
    }
    private static void SaveRecovery(string path, Recovery saved)
    {
        WindowsProtectedStorage.RequireFile(path);
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = WindowsProtectedStorage.CreateFile(temporary))
            {
                JsonSerializer.Serialize(stream, saved);
                stream.Flush(true);
            }
            File.Move(temporary, path, true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
    private static void Restore(Recovery saved)
    {
        using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = root.OpenSubKey(TerminalPath, true) ?? throw new IOException("Terminal settings unavailable.");
        RestoreOne(key, "fSingleSessionPerUser", saved.Single, 0);
        RestoreOne(key, "HonorLegacySettings", saved.Initial, 1);
        key.Flush();
    }
    internal static bool ShouldRestore(int? current, int? original, int changed) => original != changed && current == changed;
    private static void RestoreOne(RegistryKey key, string name, int? original, int changed)
    {
        var current = ReadDword(key, name);
        if (!ShouldRestore(current, original, changed)) return;
        if (original.HasValue) key.SetValue(name, original.Value, RegistryValueKind.DWord);
        else key.DeleteValue(name, false);
    }
    private static void Recover()
    {
        // The preparation mutex protects configuration recovery. Live, already
        // restored records belong to other established transits and are retained.
        WindowsProtectedStorage.EnsureDirectory(JournalDirectory);
        var paths = new[] { JournalPath }.Concat(Directory.EnumerateFiles(JournalDirectory, "pending-*.json"))
            .Distinct(StringComparer.OrdinalIgnoreCase).Take(129).ToArray();
        if (paths.Length > 128) throw new IOException("Too many Shadow recovery records.");
        foreach (var path in paths)
        {
            if (!File.Exists(path)) continue;
            Recovery saved;
            using (var stream = WindowsProtectedStorage.OpenRead(path))
            {
                if (stream.Length is < 1 or > 32768) throw new IOException("Invalid Shadow recovery record.");
                saved = JsonSerializer.Deserialize<Recovery>(stream) ?? throw new IOException("Invalid Shadow recovery record.");
                ValidateRecovery(saved);
            }
            if (IsAlive(saved.Pid, saved.Started))
            {
                if (saved.SettingsRestored) continue;
                throw new IOException("Previous Shadow controller is still preparing its transit.");
            }
            if (saved.CanLogoff && saved.Owned is not null && saved.ActorSid is not null)
                LogoffOwned(saved.Owned, saved.ActorSid);
            if (!saved.SettingsRestored) Restore(saved);
            DeleteTask(saved.TaskName);
            File.Delete(path);
        }
    }

    private static void ValidateRecovery(Recovery saved)
    {
        if (saved.Pid <= 0 || saved.Started <= 0 ||
            saved.TaskName is null || !saved.TaskName.StartsWith("Fagomson-Shadow-", StringComparison.Ordinal) ||
            !Guid.TryParseExact(saved.TaskName["Fagomson-Shadow-".Length..], "N", out _) ||
            saved.Single is not (null or 0 or 1) || saved.Initial is not (null or 0 or 1) ||
            (saved.Owned is null) != (saved.ActorSid is null))
            throw new IOException("Invalid Shadow recovery identity or settings.");
        if (saved.Owned is not { } owned) return;
        using var current = Process.GetCurrentProcess();
        if (owned.Id <= 0 || owned.Id == current.SessionId || owned.Protocol != 2 ||
            owned.LogonTime <= 0 || string.IsNullOrWhiteSpace(saved.ActorSid) ||
            !string.Equals(owned.Sid, saved.ActorSid, StringComparison.OrdinalIgnoreCase) ||
            !new SecurityIdentifier(saved.ActorSid).Value.Equals(saved.ActorSid, StringComparison.OrdinalIgnoreCase))
            throw new IOException("Invalid Shadow helper recovery identity.");
    }
    private static void PrivateDirectory(string path, string? sid)
    {
        NoReparse(path);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        foreach (var principal in new[] { "S-1-5-18", "S-1-5-32-544", sid }.Where(s => s is not null).Distinct())
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(principal!), FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        var directory = new DirectoryInfo(path);
        directory.Create(security);
        directory.SetAccessControl(security);
    }
    private static void NoReparse(string path)
    {
        for (var item = new DirectoryInfo(path); item is not null; item = item.Parent)
            if (item.Exists && (item.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException("Reparse point in Shadow storage.");
    }

    [StructLayout(LayoutKind.Sequential)] private struct SecurityAttributes { public int Length; public IntPtr Descriptor; public int Inherit; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string text, int revision, out IntPtr descriptor, out int size);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern Microsoft.Win32.SafeHandles.SafePipeHandle CreateNamedPipeW(string name, uint mode, uint pipeMode, uint instances, uint output, uint input, uint timeout, ref SecurityAttributes attributes);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);

    [StructLayout(LayoutKind.Sequential)] private struct SessionInfo { public int Id; public IntPtr Name; public int State; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct WtsInfo
    {
        public int State; public uint SessionId, IncomingBytes, OutgoingBytes, IncomingFrames, OutgoingFrames, IncomingCompressedBytes, OutgoingCompressedBytes;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string Station;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 17)] public string Domain;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 21)] public string User;
        public long ConnectTime, DisconnectTime, LastInputTime, LogonTime, CurrentTime;
    }
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSEnumerateSessionsW(IntPtr server, int reserved, int version, out IntPtr buffer, out int count);
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSQuerySessionInformationW(IntPtr server, int session, int info, out IntPtr buffer, out int bytes);
    [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(IntPtr buffer);
    [DllImport("wtsapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSLogoffSession(IntPtr server, int id, [MarshalAs(UnmanagedType.Bool)] bool wait);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(IntPtr pipe, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(IntPtr pipe, out uint pid);
}
