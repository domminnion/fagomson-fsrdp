using System.Diagnostics;
using System.Windows;
using System.Windows.Threading;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Controls;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed class ShadowClientSession
{
    internal ShadowClientSession(string user, string sid, WindowsSessionEntry target, bool control, bool noConsent)
    { User = user; Sid = sid; Target = target; Control = control; NoConsent = noConsent; }
    internal string User { get; }
    internal string Sid { get; }
    internal WindowsSessionEntry Target { get; }
    internal bool Control { get; set; }
    internal bool NoConsent { get; set; }
    internal Process? Process { get; set; }
    internal IntPtr ClientWindow { get; set; }
    internal WindowsShadowInputDiagnostics? Diagnostics { get; set; }
    internal ShadowViewerPresentation? Presentation { get; set; }
    internal bool Preparing { get; set; }
    internal WindowsShadowInputGuard? InputGuard { get; set; }
    internal DateTime StartedAt { get; set; }
    internal string Error { get; set; } = "";
    internal bool IsRunning
    {
        get { try { return Process is not null && !Process.HasExited; } catch { return false; } }
    }
    internal bool Matches(string sid, WindowsSessionEntry target) =>
        Sid.Equals(sid, StringComparison.OrdinalIgnoreCase) &&
        Target.Id == target.Id && Target.WtsId == target.WtsId && Target.LogonTime == target.LogonTime;
}

// All requests originate on the WPF dispatcher; slow validation and process waits run elsewhere.
internal static class WindowsShadowWorkspace
{
    private static readonly List<ShadowClientSession> Sessions = new();
    private static readonly SemaphoreSlim Operations = new(1, 1);
    private static ShadowWorkspaceWindow? _window;
    private static int _pending;
    private static bool _exitHooked;
    internal static bool HasOpenConnections => _pending > 0 || WindowsLegacyShadowWorkspace.HasOpenConnection ||
        WindowsLegacyShadowBridge.HasOpenConnection || Sessions.Any(s => s.IsRunning);
    internal static IReadOnlyList<ShadowClientSession> Entries => Sessions;
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    internal static void RequireSettingsChangeAllowed(bool dispatcher, bool parallel)
    {
        var current = WindowsManagerSettingsStore.Current;
        if (HasOpenConnections && (dispatcher != current.ShadowUseDispatcher || parallel != current.ShadowParallelSessions))
            throw new ArgumentException(T("Сначала закройте Shadow-подключения. Сеансы пользователей завершать не нужно.",
                "Close the Shadow connections before changing their mode. Do not log off the users."));
    }

    internal static void Show(Window owner)
    {
        if (WindowsLegacyShadowService.IsLegacy)
        {
            WindowsLegacyShadowWorkspace.Show(owner);
            return;
        }
        HookExit();
        if (_window is null)
        {
            var window = new ShadowWorkspaceWindow { Owner = owner };
            _window = window;
            // WPF can close owned windows without raising their Closing event.
            // Stop our observers before the administrator panel destroys its hosts.
            owner.Closing += window.OwnerClosing;
            window.Closed += (_, _) =>
            {
                owner.Closing -= window.OwnerClosing;
                if (ReferenceEquals(_window, window)) _window = null;
            };
            foreach (var session in Sessions.ToArray()) window.Track(session);
            window.Show();
        }
        if (_window.WindowState == WindowState.Minimized) _window.WindowState = WindowState.Normal;
        _window.Activate();
    }

    internal static async Task<bool> OpenAsync(Window owner, string user, string sid, WindowsSessionEntry target,
        bool control, bool noConsent)
    {
        _pending++;
        await Operations.WaitAsync();
        try
        {
            HookExit();
            // Reused WTS ids must never silently select a different logon.
            await Task.Run(() => WindowsSessionShadowService.ValidateTarget(user, sid, target, control, noConsent));
            if (!owner.IsLoaded || _window?.IsShuttingDown == true) return false;
            var settings = WindowsManagerSettingsStore.Current;
            var session = Sessions.FirstOrDefault(s => s.Matches(sid, target));
            if (session is { IsRunning: true } && session.Control == control && session.NoConsent == noConsent)
            {
                Focus(owner, session, settings.ShadowUseDispatcher);
                return true;
            }
            var toStop = Sessions.Where(s => s.IsRunning && (!settings.ShadowParallelSessions || s == session)).ToArray();
            if (toStop.Length > 0 && !Confirm(owner, T(
                "Будет закрыто Shadow-подключений: ", "Shadow connections to close: ") + toStop.Length + ".\n\n" +
                T("Сеансы Windows и программы пользователей продолжат работать. Для нового подключения Windows может снова запросить согласие.",
                  "Users' Windows sessions and applications will keep running. Windows may request consent again for the new connection.")))
                return false;
            foreach (var previous in toStop) await StopCoreAsync(previous);

            if (session?.Process is not null) await StopCoreAsync(session);
            session ??= new ShadowClientSession(user, sid, target, control, noConsent);
            if (!Sessions.Contains(session)) Sessions.Add(session);
            session.Control = control; session.NoConsent = noConsent; session.Error = "";
            session.Preparing = true;
            session.StartedAt = DateTime.UtcNow;
            try
            {
                if (settings.ShadowUseDispatcher)
                {
                    // Create and paint the destination before starting native Windows UI.
                    Show(owner);
                    _window!.Track(session);
                    _window.EnsureView(session);
                    _window.Select(session);
                    await Dispatcher.Yield(DispatcherPriority.Background);
                }
                if (!owner.IsLoaded || _window?.IsShuttingDown == true)
                {
                    await StopCoreAsync(session);
                    Sessions.Remove(session); _window?.Remove(session);
                    return false;
                }
                Audit(session, "launch-requested", "dispatcher=" + settings.ShadowUseDispatcher);
                // Revalidate the original SID, ID and logon immediately before launch.
                var process = await Task.Run(() => WindowsSessionShadowService.StartModernClient(
                    user, sid, target, control, noConsent, settings.ShadowUseDispatcher));
                session.Process = process; session.ClientWindow = IntPtr.Zero;
                if (settings.ShadowUseDispatcher) session.Presentation = new ShadowViewerPresentation(process);
                if (!owner.IsLoaded || _window?.IsShuttingDown == true)
                {
                    await StopCoreAsync(session);
                    Sessions.Remove(session); _window?.Remove(session);
                    return false;
                }
                session.Diagnostics?.Dispose();
                session.Diagnostics = WindowsShadowInputDiagnostics.Start(session, settings.ShadowUseDispatcher);
                WindowsManagerAudit.Write(control ? "session.shadow.control" : "session.shadow.view",
                    "client-started", user, sid, process.Id);
                Audit(session, "launch", "noConsent=" + noConsent + ";dispatcher=" + settings.ShadowUseDispatcher);
                return true;
            }
            catch (Exception error)
            {
                session.Error = error.Message;
                Audit(session, "launch-failed", "observer-only", error);
                try { await StopCoreAsync(session); }
                catch (Exception stopError) { session.Error += "\n" + stopError.Message; }
                throw;
            }
            finally { session.Preparing = false; }
        }
        finally { _pending--; Operations.Release(); }
    }

    internal static async Task StopAsync(ShadowClientSession session, bool remove)
    {
        _pending++;
        await Operations.WaitAsync();
        try
        {
            await StopCoreAsync(session);
            if (remove) { Sessions.Remove(session); _window?.Remove(session); }
        }
        finally { _pending--; Operations.Release(); }
    }

    internal static async Task StopAllAsync(bool remove = false)
    {
        _pending++;
        await Operations.WaitAsync();
        try
        {
            var errors = new List<Exception>();
            try { await WindowsLegacyShadowWorkspace.StopAllAsync(); }
            catch (Exception error) { errors.Add(error); }
            foreach (var session in Sessions.ToArray())
            {
                try
                {
                    await StopCoreAsync(session);
                    if (remove) { Sessions.Remove(session); _window?.Remove(session); }
                }
                catch (Exception error) { errors.Add(error); }
            }
            if (errors.Count > 0)
                throw new AggregateException(T("Не все Shadow-подключения удалось закрыть.",
                    "Some Shadow connections could not be closed."), errors);
        }
        finally { _pending--; Operations.Release(); }
    }

    internal static async Task ToggleInputGuardAsync(Window owner, ShadowClientSession session, ShadowClientHost host)
    {
        _pending++;
        await Operations.WaitAsync();
        try
        {
            if (session.InputGuard is { IsArmed: true })
            {
                session.InputGuard.Dispose(); session.InputGuard = null;
                return;
            }
            session.InputGuard?.Dispose(); session.InputGuard = null;
            if (_window?.IsShuttingDown != false || !session.IsRunning || !session.Control || !host.IsAttached || !host.IsVisible)
                throw new InvalidOperationException(T("Выберите встроенную активную вкладку управления.", "Select an active embedded control tab."));
            await Task.Run(() => WindowsSessionShadowService.ValidateTarget(session.User, session.Sid, session.Target, true, session.NoConsent));
            if (!Confirm(owner, T(
                "Включить тестовую блокировку клавиатуры и мыши этого пользователя?\n\nКоманды администратора пойдут через отдельный помощник. Смена вкладки и разрыв подключения снимают блокировку. Аварийное снятие: Ctrl+Shift+F12. Максимальное время: 5 минут. Сначала проверяйте на тестовом пользователе.",
                "Enable experimental keyboard and mouse blocking for this user?\n\nAdministrator commands will use a separate helper. Changing tabs or losing the connection releases the block. Emergency release: Ctrl+Shift+F12. Maximum duration: 5 minutes. Test with a disposable test user first."))) return;
            session.Error = "";
            var guard = await WindowsShadowInputGuard.StartAsync(session, host, owner);
            if (_window?.IsShuttingDown != false || !session.IsRunning || !host.IsVisible) { guard.Dispose(); return; }
            session.InputGuard = guard;
            Audit(session, "input-guard-armed", "experimental;maxSeconds=300;leaseSeconds=5");
        }
        finally { _pending--; Operations.Release(); }
    }

    internal static void Audit(ShadowClientSession session, string stage, string detail, Exception? error = null)
    {
        int? pid = null;
        try { pid = session.Process?.Id; } catch { }
        WindowsManagerAudit.Write("session.shadow." + stage,
            "targetSession=" + session.Target.WtsId + ";logon=" + session.Target.LogonTime +
            ";elapsedMs=" + (session.StartedAt == default ? 0 : (long)(DateTime.UtcNow - session.StartedAt).TotalMilliseconds) + ";" + detail,
            session.User, session.Sid, pid, error?.GetType().Name);
    }

    private static async Task StopCoreAsync(ShadowClientSession session)
    {
        session.InputGuard?.Dispose(); session.InputGuard = null;
        var process = session.Process;
        if (process is not null)
        {
            Audit(session, "stop-requested", "observer-only");
            // Never use a process-name lookup or terminate a Windows user session.
            var hwnd = session.ClientWindow;
            if (!ShadowClientWindows.BelongsTo(hwnd, process)) hwnd = ShadowClientWindows.Find(process);
            if (ShadowClientWindows.BelongsTo(hwnd, process))
                ShadowClientWindows.PostMessage(hwnd, 0x0010, IntPtr.Zero, IntPtr.Zero);
            await Task.Run(() =>
            {
                if (!process.HasExited && !process.WaitForExit(1200))
                {
                    process.Kill();
                    if (!process.WaitForExit(4000))
                        throw new InvalidOperationException("The owned Shadow client has not stopped.");
                }
            });
            WindowsManagerAudit.Write("session.shadow.closed", "observer-only;targetSession=" + session.Target.WtsId,
                session.User, session.Sid, process.Id);
            process.Dispose();
            session.Process = null;
        }
        session.Presentation?.Dispose(); session.Presentation = null;
        session.Diagnostics?.Dispose(); session.Diagnostics = null;
        session.ClientWindow = IntPtr.Zero;
        _window?.ReleaseView(session);
    }

    private static void Focus(Window owner, ShadowClientSession session, bool dispatcher)
    {
        if (dispatcher) { Show(owner); _window!.Track(session); _window.Select(session); }
        else if (session.Process is not null)
        {
            var hwnd = ShadowClientWindows.Find(session.Process);
            ShadowClientWindows.Activate(session.Process, hwnd);
        }
    }

    internal static bool Confirm(Window owner, string message)
    {
        var dialog = new BrandedMessageBoxWindow(message, T("Shadow-сеансы", "Shadow sessions"),
            MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) { Owner = owner };
        return dialog.ShowDialog() == true;
    }

    private static void HookExit()
    {
        if (_exitHooked) return;
        _exitHooked = true;
        Application.Current.Exit += (_, _) =>
        {
            foreach (var session in Sessions)
            {
                session.InputGuard?.Dispose();
                session.Diagnostics?.Dispose();
                try { if (session.IsRunning) session.Process!.Kill(); } catch { }
                session.Presentation?.Dispose();
            }
            Sessions.Clear();
        };
    }
}
