using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// One confirmation and fresh identity validation for both entry points.
internal static class WindowsShadowCommands
{
    private static readonly SemaphoreSlim ObservationOperations = new(1, 1);
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);
    internal static async Task ChooseAndOpenAsync(Window owner, string user, string sid,
        IReadOnlyList<WindowsSessionEntry> targets, bool control, bool observe = false, WindowsSessionEntry? preferred = null)
    {
        if (observe) control = false;
        var diagnostic = observe ? new RecordingDiagnosticAttempt("start", user: user, sid: sid) : null;
        try
        {
            diagnostic?.Mark("manager.confirmation");
            var currentOwner = ShadowDialogOwner.Resolve(owner);
            if (currentOwner is null) return;
            var dialog = new ShadowConnectionDialog(user, targets, control, observe, preferred) { Owner = currentOwner };
            if (dialog.ShowDialog() != true) return;
            var target = dialog.Target;
            var noConsent = dialog.NoConsent;
            diagnostic?.Mark("manager.validate-selection");
            await Task.Run(() => WindowsSessionShadowService.ValidateTarget(user, sid, target, control, noConsent));
            if (!owner.IsLoaded) return;
            if (observe)
            {
                await ObservationOperations.WaitAsync();
                try
                {
                    diagnostic!.Mark("manager.list-active-before-view");
                    if ((await WindowsSessionRecording.GetJobsAsync()).Count > 0)
                        throw new InvalidOperationException(T(
                            "Сначала остановите текущее наблюдение в окне «Записи и наблюдение».",
                            "Stop the current observation in Recordings and observation first."));
                    if (!owner.IsLoaded) return;
                    diagnostic.Mark("manager.view-only");
                    var opened = WindowsLegacyShadowService.IsLegacy
                        ? await WindowsLegacyShadowWorkspace.OpenObservationAsync(owner,
                            WindowsLegacyShadowBridge.CreateJob(user, sid, target, false, noConsent))
                        : await WindowsShadowWorkspace.OpenAsync(owner, user, sid, target, false, noConsent);
                    if (!opened || !owner.IsLoaded) return;
                    // Replacing control releases its input guard. Never restore control
                    // if recording consent, permissions or recorder startup fail.
                    diagnostic.Mark("manager.view-only-ready");
                    await WindowsSessionRecording.StartAsync(user, sid, target, noConsent, diagnostic);
                    WindowsManagerAudit.Write("observation.view-only",
                        "session=" + target.WtsId + ";logon=" + target.LogonTime + ";control=false",
                        user, sid);
                }
                finally { ObservationOperations.Release(); }
            }
            else if (WindowsLegacyShadowService.IsLegacy)
                WindowsSessionShadowService.Start(user, sid, target, control, noConsent);
            else
                await WindowsShadowWorkspace.OpenAsync(owner, user, sid, target, control, noConsent);
        }
        catch (Exception error) when (diagnostic is not null) { throw diagnostic.Fail(error); }
    }

    internal static Button CreateConnectButton(Window owner)
    {
        var button = new Button { Content = T("Подключить Shadow", "Connect Shadow"),
            Padding = new Thickness(14, 9, 14, 9), Margin = new Thickness(0, 0, 8, 0) };
        button.Click += async (_, _) =>
        {
            if (!button.IsEnabled) return;
            button.IsEnabled = false;
            try
            {
                var inventory = await Task.Run(() =>
                {
                    var accounts = WindowsAccountService.GetLocalAccounts();
                    return (accounts, snapshot: WindowsUserSessionService.Capture(accounts));
                });
                if (!owner.IsLoaded) return;
                var menu = new ContextMenu { PlacementTarget = button, Placement = PlacementMode.Bottom };
                foreach (var account in inventory.accounts)
                {
                    if (!inventory.snapshot.Users.TryGetValue(account.Sid, out var activity)) continue;
                    foreach (var target in activity.Sessions)
                    {
                        var capability = WindowsSessionShadowService.Inspect(target);
                        if (!capability.CanView && !capability.CanControl) continue;
                        var parent = new MenuItem { Header = account.Name + " | ID " + target.WtsId };
                        Add(T("Просмотреть", "View"), false, false, capability.CanView);
                        Add(T("Управлять", "Control"), true, false, capability.CanControl);
                        Add(T("Наблюдение с записью...", "Observe and record..."), false, true, capability.CanView);
                        menu.Items.Add(parent);
                        void Add(string label, bool control, bool observe, bool enabled)
                        {
                            var action = new MenuItem { Header = label, IsEnabled = enabled };
                            action.Click += async (_, _) =>
                            {
                                try
                                {
                                    var currentOwner = ShadowDialogOwner.Resolve(owner);
                                    if (currentOwner is not null)
                                        await ChooseAndOpenAsync(currentOwner, account.Name, account.Sid, [target], control, observe);
                                }
                                catch (Exception error) { ShowError(owner, error); }
                            };
                            parent.Items.Add(action);
                        }
                    }
                }
                if (menu.Items.Count == 0) menu.Items.Add(new MenuItem { Header = T("Доступных сеансов нет", "No eligible sessions"), IsEnabled = false });
                menu.IsOpen = true;
            }
            catch (Exception error) { ShowError(owner, error); }
            finally { button.IsEnabled = true; }
        };
        return button;
    }

    internal static Button CreateRecordingButton(Window owner)
    {
        var button = new Button { Content = T("Записи и наблюдение", "Recordings and observation"),
            Padding = new Thickness(14, 9, 14, 9), Margin = new Thickness(0, 0, 8, 0) };
        button.Click += (_, _) =>
        {
            var diagnostic = new RecordingDiagnosticAttempt("list");
            diagnostic.Mark("manager.recordings-window");
            try { new RecordingSessionsWindow { Owner = owner }.ShowDialog(); }
            catch (Exception error) { ShowError(owner, diagnostic.Fail(error)); }
        };
        return button;
    }

    private static void ShowError(Window owner, Exception error)
    {
        var report = WindowsManagerCrashLog.WriteOperationFailure("shadow.command", error);
        WindowsManagerAudit.Write("session.shadow.command", "failed;hresult=0x" + error.HResult.ToString("X8"),
            errorType: error.GetType().Name);
        var currentOwner = ShadowDialogOwner.Resolve(owner);
        if (currentOwner is null) return;
        var message = error.Message + (report.Length == 0 ? "" : "\n\n" +
            T("Диагностический отчёт: ", "Diagnostic report: ") + report);
        try
        {
            var dialog = new BrandedMessageBoxWindow(message, T("Shadow-сеансы", "Shadow sessions"),
                MessageBoxButton.OK, MessageBoxImage.Warning, MessageBoxResult.OK);
            if (!ShadowDialogOwner.Assign(dialog, currentOwner)) return;
            dialog.ShowDialog();
        }
        catch (Exception presentationError)
        {
            WindowsManagerCrashLog.WriteOperationFailure("shadow.command.error-dialog", presentationError);
            // A closing owner must not turn a handled Shadow error into a fatal async-void exception.
            try
            {
                if (ShadowDialogOwner.Resolve(currentOwner) is { } fallback)
                    MessageBox.Show(fallback, message, T("Shadow-сеансы", "Shadow sessions"),
                        MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            catch (Exception fallbackError)
            { WindowsManagerCrashLog.WriteOperationFailure("shadow.command.error-fallback", fallbackError); }
        }
    }
}
