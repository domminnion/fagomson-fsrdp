using Fagomson.SshServer.Deploy.Core.Localization;
using System.Windows;

namespace Fagomson.SshServer.Deploy.Windows;

public partial class App : Application
{
    private bool _managerStarted;
    private bool _recordingCloseBusy, _recordingExitAllowed;
    private Services.WindowsManagerInstanceService? _instance;
    private bool _resumeCleanupRequested;
    private bool _adminPanelRequested;
    private Services.WindowsManagerOperationGate? _operationGate;
    protected override async void OnStartup(StartupEventArgs e)
    {
        if (Services.WindowsKeygenAskpass.TryRun(e.Args, out var helperExitCode))
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            Shutdown(helperExitCode);
            return;
        }

        // Do not attach fatal reporting to the passphrase helper process above.
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
            Services.WindowsManagerCrashLog.Write("AppDomain.UnhandledException", args.ExceptionObject as Exception);

        base.OnStartup(e);
        DeployLanguage.Initialize();

        ShutdownMode = ShutdownMode.OnExplicitShutdown;
        _resumeCleanupRequested = e.Args.Contains("--resume-profile-cleanup", StringComparer.OrdinalIgnoreCase);
        _adminPanelRequested = e.Args.Contains("--admin-panel", StringComparer.OrdinalIgnoreCase);
        try
        {
            _instance = new Services.WindowsManagerInstanceService();
            if (!_instance.IsPrimary)
            {
                var existing = await _instance.NotifyExistingAsync(_resumeCleanupRequested, _adminPanelRequested);
                ShowDifferentVersionNotice(existing.Version);
                Shutdown();
                return;
            }
            var legacy = _instance.FindLegacyInstance();
            if (legacy is not null)
            {
                Services.WindowsManagerInstanceService.ActivateWindow(legacy.Window);
                ShowDifferentVersionNotice(legacy.Version);
                Shutdown();
                return;
            }
            _operationGate = new Services.WindowsManagerOperationGate();
            if (!_operationGate.IsAcquired)
                throw new InvalidOperationException("Another GUI or CLI manager is running on this computer.");
            _instance.StartListening((resume, panel) =>
                Dispatcher.BeginInvoke(new Action(() => ActivateRunningManager(resume, panel))));
        }
        catch (Exception error)
        {
            Services.WindowsManagerCrashLog.Write("manager.single-instance", error);
            MessageBox.Show(DeployLanguage.Text(
                "Не удалось открыть единственный экземпляр менеджера. Возможно, он уже запущен, но пока не отвечает. Второе окно не будет открыто. Дождитесь завершения текущей операции и попробуйте снова.",
                "Could not open the single manager instance. It may already be running but not responding yet. A second window will not be opened. Wait for the current operation to finish and try again."),
                DeployBuildInfo.WindowTitle, MessageBoxButton.OK, MessageBoxImage.Warning);
            Shutdown(1);
            return;
        }

        if (!DeployLanguage.HasSavedPreference)
        {
            var languageWindow = new LanguageSelectionWindow();
            if (languageWindow.ShowDialog() != true)
            {
                Shutdown();
                return;
            }
        }

        try
        {
            var finishingInstallation = e.Args.Contains("--finish-installation", StringComparer.OrdinalIgnoreCase);
            if (!WindowsManagerOwnershipWindow.EnsureAccess(finishingInstallation)) { Shutdown(); return; }
        }
        catch (Exception error)
        {
            MessageBox.Show(error.Message, DeployBuildInfo.WindowTitle, MessageBoxButton.OK, MessageBoxImage.Warning);
            Shutdown(1);
            return;
        }

        _managerStarted = true;
        Services.WindowsManagerAudit.Write("application.start", "success");
        Services.WindowsManagerAlertService.Start();
        Services.WindowsManagerOwnership.TryPublishClientKeyPolicy();
        var mainWindow = new WindowsDeployWindow { StartInUserPanel = _adminPanelRequested && !_resumeCleanupRequested };
        MainWindow = mainWindow;
        mainWindow.Closing += MainWindow_Closing;
        ShutdownMode = ShutdownMode.OnMainWindowClose;
        mainWindow.Show();
        if (_resumeCleanupRequested) mainWindow.RequestCleanupResume();
    }

    private async void MainWindow_Closing(object? sender, System.ComponentModel.CancelEventArgs args)
    {
        if (args.Cancel || _recordingExitAllowed || sender is not Window window) return;
        args.Cancel = true;
        if (_recordingCloseBusy) return;
        _recordingCloseBusy = true;
        try
        {
            var jobs = await Services.WindowsSessionRecording.GetJobsAsync();
            if (jobs.Count > 0)
            {
                var answer = MessageBox.Show(window, DeployLanguage.Text(
                    "Продолжить наблюдение после закрытия менеджера?\n\nДа: запись продолжит работать на сервере. Нет: наблюдение остановится, записанные фрагменты сохранятся. Отмена: оставить менеджер открытым.",
                    "Continue observation after closing the manager?\n\nYes: recording keeps running on this server. No: stop observation and preserve recorded segments. Cancel: keep the manager open."),
                    DeployLanguage.Text("Активное наблюдение", "Active observation"), MessageBoxButton.YesNoCancel,
                    MessageBoxImage.Question, MessageBoxResult.Cancel);
                if (answer == MessageBoxResult.Cancel) return;
                await Services.WindowsSessionRecording.PrepareExitAsync(answer == MessageBoxResult.Yes, jobs);
            }
            _recordingExitAllowed = true;
            window.Dispatcher.BeginInvoke(new Action(window.Close));
        }
        catch (Exception error)
        {
            MessageBox.Show(window, DeployLanguage.Text("Наблюдение не подтвердило завершение или продолжение. Менеджер остаётся открыт. ",
                "Observation did not confirm stopping or continuing. The manager stays open. ") + error.Message,
                DeployBuildInfo.WindowTitle, MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally { _recordingCloseBusy = false; }
    }

    private void ActivateRunningManager(bool resumeCleanup, bool adminPanel)
    {
        if (Dispatcher.HasShutdownStarted) return;
        _resumeCleanupRequested |= resumeCleanup;
        if (_resumeCleanupRequested && MainWindow is WindowsDeployWindow mainWindow)
        {
            mainWindow.RequestCleanupResume();
            _resumeCleanupRequested = false;
        }
        _adminPanelRequested |= adminPanel;
        if (adminPanel && MainWindow is WindowsDeployWindow owner && owner.IsEnabled &&
            !Windows.Cast<Window>().Any(window => window is WindowsUserManagementWindow && window.IsVisible) &&
            !Windows.Cast<Window>().Any(window => window.Owner == owner && window.IsVisible))
        {
            owner.OpenUserPanel();
        }
        Services.WindowsManagerInstanceService.ActivateCurrentWindow();
    }

    private static void ShowDifferentVersionNotice(string existingVersion)
    {
        if (string.Equals(existingVersion, DeployBuildInfo.DisplayVersion, StringComparison.Ordinal)) return;
        MessageBox.Show(DeployLanguage.Text(
            "Менеджер уже запущен в другой версии: ", "The manager is already running a different version: ") +
            existingVersion + Environment.NewLine +
            DeployLanguage.Text("Вы запускаете: ", "You are starting: ") + DeployBuildInfo.DisplayVersion +
            Environment.NewLine + Environment.NewLine + DeployLanguage.Text(
                "Завершите работу в открытом менеджере и закройте его, затем запустите нужную версию. Текущие операции не прерывались.",
                "Finish your work and close the open manager, then start the required version. Current operations have not been interrupted."),
            DeployBuildInfo.WindowTitle, MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void OnDispatcherUnhandledException(object sender, System.Windows.Threading.DispatcherUnhandledExceptionEventArgs e)
    {
        var report = Services.WindowsManagerCrashLog.Write("DispatcherUnhandledException", e.Exception);
        try
        {
            var message = DeployLanguage.Text(
                "Произошла необработанная ошибка. Программа будет закрыта.",
                "An unhandled error occurred. The application will close.");
            message += Environment.NewLine + Environment.NewLine + (report.Length > 0
                ? DeployLanguage.Text("Аварийный отчёт: ", "Crash report: ") + report
                : DeployLanguage.Text("Не удалось сохранить аварийный отчёт. Подробности доступны в журнале «Приложение» Windows.",
                    "The crash report could not be saved. Details are available in the Windows Application event log."));
            // Use the standard dialog: custom XAML may be the source of the failure.
            MessageBox.Show(message, DeployBuildInfo.WindowTitle, MessageBoxButton.OK, MessageBoxImage.Error);
        }
        catch { }
        // Do not continue server-management operations after an unknown UI failure.
        e.Handled = false;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try
        {
            if (_managerStarted)
            {
                Services.WindowsManagerAlertService.Stop();
                Services.WindowsManagerAudit.Write("application.stop",
                    Services.WindowsManagerCrashLog.HasFatalException ? "failed" : "success");
            }
        }
        finally
        {
            _operationGate?.Dispose();
            _instance?.Dispose();
            base.OnExit(e);
        }
    }
}
