using System.Windows;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class App : Application
{
    private SingleInstanceCoordinator? _singleInstance;

    protected override void OnStartup(StartupEventArgs e)
    {
        var startupSettings = AppSettingsStore.Load();
        ClientDiagnostics.Configure(startupSettings.DiagnosticLoggingEnabled);
        ClientDiagnostics.Event("app.startup.enter", "argument_count", e.Args.Length);
        LocalizationService.Initialize(startupSettings.UiLanguage);
        if(e.Args.Length>0&&e.Args[0].Equals(RdpProcessWorker.LaunchArgument,StringComparison.Ordinal))
        {
            base.OnStartup(e);
            ShutdownMode=ShutdownMode.OnExplicitShutdown;
            RdpProcessWorker.Start(e.Args);
            return;
        }
        if(e.Args.Any(argument=>argument.Equals("--uninstall",StringComparison.OrdinalIgnoreCase)))
        {
            ClientDiagnostics.Event("app.startup.mode", "mode", "uninstall");
            base.OnStartup(e);
            try
            {
                if(!UninstallLauncher.TryLaunch())System.Windows.MessageBox.Show(LocalizationService.Translate("Не удалось найти зарегистрированный деинсталлятор "+ProductIdentity.Name+". Удалите программу через раздел Windows «Программы и компоненты»."),LocalizationService.Translate("Удаление "+ProductIdentity.Name),MessageBoxButton.OK,MessageBoxImage.Warning);
                Shutdown(0);
            }
            catch(Exception ex)
            {
                ClientDiagnostics.Failure("app.uninstall", ex);
                System.Windows.MessageBox.Show(LocalizationService.Translate("Не удалось открыть деинсталлятор: "+ex.Message),LocalizationService.Translate("Удаление "+ProductIdentity.Name),MessageBoxButton.OK,MessageBoxImage.Warning);
                Shutdown(1);
            }
            return;
        }

        if(e.Args.Any(argument=>argument.Equals("--prepare-uninstall",StringComparison.OrdinalIgnoreCase)))
        {
            ClientDiagnostics.Event("app.startup.mode", "mode", "prepare-uninstall");
            base.OnStartup(e);
            using var coordinator=new SingleInstanceCoordinator();
            if(coordinator.TryBecomePrimary()){Shutdown(0);return;}
            var requested=coordinator.SendToPrimary(new[]{"--prepare-uninstall"},5000);
            var stopped=requested&&coordinator.WaitForPrimaryExit(15000);
            Shutdown(stopped?0:2);
            return;
        }

        if(e.Args.Any(argument=>argument.Equals("--cleanup-desktop-shortcuts",StringComparison.OrdinalIgnoreCase)))
        {
            ClientDiagnostics.Event("app.startup.mode", "mode", "cleanup-shortcuts");
            base.OnStartup(e);
            try
            {
                DesktopShortcutService.RemoveOwnedDesktopShortcuts();
                Shutdown(0);
            }
            catch(Exception ex){ClientDiagnostics.Failure("app.cleanup-shortcuts",ex);Shutdown(1);}
            return;
        }

        // A standalone RDP host is a separate GUI process, not another main client.
        if(e.Args.Length>0&&e.Args[0].Equals(StandaloneRdpSession.LaunchArgument,StringComparison.OrdinalIgnoreCase))
        {
            ClientDiagnostics.Event("app.startup.mode","mode","standalone-rdp");
            base.OnStartup(e);
            try
            {
                if(e.Args.Length!=2)throw new ArgumentException("Invalid standalone RDP launch.");
                var request=StandaloneRdpSession.ReadAndConsume(e.Args[1]);
                ShutdownMode=ShutdownMode.OnMainWindowClose;
                _singleInstance = new SingleInstanceCoordinator();
                var rdpWindow = new StandaloneRdpWindow(request, _singleInstance);
                MainWindow=rdpWindow;
                rdpWindow.Show();
            }
            catch(Exception error)
            {
                // Never include decrypted bootstrap contents in diagnostics.
                ClientDiagnostics.Event("rdp.standalone.bootstrap.failed",
                    "type",error.GetType().FullName,"hresult",error.HResult);
                System.Windows.MessageBox.Show(
                    LocalizationService.IsEnglish
                        ?"The standalone RDP window could not be opened. Details are in the diagnostic log."
                        :"Не удалось открыть отдельное окно RDP. Подробности в диагностическом журнале.",
                    ProductIdentity.Name,MessageBoxButton.OK,MessageBoxImage.Warning);
                Shutdown(1);
            }
            return;
        }

        _singleInstance = new SingleInstanceCoordinator();
        if (!_singleInstance.TryBecomePrimary())
        {
            ClientDiagnostics.Event("app.instance", "primary", false, "argument_count", e.Args.Length);
            _singleInstance.SendToPrimary(e.Args);
            Shutdown();
            return;
        }

        ClientDiagnostics.Event("app.instance", "primary", true);
        var migration = LegacyStorageMigrationService.Run();
        ClientDiagnostics.Event("app.migration", "data_migrated", migration.DataMigrated, "warning_present", !string.IsNullOrWhiteSpace(migration.Warning));
        if (migration.DataMigrated)
        {
            var migratedSettings = AppSettingsStore.Load();
            ClientDiagnostics.Configure(migratedSettings.DiagnosticLoggingEnabled);
            LocalizationService.Initialize(migratedSettings.UiLanguage);
        }

        _singleInstance.StartListening(arguments => Dispatcher.BeginInvoke(new Action(() =>
        {
            if (MainWindow is MainWindow window) window.HandleExternalLaunch(arguments);
        })));

        base.OnStartup(e);
        var mainWindow = new MainWindow();
        MainWindow = mainWindow;
        mainWindow.Show();
        ClientDiagnostics.Event("app.startup.ready");
        if (!string.IsNullOrWhiteSpace(migration.Warning))
        {
            Dispatcher.BeginInvoke(new Action(() => System.Windows.MessageBox.Show(
                LocalizationService.IsEnglish
                    ? "FSRDP could not copy all compatible IP-Line data. The original data was not changed. Details: " + migration.Warning
                    : "FSRDP не удалось скопировать все совместимые данные IP-Line. Исходные данные не изменены. Подробности: " + migration.Warning,
                ProductIdentity.Name,
                MessageBoxButton.OK,
                MessageBoxImage.Warning)));
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        ClientDiagnostics.Event("app.exit", "exit_code", e.ApplicationExitCode);
        IsolatedRdpSession.StopOwnedWorkers();
        _singleInstance?.Dispose();
        _singleInstance = null;
        base.OnExit(e);
    }

    protected override void OnSessionEnding(SessionEndingCancelEventArgs e)
    {
        ClientDiagnostics.Event("app.session-ending", "reason", e.ReasonSessionEnding);
        if(MainWindow is MainWindow window)window.PrepareForSystemShutdown();
        base.OnSessionEnding(e);
    }
}
