using Fagomson.SshServer.Deploy.Core;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Localization;
using Fagomson.SshServer.Deploy.Windows.Models;
using Fagomson.SshServer.Deploy.Windows.Services;
using System.Windows;
using System.Windows.Media;

namespace Fagomson.SshServer.Deploy.Windows;

public partial class DeploymentProgressWindow : Window
{
    private readonly WindowsDeploymentRequest? _deploymentRequest;
    private readonly WindowsRemovalRequest? _removalRequest;
    private readonly SshMaintenanceRequest? _maintenanceRequest;
    private readonly SshPasswordRecoveryRequest? _passwordRecoveryRequest;
    private bool _started;
    private bool _succeeded;
    private bool _operationFinished;
    private readonly CancellationTokenSource? _operationCancellation;

    public DeploymentProgressWindow(WindowsDeploymentRequest request)
    {
        _deploymentRequest = request;
        _operationCancellation = new CancellationTokenSource();
        InitializeComponent();
        Closing += (_, args) =>
        {
            if (!_started || _operationFinished) return;
            args.Cancel = true;
            if (request.UserProvisioningOnly) RequestCancellation();
        };
        Closed += (_, _) => _operationCancellation.Dispose();
        if (request.UserProvisioningOnly)
        {
            Title = DeployLanguage.Text("Пользователи и ключи | ", "Users and keys | ") + DeployBuildInfo.DisplayVersion;
            HeaderTitle.Text = DeployLanguage.Text("Выпуск комплекта пользователя", "Issuing user package");
            HeaderSubtitle.Text = DeployLanguage.Text(
                "OpenSSH, его служба, порт и firewall не изменяются.",
                "OpenSSH, its service, port, and firewall are not changed.");
        }
        UiLocalizer.Apply(this);
        Loaded += (_, _) => UiLocalizer.Apply(this);
        ContentRendered += DeploymentProgressWindow_ContentRendered;
    }

    public DeploymentProgressWindow(WindowsRemovalRequest request)
    {
        _removalRequest = request;
        InitializeComponent();
        Title = request.Mode switch
        {
            WindowsUninstallMode.PreserveSshProfile => "Сохранение SSH-профиля",
            WindowsUninstallMode.RemoveOpenSshServer => "Полное удаление OpenSSH",
            _ => "Удаление FSRDP"
        };
        HeaderTitle.Text = request.Mode switch
        {
            WindowsUninstallMode.PreserveSshProfile => "Сохранение SSH-профиля",
            WindowsUninstallMode.RemoveOpenSshServer => "Удаление FSRDP и OpenSSH Server",
            _ => "Удаление FSRDP"
        };
        HeaderSubtitle.Text = request.Mode == WindowsUninstallMode.PreserveSshProfile
            ? "SSH-служба, пользователь и ключ останутся рабочими."
            : "Не закрывайте окно и не выключайте компьютер.";
        UiLocalizer.Apply(this);
        Loaded += (_, _) => UiLocalizer.Apply(this);
        ContentRendered += DeploymentProgressWindow_ContentRendered;
    }

    public DeploymentProgressWindow(SshMaintenanceRequest request)
    {
        _maintenanceRequest = request;
        InitializeComponent();
        HeaderTitle.Text = "Переустановить / обновить SSH";
        Title = HeaderTitle.Text + " | " + DeployBuildInfo.DisplayVersion;
        HeaderSubtitle.Text = "Обновление OpenSSH с сохранением настроек и ключей.";
        UiLocalizer.Apply(this);
        Loaded += (_, _) => UiLocalizer.Apply(this);
        ContentRendered += DeploymentProgressWindow_ContentRendered;
        Closing += (_, args) => { if (_started && !CloseButton.IsEnabled) args.Cancel = true; };
    }

    public DeploymentProgressWindow(SshPasswordRecoveryRequest request)
    {
        _passwordRecoveryRequest = request;
        InitializeComponent();
        Title = SshPasswordRecoveryPolicy.TitleFor(request.Enable) + " | " + DeployBuildInfo.DisplayVersion;
        HeaderTitle.Text = SshPasswordRecoveryPolicy.TitleFor(request.Enable);
        HeaderSubtitle.Text = request.Enable
            ? "Разрешение парольного SSH-входа без изменения ключей и паролей."
            : "Запрет парольного и интерактивного SSH-входа без изменения ключей и учётных записей.";
        ResizeMode = ResizeMode.NoResize;
        UiLocalizer.Apply(this);
        Loaded += (_, _) => UiLocalizer.Apply(this);
        ContentRendered += DeploymentProgressWindow_ContentRendered;
        Closing += (_, args) => { if (_started && !CloseButton.IsEnabled) args.Cancel = true; };
    }

    public SshPasswordRecoveryResult? PasswordRecoveryResult { get; private set; }
    public SshMaintenanceResult? MaintenanceResult { get; private set; }

    public WindowsDeploymentResult? Result { get; private set; }
    public WindowsRemovalResult? RemovalResult { get; private set; }

    private async void DeploymentProgressWindow_ContentRendered(object? sender, EventArgs e)
    {
        if (_started)
        {
            return;
        }

        _started = true;
        if (_deploymentRequest?.UserProvisioningOnly == true)
        {
            CloseButton.Content = DeployLanguage.Text("Отменить", "Cancel");
            CloseButton.IsEnabled = true;
        }
        AppendLog(DeployBuildInfo.WindowTitle);
        var progress = new Progress<DeploymentProgress>(UpdateProgress);
        var service = new WindowsOpenSshDeploymentService(progress);
        var auditAction = _passwordRecoveryRequest is not null ? "ssh.password-policy" : _maintenanceRequest is not null
            ? "ssh.maintenance" : _removalRequest is not null ? "ssh.remove" : _deploymentRequest?.UserProvisioningOnly == true ? "package.issue" : "ssh.deploy";
        WindowsManagerAudit.Write(auditAction, "started", _deploymentRequest?.UserName);

        try
        {
            if (_passwordRecoveryRequest is not null)
            {
                PasswordRecoveryResult = await new WindowsSshPasswordRecoveryService(progress).RunAsync(_passwordRecoveryRequest);
                _succeeded = true;
                StatusText.Text = PasswordRecoveryResult.AlreadyConfigured
                    ? SshPasswordRecoveryPolicy.AlreadyFor(_passwordRecoveryRequest.Enable)
                    : SshPasswordRecoveryPolicy.SuccessFor(_passwordRecoveryRequest.Enable);
                HeaderSubtitle.Text = SshPasswordRecoveryPolicy.FollowUpFor(_passwordRecoveryRequest.Enable);
            }
            else if (_maintenanceRequest is not null)
            {
                var (installation, notice) = await new WindowsOpenSshMaintenanceService(progress)
                    .RunAsync(_maintenanceRequest, ConfirmMaintenanceAsync);
                if (notice is not null)
                {
                    WindowsManagerAudit.Write(auditAction, "skipped");
                    StatusText.Text = "Проверка версии OpenSSH завершена.";
                    AppendLog(notice);
                    ProgressBar.Value = 100;
                    CloseButton.Content = DeployLanguage.Text("Закрыть", "Close");
                    CloseButton.IsEnabled = true;
                    UiLocalizer.Apply(this);
                    return;
                }
                MaintenanceResult = installation!;
                _succeeded = true;
                StatusText.Text = MaintenanceResult.RebootRequired
                    ? "Для завершения требуется перезагрузка."
                    : "OpenSSH переустановлен / обновлён. Настройки и ключи сохранены.";
            }
            else if (_removalRequest is not null)
            {
                RemovalResult = await service.RemoveAsync(_removalRequest);
                _succeeded = true;
                StatusText.Text = RemovalResult.RebootRequired
                    ? "Для завершения требуется перезагрузка"
                    : RemovalResult.SshProfilePreserved
                        ? "SSH-профиль сохранён"
                        : RemovalResult.OpenSshRemoved
                            ? "FSRDP и OpenSSH Server удалены"
                            : "Исходное состояние восстановлено";
            }
            else
            {
                Result = await service.DeployAsync(_deploymentRequest!, _operationCancellation?.Token ?? CancellationToken.None);
                _succeeded = true;
                StatusText.Text = _deploymentRequest!.UserProvisioningOnly
                    ? DeployLanguage.Text("Комплект пользователя готов", "User package is ready")
                    : DeployLanguage.Text("OpenSSH Server готов", "OpenSSH Server is ready");
            }

            var cleanupIncomplete = Result?.PackageCleanupWarnings.Count > 0;
            if (cleanupIncomplete)
                StatusText.Text = _deploymentRequest?.UserProvisioningOnly == true
                    ? DeployLanguage.Text("Комплект создан; очистка не завершена", "Package created; cleanup is incomplete")
                    : DeployLanguage.Text("Сервер установлен; очистка комплектов не завершена", "Server installed; package cleanup is incomplete");
            WindowsManagerAudit.Write(auditAction, cleanupIncomplete ? "incomplete" : "success", _deploymentRequest?.UserName);
            var resultBrush = cleanupIncomplete
                ? new SolidColorBrush(Color.FromRgb(145, 96, 24)) : (Brush)FindResource("Green");
            StatusText.Foreground = resultBrush;
            ProgressBar.Foreground = resultBrush;
            CloseButton.Content = cleanupIncomplete ? DeployLanguage.Text("Продолжить", "Continue") : "Готово";
            CloseButton.IsEnabled = true;
            UiLocalizer.Apply(this);
        }
        catch (OperationCanceledException) when (_operationCancellation?.IsCancellationRequested == true)
        {
            WindowsManagerAudit.Write(auditAction, "cancelled", _deploymentRequest?.UserName);
            StatusText.Text = DeployLanguage.Text("Выпуск комплекта отменён", "Package issuance cancelled");
            ProgressBar.Value = 0;
            AppendLog(DeployLanguage.Text("Операция отменена пользователем.", "Operation cancelled by the user."));
            CloseButton.Content = DeployLanguage.Text("Закрыть", "Close");
            CloseButton.IsEnabled = true;
        }
        catch (SshMaintenanceCancelledException exception)
        {
            WindowsManagerAudit.Write(auditAction, "cancelled");
            StatusText.Text = exception.Message;
            HeaderSubtitle.Text = "Служба SSH продолжает работать в прежнем состоянии.";
            ProgressBar.Value = 0;
            AppendLog(exception.Message);
            CloseButton.Content = "Закрыть";
            CloseButton.IsEnabled = true;
            UiLocalizer.Apply(this);
        }
        catch (Exception exception)
        {
            WindowsManagerAudit.Write(auditAction, "failed", _deploymentRequest?.UserName, errorType: exception.GetType().Name);
            var diagnosticPath = _deploymentRequest is not null
                ? WindowsManagerCrashLog.WriteOperationFailure(auditAction, exception) : "";
            StatusText.Text = _passwordRecoveryRequest is not null ? SshPasswordRecoveryPolicy.StoppedFor(_passwordRecoveryRequest.Enable) :
                _maintenanceRequest is not null ? "Обновление SSH остановлено." : _removalRequest is null
                ? (_deploymentRequest?.UserProvisioningOnly == true
                    ? DeployLanguage.Text("Комплект не выпущен", "Package not issued")
                    : "Развёртывание остановлено")
                : "Удаление остановлено";
            StatusText.Foreground = (Brush)FindResource("Red");
            ProgressBar.Foreground = (Brush)FindResource("Red");
            ProgressBar.Value = 100;
            AppendLog($"ОШИБКА: {exception.Message}");
            if (diagnosticPath.Length > 0)
                AppendLog(DeployLanguage.Text("Диагностический отчёт: ", "Diagnostic report: ") + diagnosticPath);
            CloseButton.Content = "Закрыть";
            CloseButton.IsEnabled = true;
            UiLocalizer.Apply(this);
        }
        finally
        {
            _operationFinished = true;
            if (_deploymentRequest is not null) _deploymentRequest.KeyPassphrase = string.Empty;
        }
    }

    private Task<bool> ConfirmMaintenanceAsync(SshMaintenanceVersions versions) =>
        Dispatcher.InvokeAsync(() =>
        {
            var dialog = new BrandedMessageBoxWindow(
                versions.ConfirmationText(), DeployLanguage.Translate(versions.Title),
                MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No)
            {
                Owner = this,
                WindowStartupLocation = WindowStartupLocation.CenterOwner
            };
            if (dialog.FindName("ButtonsPanel") is System.Windows.Controls.StackPanel buttons &&
                buttons.Children.Count == 2)
            {
                ((System.Windows.Controls.Button)buttons.Children[0]).Content =
                    DeployLanguage.Translate(versions.ActionLabel);
                ((System.Windows.Controls.Button)buttons.Children[1]).Content = DeployLanguage.Translate("Отмена");
            }
            dialog.ShowDialog();
            return dialog.Result == MessageBoxResult.Yes;
        }).Task;

    private void UpdateProgress(DeploymentProgress progress)
    {
        ProgressBar.Value = progress.Percent;
        StatusText.Text = _operationCancellation?.IsCancellationRequested == true && !_operationFinished
            ? DeployLanguage.Text("Отмена операции...", "Cancelling operation...")
            : DeployLanguage.Translate(progress.Step);
        if (progress.Level == DeploymentMessageLevel.Error)
        {
            ProgressBar.Foreground = (Brush)FindResource("Red");
            StatusText.Foreground = (Brush)FindResource("Red");
        }

        AppendLog($"[{DateTime.Now:HH:mm:ss}] {progress.Message}");
    }

    private void AppendLog(string message)
    {
        LogBox.AppendText(DeployLanguage.Translate(message) + Environment.NewLine);
        LogBox.ScrollToEnd();
    }

    private void RequestCancellation()
    {
        if (_deploymentRequest?.UserProvisioningOnly != true ||
            _operationCancellation is null || _operationCancellation.IsCancellationRequested) return;
        CloseButton.IsEnabled = false;
        CloseButton.Content = DeployLanguage.Text("Отмена...", "Cancelling...");
        StatusText.Text = DeployLanguage.Text("Отмена операции...", "Cancelling operation...");
        _operationCancellation.Cancel();
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e)
    {
        if (_started && !_operationFinished)
        {
            RequestCancellation();
            return;
        }
        DialogResult = _succeeded;
    }
}
