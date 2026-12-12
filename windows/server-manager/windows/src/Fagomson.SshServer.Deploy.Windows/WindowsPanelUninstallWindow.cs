using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class WindowsPanelUninstallWindow : Window
{
    private readonly TextBlock _status = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 12, 0, 14) };
    private readonly CheckBox _consent = new() { IsEnabled = false };
    private readonly Button _remove = new() { IsEnabled = false, Padding = new Thickness(14, 8, 14, 8) };
    private readonly Button _close = new() { IsCancel = true, Padding = new Thickness(14, 8, 14, 8) };
    private WindowsPanelUninstallPlan? _plan;
    private bool _busy;

    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    internal WindowsPanelUninstallWindow()
    {
        Title = T("Удаление панели с откатом SSH", "Restore SSH and remove the panel");
        Width = 680; MinWidth = 480; SizeToContent = SizeToContent.Height;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        FontSize = 14;
        ManagerDialogStyles.Apply(this);
        var body = new StackPanel { Margin = new Thickness(24) };
        body.Children.Add(new TextBlock
        {
            Text = T("Панель восстановит исходную конфигурацию OpenSSH, ключи входа и сохранённые права. При выполнении SSH может переподключиться. Служба OpenSSH и данные пользователей сохранятся.",
                "The manager will restore the original OpenSSH configuration, login keys and saved permissions. SSH connections may be interrupted. OpenSSH and user data are kept."),
            TextWrapping = TextWrapping.Wrap
        });
        body.Children.Add(_status);
        _consent.Content = new TextBlock
        {
            Text = T("У меня есть независимый доступ к серверу. Подтверждаю восстановление и удаление панели.",
                "I have independent access to this server and confirm restoration and panel removal."),
            TextWrapping = TextWrapping.Wrap
        };
        body.Children.Add(_consent);
        var buttons = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 16, 0, 0) };
        _remove.Content = T("Восстановить и удалить", "Restore and remove");
        _close.Content = T("Закрыть", "Close");
        _close.Margin = new Thickness(8, 0, 0, 0);
        buttons.Children.Add(_remove);
        buttons.Children.Add(_close);
        body.Children.Add(buttons);
        Content = body;
        _consent.Checked += (_, _) => _remove.IsEnabled = !_busy && _plan is not null;
        _consent.Unchecked += (_, _) => _remove.IsEnabled = false;
        _remove.Click += async (_, _) => await RestoreAsync();
        _close.Click += (_, _) => Close();
        Loaded += async (_, _) => await LoadPlanAsync();
        Closing += (_, args) => { if (_busy) args.Cancel = true; };
    }

    private async Task LoadPlanAsync()
    {
        _status.Text = T("Проверяем резервную копию и текущие файлы SSH…", "Checking the backup and current SSH files…");
        try
        {
            _plan = await Task.Run(WindowsPersonalSshAccess.InspectUninstallRollback);
            _status.Text = T($"Файлов в плане: {_plan.Files}. Исходная копия: ",
                $"Files in the plan: {_plan.Files}. Original backup: ") + _plan.BackupDirectory;
            if (_plan.ProgramDataPermissions)
                _status.Text += Environment.NewLine + T("Панель также вернёт исходные права ProgramData.",
                    "The manager will also restore the original ProgramData permissions.");
            _consent.IsEnabled = true;
        }
        catch (Exception error) { _status.Text = error.Message; _status.Foreground = Brushes.Firebrick; }
    }

    private async Task RestoreAsync()
    {
        if (_busy || _plan is null || _consent.IsChecked != true) return;
        var plan = _plan;
        _busy = true;
        _consent.IsEnabled = _remove.IsEnabled = _close.IsEnabled = false;
        _status.Text = T("Восстанавливаем исходные файлы и проверяем OpenSSH…", "Restoring original files and checking OpenSSH…");
        try
        {
            await Task.Run(() => WindowsPersonalSshAccess.RestoreAndStartPanelUninstallAsync(plan.Revision, true, CancellationToken.None));
            _busy = false;
            Application.Current.Shutdown();
        }
        catch (Exception error)
        {
            _status.Text = error.Message;
            _status.Foreground = Brushes.Firebrick;
        }
        finally { _busy = false; _close.IsEnabled = true; }
    }
}
