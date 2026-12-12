using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class WindowsPersonalSshAccessWindow : Window
{
    private readonly StackPanel _body = new() { Margin = new Thickness(24) };
    private readonly TextBlock _notice = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(24, 8, 24, 8) };
    private readonly Button _apply = new() { Padding = new Thickness(18, 10, 18, 10), Margin = new Thickness(8) };
    private readonly Button _refresh = new() { Padding = new Thickness(18, 10, 18, 10), Margin = new Thickness(8) };
    private readonly Button _copyError = new() { Padding = new Thickness(18, 10, 18, 10), Margin = new Thickness(8), IsEnabled = false };
    private string _errorDetails = "";
    private readonly Dictionary<string, ComboBox> _assignments = new(StringComparer.Ordinal);
    private WindowsPersonalSshPlan? _plan;
    private bool _busy;
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    internal WindowsPersonalSshAccessWindow()
    {
        Title = T("Персональный SSH-доступ | ", "Personal SSH access | ") + DeployBuildInfo.DisplayVersion;
        Width = 780; Height = 740; MinWidth = 640; MinHeight = 480;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        FontFamily = new FontFamily("Trebuchet MS"); FontSize = 14;
        Foreground = new SolidColorBrush(Color.FromRgb(21, 59, 75));
        Background = new SolidColorBrush(Color.FromRgb(236, 244, 248));
        ManagerDialogStyles.Apply(this);
        var root = new DockPanel();
        var header = new TextBlock { Text = T("Переход к персональным SSH-ключам", "Migration to personal SSH keys"),
            FontSize = 24, FontWeight = FontWeights.Bold, Foreground = Brushes.White,
            Background = new SolidColorBrush(Color.FromRgb(21, 83, 111)), Padding = new Thickness(24, 20, 24, 20) };
        DockPanel.SetDock(header, Dock.Top); root.Children.Add(header);
        var footer = new StackPanel();
        footer.Children.Add(_notice);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(16, 0, 16, 12) };
        _refresh.Content = T("Обновить план", "Refresh plan");
        _apply.Content = T("Применить переход...", "Apply migration...");
        _copyError.Content = T("Копировать ошибку", "Copy error");
        _copyError.Click += (_, _) =>
        {
            try { if (_errorDetails.Length > 0) Clipboard.SetText(_errorDetails); }
            catch (Exception error)
            {
                WindowsManagerAudit.Write("ssh.personal.error-copy", "failed", errorType: error.GetType().Name);
                _notice.Text += Environment.NewLine + T("Буфер обмена недоступен. Подробности остаются в журнале.",
                    "Clipboard is unavailable. Details remain in the log.");
            }
        };
        var close = new Button { Content = T("Закрыть", "Close"), Padding = new Thickness(18, 10, 18, 10), Margin = new Thickness(8), IsCancel = true };
        close.Click += (_, _) => Close();
        buttons.Children.Add(_copyError); buttons.Children.Add(_refresh); buttons.Children.Add(_apply); buttons.Children.Add(close);
        footer.Children.Add(buttons); DockPanel.SetDock(footer, Dock.Bottom); root.Children.Add(footer);
        root.Children.Add(new ScrollViewer { Content = _body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        Content = root;
        _refresh.Click += async (_, _) => await RefreshAsync();
        _apply.Click += async (_, _) => await ApplyAsync();
        Loaded += async (_, _) => await RefreshAsync();
        Closing += (_, args) => { if (_busy) args.Cancel = true; };
    }

    private void Text(string text, bool heading = false)
    {
        _body.Children.Add(new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap,
            FontWeight = heading ? FontWeights.Bold : FontWeights.Normal, FontSize = heading ? 18 : 14,
            Margin = new Thickness(0, 0, 0, 14) });
    }

    private void Busy(bool value)
    {
        _busy = value; _refresh.IsEnabled = !value;
        _apply.IsEnabled = !value && _plan is { Configured: false };
        _copyError.IsEnabled = !value && _errorDetails.Length > 0;
        foreach (var selection in _assignments.Values) selection.IsEnabled = !value;
    }

    private void ShowFailure(Exception error)
    {
        _errorDetails = WindowsPersonalSshMigrationDiagnostics.Details(error);
        _notice.Foreground = Brushes.Firebrick;
        _notice.Text = WindowsPersonalSshMigrationDiagnostics.Summary(error);
    }

    private async Task RefreshAsync()
    {
        if (_busy) return;
        _errorDetails = "";
        Busy(true); _notice.Text = T("Читаем текущие ключи и конфигурацию...", "Reading current keys and configuration...");
        try
        {
            _plan = await Task.Run(WindowsPersonalSshAccess.Inspect);
            _body.Children.Clear(); _assignments.Clear();
            Text(T("SSH-доступ и полномочия панели независимы.", "SSH access and panel permissions are independent."), true);
            Text(T("Переход не меняет пароли, права Windows, порт SSH, ключи подлинности сервера, RDP или назначения администраторов панели.",
                "Migration does not change passwords, Windows rights, SSH port, server host keys, RDP or panel appointments."));
            if (_plan.Configured)
            {
                Text(T("Уже используются персональные файлы ключей.", "Account-local key files are already configured."), true);
                Text(T("Новый комплект заменяет прежний управляемый ключ этой учётки. Существующие персональные ключи при переходе не удаляются: их можно заменить явным перевыпуском комплекта.",
                    "A new package replaces this account's previous managed key. Existing personal keys are not deleted by migration; explicitly reissue a package to rotate them."));
            }
            else
            {
                Text(T("Общие ключи администраторов: ", "Shared administrator keys: ") + _plan.Keys.Length, true);
                Text(T("Для каждого ключа нужен один владелец по SID. Известные привязки подставлены из реестра менеджера. Неизвестные ключи автоматически текущему пользователю не назначаются.",
                    "Each key needs one owner SID. Known bindings come from the manager registry. Unknown keys are never automatically assigned to the current user."));
                foreach (var key in _plan.Keys)
                {
                    Text(key.Fingerprint, true);
                    if (key.KeyTag.Length > 0) Text(key.KeyTag);
                    if (key.Ambiguous) Text(T("Прежняя привязка неоднозначна. Выберите владельца явно.", "The previous binding is ambiguous. Explicitly choose an owner."));
                    var selection = new ComboBox { ItemsSource = _plan.Accounts, DisplayMemberPath = "Name", MinHeight = 36,
                        Margin = new Thickness(0, 0, 0, 20) };
                    selection.SelectedItem = _plan.Accounts.SingleOrDefault(account => account.Sid == key.RegisteredSid);
                    _assignments.Add(key.Identity, selection); _body.Children.Add(selection);
                }
                Text(T("SSH может перезапуститься и разорвать текущие SSH-подключения. Нужен независимый способ доступа к машине. Исходные файлы и привязки сохраняются в защищённой резервной копии.",
                    "SSH may restart and disconnect current SSH connections. Arrange independent machine access. Original files and bindings are kept in a protected backup."));
            }
            _notice.Foreground = Foreground; _notice.Text = "";
        }
        catch (Exception error) { _plan = null; ShowFailure(error); }
        finally { Busy(false); }
    }

    private async Task ApplyAsync()
    {
        if (_busy || _plan is null || _plan.Configured) return;
        _errorDetails = ""; _copyError.IsEnabled = false;
        var choices = new List<WindowsPersonalSshAssignment>();
        foreach (var key in _plan.Keys)
        {
            if (_assignments[key.Identity].SelectedItem is not WindowsLocalAccount account)
            {
                _notice.Foreground = Brushes.Firebrick;
                _notice.Text = T("Выберите владельца каждого общего ключа. Данные не изменены.", "Choose an owner for every shared key. Nothing was changed.");
                return;
            }
            choices.Add(new(key.Identity, account.Sid));
        }
        if (MessageBox.Show(this, T("Подтвердить указанные привязки ключей и переход к персональному SSH-доступу? Общий ключ больше не позволит входить под другими администраторами. SSH-подключения могут прерваться.",
            "Confirm these key bindings and migration to personal SSH access? A shared key will no longer log in as other administrators. SSH connections may be interrupted."),
            Title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        Busy(true); _notice.Foreground = Foreground;
        _notice.Text = T("Применяем подтверждённый переход. Дождитесь завершения.", "Applying confirmed migration. Wait for completion.");
        try
        {
            var result = await WindowsPersonalSshAccess.MigrateAsync(_plan.Revision, choices, true, CancellationToken.None);
            _notice.Text = T("Переход выполнен. Перенесено ключей: ", "Migration complete. Migrated keys: ") + result.MigratedKeys +
                (result.BackupDirectory.Length == 0 ? "" : Environment.NewLine + T("Резервная копия: ", "Backup: ") + result.BackupDirectory);
            _plan = _plan with { Configured = true };
        }
        catch (Exception error) { ShowFailure(error); }
        finally { Busy(false); }
    }
}
