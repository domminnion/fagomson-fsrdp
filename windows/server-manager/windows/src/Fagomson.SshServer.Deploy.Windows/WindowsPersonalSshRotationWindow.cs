using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class WindowsPersonalSshRotationWindow : Window
{
    private readonly StackPanel _accounts = new() { Margin = new Thickness(10, 8, 10, 8) };
    private readonly List<(string Sid, CheckBox Choice)> _accountChoices = [];
    private readonly PackageDeliveryChoice _delivery = new();
    private readonly CheckBox _confirm = new();
    private readonly TextBox _notice = new() { IsReadOnly = true, TextWrapping = TextWrapping.Wrap, MaxHeight = 170,
        VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Visibility = Visibility.Collapsed };
    private readonly Button _apply, _refresh, _close, _copyError;
    private bool _busy;
    private bool _applied;
    private string _errorDetails = "";
    private WindowsPersonalSshRotationPlan? _plan;
    internal int AdoptedCount { get; private set; }
    internal bool Applied => _applied;

    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    internal WindowsPersonalSshRotationWindow()
    {
        Title = T("Первичный переход на персональные SSH-ключи", "Initial migration to personal SSH keys");
        Width = 760; Height = 700; MinWidth = 560; MinHeight = 510;
        MaxHeight = Math.Max(MinHeight, SystemParameters.WorkArea.Height - 35);
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        FontSize = 14;
        Background = new SolidColorBrush(Color.FromRgb(236, 244, 248));
        ManagerDialogStyles.Apply(this);
        var layout = new DockPanel { Margin = new Thickness(20) };
        var description = new TextBlock
        {
            Text = T(
                "Отметьте нужные учётки, включая владельца панели. Панель выпустит новые комплекты и примет подходящих пользователей под управление. Общий файл ключей будет очищен, старые персональные ключи выбранных учёток отозваны. Парольный вход будет разрешён по существующим правилам доступа SSH.",
                "Check the accounts to include, including the panel owner. The panel will issue new packages and adopt eligible users. It will clear the shared key file and revoke the selected accounts' previous personal keys. Password sign-in will be enabled within the existing SSH access rules."),
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 12)
        };
        DockPanel.SetDock(description, Dock.Top);
        layout.Children.Add(description);
        var footer = new StackPanel { Margin = new Thickness(0, 12, 0, 0) };
        DockPanel.SetDock(footer, Dock.Bottom);
        layout.Children.Add(footer);
        footer.Children.Add(_delivery);
        _confirm.Content = new TextBlock
        {
            Text = T("Подтверждаю отзыв прежних ключей и временный парольный вход. У меня есть независимый доступ к серверу.",
                "I confirm revocation of previous keys and temporary password sign-in. I have independent access to the server."),
            TextWrapping = TextWrapping.Wrap
        };
        _confirm.Margin = new Thickness(0, 8, 0, 8);
        footer.Children.Add(_confirm);
        footer.Children.Add(_notice);
        var buttons = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right };
        footer.Children.Add(buttons);
        _refresh = Button(buttons, T("Обновить список", "Refresh list"), async () => await RefreshAsync());
        _copyError = Button(buttons, T("Копировать ошибку", "Copy error"), () =>
        {
            Clipboard.SetText(_errorDetails);
            return Task.CompletedTask;
        });
        _apply = Button(buttons, T("Выпустить и переключить", "Issue and switch"), ApplyAsync);
        _close = Button(buttons, T("Закрыть", "Close"), () => { Close(); return Task.CompletedTask; });
        layout.Children.Add(new Border
        {
            Background = Brushes.White,
            BorderBrush = new SolidColorBrush(Color.FromRgb(199, 219, 228)),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Child = new ScrollViewer
            {
                Content = _accounts,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                IsTabStop = false
            }
        });
        Content = layout;
        _delivery.SelectionChanged += (_, _) => ResetConfirmation();
        _confirm.Checked += (_, _) => UpdateControls();
        _confirm.Unchecked += (_, _) => UpdateControls();
        Closing += (_, args) => args.Cancel = _busy;
        Loaded += async (_, _) => await RefreshAsync();
        UpdateControls();
    }

    private Button Button(Panel row, string label, Func<Task> action)
    {
        var button = new Button { Content = label, Margin = new Thickness(6, 8, 0, 0), Padding = new Thickness(14, 7, 14, 7) };
        button.Click += async (_, _) =>
        {
            try { await action(); }
            catch (Exception error) { ShowNotice(error.Message, failure: true); }
        };
        row.Children.Add(button);
        return button;
    }

    private void ResetConfirmation()
    {
        _confirm.IsChecked = false;
        UpdateControls();
    }

    private void UpdateControls()
    {
        var editable = !_busy && !_applied;
        _accounts.IsEnabled = _delivery.IsEnabled = editable;
        _refresh.IsEnabled = editable;
        _close.IsEnabled = !_busy;
        _copyError.IsEnabled = !_busy && _errorDetails.Length > 0;
        var ownerIncluded = _plan is not null &&
            _accountChoices.Any(item => item.Sid == _plan.OwnerSid && item.Choice.IsChecked == true);
        _confirm.IsEnabled = editable && ownerIncluded;
        _apply.IsEnabled = _confirm.IsEnabled && _confirm.IsChecked == true;
    }

    private void ShowNotice(string text, bool failure = false)
    {
        _notice.Text = text;
        _notice.Foreground = failure ? Brushes.Firebrick : Foreground;
        _notice.Visibility = Visibility.Visible;
    }

    private async Task RefreshAsync()
    {
        if (_busy || _applied) return;
        _busy = true;
        _plan = null;
        _errorDetails = "";
        _accounts.Children.Clear();
        _accountChoices.Clear();
        ResetConfirmation();
        ShowNotice(T("Читаем учётные записи и конфигурацию SSH…", "Reading accounts and SSH settings…"));
        try
        {
            DisplayAccounts(await Task.Run(WindowsPersonalSshAccess.InspectRotation));
            _notice.Visibility = Visibility.Collapsed;
        }
        catch (Exception error) { ShowFailure(error); }
        finally { _busy = false; UpdateControls(); }
    }

    private void DisplayAccounts(WindowsPersonalSshRotationPlan plan)
    {
        _plan = plan;
        foreach (var account in plan.Accounts)
        {
            var label = account.Name + (account.Sid == plan.OwnerSid ? T(" · владелец панели", " · panel owner") : "");
            var choice = new CheckBox
            {
                Content = new TextBlock { Text = label, TextWrapping = TextWrapping.Wrap },
                Margin = new Thickness(0, 3, 0, 3),
                IsChecked = true
            };
            AutomationProperties.SetName(choice, label);
            choice.Checked += (_, _) => ResetConfirmation();
            choice.Unchecked += (_, _) => ResetConfirmation();
            _accounts.Children.Add(choice);
            _accountChoices.Add((account.Sid, choice));
        }
    }

    private string[] SelectedAccountSids() => _accountChoices.Where(item => item.Choice.IsChecked == true)
        .Select(item => item.Sid).ToArray();

    private async Task ApplyAsync()
    {
        if (!_apply.IsEnabled || _plan is null) return;
        var plan = _plan;
        var selected = SelectedAccountSids();
        var vaultOnly = _delivery.VaultOnly;
        if (BrandedMessageBox.Show(this, T(
            "Отозвать прежние ключи и включить парольный вход? Во время переключения SSH-подключения могут прерваться.",
            "Revoke the previous keys and enable password sign-in? SSH connections may be interrupted during the switch."),
            Title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        _busy = true;
        _errorDetails = "";
        ResetConfirmation();
        ShowNotice(T("Готовим комплекты и проверяем новую конфигурацию. Окно можно закрыть после завершения.",
            "Preparing packages and checking the new configuration. Close this window when the migration is complete."));
        try
        {
            var progress = new Progress<string>(message => { if (_busy && !_applied) ShowNotice(message); });
            var result = await Task.Run(() => WindowsPersonalSshAccess.RotateAsync(plan, selected, vaultOnly, true, progress, CancellationToken.None));
            _applied = true;
            AdoptedCount = result.AdoptedAccounts;
            var packages = T($"Комплекты в хранилище: {result.Packages}. Принято под управление: {result.AdoptedAccounts}.",
                $"Packages in the vault: {result.Packages}. Accounts accepted: {result.AdoptedAccounts}.");
            var followUp = T(
                "Заберите комплект владельца, проверьте вход новым ключом и раздайте остальные комплекты. После проверки входов запретите парольный доступ в настройках SSH.",
                "Retrieve the owner's package, verify sign-in with the new key and distribute the remaining packages. Disable password sign-in in SSH settings after checking the new logins.");
            ShowNotice(string.Join(Environment.NewLine, new[] { packages, followUp,
                T("Резервная копия: ", "Backup: ") + result.BackupDirectory }.Concat(result.DeliveryWarnings)),
                result.DeliveryWarnings.Count > 0);
        }
        catch (Exception error) { ShowFailure(error); }
        finally { _busy = false; UpdateControls(); }
    }

    private void ShowFailure(Exception error)
    {
        _errorDetails = WindowsPersonalSshMigrationDiagnostics.Details(error);
        ShowNotice(WindowsPersonalSshMigrationDiagnostics.Summary(error), failure: true);
    }
}
