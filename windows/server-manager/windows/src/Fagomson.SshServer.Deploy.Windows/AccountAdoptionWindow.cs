using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;
using Fagomson.SshServer.Deploy.Windows.Models;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class AccountAdoptionWindow : Window
{
    private readonly WindowsAccountAdoptionPlan _plan;
    private readonly WindowsAccountPackageBatch _packages;
    private readonly WindowsKeyIssuanceMode _mode;
    private readonly CheckBox _issue;
    private readonly CheckBox _confirmation;
    private readonly TextBlock _confirmationText;
    private readonly Button _accept;
    private readonly Button _close;
    private readonly TextBlock _status;
    private bool _busy;
    internal bool Adopted { get; private set; }
    internal WindowsDeploymentResult? Package { get; private set; }

    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    internal AccountAdoptionWindow(WindowsAccountAdoptionPlan plan, WindowsAccountPackageBatch packages)
    {
        _plan = plan;
        _packages = packages;
        _mode = packages.ModeFor(plan.Sid);
        Title = T("Принять под управление панели", "Accept under panel management");
        Width = 640;
        SizeToContent = SizeToContent.Height;
        MaxHeight = Math.Max(420, SystemParameters.WorkArea.Height - 32);
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        FontFamily = new FontFamily("Segoe UI");
        FontSize = 14;
        Background = new SolidColorBrush(Color.FromRgb(237, 245, 248));
        var grid = new Grid();
        grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var heading = new TextBlock { Text = Title, FontSize = 22, FontWeight = FontWeights.Bold,
            Foreground = Brushes.White, TextWrapping = TextWrapping.Wrap };
        grid.Children.Add(new Border { Background = new SolidColorBrush(Color.FromRgb(23, 85, 112)), Padding = new Thickness(24), Child = heading });
        var body = new StackPanel { Margin = new Thickness(24) };
        void Add(string text, bool bold = false) => body.Children.Add(new TextBlock
        {
            Text = text, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 12),
            FontWeight = bold ? FontWeights.Bold : FontWeights.Normal
        });
        Add(plan.UserName, true);
        Add("SID " + plan.Sid);
        if (plan.ProfileDirectory.Length > 0) Add(plan.ProfileDirectory);
        Add(T("Панель сохранит отдельную отметку о принятии этой существующей учётной записи. После принятия владельцу и назначенным им администраторам станут доступны действия управления согласно их полномочиям.",
            "The panel will record acceptance of this existing account. Management actions will follow the permissions granted to the owner and appointed panel administrators."));
        Add(T("Исходное происхождение учётки сохранится. Удаление пользователя потребует отдельного подтверждения.",
            "The account's original origin will be retained. Account deletion requires a separate confirmation."));
        if (packages.UnavailableReason.Length > 0) Add(packages.UnavailableReason);
        _issue = new CheckBox
        {
            IsEnabled = packages.Port.HasValue && _mode != WindowsKeyIssuanceMode.Replace,
            IsChecked = packages.Port.HasValue && _mode == WindowsKeyIssuanceMode.FirstIssue,
            Content = new TextBlock
            {
                TextWrapping = TextWrapping.Wrap,
                Text = _mode == WindowsKeyIssuanceMode.StageReplacement
                    ? T("Сохранить прежний доступ и выдать новый комплект для проверки.",
                        "Keep the previous access and issue a replacement package for verification.")
                    : T("Выпустить первый комплект.", "Issue the first package.")
            },
            Margin = new Thickness(0, 0, 0, 10)
        };
        if (_mode != WindowsKeyIssuanceMode.Replace) body.Children.Add(_issue);
        _confirmationText = new TextBlock
        {
            Text = T($"Подтверждаю принятие учётной записи {plan.UserName} под управление панели.",
                $"I confirm accepting {plan.UserName} under panel management."), TextWrapping = TextWrapping.Wrap
        };
        _confirmation = new CheckBox { Name = "ConfirmAdoption", Content = _confirmationText };
        body.Children.Add(_confirmation);
        _status = new TextBlock { Name = "AdoptionStatus", TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 14, 0, 0) };
        body.Children.Add(_status);
        var scroll = new ScrollViewer { Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        Grid.SetRow(scroll, 1);
        grid.Children.Add(scroll);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(24, 12, 24, 20) };
        _close = new Button { Content = T("Отмена", "Cancel"), Padding = new Thickness(16, 8, 16, 8), IsCancel = true };
        _accept = new Button { Name = "AcceptAdoption", Content = T("Принять", "Accept"), IsEnabled = false,
            Padding = new Thickness(16, 8, 16, 8), Margin = new Thickness(12, 0, 0, 0) };
        _confirmation.Checked += (_, _) => _accept.IsEnabled = !_busy;
        _confirmation.Unchecked += (_, _) => _accept.IsEnabled = false;
        _issue.Checked += (_, _) => _confirmation.IsChecked = false;
        _issue.Unchecked += (_, _) => _confirmation.IsChecked = false;
        _accept.Click += Accept_Click;
        buttons.Children.Add(_close);
        buttons.Children.Add(_accept);
        Grid.SetRow(buttons, 2);
        grid.Children.Add(buttons);
        Content = grid;
        Closing += (_, args) => args.Cancel = _busy;
    }

    private async void Accept_Click(object sender, RoutedEventArgs args)
    {
        if (_busy || !_accept.IsEnabled || _confirmation.IsChecked != true) return;
        var issue = Adopted || _issue.IsEnabled && _issue.IsChecked == true;
        _busy = true;
        _confirmation.IsChecked = false;
        _accept.IsEnabled = _close.IsEnabled = _confirmation.IsEnabled = _issue.IsEnabled = false;
        try
        {
            if (!Adopted)
            {
                await Task.Run(() => WindowsManagerOwnership.AdoptAccount(_plan, true));
                Adopted = true;
            }
            if (issue) Package = await Task.Run(() => _packages.IssueAsync(_plan, _mode));
            _busy = false;
            DialogResult = true;
        }
        catch (Exception error)
        {
            WindowsManagerAudit.Write(Adopted ? "accounts.setup.issue" : "account.adopted", "failed",
                _plan.UserName, _plan.Sid, errorType: error.GetType().Name);
            _status.Text = error.Message;
            if (Adopted) _status.Text = T("Учётка принята. Выпуск комплекта не завершён.",
                "The account was accepted. Issuance is incomplete.") + Environment.NewLine + _status.Text;
            _status.Foreground = Brushes.Firebrick;
        }
        finally
        {
            _busy = false;
            _close.IsEnabled = true;
            var retryAvailable = Adopted && issue && Package is null;
            _confirmation.IsEnabled = !Adopted || retryAvailable;
            _issue.IsEnabled = !Adopted && _packages.Port.HasValue && _mode != WindowsKeyIssuanceMode.Replace;
            _accept.IsEnabled = _confirmation.IsEnabled && _confirmation.IsChecked == true;
            if (retryAvailable)
            {
                _confirmationText.Text = T($"Подтверждаю повтор выпуска для {_plan.UserName}.",
                    $"I confirm retrying issuance for {_plan.UserName}.");
                _accept.Content = T($"Повторить для {_plan.UserName}", $"Retry for {_plan.UserName}");
                _close.Content = T("Закрыть", "Close");
            }
        }
    }
}
