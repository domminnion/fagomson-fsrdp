using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;
using Fagomson.SshServer.Deploy.Windows.Models;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class BulkAccountAdoptionWindow : Window
{
    private readonly WindowsBulkAdoptionPlan _plan;
    private readonly WindowsAccountPackageBatch _packages;
    private readonly ListBox _candidates;
    private readonly CheckBox _confirmation;
    private readonly TextBlock _confirmationText;
    private readonly CheckBox _issue;
    private readonly CheckBox _stage;
    private readonly PackageDeliveryChoice _delivery;
    private readonly Button _accept;
    private readonly Button _cancel;
    private readonly TextBlock _count;
    private readonly TextBlock _error;
    private readonly TextBox _results;
    private readonly List<(WindowsAccountAdoptionPlan Account, WindowsKeyIssuanceMode Mode)> _pending = [];
    private readonly List<string> _completed = [];
    private bool _busy;

    private sealed record Candidate(WindowsAccountAdoptionPlan Account, string Label);
    public int AdoptedCount { get; private set; }

    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    public BulkAccountAdoptionWindow(WindowsBulkAdoptionPlan plan, WindowsAccountPackageBatch packages,
        bool issueByDefault = true, bool vaultOnlyByDefault = false)
    {
        _plan = plan;
        _packages = packages;
        Title = T("Принять пользователей под управление панели", "Accept users under panel management");
        Width = 715;
        Height = 660;
        MinWidth = 460;
        MinHeight = 400;
        MaxHeight = Math.Max(400, SystemParameters.WorkArea.Height - 40);
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        FontFamily = new FontFamily("Segoe UI");
        FontSize = 14;
        Background = new SolidColorBrush(Color.FromRgb(237, 245, 248));

        var layout = new DockPanel();
        var intro = new StackPanel();
        DockPanel.SetDock(intro, Dock.Top);
        layout.Children.Add(intro);
        intro.Children.Add(Paragraph(T(
            "В списке включённые локальные пользователи, которых можно принять под управление. Щёлкните по строке, чтобы снять или вернуть выбор.",
            "The list shows enabled local accounts eligible for management. Click a row to exclude or include it.")));
        intro.Children.Add(Paragraph(T(
            "Встроенные, отключённые, заблокированные и известные служебные записи, владелец, администраторы панели и уже управляемые учётки исключены. Проверьте, нужны ли панели остальные учётки.",
            "Built-in, disabled, locked and known service accounts, the owner, panel administrators and already managed accounts are excluded. Review whether the remaining accounts should be managed.")));
        if (packages.UnavailableReason.Length > 0) intro.Children.Add(Paragraph(packages.UnavailableReason));

        var footer = new StackPanel { Margin = new Thickness(0, 12, 0, 0) };
        DockPanel.SetDock(footer, Dock.Bottom);
        layout.Children.Add(footer);
        _count = Paragraph("");
        _count.FontWeight = FontWeights.SemiBold;
        footer.Children.Add(_count);
        _issue = new CheckBox
        {
            Name = "IssueMissingPackages",
            Content = Paragraph(T("Выпустить недостающие комплекты", "Issue missing packages")),
            IsChecked = packages.Port.HasValue && issueByDefault
        };
        _stage = new CheckBox
        {
            Name = "StagePackageReplacement",
            Content = Paragraph(T("Выдать новые комплекты выбранным, кому они уже выпускались. Прежние ключи сохраняются до завершения смены.",
                "Issue replacements for selected accounts with previously issued packages. Previous keys are kept until the change is completed."))
        };
        footer.Children.Add(_issue);
        footer.Children.Add(_stage);
        _delivery = new PackageDeliveryChoice(vaultOnlyByDefault) { Margin = new Thickness(0, 0, 0, 8) };
        footer.Children.Add(_delivery);
        _results = new TextBox { IsReadOnly = true, TextWrapping = TextWrapping.Wrap, AcceptsReturn = true,
            MaxHeight = 180, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Visibility = Visibility.Collapsed };
        footer.Children.Add(_results);
        _confirmationText = Paragraph(T(
            "Подтверждаю принятие выбранных учётных записей под управление панели.",
            "I confirm accepting the selected accounts under panel management."));
        _confirmation = new CheckBox
        {
            Name = "ConfirmBulkAdoption",
            Content = _confirmationText,
        };
        footer.Children.Add(_confirmation);
        _error = Paragraph("");
        _error.Visibility = Visibility.Collapsed;
        _error.Foreground = Brushes.Firebrick;
        footer.Children.Add(_error);
        var buttons = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right };
        footer.Children.Add(buttons);
        _cancel = new Button { Content = T("Отмена", "Cancel"), IsCancel = true, Padding = new Thickness(14, 7, 14, 7) };
        _accept = new Button { Name = "AcceptBulkAdoption", Content = T("Принять выбранных", "Accept selected"),
            Padding = new Thickness(14, 7, 14, 7), Margin = new Thickness(8, 0, 0, 0) };
        buttons.Children.Add(_cancel);
        buttons.Children.Add(_accept);

        var checkMark = new FrameworkElementFactory(typeof(CheckBox));
        checkMark.SetValue(IsHitTestVisibleProperty, false);
        checkMark.SetValue(FocusableProperty, false);
        checkMark.SetValue(MarginProperty, new Thickness(4, 3, 4, 3));
        checkMark.SetBinding(ContentControl.ContentProperty, new Binding(nameof(Candidate.Label)));
        checkMark.SetBinding(System.Windows.Controls.Primitives.ToggleButton.IsCheckedProperty, new Binding(nameof(ListBoxItem.IsSelected))
        {
            RelativeSource = new RelativeSource(RelativeSourceMode.FindAncestor, typeof(ListBoxItem), 1), Mode = BindingMode.OneWay
        });
        _candidates = new ListBox
        {
            Name = "BulkCandidates",
            ItemsSource = plan.Candidates.Select(account => new Candidate(account, CandidateLabel(account))).ToArray(),
            ItemTemplate = new DataTemplate { VisualTree = checkMark },
            SelectionMode = SelectionMode.Multiple
        };
        layout.Children.Add(_candidates);
        _candidates.SelectAll();
        _candidates.SelectionChanged += (_, _) => { _confirmation.IsChecked = false; UpdateSelection(); };
        _confirmation.Checked += (_, _) => UpdateSelection();
        _confirmation.Unchecked += (_, _) => UpdateSelection();
        _issue.Checked += OptionChanged;
        _issue.Unchecked += OptionChanged;
        _stage.Checked += OptionChanged;
        _stage.Unchecked += OptionChanged;
        _delivery.SelectionChanged += OptionChanged;
        _accept.Click += Accept_Click;
        Closing += (_, args) => args.Cancel = _busy;
        Content = new Border { Background = Background, Padding = new Thickness(20), Child = layout };
        UpdateSelection();
    }

    private static TextBlock Paragraph(string text) => new()
    {
        Text = text, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 7)
    };

    private string CandidateLabel(WindowsAccountAdoptionPlan account) =>
        account.UserName + (_packages.Port is null ? "" : _packages.ModeFor(account.Sid) switch
        {
            WindowsKeyIssuanceMode.FirstIssue => T(" · первый комплект", " · first package"),
            WindowsKeyIssuanceMode.StageReplacement => T(" · комплект уже выпускался", " · package already issued"),
            _ => T(" · ожидает завершения смены ключа", " · key change pending")
        });

    private void OptionChanged(object sender, RoutedEventArgs args)
    {
        _confirmation.IsChecked = false;
        UpdateSelection();
    }

    private void UpdateSelection()
    {
        var count = _candidates.SelectedItems.Count;
        var accepted = AdoptedCount > 0;
        var retryAvailable = accepted && _pending.Count > 0;
        _count.Text = accepted ? T($"Принято под управление: {AdoptedCount}. Комплекты готовы: {_completed.Count}.",
            $"Accepted under management: {AdoptedCount}. Packages ready: {_completed.Count}.")
            : T($"Выбрано {count} из {_plan.Candidates.Count}", $"Selected {count} of {_plan.Candidates.Count}");
        _candidates.IsEnabled = !_busy && !accepted;
        _cancel.IsEnabled = !_busy;
        _issue.IsEnabled = !_busy && !accepted && _packages.Port.HasValue;
        _stage.IsEnabled = _issue.IsEnabled && _candidates.SelectedItems.Cast<Candidate>()
            .Any(item => _packages.ModeFor(item.Account.Sid) == WindowsKeyIssuanceMode.StageReplacement);
        var willIssue = _issue.IsChecked == true && _candidates.SelectedItems.Cast<Candidate>()
                .Any(item => _packages.ModeFor(item.Account.Sid) == WindowsKeyIssuanceMode.FirstIssue) ||
            _stage.IsEnabled && _stage.IsChecked == true;
        _delivery.Visibility = _packages.Port.HasValue && (willIssue || accepted)
            ? Visibility.Visible : Visibility.Collapsed;
        _delivery.IsEnabled = !_busy && !accepted;
        var canConfirm = accepted ? retryAvailable : count > 0;
        _confirmation.Visibility = _accept.Visibility = !accepted || retryAvailable ? Visibility.Visible : Visibility.Collapsed;
        _confirmation.IsEnabled = !_busy && canConfirm;
        if (accepted)
            _confirmationText.Text = T("Подтверждаю повтор выпуска для учёток, указанных в списке ошибок.",
                "I confirm retrying issuance for the accounts listed in the errors.");
        _accept.Content = accepted ? T("Повторить для оставшихся", "Retry remaining accounts") :
            willIssue
                ? T("Принять и выпустить", "Accept and issue") : T("Принять выбранных", "Accept selected");
        _accept.IsEnabled = !_busy && canConfirm && _confirmation.IsChecked == true;
        if (accepted) _cancel.Content = T("Закрыть", "Close");
    }

    private async void Accept_Click(object sender, RoutedEventArgs args)
    {
        if (_busy || !_accept.IsEnabled || _confirmation.IsChecked != true) return;
        var selected = _candidates.SelectedItems.Cast<Candidate>().Select(item => item.Account).ToArray();
        var issue = _issue.IsEnabled && _issue.IsChecked == true;
        var stage = _stage.IsEnabled && _stage.IsChecked == true;
        var vaultOnly = _delivery.VaultOnly;
        _busy = true;
        _confirmation.IsChecked = false;
        _candidates.IsEnabled = _cancel.IsEnabled = false;
        _error.Visibility = Visibility.Collapsed;
        UpdateSelection();
        try
        {
            if (AdoptedCount == 0)
            {
                AdoptedCount = await Task.Run(() => WindowsManagerOwnership.AdoptAccounts(_plan,
                    selected.Select(account => account.Sid).ToArray(), true));
                foreach (var account in selected)
                {
                    var mode = _packages.ModeFor(account.Sid);
                    if (issue && mode == WindowsKeyIssuanceMode.FirstIssue ||
                        stage && mode == WindowsKeyIssuanceMode.StageReplacement)
                        _pending.Add((account, mode));
                }
                if (_pending.Count == 0)
                {
                    _busy = false;
                    DialogResult = true;
                    return;
                }
            }
            var failures = new List<string>();
            _results.Visibility = Visibility.Visible;
            foreach (var item in _pending.ToArray())
            {
                _results.Text = T("Выпускаем комплект для ", "Issuing package for ") + item.Account.UserName;
                try
                {
                    var result = await Task.Run(() => _packages.IssueAsync(item.Account, item.Mode, vaultOnly));
                    _pending.Remove(item);
                    _completed.Add(item.Account.UserName + (item.Mode == WindowsKeyIssuanceMode.StageReplacement
                        ? T(" — новый комплект готов, прежний ключ сохранён", " — replacement ready, previous key kept")
                        : T(" — комплект готов", " — package ready")) +
                        (result.PackageCleanupWarnings.Count == 0 ? "" : Environment.NewLine + string.Join(Environment.NewLine, result.PackageCleanupWarnings)));
                }
                catch (Exception error)
                {
                    WindowsManagerAudit.Write("accounts.setup.issue", "failed", item.Account.UserName,
                        item.Account.Sid, errorType: error.GetType().Name);
                    failures.Add(item.Account.UserName + " — " + error.Message);
                }
            }
            var reminder = vaultOnly
                ? T("Комплекты сохранены в хранилище администратора. Настройте SMTP и выберите «Отправить по email…» у нужного пользователя.",
                    "The packages are in the administrator vault. Configure SMTP and select Email package for each intended user.")
                : T("Копии комплектов доступны в папках выдачи. Пользователи могут забрать их через FSRDP при разрешённом парольном входе.",
                    "Copies are in the transfer folders. Users can retrieve them through FSRDP when password sign-in is allowed.");
            _results.Text = string.Join(Environment.NewLine, _completed.Concat(failures).Append(reminder));
        }
        catch (Exception error)
        {
            WindowsManagerAudit.Write("accounts.adopted", "failed", errorType: error.GetType().Name);
            _error.Text = error.Message;
            _error.Visibility = Visibility.Visible;
            _confirmation.IsChecked = false;
        }
        finally
        {
            _busy = false;
            UpdateSelection();
        }
    }
}
