using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class ShadowPolicyWindow : Window
{
    private readonly ComboBox _mode = new() { MinHeight = 36 };
    private readonly CheckBox _consent = new() { IsChecked = true, Margin = new Thickness(0,14,0,10) };
    private readonly TextBlock _current = Text("", 15, true), _local = Text(""), _reason = Text(""), _result = Text("");
    private readonly Button _apply, _refresh, _close;
    private WindowsShadowPolicyService.Snapshot? _snapshot;
    private bool _busy;
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    internal ShadowPolicyWindow()
    {
        Title = T("Доступ к RDP-сеансам", "RDP session access");
        Width = 760; Height = 640; MinWidth = 600; MinHeight = 480;
        MaxHeight = Math.Max(480, SystemParameters.WorkArea.Height - 24);
        WindowStartupLocation = WindowStartupLocation.CenterOwner; ShowInTaskbar = false;
        Background = Brush("#EEF5F7"); FontFamily = new FontFamily("Trebuchet MS"); FontSize = 13;
        ManagerDialogStyles.Apply(this);
        var layout = new DockPanel();
        var heading = new StackPanel();
        heading.Children.Add(Text(T("Доступ к RDP-сеансам", "RDP session access"), 24, true, Brushes.White));
        heading.Children.Add(Text(T("Настройка Windows на компьютере: ", "Windows setting on computer: ") +
            Environment.MachineName, 13, false, Brush("#D9EDF4")));
        var header = new Border { Background = Brush("#15536F"), Padding = new Thickness(24,18,24,18), Child = heading };
        DockPanel.SetDock(header, Dock.Top); layout.Children.Add(header);
        var footer = new StackPanel { Margin = new Thickness(24,10,24,20) };
        _result.Margin = new Thickness(0,0,0,12); footer.Children.Add(_result);
        var buttons = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right };
        _refresh = Button(T("Обновить", "Refresh"), "SecondaryButton");
        _close = Button(T("Закрыть", "Close"), "SecondaryButton");
        _apply = Button(T("Применить", "Apply"), "PrimaryButton");
        foreach (var button in new[] { _refresh, _close, _apply })
        { button.Margin = new Thickness(8,0,0,0); buttons.Children.Add(button); }
        footer.Children.Add(buttons); DockPanel.SetDock(footer, Dock.Bottom); layout.Children.Add(footer);
        var body = new StackPanel { Margin = new Thickness(24,16,24,0) };
        layout.Children.Add(new ScrollViewer { Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled });
        body.Children.Add(Text(T(
            "Разрешает администратору просматривать активный RDP-сеанс или управлять им. Настройка относится ко всем RDP-сеансам этого компьютера, а не только к выбранному пользователю.",
            "Allows an administrator to view or control an active RDP session. This setting applies to all RDP sessions on this computer, not only the selected user.")));
        var currentCard = new StackPanel();
        currentCard.Children.Add(Text(T("Текущая политика Windows", "Current Windows policy"), 17, true));
        currentCard.Children.Add(_current); currentCard.Children.Add(_local); currentCard.Children.Add(_reason);
        body.Children.Add(Card(currentCard));
        var controls = new StackPanel();
        controls.Children.Add(Text(T("Разрешённые действия", "Allowed actions"), 17, true));
        _mode.Items.Add(T("По умолчанию Windows (не задано)", "Windows default (not configured)"));
        _mode.Items.Add(T("Запретить просмотр и управление", "Disable viewing and control"));
        _mode.Items.Add(T("Только просмотр", "View only"));
        _mode.Items.Add(T("Просмотр и управление", "View and control"));
        controls.Children.Add(_mode);
        _consent.Content = Text(T("Требовать согласие пользователя", "Require user consent"));
        controls.Children.Add(_consent);
        controls.Children.Add(Text(T(
            "Без обязательного согласия администратор сможет подключаться без запроса пользователю. Само подключение запускается отдельно, после выбора RDP-сеанса.",
            "Without required consent an administrator can connect without prompting the user. Connection is a separate action after selecting an RDP session.")));
        body.Children.Add(Card(controls));
        body.Children.Add(Text(T(
            "Сохраняется локальная политика Windows. Служба RDP не перезапускается, действующие сеансы не завершаются. RDP Wrapper и параметры SSH не изменяются.",
            "Saves Local Group Policy. RDP services are not restarted and current sessions are not ended. RDP Wrapper and SSH settings are unchanged.")));
        Content = layout;
        _mode.SelectionChanged += (_, _) => UpdateButtons();
        _consent.Checked += (_, _) => UpdateButtons();
        _consent.Unchecked += (_, _) => UpdateButtons();
        _refresh.Click += async (_, _) => await RefreshAsync();
        _close.Click += (_, _) => Close();
        _apply.Click += Apply_Click;
        Loaded += async (_, _) => await RefreshAsync();
        Closing += OnClosing;
        UpdateButtons();
    }

    private int? Desired => _mode.SelectedIndex switch
    {
        0 => null, 1 => 0, 2 => _consent.IsChecked == true ? 3 : 4,
        3 => _consent.IsChecked == true ? 1 : 2,
        _ => throw new InvalidOperationException("Select a shadow mode.")
    };
    private void ShowState(WindowsShadowPolicyService.Snapshot snapshot)
    {
        _snapshot = snapshot;
        _current.Text = snapshot.EffectiveDescription;
        _local.Text = T("В локальной групповой политике: ", "In Local Group Policy: ") + snapshot.LocalDescription;
        _reason.Text = snapshot.Reason;
        _reason.Foreground = snapshot.CanEdit ? Brush("#577687") : Brushes.Firebrick;
        _mode.SelectedIndex = snapshot.EffectiveValue switch { null => 0, 0 => 1, 3 or 4 => 2, 1 or 2 => 3, _ => -1 };
        _consent.IsChecked = snapshot.EffectiveValue is not (2 or 4);
        UpdateButtons();
    }
    private void UpdateButtons()
    {
        _refresh.IsEnabled = _close.IsEnabled = !_busy;
        _mode.IsEnabled = !_busy && _snapshot?.CanEdit == true;
        _consent.IsEnabled = _mode.IsEnabled && _mode.SelectedIndex is 2 or 3;
        _apply.IsEnabled = _mode.IsEnabled && _mode.SelectedIndex >= 0 &&
            (_snapshot!.EffectiveValue != Desired || _snapshot.LocalValue != Desired);
    }
    private async Task RefreshAsync()
    {
        if (_busy) return;
        _busy = true; UpdateButtons(); _result.Text = T("Чтение политики...", "Reading policy...");
        try { ShowState(await Task.Run(WindowsShadowPolicyService.Inspect)); _result.Text = ""; }
        catch (Exception error) { _snapshot = null; _result.Foreground = Brushes.Firebrick; _result.Text = error.Message; }
        finally { _busy = false; UpdateButtons(); }
    }
    private async void Apply_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || _snapshot?.CanEdit != true || !_apply.IsEnabled) return;
        var desired = Desired;
        var expected = _snapshot.Token;
        var message = T("Компьютер: ", "Computer: ") + _snapshot.Computer + "\n\n" +
            WindowsShadowPolicyService.Describe(desired) + "\n\n" +
            T("Изменить политику для всех RDP-сеансов этого компьютера? Текущие сеансы не будут завершены.",
              "Change the policy for all RDP sessions on this computer? Current sessions will not be ended.");
        var dialog = new BrandedMessageBoxWindow(message, Title, MessageBoxButton.YesNo,
            MessageBoxImage.Warning, MessageBoxResult.No) { Owner = this, WindowStartupLocation = WindowStartupLocation.CenterOwner };
        if (dialog.FindName("ButtonsPanel") is StackPanel panel && panel.Children.Count == 2)
        {
            ((Button)panel.Children[0]).Content = T("Применить", "Apply");
            ((Button)panel.Children[1]).Content = T("Отмена", "Cancel");
        }
        dialog.ShowDialog();
        if (dialog.Result != MessageBoxResult.Yes) return;
        _busy = true; UpdateButtons(); _result.Text = T("Применение политики...", "Applying policy...");
        try
        {
            var result = await Task.Run(() => WindowsShadowPolicyService.Apply(desired, expected));
            ShowState(result.Policy);
            _result.Foreground = Brush("#16744F"); _result.Text = result.Message;
        }
        catch (Exception error)
        {
            ShowState(await Task.Run(WindowsShadowPolicyService.Inspect));
            _result.Foreground = Brushes.Firebrick; _result.Text = error.Message;
        }
        finally { _busy = false; UpdateButtons(); }
    }
    private void OnClosing(object? sender, CancelEventArgs e) { if (_busy) e.Cancel = true; }
    private Button Button(string title, string style) => new() { Content = title, Style = (Style)FindResource(style) };
    private static SolidColorBrush Brush(string value) => (SolidColorBrush)new BrushConverter().ConvertFromString(value)!;
    private static TextBlock Text(string text, double size = 13, bool bold = false, Brush? color = null) => new()
    {
        Text = text, TextWrapping = TextWrapping.Wrap, FontSize = size,
        FontWeight = bold ? FontWeights.Bold : FontWeights.Normal,
        Foreground = color ?? Brush("#123B52"), Margin = new Thickness(0,0,0,10)
    };
    private static Border Card(UIElement child) => new()
    {
        Child = child, Background = Brushes.White, BorderBrush = Brush("#C7DBE4"),
        BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10),
        Padding = new Thickness(16), Margin = new Thickness(0,4,0,14)
    };
}
