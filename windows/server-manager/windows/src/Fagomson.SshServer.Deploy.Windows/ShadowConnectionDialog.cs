using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class ShadowConnectionDialog : Window
{
    private readonly CheckBox _consent = new();
    private readonly ComboBox _sessions = new();
    private readonly TextBlock _hint = new() { TextWrapping = TextWrapping.Wrap };
    private readonly bool _control, _observe;
    internal WindowsSessionEntry Target => (WindowsSessionEntry)_sessions.SelectedItem;
    internal bool NoConsent => _consent.IsChecked == true;
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    internal ShadowConnectionDialog(string user, IReadOnlyList<WindowsSessionEntry> sessions,
        bool control, bool observe, WindowsSessionEntry? preferred)
    {
        _control = control; _observe = observe;
        Title = observe ? T("Наблюдение с записью", "Observe and record") : T("Подключение Shadow", "Connect Shadow");
        Width = 600; SizeToContent = SizeToContent.Height; ResizeMode = ResizeMode.NoResize;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        FontFamily = new FontFamily("Trebuchet MS"); FontSize = 14;
        Background = new SolidColorBrush(Color.FromRgb(237, 244, 248));
        ManagerDialogStyles.Apply(this);
        var content = new StackPanel { Margin = new Thickness(24) };
        content.Children.Add(new TextBlock { Text = user, FontSize = 24, FontWeight = FontWeights.Bold });
        content.Children.Add(new TextBlock { Text = observe ? T("Наблюдение с видеозаписью, без звука.", "Observation with video recording, no audio.")
            : control ? T("Управление сеансом.", "Control the session.") : T("Просмотр без передачи ввода администратора.", "View without administrator input."),
            Margin = new Thickness(0, 8, 0, 12), TextWrapping = TextWrapping.Wrap });
        _sessions.ItemsSource = sessions;
        _sessions.ItemTemplate = new DataTemplate(typeof(WindowsSessionEntry));
        var text = new FrameworkElementFactory(typeof(TextBlock));
        text.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding("WtsId") { StringFormat = "ID {0}" });
        _sessions.ItemTemplate.VisualTree = text;
        _sessions.SelectedItem = sessions.FirstOrDefault(item => item.Id == preferred?.Id &&
            item.LogonTime == preferred.LogonTime) ?? sessions.First();
        _sessions.Margin = new Thickness(0, 0, 0, 16);
        content.Children.Add(_sessions);
        _consent.Content = T("Подключиться без запроса согласия пользователя", "Connect without requesting user consent");
        _consent.Margin = new Thickness(0, 0, 0, 12);
        _consent.Checked += (_, _) => UpdateHint();
        _consent.Unchecked += (_, _) => UpdateHint();
        content.Children.Add(_consent); content.Children.Add(_hint);
        if (observe) content.Children.Add(new TextBlock { Text = T(
            "Запись не зависит от вкладки. Через 60 секунд без ввода она приостанавливается. После возвращения активности продолжается. Остановка доступна в «Записи и наблюдение». Используйте только в рамках разрешённого администрирования.",
            "Recording is independent of the tab. It pauses after 60 seconds without input and resumes on activity. Stop it in Recordings and observation. Use only for authorized administration."),
            Margin = new Thickness(0, 12, 0, 0), TextWrapping = TextWrapping.Wrap });
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 22, 0, 0) };
        var connect = new Button { Content = T("Подключить", "Connect"), Padding = new Thickness(20, 10, 20, 10),
            Background = new SolidColorBrush(Color.FromRgb(13, 142, 105)), Foreground = Brushes.White, MinWidth = 120, IsDefault = true };
        var cancel = new Button { Content = T("Отмена", "Cancel"), IsCancel = true, MinWidth = 100,
            Margin = new Thickness(10, 0, 0, 0), Padding = new Thickness(16, 10, 16, 10) };
        connect.Click += (_, _) => { DialogResult = true; };
        buttons.Children.Add(connect); buttons.Children.Add(cancel); content.Children.Add(buttons); Content = content;
        _sessions.SelectionChanged += (_, _) => ConfigureConsent();
        ConfigureConsent();
    }

    private void ConfigureConsent()
    {
        var capability = WindowsSessionShadowService.Inspect(Target);
        // Legacy WinStationShadow has no per-call consent flag. Show the effective
        // fixed choice rather than pretending an unchecked box requests consent.
        _consent.IsEnabled = capability.CanSkipConsent && (!WindowsLegacyShadowService.IsLegacy || _observe);
        _consent.IsChecked = WindowsLegacyShadowService.IsLegacy && !_observe && capability.CanSkipConsent;
        UpdateHint();
    }

    private void UpdateHint()
    {
        var capability = WindowsSessionShadowService.Inspect(Target);
        _hint.Text = WindowsLegacyShadowService.IsLegacy && !_observe
            ? T("Windows 7: запрос согласия определяется действующей политикой; здесь он не изменяется.",
                "Windows 7: the effective policy determines consent; this dialog does not change it.")
            : NoConsent ? T("Запрос согласия не отправляется. Разрешено действующей политикой Windows.",
                "No consent request. Permitted by the effective Windows policy.")
            : T("Будет отправлен запрос пользователю. Отказ или отсутствие ответа отменяет подключение.",
                "The user will receive a request. Refusal or no reply cancels the connection.");
        if ((_control ? !capability.CanControl : !capability.CanView) || NoConsent && !capability.CanSkipConsent)
            _hint.Text = capability.Reason;
    }
}
