using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

internal static class LinuxDialogLayout
{
    internal static string Text(string ru, string en) => ServerMaintenanceService.Text(ru, en);
    internal static TextBlock Label(string text, double size = 13) => new()
    {
        Text = text, FontSize = size, TextWrapping = TextWrapping.Wrap,
        Foreground = new SolidColorBrush(Color.FromRgb(32, 73, 103)), Margin = new Thickness(0, 0, 0, 10)
    };
    internal static Button Button(string caption, bool primary = false)
    {
        var button = new Button { Content = caption, MinWidth = 120, Padding = new Thickness(14, 8, 14, 8), Margin = new Thickness(5) };
        button.SetResourceReference(FrameworkElement.StyleProperty, primary ? "PrimaryButton" : "NeutralButton");
        return button;
    }
    internal static void Setup(Window window, string title, out StackPanel body, out WrapPanel buttons)
    {
        window.Title = title; window.Width = 760; window.Height = 650;
        window.MinWidth = 480; window.MinHeight = 360;
        window.MaxHeight = Math.Max(360, SystemParameters.WorkArea.Height - 50);
        window.MaxWidth = Math.Max(480, SystemParameters.WorkArea.Width - 40);
        window.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        window.Background = new SolidColorBrush(Color.FromRgb(244, 248, 251));
        var root = new Grid();
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var heading = new Border
        {
            Padding = new Thickness(22, 18, 22, 18),
            Background = new LinearGradientBrush(Color.FromRgb(18, 61, 105), Color.FromRgb(35, 134, 185), 0)
        };
        heading.Child = new TextBlock { Text = title, Foreground = Brushes.White, FontSize = 23, FontWeight = FontWeights.Bold, TextWrapping = TextWrapping.Wrap };
        root.Children.Add(heading);
        body = new StackPanel { Margin = new Thickness(22) };
        var scroll = new ScrollViewer { Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled };
        Grid.SetRow(scroll, 1); root.Children.Add(scroll);
        buttons = new WrapPanel { Margin = new Thickness(18, 10, 18, 16), HorizontalAlignment = HorizontalAlignment.Right };
        Grid.SetRow(buttons, 2); root.Children.Add(buttons); window.Content = root;
    }
}

internal sealed class LinuxDesktopDialog : Window
{
    internal LinuxDesktopChoice? SelectedDesktop { get; private set; }

    internal LinuxDesktopDialog(string identity, IReadOnlyList<LinuxDesktopChoice> choices)
    {
        LinuxDialogLayout.Setup(this, LinuxDialogLayout.Text("Рабочий стол Linux для RDP", "Linux desktop for RDP"), out var body, out var buttons);
        body.Children.Add(LinuxDialogLayout.Label(identity));
        body.Children.Add(LinuxDialogLayout.Label(LinuxDialogLayout.Text(
            "Выберите одно окружение X11. Сейчас проверена доступность пакетов; успешный вход на рабочий стол проверяется после установки. Wayland сам по себе для xorgxrdp не подходит.",
            "Choose one X11 desktop. Package availability has been checked; successful desktop sign-in must be tested after installation. Wayland alone is not suitable for xorgxrdp.")));
        var next = LinuxDialogLayout.Button(LinuxDialogLayout.Text("Подготовить план установки", "Prepare installation plan"), true);
        var preferred = choices.FirstOrDefault(item => item.Id == "existing" && item.Available) ??
            choices.FirstOrDefault(item => item.Id == "xfce" && item.Available) ??
            choices.FirstOrDefault(item => item.Available);
        SelectedDesktop = preferred;
        foreach (var choice in choices)
        {
            var details = new StackPanel();
            details.Children.Add(new TextBlock { Text = choice.Caption, FontSize = 16, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 6) });
            details.Children.Add(LinuxDialogLayout.Label(choice.Status));
            details.Children.Add(LinuxDialogLayout.Label(LinuxDialogLayout.Text("Пакеты: ", "Packages: ") + choice.Packages, 12));
            if (choice.Version.Length > 0)
                details.Children.Add(LinuxDialogLayout.Label(LinuxDialogLayout.Text("Версия из репозитория: ", "Repository candidate: ") + choice.Version, 12));
            var radio = new RadioButton
            {
                GroupName = "LinuxX11Desktop", Content = details, IsEnabled = choice.Available,
                IsChecked = ReferenceEquals(choice, preferred), VerticalContentAlignment = VerticalAlignment.Top
            };
            radio.Checked += delegate { SelectedDesktop = choice; next.IsEnabled = choice.Available; };
            body.Children.Add(new Border
            {
                Child = radio, Padding = new Thickness(14), Margin = new Thickness(0, 0, 0, 10),
                Background = Brushes.White, BorderBrush = new SolidColorBrush(Color.FromRgb(198, 219, 232)),
                BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(8)
            });
        }
        body.Children.Add(LinuxDialogLayout.Label(LinuxDialogLayout.Text(
            "Локальный рабочий стол, менеджер входа и способ загрузки сохраняются. Учётные записи, пароли и политика SSH не меняются. Для xrdp нужен пароль существующей системной учётной записи; SSH-ключ не заменяет пароль RDP.",
            "The local desktop, display manager and boot target are preserved. Accounts, passwords and SSH policy are unchanged. xrdp requires the password of an existing system account; an SSH key does not replace an RDP password.")));
        next.IsEnabled = preferred != null;
        next.Click += delegate { if (SelectedDesktop?.Available == true) DialogResult = true; };
        var cancel = LinuxDialogLayout.Button(LinuxDialogLayout.Text("Отмена", "Cancel")); cancel.IsCancel = true;
        cancel.Click += delegate { DialogResult = false; };
        buttons.Children.Add(cancel); buttons.Children.Add(next);
    }
}

internal sealed class LinuxRepositoryMirrorDialog : Window
{
    private readonly ServerMaintenanceService _service;
    private readonly CancellationToken _token;
    private readonly ComboBox _source;
    private readonly ComboBox _target;
    private readonly TextBlock _result;
    private readonly Button _check;
    private readonly Button _apply;
    private readonly Button _cancel;
    private LinuxRepositoryPlan? _checkedPlan;
    private bool _checking;
    internal LinuxRepositoryPlan? ConfirmedPlan { get; private set; }

    internal LinuxRepositoryMirrorDialog(ServerMaintenanceService service, LinuxRepositoryInventory inventory, CancellationToken token)
    {
        _service = service; _token = token;
        LinuxDialogLayout.Setup(this, LinuxDialogLayout.Text("Проверка и смена зеркала APT", "Check and replace an APT mirror"), out var body, out var buttons);
        body.Children.Add(LinuxDialogLayout.Label(inventory.Identity));
        body.Children.Add(LinuxDialogLayout.Label(LinuxDialogLayout.Text(
            "Это отдельная операция. Сначала новое зеркало проверяется с сервера во временной конфигурации. Замена действующих источников возможна только после успешной проверки и подтверждения. Проверяются все настроенные репозитории; неисправный сторонний источник тоже остановит проверку.",
            "This is a separate operation. First, the replacement mirror is checked from the server with a temporary configuration. Live sources can only be replaced after a successful check and confirmation. All configured repositories are checked; a broken third-party source also stops the check.")));
        body.Children.Add(LinuxDialogLayout.Label(LinuxDialogLayout.Text("Источник для замены", "Source to replace")));
        _source = new ComboBox { ItemsSource = inventory.Sources, Margin = new Thickness(0, 0, 0, 16), MinHeight = 32 };
        body.Children.Add(_source);
        body.Children.Add(LinuxDialogLayout.Label(LinuxDialogLayout.Text("Адрес нового зеркала HTTPS", "Replacement HTTPS mirror URL")));
        _target = new ComboBox { IsEditable = true, Margin = new Thickness(0, 0, 0, 16), MinHeight = 32 };
        body.Children.Add(_target);
        body.Children.Add(LinuxDialogLayout.Label(LinuxDialogLayout.Text(
            "Можно выбрать предложенный адрес или ввести свой. Предложение не означает, что зеркало доступно. Выпуск, компоненты, ключи проверки подписей и сторонние источники не переписываются.",
            "Choose a suggested URL or enter your own. A suggestion does not guarantee availability. The release, components, signature-verification keys and third-party sources are not rewritten.")));
        _result = LinuxDialogLayout.Label("", 12); body.Children.Add(_result);
        _check = LinuxDialogLayout.Button(LinuxDialogLayout.Text("Проверить зеркало", "Check mirror"));
        _apply = LinuxDialogLayout.Button(LinuxDialogLayout.Text("Заменить зеркало...", "Replace mirror..."), true);
        _apply.IsEnabled = false;
        _cancel = LinuxDialogLayout.Button(LinuxDialogLayout.Text("Отмена", "Cancel")); _cancel.IsCancel = true;
        _cancel.Click += delegate { DialogResult = false; };
        _source.SelectionChanged += delegate
        {
            var source = _source.SelectedItem as LinuxRepositorySource;
            var path = inventory.Distribution == "ubuntu"
                ? source?.Uri.IndexOf("ubuntu-ports", StringComparison.OrdinalIgnoreCase) >= 0 ? "ubuntu-ports" : "ubuntu"
                : source?.Uri.IndexOf("debian-security", StringComparison.OrdinalIgnoreCase) >= 0 ? "debian-security" : "debian";
            _target.ItemsSource = new[] { "https://mirror.selectel.ru/" + path, "https://mirror.yandex.ru/" + path };
            _target.SelectedIndex = 0; InvalidatePlan();
        };
        _target.AddHandler(TextBox.TextChangedEvent, new TextChangedEventHandler((_, _) => InvalidatePlan()));
        _target.SelectionChanged += delegate { InvalidatePlan(); };
        _check.Click += CheckMirror;
        _apply.Click += delegate
        {
            if (_checkedPlan == null) return;
            var confirmation = new MaintenancePlanDialog(
                LinuxDialogLayout.Text("Подтвердить замену зеркала", "Confirm mirror replacement"),
                LinuxDialogLayout.Text("Будут заменены только указанные адреса. Перед заменой сохраняется резервная копия; при ошибке обновления индексов выполняется откат источников.",
                    "Only the specified URLs will be replaced. A backup is saved before replacement; source configuration is restored if index refresh fails."),
                _checkedPlan.Description, LinuxDialogLayout.Text("Заменить зеркало", "Replace mirror"), false) { Owner = this };
            if (confirmation.ShowDialog() == true) { ConfirmedPlan = _checkedPlan; DialogResult = true; }
        };
        Closing += OnClosing;
        buttons.Children.Add(_cancel); buttons.Children.Add(_check); buttons.Children.Add(_apply);
        _source.SelectedIndex = 0;
    }

    private void InvalidatePlan()
    {
        _checkedPlan = null; _apply.IsEnabled = false;
        if (!_checking) _result.Text = "";
    }

    private async void CheckMirror(object sender, RoutedEventArgs e)
    {
        if (_checking || _source.SelectedItem is not LinuxRepositorySource source) return;
        InvalidatePlan();
        _checking = true; _check.IsEnabled = false; _source.IsEnabled = false; _target.IsEnabled = false; _cancel.IsEnabled = false;
        _result.Text = LinuxDialogLayout.Text("Проверяем подписанные индексы с сервера. Лимит проверки: 60 секунд.", "Checking signed indexes from the server. Check limit: 60 seconds.");
        try
        {
            var target = _target.Text.Trim();
            _checkedPlan = await _service.PrepareRepositoryMirrorAsync(source.Uri, target, _token);
            _result.Text = _checkedPlan.Description; _apply.IsEnabled = true;
        }
        catch (OperationCanceledException)
        {
            _result.Text = LinuxDialogLayout.Text("Проверка отменена. Действующие источники не менялись.", "Check cancelled. Live sources were not changed.");
        }
        catch (Exception error)
        {
            _result.Text = error.Message;
            _result.Foreground = Brushes.Firebrick;
        }
        finally
        {
            _checking = false; _check.IsEnabled = true; _source.IsEnabled = true; _target.IsEnabled = true; _cancel.IsEnabled = true;
        }
    }

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        // Do not start another repair while this bounded remote probe holds the maintenance lock.
        if (_checking) e.Cancel = true;
    }
}
