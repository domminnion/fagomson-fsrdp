using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class PackagePortUpdateWindow : Window
{
    private readonly TextBox _newPort = new() { Width = 110, MaxLength = 5, Margin = new Thickness(8) };
    private readonly ComboBox _portFilter = new() { MinWidth = 135, Margin = new Thickness(8) };
    private readonly StackPanel _items = new();
    private readonly TextBlock _serverPortText = Text("", bold: true);
    private readonly TextBlock _portContext = Text("");
    private readonly TextBlock _listSummary = Text("");
    private readonly TextBlock _status = Text("");
    private readonly Button _find, _apply, _all, _useServerPort;
    private readonly List<WindowsPackagePortItem> _packages = new();
    private readonly List<(CheckBox Check, WindowsPackagePortItem Item, TextBlock Preview)> _choices = new();
    private readonly int? _changedServerPort;
    private int? _serverPort, _preferredFilter;
    private bool _busy, _changingFilter;
    private sealed record PortFilter(int? Port, string Label)
    {
        public override string ToString() => Label;
    }
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    public PackagePortUpdateWindow(int? oldPort = null, int? newPort = null)
    {
        _preferredFilter = oldPort;
        _changedServerPort = newPort is >= 1 and <= 65535 ? newPort : null;
        Title = T("Обновить порт в комплектах", "Update package ports");
        Width = 880; Height = 760; MinWidth = 640; MinHeight = 480;
        MaxHeight = Math.Max(480, SystemParameters.WorkArea.Height - 24);
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        FontFamily = new FontFamily("Trebuchet MS"); FontSize = 14; ShowInTaskbar = false;
        Background = new SolidColorBrush(Color.FromRgb(238, 245, 247));
        ManagerDialogStyles.Apply(this);
        var layout = new DockPanel { Margin = new Thickness(22) };

        var header = new StackPanel { Margin = new Thickness(0, 0, 0, 12) };
        header.Children.Add(Text(Title, 24, true));
        header.Children.Add(Text(T(
            "Здесь меняется порт подключения клиента в готовых комплектах. Порт самого SSH-сервера не меняется.",
            "Change the client connection port in existing packages. The SSH server's own port is not changed.")));
        DockPanel.SetDock(header, Dock.Top); layout.Children.Add(header);

        // Actions stay visible even on a small display; explanations and package rows scroll together.
        var bottom = new StackPanel { Margin = new Thickness(0, 10, 0, 0) };
        bottom.Children.Add(new ScrollViewer { Content = _status, MaxHeight = 85,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        var buttons = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right };
        var close = MakeButton(T("Закрыть", "Close"), "SecondaryButton"); close.Click += (_, _) => Close();
        _apply = MakeButton(T("Обновить выбранные", "Update selected"), "PrimaryButton");
        _apply.IsEnabled = false; _apply.Click += async (_, _) => await ApplyAsync();
        buttons.Children.Add(close); buttons.Children.Add(_apply); bottom.Children.Add(buttons);
        DockPanel.SetDock(bottom, Dock.Bottom); layout.Children.Add(bottom);

        var body = new StackPanel();
        var reminder = Text(T(
            "1. Порт SSH уже изменили, но в выпущенных ZIP остался старый.\n" +
            "2. Для подключения через роутер нужен другой, внешний порт; сам OpenSSH менять не требуется.\n" +
            "Если все нужные копии уже обновлены, пользоваться инструментом не нужно.",
            "1. The SSH port has changed, but issued ZIP files still contain the old port.\n" +
            "2. Connections through a router need a different external port; OpenSSH itself need not change.\n" +
            "If all required copies are already up to date, you do not need this tool."));
        body.Children.Add(Card(new Expander { Header = T("Когда нужен этот инструмент", "When to use this tool"),
            IsExpanded = true, Content = reminder }, informational: true));

        var endpoint = new StackPanel();
        endpoint.Children.Add(_serverPortText);
        endpoint.Children.Add(Text(T(
            "По имеющимся сведениям менеджера. Прослушивание порта и внешний проброс здесь не проверяются.",
            "From the manager's existing information. Listening sockets and external forwarding are not checked here."), 12));
        var fields = new WrapPanel { Margin = new Thickness(0, 4, 0, 2) };
        fields.Children.Add(new TextBlock { Text = T("Новый порт для клиента:", "New client port:"),
            VerticalAlignment = VerticalAlignment.Center });
        _newPort.Text = newPort?.ToString() ?? ""; fields.Children.Add(_newPort);
        _useServerPort = MakeButton(T("Использовать порт OpenSSH", "Use OpenSSH port"), "SecondaryButton");
        _useServerPort.Click += (_, _) =>
        {
            if (_serverPort is int port) _newPort.Text = port.ToString();
        };
        fields.Children.Add(_useServerPort); endpoint.Children.Add(fields);
        endpoint.Children.Add(_portContext);
        endpoint.Children.Add(Text(T(
            "При прямом подключении обычно используется порт OpenSSH. Через роутер укажите внешний порт, доступный клиенту: он может отличаться от порта сервера.",
            "Direct connections usually use the OpenSSH port. Through a router, enter the external port clients can reach: it may differ from the server port."), 12));
        body.Children.Add(Card(endpoint));

        var packages = new StackPanel();
        packages.Children.Add(Text(T("Порты в сохранённых комплектах", "Ports in stored packages"), bold: true));
        packages.Children.Add(Text(T(
            "Исходный порт читается из каждого ZIP. Выберите копии для изменения; резерв администратора отмечается отдельно.",
            "The original port is read from each ZIP. Select copies to update; the administrator reserve is selected separately."), 12));
        var filterRow = new WrapPanel();
        filterRow.Children.Add(new TextBlock { Text = T("Порт в ZIP:", "Port in ZIP:"),
            VerticalAlignment = VerticalAlignment.Center });
        filterRow.Children.Add(_portFilter);
        _find = MakeButton(T("Обновить список", "Refresh list"), "SecondaryButton");
        _find.Click += async (_, _) => await FindAsync(); filterRow.Children.Add(_find);
        packages.Children.Add(filterRow);
        _all = MakeButton(T("Выбрать все требующие изменения", "Select all needing an update"), "SecondaryButton");
        _all.HorizontalAlignment = HorizontalAlignment.Left;
        _all.Click += (_, _) =>
        {
            foreach (var choice in _choices)
                if (choice.Check.IsEnabled) choice.Check.IsChecked = true;
        };
        packages.Children.Add(_all); packages.Children.Add(_listSummary); packages.Children.Add(_items);
        body.Children.Add(Card(packages));
        body.Children.Add(Text(T(
            "Меняются только выбранные копии. Ключи, адрес сервера и служба SSH остаются прежними. Уже отправленные по почте или скачанные архивы не обновляются.",
            "Only selected copies change. Keys, the server host and SSH service stay the same. Already emailed or downloaded archives are not updated."), 12));
        layout.Children.Add(new ScrollViewer { Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled });
        Content = layout;

        _newPort.TextChanged += (_, _) => UpdatePreview();
        _portFilter.SelectionChanged += (_, _) =>
        {
            if (_changingFilter || _busy) return;
            _preferredFilter = (_portFilter.SelectedItem as PortFilter)?.Port;
            RenderPackages();
        };
        Closing += (_, e) => { if (_busy) e.Cancel = true; };
        Loaded += async (_, _) => await FindAsync();
        UpdateServerReference();
        UpdatePreview();
    }

    private static TextBlock Text(string text, double size = 14, bool bold = false) => new()
    {
        Text = text, FontSize = size, TextWrapping = TextWrapping.Wrap,
        FontWeight = bold ? FontWeights.Bold : FontWeights.Normal,
        Foreground = new SolidColorBrush(Color.FromRgb(21, 83, 111)), Margin = new Thickness(0, 4, 0, 4)
    };

    private static Border Card(UIElement content, bool informational = false) => new()
    {
        CornerRadius = new CornerRadius(10), Padding = new Thickness(12), Margin = new Thickness(0, 0, 0, 10),
        Background = informational ? new SolidColorBrush(Color.FromRgb(228, 241, 248)) : Brushes.White,
        BorderBrush = new SolidColorBrush(Color.FromRgb(191, 216, 229)),
        BorderThickness = new Thickness(1), Child = content
    };

    private Button MakeButton(string title, string style) =>
        new() { Content = title, Style = (Style)FindResource(style), Margin = new Thickness(6) };

    private void UpdateServerReference()
    {
        // After the port-change workflow, its successful result is newer than the main window snapshot.
        // Otherwise reuse the normal manager state; do not probe ports or infer external NAT mappings.
        _serverPort = _changedServerPort ??
            (Application.Current.MainWindow as WindowsDeployWindow)?.KnownOpenSshConfiguredPort;
        _serverPortText.Text = _serverPort is int port
            ? T("Настроенный порт OpenSSH: ", "Configured OpenSSH port: ") + port
            : T("Настроенный порт OpenSSH: нет сведений", "Configured OpenSSH port: unavailable");
    }

    private bool TryClientPort(out int port) =>
        int.TryParse(_newPort.Text.Trim(), out port) && port is >= 1 and <= 65535;

    private void UpdateButtons()
    {
        var valid = TryClientPort(out var port);
        _find.IsEnabled = !_busy; _newPort.IsEnabled = !_busy;
        _useServerPort.IsEnabled = !_busy && _serverPort.HasValue;
        _portFilter.IsEnabled = !_busy && _packages.Count > 0;
        _items.IsEnabled = !_busy;
        _all.IsEnabled = !_busy && valid && _choices.Any(choice => choice.Item.Port != port);
        _apply.IsEnabled = !_busy && valid &&
            _choices.Any(choice => choice.Check.IsChecked == true && choice.Item.Port != port);
    }

    private void UpdatePreview()
    {
        var valid = TryClientPort(out var port);
        _portContext.Text = !valid
            ? T("Укажите порт подключения клиента от 1 до 65535 или используйте известный порт OpenSSH.",
                "Enter the client connection port from 1 to 65535 or use the known OpenSSH port.")
            : _serverPort is int serverPort && port != serverPort
                ? T("Порт отличается от OpenSSH. Это допустимо при перенаправлении через роутер и не блокирует обновление.",
                    "The port differs from OpenSSH. This is valid with router port forwarding and does not block the update.")
                : T("В выбранные комплекты будет записан порт: ", "The port written to selected packages will be: ") + port + ".";
        foreach (var choice in _choices)
        {
            choice.Check.IsEnabled = valid && choice.Item.Port != port;
            if (!choice.Check.IsEnabled) choice.Check.IsChecked = false;
            choice.Preview.Text = !valid
                ? T("Порт в комплекте: ", "Port in package: ") + choice.Item.Port
                : choice.Item.Port == port
                    ? T("Порт в комплекте: ", "Port in package: ") + port + T(" (уже указан; без изменений)", " (already set; unchanged)")
                    : T("Порт в комплекте: ", "Port in package: ") + choice.Item.Port + " → " + port;
        }
        UpdateButtons();
    }

    private void RenderPackages()
    {
        _choices.Clear(); _items.Children.Clear();
        var filter = (_portFilter.SelectedItem as PortFilter)?.Port;
        foreach (var item in _packages.Where(item => !filter.HasValue || item.Port == filter.Value))
        {
            var preview = Text("", 13, true);
            var content = new StackPanel();
            content.Children.Add(Text(item.Label, 13)); content.Children.Add(preview);
            var check = new CheckBox { Content = content, Margin = new Thickness(0, 6, 0, 6),
                ToolTip = item.Path, IsChecked = false, HorizontalContentAlignment = HorizontalAlignment.Stretch };
            check.Checked += (_, _) => UpdateButtons(); check.Unchecked += (_, _) => UpdateButtons();
            _choices.Add((check, item, preview)); _items.Children.Add(check);
        }
        _listSummary.Text = T("Показано копий: ", "Copies shown: ") + _choices.Count +
            T(". Всего найдено: ", ". Total found: ") + _packages.Count + ".";
        UpdatePreview();
    }

    private async Task FindAsync()
    {
        if (_busy) return;
        _busy = true; UpdateButtons();
        _choices.Clear(); _items.Children.Clear(); _packages.Clear(); _listSummary.Text = "";
        _status.Text = T("Читаем доступные комплекты...", "Reading available packages...");
        try
        {
            UpdateServerReference();
            var scan = await Task.Run(() => WindowsPackagePortService.Find());
            _packages.AddRange(scan.Items);
            _changingFilter = true;
            try
            {
                _portFilter.Items.Clear();
                _portFilter.Items.Add(new PortFilter(null, T("Все порты", "All ports")));
                foreach (var port in _packages.Select(item => item.Port).Distinct().OrderBy(port => port))
                    _portFilter.Items.Add(new PortFilter(port, port.ToString()));
                _portFilter.SelectedItem = _portFilter.Items.Cast<PortFilter>()
                    .FirstOrDefault(item => item.Port == _preferredFilter) ?? _portFilter.Items[0];
                _preferredFilter = (_portFilter.SelectedItem as PortFilter)?.Port;
            }
            finally { _changingFilter = false; }
            RenderPackages();
            _status.Text = scan.Warnings.Count > 0
                ? T("Некоторые копии не прочитаны:\n", "Some copies could not be read:\n") +
                    string.Join(Environment.NewLine, scan.Warnings.Take(6))
                : scan.Items.Count == 0
                    ? T("Доступных комплектов не найдено.", "No available packages were found.")
                    : T("Выберите нужные копии. Перед записью будет показано подтверждение изменений.",
                        "Select the required copies. Changes will be shown for confirmation before writing.");
        }
        catch (Exception error) { _status.Text = error.Message; }
        finally { _busy = false; UpdatePreview(); }
    }

    private async Task ApplyAsync()
    {
        if (_busy) return;
        if (!TryClientPort(out var port))
        { _status.Text = T("Укажите порт от 1 до 65535.", "Enter a port from 1 to 65535."); return; }
        var selected = _choices.Where(choice => choice.Check.IsChecked == true && choice.Item.Port != port)
            .Select(choice => choice.Item).ToArray();
        if (selected.Length == 0) return;
        var preview = string.Join(Environment.NewLine, selected.Take(12).Select(item => item.Label + " → " + port));
        if (selected.Length > 12)
            preview += Environment.NewLine + T("И ещё копий: ", "Additional copies: ") + (selected.Length - 12) + ".";
        if (BrandedMessageBox.Show(this, T(
            $"Записать порт подключения {port} в выбранные копии ({selected.Length})?",
            $"Write connection port {port} to the selected copies ({selected.Length})?") +
            Environment.NewLine + Environment.NewLine + preview + Environment.NewLine + Environment.NewLine + T(
                "Подтвердите, что это нужный клиентам порт, включая внешний проброс. Ключи, адрес и порт самой службы SSH не изменятся.",
                "Confirm that this is the port clients need, including external forwarding. Keys, the host and the SSH service port will not change."),
            Title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        _busy = true; UpdateButtons();
        try { _status.Text = await Task.Run(() => WindowsPackagePortService.Apply(selected, port)); }
        catch (Exception error) { _status.Text = error.Message; }
        finally
        {
            // Never reuse package digests after publication or rollback.
            _choices.Clear(); _items.Children.Clear(); _packages.Clear();
            _listSummary.Text = T("Для актуальных портов обновите список.", "Refresh the list to see current package ports.");
            _busy = false; UpdateButtons();
        }
    }
}
