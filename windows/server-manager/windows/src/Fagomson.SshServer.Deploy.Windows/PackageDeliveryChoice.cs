using Fagomson.SshServer.Deploy.Core.Localization;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class PackageDeliveryChoice : DockPanel
{
    private readonly TextBlock _label = new() { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 8, 0) };
    private readonly ComboBox _options = new() { Name = "PackageDeliverySelector" };

    public PackageDeliveryChoice(bool vaultOnly = false)
    {
        SetDock(_label, Dock.Left);
        Children.Add(_label);
        Children.Add(_options);
        ApplyLanguage();
        _options.SelectedIndex = vaultOnly ? 1 : 0;
    }

    internal bool VaultOnly => _options.SelectedIndex == 1;

    internal event SelectionChangedEventHandler SelectionChanged
    {
        add => _options.SelectionChanged += value;
        remove => _options.SelectionChanged -= value;
    }

    internal void ApplyLanguage()
    {
        var selected = _options.SelectedIndex;
        _label.Text = DeployLanguage.Text("Способ выдачи", "Delivery method");
        AutomationProperties.SetName(_options, _label.Text);
        _options.ItemsSource = new[]
        {
            DeployLanguage.Text("Через папку выдачи", "Through the transfer folder"),
            DeployLanguage.Text("По почте из хранилища администратора", "By email from the administrator vault")
        };
        _options.SelectedIndex = selected;
        ToolTip = DeployLanguage.Text(
            "Резерв сохраняется в обоих случаях. Для папки выдачи панель размещает копию ZIP. Для почты администратор отправляет ZIP из хранилища после настройки SMTP.",
            "A reserve is saved in either case. Transfer places a copy of the ZIP. For email, the administrator sends the ZIP from the vault after configuring SMTP.");
    }
}
