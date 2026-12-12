using System.Windows;
using Fagomson.SshServer.Deploy.Core;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;

namespace Fagomson.SshServer.Deploy.Windows;

public partial class SshPortChangeWindow : Window
{
    private readonly int _currentPort;
    public SshPortChangeResult? Result { get; private set; }

    public SshPortChangeWindow(int currentPort)
    {
        _currentPort = currentPort;
        InitializeComponent();
        CurrentPortText.Text = DeployLanguage.Text("Текущий порт: ", "Current port: ") + currentPort;
        NewPortInput.Text = currentPort.ToString();
        Loaded += (_, _) => UiLocalizer.Apply(this);
    }

    private async void Apply_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(NewPortInput.Text.Trim(), out var newPort) || newPort is < 1 or > 65535)
        {
            StatusText.Text = DeployLanguage.Text("Введите порт от 1 до 65535.", "Enter a port from 1 to 65535.");
            return;
        }
        ApplyButton.IsEnabled = false;
        NewPortInput.IsEnabled = false;
        try
        {
            var service = new WindowsSshPortChangeService(new Progress<string>(message => StatusText.Text = message));
            Result = await service.RunAsync(new SshPortChangeRequest
            {
                CurrentPort = _currentPort,
                NewPort = newPort,
                Confirmed = true
            });
            WindowsManagerAudit.Write("ssh.port-change", "success");
            try
            {
                new PackagePortUpdateWindow(_currentPort, newPort) { Owner = this }.ShowDialog();
            }
            catch (Exception packageError)
            {
                BrandedMessageBox.Show(this,
                    DeployLanguage.Text("Порт сервера изменён. Комплекты не обновлены; повторите операцию в настройках, раздел «Обслуживание».\n",
                        "The server port changed. Packages were not updated; retry in Settings, Maintenance.\n") + packageError.Message,
                    DeployLanguage.Text("Комплекты", "Packages"), MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            DialogResult = true;
        }
        catch (Exception error)
        {
            WindowsManagerAudit.Write("ssh.port-change", "failed", errorType: error.GetType().Name);
            StatusText.Text = error.Message;
        }
        finally
        {
            ApplyButton.IsEnabled = true;
            NewPortInput.IsEnabled = true;
        }
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => DialogResult = false;
}
