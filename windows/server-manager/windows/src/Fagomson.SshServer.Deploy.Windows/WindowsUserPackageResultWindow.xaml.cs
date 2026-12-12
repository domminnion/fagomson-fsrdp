using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Models;
using System.Windows;
using System.Windows.Media;

namespace Fagomson.SshServer.Deploy.Windows;

public partial class WindowsUserPackageResultWindow : Window
{
    private readonly string _details;
    private readonly WindowsDeploymentResult _result;

    public WindowsUserPackageResultWindow(WindowsDeploymentResult result)
    {
        InitializeComponent();
        _result = result;
        var cleanupIncomplete = result.PackageCleanupWarnings.Count > 0;
        var smtpIssue = Services.WindowsPackageEmailService.ConfigurationProblem();
        EmailButton.IsEnabled = smtpIssue is null;
        EmailButton.Content = DeployLanguage.Text("Отправить по email...", "Send by email...");
        Title = DeployLanguage.Text("Комплект пользователя | ", "User package | ") + DeployBuildInfo.DisplayVersion;
        HeaderText.Text = cleanupIncomplete
            ? DeployLanguage.Text("Комплект создан; очистка не завершена", "Package created; cleanup is incomplete")
            : DeployLanguage.Text("Комплект пользователя готов", "User package is ready");
        HeaderText.TextWrapping = TextWrapping.Wrap;
        SubtitleText.Text = DeployLanguage.Text("OpenSSH, служба, порт и Windows Firewall не изменялись.",
            "OpenSSH, its service, port, and Windows Firewall were not changed.");

        var summary = result.StoredInAdministratorVault
            ? DeployLanguage.Text(
                "Комплект сохранён в хранилище администратора. В папке выдачи пользователя его нет.",
                "The package is saved in the administrator vault. It is not in the user's transfer folder.")
            : result.AdministratorCopyPath.Length > 0
                ? DeployLanguage.Text(
                    "Один новый комплект сохранён в двух местах: папке выдачи пользователя и хранилище администратора. Обе копии одинаковы. Получение клиентом удалит только копию из выдачи.",
                    "One new package is saved in two locations: the user's transfer folder and the administrator vault. Both copies are identical. Client retrieval removes only the transfer copy.")
                : DeployLanguage.Text(
                    "Комплект доступен в папке выдачи пользователя. После получения клиентом эта копия удаляется; копии в хранилище администратора нет.",
                    "The package is available in the user's transfer folder. Retrieval removes this copy; there is no administrator-vault copy.");
        if (cleanupIncomplete)
        {
            summary += Environment.NewLine + Environment.NewLine + DeployLanguage.Text(
                "Новый ключ уже действует, но очистка прежних ZIP завершена не полностью:",
                "The new key is active, but cleanup of previous ZIPs is incomplete:") +
                Environment.NewLine + string.Join(Environment.NewLine, result.PackageCleanupWarnings);
            SummaryCard.Background = new SolidColorBrush(Color.FromRgb(255, 248, 232));
            SummaryCard.BorderBrush = new SolidColorBrush(Color.FromRgb(231, 199, 122));
            SummaryText.Foreground = new SolidColorBrush(Color.FromRgb(133, 95, 24));
        }
        else
            summary += Environment.NewLine + DeployLanguage.Text(
                "Очистка прежних управляемых комплектов в обеих папках завершена.",
                "Cleanup of previous managed packages in both folders is complete.");
        SummaryText.Text = summary + Environment.NewLine + Environment.NewLine + DeployLanguage.Text(
            "Профиль содержит локальные данные. DNS-имя или IP и порт для подключения извне уточните у администратора.",
            "The profile contains local details. Ask the administrator for the external DNS name or IP and port.");
        if (smtpIssue is not null) SummaryText.Text += Environment.NewLine + Environment.NewLine + smtpIssue;
        if (result.PreviousKeysRetained)
            SummaryText.Text += Environment.NewLine + Environment.NewLine + DeployLanguage.Text(
                "Прежние ключи сохранены. После проверки нового входа выберите «Завершить смену ключа…».",
                "Previous keys were kept. After verifying a new login, choose Finish key change.");

        ServerLabel.Text = DeployLanguage.Text("Сервер", "Server");
        SystemLabel.Text = DeployLanguage.Text("Система", "System");
        UserLabel.Text = DeployLanguage.Text("Пользователь", "User");
        AddressLabel.Text = DeployLanguage.Text("Адреса", "Addresses");
        PortLabel.Text = DeployLanguage.Text("SSH-порт", "SSH port");
        HostKeyLabel.Text = "Host key";
        ProfileKeyLabel.Text = DeployLanguage.Text("Ключ профиля", "Profile key");
        PackageLabel.Text = result.StoredInAdministratorVault
            ? DeployLanguage.Text("ZIP в хранилище", "Vault ZIP")
            : DeployLanguage.Text("ZIP для получения", "Retrieval ZIP");
        BackupLabel.Text = DeployLanguage.Text("Резервная копия", "Backup");
        ServerValue.Text = result.DisplayName;
        SystemValue.Text = Environment.OSVersion.VersionString;
        UserValue.Text = result.UserName;
        AddressValue.Text = result.LocalAddresses.Count == 0 ? "-" : string.Join(", ", result.LocalAddresses);
        PortValue.Text = result.SshPort.ToString();
        HostKeyValue.Text = result.HostKeyFingerprint;
        ProfileKeyValue.Text = result.ProfileKeyFingerprint;
        PackageValue.Text = result.ProfileTransferPath + (result.AdministratorCopyPath.Length == 0 ? "" :
            Environment.NewLine + DeployLanguage.Text("Копия администратора: ", "Administrator copy: ") + result.AdministratorCopyPath);
        BackupValue.Text = result.BackupDirectory;
        CopyButton.Content = DeployLanguage.Text("Копировать сведения", "Copy details");
        CloseButton.Content = DeployLanguage.Text("Закрыть", "Close");
        _details = $"Server: {result.DisplayName}\nSystem: {SystemValue.Text}\nUser: {result.UserName}\nAddresses: {AddressValue.Text}\nSSH port: {result.SshPort}\nHost key: {result.HostKeyFingerprint}\nProfile key: {result.ProfileKeyFingerprint}\nPackage: {result.ProfileTransferPath}\nAdministrator copy: {result.AdministratorCopyPath}\nBackup: {result.BackupDirectory}\nPackage cleanup: {(cleanupIncomplete ? "incomplete" : "complete")}";
        if (cleanupIncomplete) _details += Environment.NewLine + string.Join(Environment.NewLine, result.PackageCleanupWarnings);
    }

    private void Email_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var sid = Services.WindowsAccountService.GetAccountSid(_result.UserName);
            var path = System.IO.File.Exists(_result.ProfileTransferPath) ? _result.ProfileTransferPath : _result.AdministratorCopyPath;
            new PackageEmailWindow(_result.UserName, sid, path) { Owner = this }.ShowDialog();
        }
        catch (Exception error)
        {
            BrandedMessageBox.Show(this, error.Message, DeployLanguage.Text("Почтовая отправка", "Email delivery"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void Copy_Click(object sender, RoutedEventArgs e) => Clipboard.SetText(_details);
    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}
