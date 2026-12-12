using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Localization;
using Fagomson.SshServer.Deploy.Windows.Models;
using System.Windows;

namespace Fagomson.SshServer.Deploy.Windows;

public partial class UninstallOptionsWindow : Window
{
    private readonly string _userName;
    private readonly bool _accountCreatedByDeploy;

    public UninstallOptionsWindow(string userName, bool accountCreatedByDeploy, bool externalOpenSsh = false)
    {
        _userName = userName;
        _accountCreatedByDeploy = accountCreatedByDeploy;
        InitializeComponent();

        DeleteCreatedAccountCheck.IsChecked = accountCreatedByDeploy;
        DeleteCreatedAccountCheck.IsEnabled = accountCreatedByDeploy;
        DeleteCreatedAccountCheck.Content = accountCreatedByDeploy
            ? DeployLanguage.Text(
                $"Удалить учётную запись {_userName}, созданную менеджером.",
                $"Remove account {_userName}, which was created by the manager.")
            : DeployLanguage.Text(
                $"Учётная запись {_userName} существовала до настройки менеджером и будет сохранена.",
                $"Account {_userName} existed before manager configuration and will be preserved.");
        DeleteCreatedAccountProfileCheck.IsEnabled = accountCreatedByDeploy;
        UiLocalizer.Apply(this);
        Loaded += (_, _) => UiLocalizer.Apply(this);
        if (externalOpenSsh) ShowPanelRemoval();
    }

    private void ShowPanelRemoval()
    {
        Title = RemovalTitle.Text = DeployLanguage.Text("Параметры удаления панели", "Panel removal options");
        RemovalHint.Text = DeployLanguage.Text("OpenSSH установлен до панели.", "OpenSSH was installed before the panel.");
        PanelRollbackHint.Text = DeployLanguage.Text(
            "Вернуть исходную конфигурацию SSH, ключи входа и сохранённые права, затем удалить панель.",
            "Restore the original SSH configuration, login keys and saved permissions, then remove the panel.");
        PanelRollbackButton.Content = DeployLanguage.Text("Удалить панель с откатом SSH…", "Restore SSH and remove the panel…");
        PanelRollbackCard.Visibility = Visibility.Visible;
        AccountRemovalCard.Visibility = DeploymentRestoreCard.Visibility = PreserveProfileCard.Visibility =
            RemoveServerCard.Visibility = PreserveWarningCard.Visibility = Visibility.Collapsed;
        Height = 335;
        MinHeight = 335;
    }

    public WindowsRemovalRequest? SelectedRequest { get; private set; }

    private void FullUninstall_Click(object sender, RoutedEventArgs e) =>
        Complete(CreateRemovalRequest(WindowsUninstallMode.Full));

    private void PanelRollback_Click(object sender, RoutedEventArgs e) =>
        new WindowsPanelUninstallWindow { Owner = this }.ShowDialog();

    private void PreserveProfile_Click(object sender, RoutedEventArgs e) =>
        Complete(new WindowsRemovalRequest
        {
            Mode = WindowsUninstallMode.PreserveSshProfile,
            UserName = _userName,
            DeleteCreatedAccount = false
        });

    private void DeleteCreatedAccount_Changed(object sender, RoutedEventArgs e)
    {
        DeleteCreatedAccountProfileCheck.IsEnabled =
            _accountCreatedByDeploy && DeleteCreatedAccountCheck.IsChecked == true;
        if (!DeleteCreatedAccountProfileCheck.IsEnabled)
        {
            DeleteCreatedAccountProfileCheck.IsChecked = false;
        }
    }

    private void RemoveOpenSshConfirm_Changed(object sender, RoutedEventArgs e) =>
        RemoveOpenSshButton.IsEnabled = RemoveOpenSshConfirmCheck.IsChecked == true;

    private void RemoveOpenSsh_Click(object sender, RoutedEventArgs e)
    {
        if (RemoveOpenSshConfirmCheck.IsChecked == true)
        {
            Complete(CreateRemovalRequest(WindowsUninstallMode.RemoveOpenSshServer));
        }
    }

    private WindowsRemovalRequest CreateRemovalRequest(WindowsUninstallMode mode)
    {
        var deleteAccount = _accountCreatedByDeploy && DeleteCreatedAccountCheck.IsChecked == true;
        return new WindowsRemovalRequest
        {
            Mode = mode,
            UserName = _userName,
            DeleteCreatedAccount = deleteAccount,
            DeleteCreatedAccountProfile = deleteAccount && DeleteCreatedAccountProfileCheck.IsChecked == true,
            RemoveProfileTransferPackage = mode == WindowsUninstallMode.RemoveOpenSshServer &&
                                           RemoveProfileTransferPackageCheck.IsChecked == true,
            RemoveKnownOpenSshFirewallRules = mode == WindowsUninstallMode.RemoveOpenSshServer &&
                                              RemoveFirewallRulesCheck.IsChecked == true
        };
    }

    private void Complete(WindowsRemovalRequest request)
    {
        SelectedRequest = request;
        DialogResult = true;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        SelectedRequest = null;
        DialogResult = false;
    }
}
