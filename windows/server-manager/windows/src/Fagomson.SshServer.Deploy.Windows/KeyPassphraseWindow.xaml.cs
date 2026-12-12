using Fagomson.SshServer.Deploy.Core.Localization;
using System.Windows;

namespace Fagomson.SshServer.Deploy.Windows;

public partial class KeyPassphraseWindow : Window
{
    private string _passphrase = string.Empty;

    public KeyPassphraseWindow(string userName, bool hasRegisteredKey = true, bool missingKey = false)
    {
        InitializeComponent();
        Title = DeployLanguage.Text("Замена ключа и комплекта", "Replace key and package");
        Heading.Text = Title;
        AccountText.Text = DeployLanguage.Text("Пользователь: ", "User: ") + userName;
        ScopeText.Text = DeployLanguage.Text(
            "Будет создан один новый комплект взамен прежнего. Две одинаковые копии сохранятся до замены управляемого ключа. Старые управляемые комплекты этого пользователя будут удалены из обеих папок.",
            "One new package will replace the previous one. Two identical copies are saved before the managed key is replaced. This user's old managed packages will be removed from both folders.");
        MaxHeight = Math.Max(480, SystemParameters.WorkArea.Height - 24);
        DestinationHeading.Text = DeployLanguage.Text("Один комплект, две копии", "One package, two copies");
        VaultLabel.Text = DeployLanguage.Text("Хранилище администратора", "Administrator vault");
        VaultHint.Text = DeployLanguage.Text(
            "Резерв для повторной выдачи, сохранения и отправки по email.",
            "A reserve for re-delivery, export and email.");
        TransferLabel.Text = DeployLanguage.Text("Папка выдачи пользователя", "User's transfer folder");
        TransferHint.Text = DeployLanguage.Text(
            "Клиент сможет получить комплект с сервера. После получения удаляется только эта копия; резерв администратора остаётся.",
            "The client can retrieve the package from the server. Retrieval removes only this copy; the administrator reserve is retained.");
        ReplacementWarning.Text = DeployLanguage.Text(
            "Старый управляемый ключ перестанет открывать новые подключения. Пользователю потребуется получить новый комплект. Уже открытые сеансы, пароль учётной записи, OpenSSH и его настройки не изменяются.",
            "The old managed key will no longer open new connections. The user must obtain the new package. Existing sessions, the account password, OpenSSH and its settings are unchanged.");
        ConfirmationText.Text = DeployLanguage.Text(
            $"Подтверждаю замену действующего комплекта пользователя {userName}.",
            $"I confirm replacement of the active package for {userName}.");
        PassphraseHeading.Text = DeployLanguage.Text(
            "Защитить новый ключ паролем (необязательно)",
            "Protect the new key with a passphrase (optional)");
        if (!hasRegisteredKey)
        {
            Title = Heading.Text = DeployLanguage.Text("Выпуск комплекта", "Issue package");
            ScopeText.Text = DeployLanguage.Text(
                "Будет создан новый комплект. Одинаковые копии ZIP сохранятся в хранилище администратора и папке выдачи пользователя.",
                "A new package will be created. Identical ZIP copies will be saved in the administrator vault and the user's transfer folder.");
            ReplacementWarning.Text = DeployLanguage.Text(
                "Управляемые ключи этой учётки в реестре отсутствуют. После выпуска пользователь сможет получить новый комплект.",
                "The registry contains no managed keys for this account. The user can retrieve the new package after issuance.");
            ConfirmationText.Text = DeployLanguage.Text(
                $"Подтверждаю выпуск комплекта пользователя {userName}.", $"I confirm package issuance for {userName}.");
        }
        else if (missingKey)
        {
            ReplacementWarning.Text = DeployLanguage.Text(
                "Прежний ключ учтён в реестре, но отсутствует в файле доступа. Будет выпущен новый комплект с заменой прежней управляемой записи.",
                "The previous key is registered but missing from the access file. A new package will replace the previous managed record.");
        }
        CancelButton.Content = DeployLanguage.Text("Отмена", "Cancel");
        IssueButton.Content = hasRegisteredKey
            ? DeployLanguage.Text("Заменить ключ и комплект", "Replace key and package")
            : DeployLanguage.Text("Выпустить комплект", "Issue package");
        Closed += (_, _) =>
        {
            PassphraseEditor.Clear();
            if (DialogResult != true) _passphrase = string.Empty;
        };
    }

    private void Issue_Click(object sender, RoutedEventArgs e)
    {
        if (ConfirmReplacement.IsChecked != true) return;
        if (!PassphraseEditor.TryGetPassphrase(out var passphrase))
        {
            PassphraseSection.IsExpanded = true;
            return;
        }
        _passphrase = passphrase;
        PassphraseEditor.Clear();
        DialogResult = true;
    }

    public string TakePassphrase()
    {
        var passphrase = _passphrase;
        _passphrase = string.Empty;
        return passphrase;
    }
}
