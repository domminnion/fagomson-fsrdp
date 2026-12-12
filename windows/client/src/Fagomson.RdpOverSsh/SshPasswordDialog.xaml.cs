using System.Windows;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class SshPasswordDialog : Window
{
    private readonly ConnectionProfile _profile;
    private readonly bool _temporaryOnly;

    public SshPasswordDialog(ConnectionProfile profile,bool verificationOnly=false,bool sudoPassword=false,
        bool enablingPassword=false,bool disablingPassword=false,bool restoringPassword=false)
    {
        _profile = profile;
        _temporaryOnly = verificationOnly||sudoPassword||enablingPassword||disablingPassword||restoringPassword;
        InitializeComponent();
        ProfileSummary.Text = "SSH: " + profile.SshHost + ":" + profile.SshPort + "   •   " +
                              (string.IsNullOrWhiteSpace(profile.Username) ? "пользователь не указан" : profile.Username);
        if(sudoPassword)
        {
            Title="Пароль sudo";
            DialogHeading.Text="Требуются права администратора";
            DialogDescription.Text="FSRDP передаст пароль sudo удалённому серверу через защищённый ввод только для административных операций этого окна.";
            PasswordPrompt.Text="Пароль sudo для "+(string.IsNullOrWhiteSpace(profile.Username)?"пользователя":profile.Username);
            FooterText.Text="Пароль хранится только в памяти до закрытия окна и не попадает в команды, профиль или журнал.";
            LaterButton.Content="Отмена";
            SaveButton.Content="Продолжить";
            ValidationText.Text="Введите пароль sudo.";
        }
        else if(disablingPassword)
        {
            var english=LocalizationService.IsEnglish;
            Title=english?"Disable password authentication":"Отключение входа по паролю";
            DialogHeading.Text=english?"SSH password for the complete check":"Пароль SSH для полной проверки";
            DialogDescription.Text=english
                ?"FSRDP will first confirm that the server accepts this password and the key. It will then disable password authentication and verify that the same password is rejected while a new key connection succeeds. Cancelling or an incorrect password leaves the server settings unchanged."
                :"FSRDP сначала убедится, что сервер принимает этот пароль и ключ. Затем отключит парольный вход и проверит, что тот же пароль отклоняется, а новый вход по ключу проходит. При отмене или неверном пароле настройки сервера не изменятся.";
            PasswordPrompt.Text=english?"SSH account password":"Пароль учётной записи SSH";
            FooterText.Text=english
                ?"Enter the SSH password, not a sudo password or key passphrase. It stays only in memory while the SSH management window is open and is not saved to the profile or log."
                :"Нужен пароль SSH, не пароль sudo и не парольная фраза ключа. Он остаётся только в памяти до закрытия окна управления SSH, не сохраняется в профиль или журнал.";
            LaterButton.Content=english?"Cancel":"Отмена";
            SaveButton.Content=english?"Continue":"Продолжить";
            ValidationText.Text=english?"Enter the SSH password for verification.":"Введите пароль SSH для проверки.";
        }
        else if(enablingPassword||restoringPassword)
        {
            var english=LocalizationService.IsEnglish;
            Title=restoringPassword
                ?(english?"Restore password authentication":"Восстановление входа по паролю")
                :(english?"Enable password authentication":"Включение входа по паролю");
            DialogHeading.Text=english?"SSH password for automatic verification":"Пароль SSH для автоматической проверки";
            DialogDescription.Text=english
                ?"FSRDP will enable password authentication, then test a new SSH connection with this password. This is your SSH account password, not a sudo password or a private-key passphrase. Cancelling leaves the server settings unchanged."
                :"FSRDP включит парольный вход и сам проверит новое SSH-подключение с этим паролем. Нужен пароль учётной записи SSH, не пароль sudo и не парольная фраза ключа. При отмене настройки сервера не изменятся.";
            PasswordPrompt.Text=english?"SSH account password":"Пароль учётной записи SSH";
            FooterText.Text=english
                ?"After successful verification, the password is saved in the profile in protected form."
                :"После успешной проверки пароль сохраняется в профиле в защищённом виде.";
            LaterButton.Content=english?"Cancel":"Отмена";
            SaveButton.Content=english?"Continue":"Продолжить";
            ValidationText.Text=english?"Enter the SSH password for verification.":"Введите пароль SSH для проверки.";
            if(restoringPassword)
            {
                DialogDescription.Text=english
                    ?"FSRDP will restore the previous policy and test a new SSH connection with this password before switching the profile."
                    :"FSRDP восстановит прежнюю политику SSH и проверит вход с этим паролем на новом подключении перед переключением профиля.";
                FooterText.Text=english
                    ?"FSRDP uses the profile’s existing password storage setting."
                    :"FSRDP учитывает текущую настройку «Сохранять пароль SSH» в профиле.";
            }
        }
        else if(verificationOnly)
        {
            Title="Проверка входа по паролю";
            DialogHeading.Text="Проверка входа по паролю";
            DialogDescription.Text="FSRDP создаст отдельное SSH-подключение только с указанным паролем. Ключ и текущая управляющая сессия для этой проверки не используются.";
            PasswordPrompt.Text="Пароль для однократной проверки";
            FooterText.Text="Пароль используется только для этой проверки и не сохраняется.";
            LaterButton.Content="Отмена";
            SaveButton.Content="Проверить";
            ValidationText.Text="Введите пароль для проверки.";
        }
        // Translate captions before the attempt limiter captures the button labels.
        LocalizationService.Apply(this);
    }

    public bool PasswordAccepted { get; private set; }
    public string EnteredPassword { get; private set; } = "";

    private void Window_Loaded(object sender, RoutedEventArgs e) => PasswordInput.Focus();

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        if (!CanSubmitPasswordAttempt()) return;
        if (string.IsNullOrEmpty(PasswordInput.Password))
        {
            ValidationText.Visibility = Visibility.Visible;
            PasswordInput.Focus();
            return;
        }
        EnteredPassword=PasswordInput.Password;
        if(!_temporaryOnly)
        {
            _profile.SshPassword = EnteredPassword;
            _profile.RememberSshPassword = true;
            _profile.PortableCredentialKeyId = CredentialProtector.CurrentPortableKeyId;
            _profile.PortableProtectedSshPassword = CredentialProtector.ProtectPortableSshPasswordCurrent(EnteredPassword);
            try { _profile.ProtectedSshPassword = CredentialProtector.ProtectSshPassword(EnteredPassword); }
            catch { _profile.ProtectedSshPassword = ""; }
        }
        PasswordAccepted = true;
        DialogResult = true;
    }

    private void Later_Click(object sender, RoutedEventArgs e)
    {
        PasswordAccepted = false;
        DialogResult = false;
    }
}
