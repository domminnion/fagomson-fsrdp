using System.Windows;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class SshAccessManagementWindow
{
    private BitvisePasswordPolicy? _bitvisePolicy;

    private static string BitviseScope(int mode) => mode switch
    {
        1 => Ui("отключён", "disabled"),
        2 => Ui("учётные записи Windows", "Windows accounts"),
        3 => Ui("виртуальные учётные записи", "virtual accounts"),
        4 => Ui("все типы учётных записей", "all account types"),
        _ => throw new ArgumentOutOfRangeException(nameof(mode))
    };

    private async Task RefreshBitvisePolicyAsync(CancellationToken token)
    {
        _bitvisePolicy = null;
        PolicyHeading.Text = Ui("2. Парольный вход в Bitvise SSH Server", "2. Bitvise SSH Server password sign-in");
        InspectionText.Text = PolicyDescription.Text = Ui("Проверяем политику входа Bitvise…", "Checking Bitvise sign-in policy…");
        SetInspectionNote("");
        PolicySafetyText.Text = Ui("Перед отключением пароля FSRDP проверяет новый вход по ключу на этот адрес и порт. После изменения отдельно проверяет выбранный способ входа. Если проверка не пройдёт, клиент попытается вернуть прежние параметры через текущий сеанс.",
            "FSRDP verifies a new key sign-in on this address and port before disabling passwords. After a change it tests the selected sign-in method independently. If verification fails it attempts to restore the previous settings through the current session.");
        try
        {
            var policy = await _service.InspectBitvisePolicyAsync(token);
            var scopes = "SSH password — " + BitviseScope(policy.Password) + "\nKeyboard-interactive (" + Ui("пароль", "password") + ") — " + BitviseScope(policy.Interactive);
            PolicyDescription.Text = scopes;
            bool allowed = policy.AllowsPassword || policy.Interactive == 4 || policy.Interactive == policy.AccountKind;
            var signIn = allowed
                ? Ui($"Политика Bitvise разрешает вход по паролю для «{_profile.Username}».", $"Bitvise policy allows password sign-in for “{_profile.Username}”.")
                : Ui($"Политика Bitvise запрещает вход по паролю для «{_profile.Username}».", $"Bitvise policy disables password sign-in for “{_profile.Username}”.");
            InspectionText.Text = signIn + "\n" + scopes + "\n" + Ui("Права администратора подтверждены.", "Administrator rights confirmed.");
            _bitvisePolicy = policy;
        }
        catch (Exception error) when (!(error is OperationCanceledException && token.IsCancellationRequested))
        {
            PolicyDescription.Text = Friendly(error);
            if (!_service.IsCurrentConnection) return;
            InspectionText.Text = Ui("Парольная политика Bitvise не определена. ", "Bitvise password policy is unknown. ") + PolicyDescription.Text;
        }
    }

    private async Task ChangeBitvisePasswordAsync(bool enable)
    {
        var displayed = _bitvisePolicy;
        if (_busy || displayed == null || !(enable ? EnablePasswordButton : DisablePasswordButton).IsEnabled) return;
        var message = enable
            ? Ui("Разрешить обычный SSH-пароль для выбранного экземпляра Bitvise? Область действия после изменения — ",
                 "Allow SSH password authentication for this Bitvise instance? The resulting scope is ") +
              BitviseScope(displayed.WithPassword(true).Password) + ". " +
              Ui("После отдельного успешного входа FSRDP сохранит пароль в профиле.", "FSRDP will save the password in this profile after a separate successful sign-in.")
            : Ui("Отключить вход по паролю для всех учётных записей этого экземпляра Bitvise, включая пароль через keyboard-interactive? FSRDP проверит новый вход по ключу до и после изменения. Пользователям, входящим по паролю, понадобится другой разрешённый способ входа.",
                 "Disable passwords for every account on this Bitvise instance, including passwords over keyboard-interactive? FSRDP will test a new key sign-in before and after the change. Password users will need another permitted sign-in method.") +
              Ui(" Другие способы входа, например Kerberos, регулируются отдельно.", " Other methods such as Kerberos are configured separately.");
        if (MessageBox.Show(this, ServerText.Text + "\n\n" + message, Ui("Парольный вход Bitvise", "Bitvise password authentication"),
            MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        await RunOperationAsync(Ui("Проверяем парольную политику и вход в Bitvise…", "Verifying Bitvise password policy and sign-in…"), async token =>
        {
            try
            {
                var passphrase = KeyPassphraseBox.Password;
                if (enable)
                {
                    _verifiedPassword = await RunWithPasswordVerificationAsync((password, ct) =>
                        _service.ChangeBitvisePasswordAsync(displayed, true, password, passphrase, ct), token);
                    _passwordAcceptedUtc = DateTime.UtcNow;
                    SetPasswordVerificationState(Ui("Bitvise принял пароль. Профиль переключён на пароль.", "Bitvise accepted the password. The profile now uses password authentication."), true);
                }
                else
                {
                    await _service.ChangeBitvisePasswordAsync(displayed, false, "", passphrase, token);
                    _verifiedPassword = "";
                    _passwordAcceptedUtc = null;
                    _keyCheckRecorded = true;
                    SetKeyAccessState(Ui("Bitvise подтвердил новый вход по ключу.", "Bitvise accepted a new key sign-in."), AccessTone.Success);
                    SetPasswordVerificationState(Ui("Оба парольных способа отключены в Bitvise. Профиль переключён на ключ.", "Both password methods are disabled in Bitvise. The profile now uses the key."), true);
                }
                _changed = true;
                UpdateProfileState();
            }
            finally
            {
                _bitvisePolicy = null;
                if (_service.IsCurrentConnection && !token.IsCancellationRequested) await RefreshBitvisePolicyAsync(token);
            }
        });
    }
}
