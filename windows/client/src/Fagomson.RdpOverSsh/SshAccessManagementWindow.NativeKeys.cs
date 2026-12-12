using System.Windows;
using System.Windows.Controls;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class SshAccessManagementWindow
{
    private NativeKeyMethod _nativeMethod;
    private readonly IReadOnlyList<ConnectionProfile> _savedProfiles;
    private SshKeyCatalogDocument _bitviseCatalog = new();

    private async Task RefreshBitviseKeysAsync()
    {
        string address = _session.Tunnel.CurrentEndpoint?.ToString() ?? "";
        var keys = await Task.Run(() => BitviseAccountKey.Find(_profile, address, _savedProfiles, _bitviseCatalog));
        if (!_service.IsCurrentConnection) return;
        var previous = (BitviseKeyBox.SelectedItem as BitviseAccountKey)?.PrivateKeyPath;
        BitviseKeyBox.ItemsSource = keys;
        BitviseKeyBox.SelectedItem = keys.FirstOrDefault(k => k.PrivateKeyPath == previous) ??
            keys.FirstOrDefault(k => k.PrivateKeyPath == _profile.PrivateKeyPath) ?? (keys.Count == 1 ? keys[0] : null);
        BitviseKeyLabel.Content = keys.Count > 1
            ? Ui("Выберите сохранённый ключ для этой учётной записи", "Choose a saved key for this account")
            : Ui("Сохранённый ключ для этой учётной записи", "Saved key for this account");
        BitviseKeySource.Visibility = keys.Count > 0 && _service.PendingBitviseRegistration == null ? Visibility.Visible : Visibility.Collapsed;
    }

    private void BitviseKey_SelectionChanged(object sender, SelectionChangedEventArgs e) => ApplyNativeKeyButtons();

    private async Task RefreshNativeKeysAsync()
    {
        _nativeMethod = NativeKeyMethod.Unavailable;
        await RunOperationAsync(Ui("Проверяем состояние SSH-сервера…", "Checking SSH server status…"), async token =>
        {
            PlatformText.Text = _service.Implementation switch
            {
                SshImplementation.RouterOs => "MikroTik RouterOS",
                SshImplementation.Dropbear => "Dropbear",
                SshImplementation.Bitvise => "Bitvise SSH Server",
                _ => Ui("SSH-сервер", "SSH server")
            };
            if (_service.Implementation == SshImplementation.Bitvise)
            {
                BitviseSessionText.Visibility = Visibility.Collapsed;
                await RefreshBitvisePolicyAsync(token);
                if (!_service.IsCurrentConnection) return;
                var session = _session.Tunnel.SessionAuthenticationMethod switch
                {
                    "publickey" => Ui("Текущий сеанс открыт по ключу. ", "This session signed in with a key. "),
                    "password" => Ui("Текущий сеанс открыт по паролю. ", "This session signed in with a password. "),
                    _ => ""
                };
                try
                {
                    var inspection = await _service.InspectNativeKeysAsync(token);
                    _bitviseCatalog = await new SshKeyCatalogStore().LoadAsync();
                    await RefreshBitviseKeysAsync();
                    if (!_service.IsCurrentConnection) return;
                    _nativeMethod = inspection.Method;
                    BitviseSessionText.Text = session + (_nativeMethod == NativeKeyMethod.PublicKeySubsystem
                        ? Ui("Для этой учётной записи доступна установка открытого ключа.", "Public key registration is available for this account.")
                        : Ui("Доступ к установке открытого ключа не подтверждён.", "Public key registration could not be confirmed."));
                }
                catch (Exception error) when (!(error is OperationCanceledException) && _service.IsCurrentConnection)
                {
                    BitviseSessionText.Text = session + Ui("Проверка установки ключа не завершена. ", "Key registration check failed. ") + Friendly(error);
                }
                BitviseSessionText.Visibility = Visibility.Visible;
                return;
            }
            var result = await _service.InspectNativeKeysAsync(token);
            if (!_service.IsCurrentConnection) return;
            InspectionText.Text = result.Method == NativeKeyMethod.Unavailable
                ? Ui("Сервер не предоставил поддерживаемый способ установки публичного ключа этой учётной записи.", "The server did not offer a supported public key registration method for this account.")
                : Ui("Способ установки публичного ключа: ", "Public key registration method: ") + result.Target;
            _nativeMethod = result.Method;
            if (_nativeMethod == NativeKeyMethod.Unavailable && result.Target.Length > 0) InspectionText.Text = result.Target;
            SetInspectionNote(_nativeMethod == NativeKeyMethod.RouterOs
                ? Ui("RouterOS импортирует публичный ключ для текущего пользователя. В зависимости от настройки роутера после импорта вход по паролю для него может отключиться.",
                     "RouterOS imports the key for the current user. Depending on router settings, importing a key may disable password sign-in for this user.")
                : Ui("FSRDP проверяет ключ отдельным подключением перед переключением профиля.", "FSRDP verifies a separate sign-in before switching the profile."));
        }, false);
    }

    private void ApplyNativeKeyButtons()
    {
        bool enabled = !_busy && _service.IsCurrentConnection;
        var pending = _service.PendingBitviseRegistration;
        bool install = enabled && (_nativeMethod != NativeKeyMethod.Unavailable || pending != null) && _profile.ManagedSshAccess?.HasManagedKey != true;
        RefreshButton.IsEnabled = enabled;
        VerifyButton.IsEnabled = enabled && HasLocalPrivateKey();
        VerifyPasswordButton.IsEnabled = enabled;
        bool reuse = _service.Implementation == SshImplementation.Bitvise && BitviseKeyBox.Items.Count > 0;
        BitviseKeyBox.IsEnabled = enabled && pending == null;
        GenerateButton.IsEnabled = install && !reuse && pending == null;
        if (_service.Implementation == SshImplementation.Bitvise) KeyAlgorithmBox.IsEnabled = GenerateButton.IsEnabled;
        InstallProfileKeyButton.IsEnabled = install && (pending != null || !reuse || BitviseKeyBox.SelectedItem != null);
        bool useProfileFile = _service.Implementation != SshImplementation.Bitvise && HasLocalPrivateKey();
        InstallProfileKeyButton.Content = reuse ? Ui("Установить действующий ключ на сервер", "Install existing key on server")
            : useProfileFile ? Ui("Установить ключ профиля", "Install profile key") : Ui("Выбрать и установить ключ…", "Choose and install key…");
        var reason = _profile.ManagedSshAccess?.HasManagedKey == true
            ? Ui("В профиле есть прежняя привязка управляемого ключа. Для этого сервера используйте отдельный профиль.", "This profile has a managed key binding. Use a separate profile for this server.")
            : _service.Implementation == SshImplementation.Bitvise ? BitviseSessionText.Text : InspectionText.Text;
        GenerateButton.ToolTip = InstallProfileKeyButton.ToolTip = reason;
        if (install && reuse)
        {
            GenerateButton.ToolTip = Ui("Для этой учётной записи уже сохранён ключ.", "A key is already saved for this account.");
            if (BitviseKeyBox.SelectedItem == null)
                InstallProfileKeyButton.ToolTip = Ui("Выберите один из сохранённых ключей выше.", "Select one of the saved keys above.");
        }
        if (pending != null)
        {
            InstallProfileKeyButton.Content = Ui("Проверить и применить ключ", "Verify and apply key");
            GenerateButton.ToolTip = InstallProfileKeyButton.ToolTip = Ui("Ключ уже добавлен в Bitvise. Осталось подтвердить вход и сохранить его в профиле.",
                "The key is registered with Bitvise. Verify sign-in to save it in the profile.") + "\n" + pending.Fingerprint;
        }
        foreach (var button in new[] { EnablePasswordButton, DisablePasswordButton, RollbackButton, RemoveKeyButton, ReceiveProfileButton })
        {
            button.IsEnabled = false;
            ToolTipService.SetShowOnDisabled(button, true);
            button.ToolTip = button == ReceiveProfileButton
                ? Ui("Получение комплекта панели предусмотрено для управляемого OpenSSH.", "Panel package pickup is available on managed OpenSSH.")
                : Ui("Для этой операции требуется управление OpenSSH.", "This operation requires OpenSSH management.");
        }
        if (_service.Implementation == SshImplementation.Bitvise)
        {
            EnablePasswordButton.IsEnabled = enabled && _bitvisePolicy?.AllowsPassword == false;
            DisablePasswordButton.IsEnabled = enabled && _bitvisePolicy?.AnyPassword == true && HasLocalPrivateKey();
            EnablePasswordButton.ToolTip = PolicyDescription.Text;
            DisablePasswordButton.ToolTip = !HasLocalPrivateKey()
                ? Ui("Сначала выберите и проверьте ключ этого профиля.", "First select and verify a key for this profile.")
                : PolicyDescription.Text;
        }
    }

    private async Task NativeKey_ClickAsync(bool generate)
    {
        var pending = _service.PendingBitviseRegistration;
        if ((_nativeMethod == NativeKeyMethod.Unavailable && pending == null) || !_service.IsCurrentConnection ||
            !(generate ? GenerateButton : InstallProfileKeyButton).IsEnabled) return;
        var existing = BitviseKeyBox.SelectedItem as BitviseAccountKey;
        string? selectedKey = pending?.Path ?? existing?.PrivateKeyPath;
        if (!generate && selectedKey == null && (_service.Implementation == SshImplementation.Bitvise || !HasLocalPrivateKey()))
        {
            var picker = new Microsoft.Win32.OpenFileDialog
            {
                Title = Ui("Выберите закрытый SSH-ключ", "Choose an SSH private key"),
                CheckFileExists = true
            };
            if (picker.ShowDialog(this) != true) return;
            selectedKey = picker.FileName;
        }
        string message = Ui("Добавить публичный ключ для ", "Register a public key for ") + _profile.Username + "@" + _profile.SshHost + ":" + _profile.SshPort +
            Ui("? Профиль переключится на этот ключ после отдельного успешного входа.", "? The profile will switch to this key after a separate successful sign-in.");
        if (_nativeMethod == NativeKeyMethod.RouterOs) message += "\n\n" + InspectionNote.Text;
        if (existing != null) message += "\n\n" + Ui("Выбранный ключ: ", "Selected key: ") + existing.Label;
        if (pending == null && MessageBox.Show(this, message, Ui("Установка SSH-ключа", "Register SSH key"), MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        ManagedKeyAlgorithm? algorithm = generate
            ? KeyAlgorithmBox.SelectedIndex == 1 ? ManagedKeyAlgorithm.Rsa3072 : ManagedKeyAlgorithm.Ed25519
            : null;
        var busyText = pending == null ? Ui("Устанавливаем публичный ключ…", "Registering public key…") : Ui("Проверяем вход по ключу…", "Verifying key sign-in…");
        await RunOperationAsync(busyText, async token =>
        {
            var fingerprint = await _service.InstallNativeKeyAsync(algorithm, KeyPassphraseBox.Password, token, selectedKey, async () =>
            {
                _changed = true;
                UpdateProfileState();
                if (_persistNativeKey != null) await _persistNativeKey();
            });
            _keyCheckRecorded = true;
            _changed = true;
            UpdateProfileState();
            var status = Ui("Отдельный вход по ключу подтверждён: ", "Verified independent key sign-in: ") + fingerprint;
            SetKeyAccessState(status, AccessTone.Success);
            RecordAccessEvent(status, AccessTone.Success);
            if (_service.Implementation == SshImplementation.Bitvise) await RefreshBitviseKeysAsync();
        });
    }
}
