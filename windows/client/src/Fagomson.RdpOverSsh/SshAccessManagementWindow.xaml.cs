using System.ComponentModel;
using System.Windows;
using System.Windows.Media;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class SshAccessManagementWindow : Window
{
    private readonly ConnectionProfile _profile;
    private readonly LiveConnectionSession _session;
    private readonly SshAccessManagerService _service;
    private CancellationTokenSource? _operationCts;
    private bool _busy;
    private bool _changed;
    private readonly Func<Task>? _persistNativeKey;
    private string _verifiedPassword="";
    private bool _promptForDisablePassword;
    private bool _keyCheckRecorded;
    private bool _passwordCheckRecorded;
    private DateTime? _passwordAcceptedUtc;

    private enum AccessTone
    {
        Info,
        Success,
        Warning,
        Error
    }

    public SshAccessManagementWindow(LiveConnectionSession session,ConnectionProfile profile,Action<string> mainLog,
        IReadOnlyList<ConnectionProfile>? savedProfiles = null, Func<Task>? persistNativeKey = null)
    {
        _savedProfiles = savedProfiles ?? Array.Empty<ConnectionProfile>();
        _persistNativeKey = persistNativeKey;
        InitializeComponent();LocalizationService.Apply(this);_profile=profile;_session=session;if(LocalizationService.IsEnglish){ReceiveProfileButton.Content="Get package from server";ReceiveProfileButton.ToolTip="Retrieve the current user's package from FSRDP-Profile-Transfer on the server";CopyOperationLogButton.Content="Copy";ClearOperationLogButton.Content="Clear";}
        _service=new SshAccessManagerService(session,profile,message=>{mainLog(message);AppendOperation(message);})
        {
            UseAccessResponseTimeout = true
        };
        InitializeResponseTimeout();
        ServerText.Text=profile.Name+"  •  "+profile.Username+"@"+profile.SshHost+":"+profile.SshPort;
        KeyPassphraseBox.Password=profile.PrivateKeyPassphrase;
        Loaded+=async delegate{await RefreshInspectionAsync();};
        UpdateProfileState();
        InitializeAccessControlState();
        InitializeProfilePresence();
    }

    private SshAccessInspection? _lastInspection;
    private bool _administrativeOperationsBlocked;
    private string _administrativeRestrictionReason="";

    public bool ProfileChanged => _changed;
    internal bool IsOperationRunning => _busy;

    private static string Ui(string russian,string english)=>LocalizationService.IsEnglish?english:russian;

    private void InitializeResponseTimeout()
    {
        ResponseTimeoutEditor.Header = Ui("Ожидание ответа сервера", "Server response wait");
        ResponseTimeoutLabel.Content = Ui("Секунд", "Seconds");
        ApplyResponseTimeoutButton.Content = Ui("Применить", "Apply");
        var automatic = SshAccessManagerService.DefaultResponseTimeoutSeconds;
        ResponseTimeoutHint.Text = Ui(
            $"Пустое поле — автоматически ({automatic} сек.). Для служебных команд этого окна.",
            $"Leave blank for the automatic setting ({automatic} s). Applies to commands in this window.");
        ResponseTimeoutBox.Text = SshAccessManagerService.NormalizeAccessResponseTimeout(
            _profile.SshAccessResponseTimeoutSeconds)?.ToString() ?? "";
    }

    private async void ApplyResponseTimeout_Click(object sender,RoutedEventArgs e)
    {
        if (_busy) return;
        var text = ResponseTimeoutBox.Text.Trim();
        int? seconds = null;
        if (text.Length != 0)
        {
            var max = SshAccessManagerService.MaximumResponseTimeoutSeconds;
            if (!int.TryParse(text, out var value) || SshAccessManagerService.NormalizeAccessResponseTimeout(value) == null)
            {
                MessageBox.Show(this, Ui($"Введите число от 1 до {max} или оставьте поле пустым.",
                    $"Enter a number from 1 to {max} or leave the field blank."),
                    Ui("Ожидание ответа сервера", "Server response wait"), MessageBoxButton.OK, MessageBoxImage.Warning);
                ResponseTimeoutBox.Focus();
                return;
            }
            seconds = value;
        }
        if (_profile.SshAccessResponseTimeoutSeconds != seconds)
        {
            _profile.SshAccessResponseTimeoutSeconds = seconds;
            _changed = true;
        }
        ResponseTimeoutBox.Text = seconds?.ToString() ?? "";
        await RefreshInspectionAsync();
    }

    private async void Refresh_Click(object sender,RoutedEventArgs e){await RefreshInspectionAsync(true);}

    private async Task RefreshInspectionAsync(bool requestSudoPassword=false)
    {
        if (_service.Implementation != SshImplementation.OpenSsh) { await RefreshNativeKeysAsync(); return; }
        _passwordAcceptedUtc=null;
        await RunOperationAsync("Проверяем состояние SSH-сервера…",async token=>
        {
            var inspection=await InspectWithSudoRetryAsync(requestSudoPassword,token);
            if (requestSudoPassword && inspection.HasAdministrativeAccess && _service.HasSudoPassword)
                await _service.ProbeUpdateAsync(token);
            PlatformText.Text=inspection.Platform==SshServerPlatform.Windows?"Windows OpenSSH":"Linux / Unix OpenSSH";
            var password=PasswordPolicySummary(inspection);
            var key=inspection.PublicKeyAuthenticationEnabled==true?Ui("разрешён","allowed"):inspection.PublicKeyAuthenticationEnabled==false?Ui("отключён","disabled"):Ui("не определён","unknown");
            SetInspectionSummary(inspection,password,key);
            if(!_keyCheckRecorded)SetKeyAccessState(inspection.PublicKeyAuthenticationEnabled==false?"вход отключён политикой сервера; фактическая проверка не выполнялась.":"фактический вход в этом окне ещё не проверялся.",inspection.PublicKeyAuthenticationEnabled==false?AccessTone.Warning:AccessTone.Info);
            _passwordCheckRecorded=false;
            SetPasswordAccessState(inspection.AnyPasswordAuthenticationEnabled==false?"заблокирован политикой сервера; фактическая проверка после обновления состояния не выполнялась.":inspection.AnyPasswordAuthenticationEnabled==true?"разрешён политикой сервера; фактическая проверка после обновления состояния не выполнялась.":"политика сервера не определена; фактическая проверка после обновления состояния не выполнялась.",inspection.AnyPasswordAuthenticationEnabled==false?AccessTone.Warning:AccessTone.Info);
            var policyKnown=inspection.PasswordAuthenticationEnabled.HasValue&&inspection.PublicKeyAuthenticationEnabled.HasValue&&
                (inspection.Platform!=SshServerPlatform.Unix||inspection.KeyboardInteractiveAuthenticationEnabled.HasValue);
            var accessEvent=!policyKnown?"Проверка конфигурации SSH не завершена. "+inspection.PolicyError:
                inspection.HasAdministrativeAccess?"Состояние сервера и политика входа обновлены.":inspection.Platform==SshServerPlatform.Windows?Ui("Состояние получено. Для изменения общесерверных настроек нужны права администратора Windows.","Server status received. Server-wide changes require Windows administrator rights."):inspection.RequiresSudoPassword?"Состояние получено. Для административных изменений потребуется одноразовый пароль sudo.":inspection.SudoAuthenticationFailed?"sudo не разрешил административную проверку. Проверьте пароль и права учётной записи.":"Состояние получено, но прав для изменения SSH-сервера нет.";
            RecordAccessEvent(accessEvent,inspection.HasAdministrativeAccess&&policyKnown?AccessTone.Info:AccessTone.Warning);
            AppendOperation(policyKnown?"Состояние сервера получено.":"Проверка состояния сервера не завершена. "+inspection.PolicyError);_changed=true;UpdateProfileState();
        },false);
    }

    private string PasswordPolicySummary(SshAccessInspection inspection)
    {
        if(inspection.PasswordAuthenticationEnabled==true)return Ui("разрешён","allowed");
        if(inspection.KeyboardInteractiveAuthenticationEnabled==true)return Ui("разрешён дополнительным способом","allowed through another method");
        return inspection.AnyPasswordAuthenticationEnabled==false?Ui("отключён","disabled"):Ui("не определён","unknown");
    }

    private void SetInspectionSummary(SshAccessInspection inspection,string? password=null,string? key=null)
    {
        _lastInspection=inspection;
        password??=PasswordPolicySummary(inspection);
        key??=inspection.PublicKeyAuthenticationEnabled==true?Ui("разрешён","allowed"):inspection.PublicKeyAuthenticationEnabled==false?Ui("отключён","disabled"):Ui("не определён","unknown");
        var access=inspection.AdministrativeAccessMode.ToLowerInvariant() switch
        {
            "root"=>"доступны (root)",
            "administrator"=>"доступны (Administrator)",
            "passwordless"=>"доступны (sudo без пароля)",
            "password" when inspection.HasAdministrativeAccess=>"доступны (sudo подтверждён одноразовым паролем)",
            "password"=>"требуется одноразовый пароль sudo",
            "denied"=>inspection.SudoPasswordRejected?Ui("неверный пароль sudo","incorrect sudo password"):Ui("права sudo не подтверждены","sudo privileges were not confirmed"),
            _=>inspection.Platform==SshServerPlatform.Windows?(LocalizationService.IsEnglish?"user-level access (own authorized_keys)":"пользовательские (свой authorized_keys)"):"нет административного доступа"
        };
        InspectionText.Text=LocalizationService.IsEnglish
            ?"Administrative access: "+LocalizationService.Translate(access)+". Password authentication: "+LocalizationService.Translate(password)+". Public-key authentication: "+LocalizationService.Translate(key)+".\nAuthorized keys file: "+inspection.AuthorizedKeysPath
            :"Права управления: "+access+". Вход по паролю: "+password+". Вход по ключу: "+key+".\nФайл ключей: "+inspection.AuthorizedKeysPath;
        UpdateAdministrativeAccess(inspection);
        if (!inspection.PolicyChangeSupported)
        {
            SetInspectionNote(Ui("Изменение политики входа заблокировано. ", "Sign-in policy changes are blocked. ") + inspection.PolicyError, AccessTone.Warning);
        }
    }

    private void UpdateAdministrativeAccess(SshAccessInspection inspection)
    {
        _administrativeOperationsBlocked = !inspection.HasAdministrativeAccess &&
            (inspection.Platform == SshServerPlatform.Windows || !inspection.RequiresSudoPassword);
        _administrativeRestrictionReason = "";
        if (!inspection.HasAdministrativeAccess)
        {
            if (inspection.Platform == SshServerPlatform.Windows)
            {
                _administrativeRestrictionReason = Ui("Для общесерверных изменений подключитесь под учётной записью администратора Windows.",
                    "For server-wide changes, connect using a Windows administrator account.");
            }
            else if (inspection.RequiresSudoPassword)
                _administrativeRestrictionReason = Ui("Для этого действия потребуется одноразовый пароль sudo.", "This action requires a one-time sudo password.");
            else if (inspection.SudoAuthenticationFailed)
                _administrativeRestrictionReason = inspection.SudoPasswordRejected
                    ? Ui("Неверный пароль sudo. Проверьте раскладку и Caps Lock.", "Incorrect sudo password. Check the keyboard layout and Caps Lock.")
                    : Ui("Не удалось подтвердить права sudo. Подробности в журнале.", "Sudo privileges could not be confirmed. Details are in the log.");
            else
                _administrativeRestrictionReason = Ui("Для общесерверных изменений нужны права root или sudo.",
                    "Server-wide changes require root or sudo privileges.");
        }

        SetInspectionNote(_administrativeOperationsBlocked ? _administrativeRestrictionReason : "", AccessTone.Warning);
        ApplyAdministrativeActionAvailability();
    }

    private void SetInspectionNote(string text, AccessTone tone = AccessTone.Info)
    {
        InspectionNote.Text = text;
        InspectionNote.Foreground = ToneForeground(tone);
        InspectionNote.Visibility = string.IsNullOrEmpty(text) ? Visibility.Collapsed : Visibility.Visible;
    }

    private void SetCapabilityUnavailable()
    {
        _lastInspection=null;
        _administrativeOperationsBlocked=true;
        _administrativeRestrictionReason=Ui("Сначала устраните ошибку проверки состояния сервера.", "Resolve the server inspection error first.");
        SetInspectionNote(Ui("Общесерверные изменения заблокированы.", "Server-wide changes are blocked."), AccessTone.Error);
        ApplyAdministrativeActionAvailability();
    }

    private void ApplyAdministrativeActionAvailability()
    {
        var state=_profile.ManagedSshAccess??new ManagedSshAccessState();
        if(_administrativeOperationsBlocked)
        {
            EnablePasswordButton.IsEnabled=false;
            DisablePasswordButton.IsEnabled=false;
            if(state.CanRollbackPolicy)RollbackButton.IsEnabled=false;
        }

        var hint=_administrativeOperationsBlocked?_administrativeRestrictionReason:_lastInspection?.RequiresSudoPassword==true?"При выполнении FSRDP запросит одноразовый пароль sudo.":null;
        var passwordJustAccepted=_passwordAcceptedUtc.HasValue&&DateTime.UtcNow>=_passwordAcceptedUtc.Value&&DateTime.UtcNow-_passwordAcceptedUtc.Value<TimeSpan.FromSeconds(90);
        var blocked=_administrativeOperationsBlocked||_lastInspection?.PolicyChangeSupported!=true;
        EnablePasswordButton.IsEnabled=SshActionAvailability.CanChangePasswordPolicy(_busy,blocked,passwordJustAccepted?true:_lastInspection?.PasswordAuthenticationEnabled,true);
        DisablePasswordButton.IsEnabled=SshActionAvailability.CanChangePasswordPolicy(_busy,blocked,passwordJustAccepted?true:_lastInspection?.AnyPasswordAuthenticationEnabled,false);
        if(blocked||!(_lastInspection?.PasswordAuthenticationEnabled).HasValue)
            hint=Ui("Нажмите «Проверить» вверху окна и подтвердите административные права. Неизвестная политика не считается разрешённой или запрещённой.","Click Check at the top of this window and confirm administrative access. Unknown policy is neither allowed nor blocked.");
        System.Windows.Controls.ToolTipService.SetShowOnDisabled(EnablePasswordButton,true);
        System.Windows.Controls.ToolTipService.SetShowOnDisabled(DisablePasswordButton,true);
        EnablePasswordButton.ToolTip=passwordJustAccepted||_lastInspection?.PasswordAuthenticationEnabled==true?Ui("Парольный вход уже разрешён. Нажмите «Проверить», чтобы обновить состояние.","Password authentication is already allowed. Click Check to refresh."):hint;
        DisablePasswordButton.ToolTip=_lastInspection?.AnyPasswordAuthenticationEnabled==false&&!passwordJustAccepted?Ui("Парольный вход уже отключён. Нажмите «Проверить», чтобы обновить состояние.","Password authentication is already disabled. Click Check to refresh."):hint;
        ApplyProfilePresence();
        if(state.CanRollbackPolicy)RollbackButton.ToolTip=hint;
    }

    private async Task EnsureAdministrativeAccessAsync(CancellationToken token)
    {
        var inspection=await InspectWithSudoRetryAsync(true,token);
        SetInspectionSummary(inspection);
        if(inspection.HasAdministrativeAccess)return;
        if(inspection.Platform==SshServerPlatform.Windows)throw new UnauthorizedAccessException("Недостаточно прав для изменения настроек SSH-сервера. Подключитесь к этому серверу под учётной записью администратора Windows и повторите операцию.");
        if(inspection.SudoAuthenticationFailed)throw new UnauthorizedAccessException(Ui(
            "Не удалось подтвердить права sudo. Подробности в журнале.",
            "Sudo privileges could not be confirmed. Details are in the log."));
        throw new UnauthorizedAccessException("У этой учётной записи нет прав root/Administrator и недоступен sudo.");
    }

    private async void Generate_Click(object sender,RoutedEventArgs e)
    {
        if (_service.Implementation != SshImplementation.OpenSsh) { await NativeKey_ClickAsync(true); return; }
        var state=_profile.ManagedSshAccess;
        if(state?.HasManagedKey==true)
        {
            MessageBox.Show(this,Ui("В профиле сохранены сведения о прежнем ключе. Для нового ключа сначала удалите подтверждённую серверную запись либо, если сведения устарели, откройте «Хранилище ключей» → «Управление известными установками», проверьте парольный вход и очистите привязку. Очистка сведений не удаляет ключ с сервера.","The profile contains a previous key record. Remove the verified server entry, or clear an obsolete reference in Key storage > Manage known installations after verifying password access. Clearing records does not remove a server key."),Ui("Ключ уже управляется FSRDP","The key is already managed by FSRDP"),MessageBoxButton.OK,MessageBoxImage.Information);return;
        }
        if(!string.IsNullOrWhiteSpace(_profile.PrivateKeyPath)&&MessageBox.Show(this,Ui("Для профиля уже выбран внешний ключ. Создать отдельный ключ FSRDP, установить его на сервер и переключить профиль после проверки? Внешний ключ на сервере изменён не будет.","An external key is already selected for this profile. Create a separate FSRDP key, install it on the server and switch the profile after verification? The external server key will not be changed."),Ui("Новый ключ FSRDP","New FSRDP key"),MessageBoxButton.YesNo,MessageBoxImage.Question)!=MessageBoxResult.Yes)return;
        var algorithm=KeyAlgorithmBox.SelectedIndex==1?ManagedKeyAlgorithm.Rsa3072:ManagedKeyAlgorithm.Ed25519;
        var passphrase=KeyPassphraseBox.Password;
        var encounteredKeyConflict=false;
        await RunOperationAsync("Создаём ключ, сохраняем резервную копию и проверяем новый вход…",async token=>
        {
            try
            {
                await EnsureKeyContextAsync(token);
                var fingerprint=await _service.GenerateAndInstallKeyAsync(algorithm,passphrase,token);
                _keyCheckRecorded=true;SetKeyAccessState("ключ FSRDP создан, установлен и подтверждён отдельным подключением: "+fingerprint+".",AccessTone.Success);
                RecordAccessEvent("Новый ключ FSRDP установлен и фактически проверен.",AccessTone.Success);
                _changed=true;UpdateProfileState();AppendOperation("Готово: "+fingerprint);
            }
            catch(ManagedKeyConflictException)
            {
                encounteredKeyConflict=true;
                SetKeyAccessState(Ui("обнаружена другая серверная запись этого профиля; требуется выбор действия.",
                    "a different server entry belongs to this profile ID; choose how to proceed."),AccessTone.Warning);
                RecordAccessEvent(Ui("Обнаружен конфликт идентификатора ключа профиля.",
                    "A profile key identifier conflict was detected."),AccessTone.Warning);
            }
            catch(Exception ex)
            {
                _keyCheckRecorded=true;SetKeyAccessState("создание или фактическая проверка не завершены: "+Friendly(ex),AccessTone.Error);throw;
            }
        });
        if(encounteredKeyConflict&&!_busy&&IsVisible)await ResolveManagedKeyConflictAsync(algorithm,passphrase);
    }

    private async void InstallProfileKey_Click(object sender,RoutedEventArgs e)
    {
        if (_service.Implementation != SshImplementation.OpenSsh) { await NativeKey_ClickAsync(false); return; }
        if(!HasLocalPrivateKey())
        {
            MessageBox.Show(this,Ui("Закрытый ключ профиля не найден. Подключите прежнюю папку Data либо импортируйте профиль вместе с ключом.","The profile private key was not found. Reconnect the previous Data folder or import the profile together with its key."),Ui("Ключ профиля недоступен","Profile key unavailable"),MessageBoxButton.OK,MessageBoxImage.Information);return;
        }
        var recoveryNote=_profile.ManagedSshAccess.HasManagedKey?Ui("\n\nСохранённые сведения о прежней установке будут заменены только после успешной проверки текущего сервера.","\n\nSaved information about the previous installation will be replaced only after the current server is verified successfully."):"";
        var answer=MessageBox.Show(this,Ui("FSRDP установит на текущий SSH-сервер только публичную часть выбранного ключа и проверит отдельный вход закрытым ключом. Закрытый ключ останется на этом компьютере, остальные записи authorized_keys не изменятся, парольный вход не будет отключён.","FSRDP will install only the public part of the selected key on the current SSH server and test a separate sign-in with the private key. The private key will remain on this computer, other authorized_keys entries will not be changed, and password authentication will not be disabled.")+recoveryNote+Ui("\n\nПродолжить?","\n\nContinue?"),Ui("Установка ключа профиля","Install profile key"),MessageBoxButton.YesNo,MessageBoxImage.Question);
        if(answer!=MessageBoxResult.Yes)return;
        var encounteredKeyConflict=false;
        var installPassphrase=KeyPassphraseBox.Password;
        await RunOperationAsync("Устанавливаем публичную часть ключа профиля и проверяем новый вход…",async token=>
        {
            try
            {
                await EnsureKeyContextAsync(token);
                var result=await _service.InstallProfileKeyAsync(installPassphrase,token);
                _keyCheckRecorded=true;
                var status=result.Disposition==ProfileKeyInstallDisposition.Installed?"публичная часть установлена, независимый вход подтверждён: "+result.Fingerprint+".":result.Disposition==ProfileKeyInstallDisposition.AlreadyManaged?"запись FSRDP уже была на сервере, независимый вход повторно подтверждён: "+result.Fingerprint+".":"этот ключ уже присутствовал на сервере без метки FSRDP; вход подтверждён, существующая запись не изменена.";
                SetKeyAccessState(status,AccessTone.Success);
                RecordAccessEvent(result.ServerChanged?"Ключ профиля восстановлен на сервере и фактически проверен.":result.ManagedByFsrdp?"Установленный ключ FSRDP повторно проверен.":"Существующий серверный ключ принят без создания дубликата.",AccessTone.Success);
                _changed=true;UpdateProfileState();AppendOperation("Ключ профиля принят сервером: "+result.Fingerprint);
            }
            catch(ManagedKeyConflictException)
            {
                encounteredKeyConflict=true;
                SetKeyAccessState(Ui("на сервере находится другой ключ этого профиля; требуется выбор действия.",
                    "a different key belongs to this profile ID; choose how to proceed."),AccessTone.Warning);
            }
            catch(Exception ex)
            {
                _keyCheckRecorded=true;SetKeyAccessState("установка или фактическая проверка не завершены: "+Friendly(ex),AccessTone.Error);throw;
            }
        });
        if(encounteredKeyConflict&&!_busy&&IsVisible)await ResolveManagedKeyConflictAsync(ManagedKeyAlgorithm.Ed25519,installPassphrase,true);
    }

    private async void ReceiveDeploymentProfile_Click(object sender,RoutedEventArgs e)
    {
        await RunOperationAsync(Ui("Ищем одноразовый профиль на сервере…","Looking for a one-time profile on the server…"),async token=>
        {
            var temporaryDirectory=Path.Combine(Path.GetTempPath(),ProductIdentity.Name,"ServerProfileTransfer",Guid.NewGuid().ToString("N"));
            var temporaryPackage=Path.Combine(temporaryDirectory,"profile.zip");
            try
            {
                using var sftp=await _session.Tunnel.CreateSftpClientAsync(message=>AppendOperation(message),token,PackageSftpConnectSeconds);
                using var cancelSftp=token.Register(()=>{try{sftp.Dispose();}catch{}});
                var package=await ServerPackageReceiveService.DownloadAsync(sftp,_profile,temporaryPackage,token);
                var imported=package.Profile;
                if(imported.SshPort!=_profile.SshPort)
                {
                    var portAnswer=MessageBox.Show(this,
                        Ui("Порт в комплекте: "+imported.SshPort+".\nПорт текущего подключения: "+_profile.SshPort+
                           ".\n\nВозможно, комплект выпущен до смены порта или подключение использует проброс портов."+
                           "\n\nПолучить ключ, сохранив текущий адрес и порт? Ключ будет проверен отдельным подключением. При отказе комплект останется на сервере.",
                           "Package port: "+imported.SshPort+".\nCurrent connection port: "+_profile.SshPort+
                           ".\n\nThe package may predate a port change, or the connection may use port forwarding."+
                           "\n\nRetrieve the key while keeping the current host and port? The key will be tested with a separate connection. Cancelling leaves the package on the server."),
                        Ui("Порт комплекта отличается","Package port differs"),MessageBoxButton.YesNo,MessageBoxImage.Warning);
                    if(portAnswer!=MessageBoxResult.Yes)throw new OperationCanceledException();
                }
                ServerPackageReceiveService.UseConnectedEndpoint(imported,_profile);
                var incoming=await PackageKeyPassphraseDialog.UnlockAsync(this,imported,token);
                var currentFingerprint=ServerPackageReceiveService.CurrentFingerprint(_profile);
                var sameKey=ServerPackageReceiveService.KeysMatch(currentFingerprint,incoming.Fingerprint);
                var comparison=Ui("\n\nТекущий ключ: ","\n\nCurrent key: ")+
                    (string.IsNullOrWhiteSpace(currentFingerprint)?Ui("не определён","unknown"):currentFingerprint)+
                    Ui("\nКлюч комплекта: ","\nPackage key: ")+incoming.Fingerprint;
                var message=sameKey
                    ?Ui("Комплект содержит тот же ключ. FSRDP проверит независимый вход, сохранит текущий профиль и удалит лишнюю одноразовую копию с сервера. Ключ текущего профиля заменён не будет.",
                        "The package contains the same key. FSRDP will verify an independent sign-in, save the current profile and remove the redundant one-time server copy. The current profile key will not be replaced.")
                    :Ui("FSRDP проверит новый ключ отдельным подключением, сохранит его в текущем профиле и только затем удалит одноразовый ZIP с сервера. Название профиля, адрес подключения и локальные настройки рабочего стола сохранятся.",
                        "FSRDP will verify the new key using a separate connection, save it in the current profile, and only then delete the one-time server ZIP. The profile name, connection endpoint and local desktop preferences will be preserved.");
                if(MessageBox.Show(this,message+comparison+Ui("\n\nПродолжить?","\n\nContinue?"),
                    sameKey?Ui("Одноразовая копия уже не нужна","The one-time copy is no longer needed"):Ui("Получение нового комплекта","Retrieve new package"),
                    MessageBoxButton.YesNo,MessageBoxImage.Question)!=MessageBoxResult.Yes)throw new OperationCanceledException();

                var result=await ServerPackageReceiveService.CompleteAsync(_profile,imported,sameKey,
                    (candidate,ct)=>_session.Tunnel.VerifyAuthenticationAsync(candidate,message=>AppendOperation(message),ct),
                    (candidate,ct)=>ServerPackageReceiveService.PersistAsync(candidate,_profile,sameKey,false,ct),
                    ct=>ServerPackageReceiveService.DeleteUnchangedAsync(sftp,package,ct),token);
                if(result.KeyReplaced){KeyPassphraseBox.Password=_profile.PrivateKeyPassphrase;_changed=true;}
                _keyCheckRecorded=true;
                if(result.ServerCopyDeleted){_profilePresence=ServerProfilePresence.Missing;_profilePresenceReason="package-consumed";}
                var status=result.KeyReplaced
                    ?Ui("Новый ключ проверен и сохранён в текущем профиле.","The new key was verified and saved in the current profile.")
                    :Ui("Ключ совпадает с текущим; независимый вход подтверждён. Замена ключа не выполнялась.","The key matches the current one; independent sign-in was verified. The key was not replaced.");
                SetKeyAccessState(status,AccessTone.Success);RecordAccessEvent(status,AccessTone.Success);UpdateProfileState();
                var cleanup=result.ServerCopyDeleted
                    ?Ui("Одноразовый ZIP удалён с сервера.","The one-time ZIP was deleted from the server.")
                    :Ui("Удаление одноразового ZIP не подтверждено. Локальный профиль сохранён; серверную копию можно удалить позднее.",
                        "One-time ZIP removal was not confirmed. The local profile was saved; the server copy can be removed later.");
                AppendOperation(status+" "+cleanup);
                if(!string.IsNullOrWhiteSpace(result.CleanupError))AppendOperation(result.CleanupError);
                MessageBox.Show(this,status+"\n\n"+cleanup,
                    Ui("Получение комплекта","Package retrieval"),MessageBoxButton.OK,
                    result.ServerCopyDeleted?MessageBoxImage.Information:MessageBoxImage.Warning);
            }
            finally
            {
                try{if(File.Exists(temporaryPackage))File.Delete(temporaryPackage);}catch{}
                try{Directory.Delete(temporaryDirectory,false);}catch{}
            }
        });
    }

    private async void Verify_Click(object sender,RoutedEventArgs e)
    {
        await RunOperationAsync("Проверяем независимый вход по ключу…",async token=>
        {
            try
            {
                await _service.VerifyKeyAsync(KeyPassphraseBox.Password,token);
                _keyCheckRecorded=true;SetKeyAccessState("фактический вход подтверждён "+DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss")+".",AccessTone.Success);
                RecordAccessEvent("Сервер принял ключ выбранного профиля.",AccessTone.Success);
                _changed=true;UpdateProfileState();AppendOperation("Ключ принят сервером.");
            }
            catch(Exception ex)
            {
                _keyCheckRecorded=true;SetKeyAccessState("фактический вход не подтверждён: "+Friendly(ex),AccessTone.Error);throw;
            }
        });
    }

    private async void VerifyPassword_Click(object sender,RoutedEventArgs e)
    {
        var dialog=new SshPasswordDialog(_profile,true){Owner=this};
        if(dialog.ShowDialog()!=true||!dialog.PasswordAccepted)return;
        var password=dialog.EnteredPassword;
        await RunOperationAsync("Проверяем отдельный вход только по паролю…",async token=>
        {
            try
            {
                await _service.VerifyPasswordAsync(password,token);
                _verifiedPassword=password;
                _passwordAcceptedUtc=DateTime.UtcNow;
                await RefreshPolicyForUiAsync(token);
                SetPasswordVerificationState("Фактический вход по паролю подтверждён "+DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss")+". Пароль не сохранён.",true);
            }
            catch(Exception ex)
            {
                _verifiedPassword="";_passwordAcceptedUtc=null;
                SetPasswordVerificationState("Парольный вход не подтверждён: "+Friendly(ex),false);
                throw;
            }
        });
        password="";
    }

    private async void EnablePassword_Click(object sender,RoutedEventArgs e)
    {
        if (_service.Implementation == SshImplementation.Bitvise) { await ChangeBitvisePasswordAsync(true); return; }
        if(_busy||_lastInspection?.PasswordAuthenticationEnabled==true)return;
        if(MessageBox.Show(this,
            Ui("FSRDP разрешит вход по паролю на SSH-сервере и проверит новое подключение. После успешной проверки профиль переключится на пароль и сохранит его. Если пароль недоступен, FSRDP запросит его. Продолжить?",
                "FSRDP will enable SSH password authentication and test a new connection. After verification, this profile will switch to the password and save it. If a password is unavailable, FSRDP will ask for it. Continue?"),
            Ui("Включение входа по паролю","Enable password authentication"),MessageBoxButton.YesNo,MessageBoxImage.Question)!=MessageBoxResult.Yes)return;
        await RunOperationAsync(Ui("Включаем парольный вход и проверяем новое подключение…","Enabling password authentication and testing a new connection…"),async token=>
        {
            var password="";
            try
            {
                password=await RunWithPasswordVerificationAsync(
                    (candidate,operationToken)=>_service.EnablePasswordAndVerifyAsync(KeyPassphraseBox.Password,candidate,operationToken),token);
                _verifiedPassword=password;
                _passwordAcceptedUtc=DateTime.UtcNow;
                _changed=true;
                await RefreshPolicyForUiAsync(token);
                UpdateProfileState();
                SetPasswordVerificationState(Ui("Парольный вход подтверждён. Профиль переключён на пароль.",
                    "Password authentication was verified. This profile now uses a password."),true);
                AppendOperation(Ui("Вход по паролю разрешён и автоматически подтверждён отдельным подключением.",
                    "Password authentication is enabled and automatically verified with a separate connection."));
            }
            catch
            {
                _verifiedPassword="";
                _passwordAcceptedUtc=null;
                throw;
            }
            finally{password="";}
        });
    }

    private async void DisablePassword_Click(object sender,RoutedEventArgs e)
    {
        if (_service.Implementation == SshImplementation.Bitvise) { await ChangeBitvisePasswordAsync(false); return; }
        if(_busy)return;
        if(_lastInspection?.AnyPasswordAuthenticationEnabled==false&&string.IsNullOrEmpty(_verifiedPassword)){AppendOperation(Ui("Парольный вход уже отключён; повторное изменение не требуется.","Password authentication is already disabled; no change is needed."));return;}
        var answer=MessageBox.Show(this,Ui(
            "Это изменение отключает парольные способы входа на всём SSH-сервере. FSRDP автоматически проверит пароль и ключ до изменения, сохранит резервную копию настроек, отключит парольный вход и проверит отказ того же пароля и новый вход по ключу. Если пароль недоступен, приложение запросит его. При отмене или неверном пароле настройки не изменятся. Не продолжайте, если у вас нет доступа к консоли сервера.\n\nОтключить вход по паролю?",
            "This disables password-based authentication on the entire SSH server. FSRDP will automatically test the password and key before the change, back up the settings, disable password authentication, then verify rejection of the same password and a new key connection. If no password is available, you will be prompted. Cancelling or supplying an incorrect password leaves the settings unchanged. Do not continue without access to the server console.\n\nDisable password authentication?"),
            Ui("Контрольная точка безопасности","Safety checkpoint"),MessageBoxButton.YesNo,MessageBoxImage.Warning);
        if(answer!=MessageBoxResult.Yes)return;
        await RunOperationAsync(Ui("Проверяем пароль и ключ, затем безопасно отключаем парольный вход…",
            "Testing the password and key, then safely disabling password authentication…"),async token=>
        {
            var password="";
            try
            {
                password=_promptForDisablePassword?"":string.IsNullOrEmpty(_verifiedPassword)?_service.GetAvailableVerificationPassword():_verifiedPassword;
                if(string.IsNullOrEmpty(password))
                {
                    var dialog=new SshPasswordDialog(_profile,verificationOnly:true,disablingPassword:true){Owner=this};
                    if(dialog.ShowDialog()!=true||!dialog.PasswordAccepted)throw new OperationCanceledException();
                    password=dialog.EnteredPassword;
                }
                token.ThrowIfCancellationRequested();
                await EnsureAdministrativeAccessAsync(token);
                _passwordAcceptedUtc=null;
                var keyPassphrase=KeyPassphraseBox.Password;
                var actual=await _service.SetPasswordAuthenticationAsync(false,keyPassphrase,password,token);
                _profile.Authentication=AuthenticationMode.PrivateKeyFile;
                _profile.PrivateKeyPassphrase=keyPassphrase;
                _session.UpdateProfile(_profile);
                _changed=true;
                await RefreshPolicyForUiAsync(token);
                UpdateProfileState();
                _keyCheckRecorded=true;
                if(!actual)
                {
                    _verifiedPassword="";
                    SetKeyAccessState(Ui("вход по ключу подтверждён; настройки не изменялись.",
                        "key authentication was verified; settings were not changed."),AccessTone.Success);
                    SetPasswordAccessState(Ui("уже отключён до этой операции; проверка отказа ранее принятого пароля не выполнялась.",
                        "already disabled before this operation; rejection of a previously accepted password was not tested."),AccessTone.Info);
                    _passwordCheckRecorded=false;
                    RecordAccessEvent(Ui("Парольный вход уже отключён. Повторное изменение не выполнялось.",
                        "Password authentication is already disabled. No repeated change was made."),AccessTone.Info);
                    AppendOperation(Ui("Парольный вход уже отключён; настройки и резервная копия не изменялись.",
                        "Password authentication is already disabled; settings and the backup were unchanged."));
                    return;
                }
                _verifiedPassword=password;
                _promptForDisablePassword=false;
                SetKeyAccessState(Ui("вход повторно подтверждён после применения политики сервера.",
                    "key authentication was verified again after applying the server policy."),AccessTone.Success);
                SetPasswordVerificationState(Ui(
                    "Парольный вход заблокирован. Вход по ключу подтверждён, профиль переключён на ключ.",
                    "Password authentication is blocked. Key authentication was verified and this profile now uses the key."),true);
                AppendOperation(Ui("Парольный вход отключён: отказ пароля и вход по ключу автоматически проверены.",
                    "Password authentication is disabled: password rejection and key authentication were automatically verified."));
            }
            catch
            {
                _verifiedPassword="";
                _passwordAcceptedUtc=null;
                _promptForDisablePassword=true;
                throw;
            }
            finally{password="";}
        });
    }

    private async void Rollback_Click(object sender,RoutedEventArgs e)
    {
        var state=_profile.ManagedSshAccess;
        var policyRollback=state.CanRollbackPolicy;
        var restoresPassword=policyRollback&&state.PreviousPasswordAuthenticationEnabled==true;
        var prompt=restoresPassword
            ?Ui("Восстановить прежнюю политику SSH и переключить профиль на вход по паролю после проверки?",
                "Restore the previous SSH policy and switch this profile to password authentication after verification?")
            :Ui("Вернуть последнее изменение, выполненное FSRDP для этого профиля?",
                "Roll back the last change FSRDP made for this profile?");
        if(MessageBox.Show(this,prompt,Ui("Откат SSH","SSH rollback"),MessageBoxButton.YesNo,MessageBoxImage.Question)!=MessageBoxResult.Yes)return;
        await RunOperationAsync("Возвращаем последнее изменение FSRDP…",async token=>
        {
            var previousAuthentication=state.PreviousAuthentication;
            var keyPassphrase=KeyPassphraseBox.Password;
            if(restoresPassword)
            {
                _verifiedPassword=await RunWithPasswordVerificationAsync(
                    (password,operationToken)=>_service.RollbackLastChangeAsync(keyPassphrase,password,operationToken),token,restoringPassword:true);
                _passwordAcceptedUtc=DateTime.UtcNow;
            }
            else
            {
                if(policyRollback)await EnsureAdministrativeAccessAsync(token);
                await _service.RollbackLastChangeAsync(keyPassphrase,"",token);
            }
            _changed=true;UpdateProfileState();
            await RefreshPolicyForUiAsync(token);
            if(restoresPassword)
                SetPasswordVerificationState(Ui("Вход по паролю подтверждён. Профиль переключён на пароль.",
                    "Password authentication was verified. This profile now uses a password."),true);
            else if(policyRollback)
            {
                _passwordAcceptedUtc=null;
                _keyCheckRecorded=true;
                SetKeyAccessState(Ui("предыдущая политика восстановлена; вход по ключу подтверждён.",
                    "the previous policy was restored; key authentication was verified."),AccessTone.Success);
            }
            else if(previousAuthentication==AuthenticationMode.PrivateKeyFile){_keyCheckRecorded=true;SetKeyAccessState("предыдущий ключ подтверждён; ключ FSRDP точечно удалён.",AccessTone.Success);}
            else{_passwordCheckRecorded=true;SetPasswordAccessState("предыдущий парольный способ входа подтверждён; ключ FSRDP точечно удалён.",AccessTone.Success);}
            RecordAccessEvent(policyRollback?"Резервная конфигурация SSH восстановлена.":"Ключ FSRDP удалён без изменения остальных серверных ключей.",policyRollback?AccessTone.Warning:AccessTone.Success);
            AppendOperation("Откат завершён.");
        });
    }

    private async void RemoveKey_Click(object sender,RoutedEventArgs e)
    {
        if(MessageBox.Show(this,"FSRDP сначала проверит предыдущий способ входа, затем удалит только собственную помеченную строку ключа. Остальные записи authorized_keys останутся без изменений. Продолжить?","Удаление ключа FSRDP",MessageBoxButton.YesNo,MessageBoxImage.Warning)!=MessageBoxResult.Yes)return;
        await RunOperationAsync("Проверяем предыдущий вход и точечно удаляем ключ FSRDP…",async token=>
        {
            var previousAuthentication=_profile.ManagedSshAccess.PreviousAuthentication;
            var removedKeyId=_profile.SshKeyId;var removedKeyPath=_profile.PrivateKeyPath;var removedKeyTag=_profile.ManagedSshAccess.KeyTag;
            await EnsureKeyContextAsync(token);
            await _service.RemoveManagedKeyAsync(token);_changed=true;
            await RefreshPolicyForUiAsync(token);
            if(previousAuthentication==AuthenticationMode.Password)_passwordAcceptedUtc=DateTime.UtcNow;
            _profile.SshKeyId=await new SshKeyCatalogStore().RecordVerifiedRevocationAsync(_profile,removedKeyId,removedKeyPath,removedKeyTag);
            UpdateProfileState();
            if(previousAuthentication==AuthenticationMode.PrivateKeyFile){_keyCheckRecorded=true;SetKeyAccessState("предыдущий ключ подтверждён; ключ FSRDP точечно удалён.",AccessTone.Success);}
            else{_passwordCheckRecorded=true;SetPasswordAccessState("предыдущий парольный способ входа подтверждён; ключ FSRDP точечно удалён.",AccessTone.Success);SetKeyAccessState("управляемого ключа FSRDP больше нет.",AccessTone.Info);}
            RecordAccessEvent("Ключ FSRDP удалён без изменения остальных серверных ключей.",AccessTone.Success);
            AppendOperation("Предыдущий способ входа восстановлен.");
        });
    }

    private async Task RunOperationAsync(string busyText,Func<CancellationToken,Task> operation,bool showErrors=true)
    {
        if(_busy)return;
        if(!_session.IsConnected){ShowDisconnectedState();return;}
        SetBusy(true,busyText);_operationCts=new CancellationTokenSource();
        try{if(_profilePresenceTask!=null)await _profilePresenceTask;_operationCts.Token.ThrowIfCancellationRequested();await operation(_operationCts.Token);}
        catch(OperationCanceledException){AppendOperation("Операция отменена.");RecordAccessEvent(_session.IsConnected?"Операция отменена пользователем.":"SSH-соединение закрыто; операция прервана.",AccessTone.Info);}
        catch(SudoPermissionDeniedException ex)
        {
            _lastInspection=null;_passwordAcceptedUtc=null;_service.ClearSudoPassword();
            AppendOperation(ex.Message);RecordAccessEvent(ex.Message,AccessTone.Warning);
            InspectionText.Text=ex.Message;SetCapabilityUnavailable();
            AppDialog.ShowSudoPermissionDenied(this,_profile.Username,_session.OperatingSystem?.ShortName);
        }
        catch(Exception ex){_lastInspection=null;_passwordAcceptedUtc=null;var friendly=LocalizationService.Translate(Friendly(ex));AppendOperation("ОШИБКА: "+friendly);RecordAccessEvent("Операция не выполнена: "+friendly,AccessTone.Error);if(showErrors)MessageBox.Show(this,friendly,Ui("Управление доступом SSH","SSH Access Management"),MessageBoxButton.OK,MessageBoxImage.Warning);else{InspectionText.Text=Ui("Проверка не выполнена: ","Check failed: ")+friendly;SetCapabilityUnavailable();}}
        finally{_operationCts.Dispose();_operationCts=null;SetBusy(false,"");_=RefreshProfilePresenceAsync();}
    }

    private void UpdateProfileState()
    {
        var state=_profile.ManagedSshAccess??new ManagedSshAccessState();
        var localKeyAvailable=HasLocalPrivateKey();
        if (localKeyAvailable)
        {
            var fingerprint = state.HasManagedKey ? Ui("Ключ SSH в профиле: ", "Profile SSH key: ") + state.KeyFingerprint + "\n" : "";
            KeyStateText.Text = fingerprint + Ui("Файл закрытого ключа: ", "Private key file: ") + _profile.PrivateKeyPath;
        }
        else
        {
            KeyStateText.Text = LocalizationService.Translate(state.HasManagedKey
                ? "В профиле есть сведения об управляемом ключе FSRDP " + state.KeyFingerprint + ", но файл закрытого ключа не найден. Подключите прежнюю папку Data или импортируйте пакет с ключом."
                : string.IsNullOrWhiteSpace(_profile.PrivateKeyPath) ? "Закрытый ключ пока не выбран." : "Выбранный файл закрытого ключа не найден: " + _profile.PrivateKeyPath);
        }
        if (_service.PendingBitviseRegistration is { } pending)
        {
            BitviseKeySource.Visibility = Visibility.Collapsed;
            KeyStateText.Text += "\n" + Ui("Добавленный ключ ожидает проверки входа: ", "Registered key awaiting sign-in verification: ") + pending.Fingerprint;
        }
        InstallProfileKeyButton.IsEnabled=!_busy&&localKeyAvailable;
        RemoveKeyButton.IsEnabled=!_busy&&state.CanRollbackKey;
        RollbackButton.IsEnabled=!_busy&&(state.CanRollbackPolicy||state.CanRollbackKey);
        RollbackStateText.Text=LocalizationService.Translate(state.CanRollbackPolicy?"Есть резервная копия конфигурации SSH-сервера: "+state.SshConfigBackupPath:state.CanRollbackKey?"Можно вернуть предыдущий способ входа и точечно удалить только ключ FSRDP.":"FSRDP пока не создавал изменений, доступных для отката.");
        ApplyAdministrativeActionAvailability();
    }

    private void SetBusy(bool value,string text)
    {
        ResponseTimeoutEditor.IsEnabled = !value;
        _busy=value;BusyText.Text=LocalizationService.Translate(text);var localKeyAvailable=HasLocalPrivateKey();RefreshButton.IsEnabled=!value;GenerateButton.IsEnabled=!value;InstallProfileKeyButton.IsEnabled=!value&&localKeyAvailable;VerifyButton.IsEnabled=!value&&localKeyAvailable;VerifyPasswordButton.IsEnabled=!value;EnablePasswordButton.IsEnabled=!value;DisablePasswordButton.IsEnabled=!value;RollbackButton.IsEnabled=!value&&(_profile.ManagedSshAccess.CanRollbackPolicy||_profile.ManagedSshAccess.CanRollbackKey);RemoveKeyButton.IsEnabled=!value&&_profile.ManagedSshAccess.CanRollbackKey;ApplyAdministrativeActionAvailability();
    }

    private bool HasLocalPrivateKey()
    {
        try{var resolved=PortableStorage.ResolvePath(_profile.PrivateKeyPath);return !string.IsNullOrWhiteSpace(resolved)&&File.Exists(resolved);}catch{return false;}
    }

    private void SetPasswordVerificationState(string text,bool? success)
    {
        _passwordCheckRecorded=success.HasValue;
        var tone=success==true?AccessTone.Success:success==false?AccessTone.Error:AccessTone.Warning;
        SetPasswordAccessState(text,tone);RecordAccessEvent(text,tone);
    }

    private void InitializeAccessControlState()
    {
        var state=_profile.ManagedSshAccess??new ManagedSshAccessState();
        SetKeyAccessState(state.HasManagedKey?"ключ FSRDP установлен; фактическая проверка в этом окне ещё не выполнялась.":string.IsNullOrWhiteSpace(_profile.PrivateKeyPath)?"закрытый ключ не выбран.":"выбран внешний ключ; фактическая проверка в этом окне ещё не выполнялась.",AccessTone.Info);
        SetPasswordAccessState(state.PasswordAuthenticationEnabled==false?"по сохранённому состоянию заблокирован политикой; фактическая проверка ещё не выполнялась.":state.PasswordAuthenticationEnabled==true?"по сохранённому состоянию разрешён; фактическая проверка ещё не выполнялась.":"фактическая проверка в этом окне ещё не выполнялась.",state.PasswordAuthenticationEnabled.HasValue?AccessTone.Warning:AccessTone.Info);
        LastAccessActionText.Text=Ui("Последнее действие: ожидание проверки сервера.","Last action: waiting for the server check.");ApplyAccessTone(AccessTone.Info);
    }

    private void SetKeyAccessState(string text,AccessTone tone)
    {
        KeyAccessStatusText.Text=(LocalizationService.IsEnglish?"Key: ":"Ключ: ")+LocalizationService.Translate(text);KeyAccessStatusText.Foreground=ToneForeground(tone);
    }

    private void SetPasswordAccessState(string text,AccessTone tone)
    {
        PasswordAccessStatusText.Text=(LocalizationService.IsEnglish?"Password: ":"Пароль: ")+LocalizationService.Translate(text);PasswordAccessStatusText.Foreground=ToneForeground(tone);
    }

    private void RecordAccessEvent(string text,AccessTone tone)
    {
        LastAccessActionText.Text=(LocalizationService.IsEnglish?"Last action ":"Последнее действие ")+DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss")+": "+LocalizationService.Translate(text);
        LastAccessActionText.Foreground=ToneForeground(tone);ApplyAccessTone(tone);
    }

    private void ApplyAccessTone(AccessTone tone)
    {
        AccessControlBorder.Background=new SolidColorBrush(tone==AccessTone.Success?Color.FromRgb(237,248,242):tone==AccessTone.Warning?Color.FromRgb(255,247,230):tone==AccessTone.Error?Color.FromRgb(255,240,240):Color.FromRgb(237,246,251));
        AccessControlBorder.BorderBrush=new SolidColorBrush(tone==AccessTone.Success?Color.FromRgb(167,218,193):tone==AccessTone.Warning?Color.FromRgb(231,200,120):tone==AccessTone.Error?Color.FromRgb(227,167,167):Color.FromRgb(187,217,234));
    }

    private static SolidColorBrush ToneForeground(AccessTone tone)
    {
        return new SolidColorBrush(tone==AccessTone.Success?Color.FromRgb(20,126,82):tone==AccessTone.Warning?Color.FromRgb(138,98,0):tone==AccessTone.Error?Color.FromRgb(176,58,58):Color.FromRgb(82,103,122));
    }

    private void AppendOperation(string message)
    {
        if(!Dispatcher.CheckAccess()){Dispatcher.BeginInvoke(new Action(()=>AppendOperation(message)));return;}
        OperationLog.AppendText(DateTime.Now.ToString("HH:mm:ss")+"  "+LocalizationService.Translate(message)+Environment.NewLine);OperationLog.ScrollToEnd();CopyOperationLogButton.IsEnabled=true;ClearOperationLogButton.IsEnabled=true;
    }

    private void CopyOperationLog_Click(object sender,RoutedEventArgs e)
    {
        if(!string.IsNullOrWhiteSpace(OperationLog.Text))Clipboard.SetText(OperationLog.Text);
    }

    private void ClearOperationLog_Click(object sender,RoutedEventArgs e)
    {
        OperationLog.Clear();CopyOperationLogButton.IsEnabled=false;ClearOperationLogButton.IsEnabled=false;
    }

    private static string Friendly(Exception ex)
    {
        var current=ex;while(current.InnerException!=null&&current is not UnauthorizedAccessException&&current is not NotSupportedException)current=current.InnerException;
        var message=string.IsNullOrWhiteSpace(ex.Message)?current.Message:ex.Message;
        if(message.IndexOf("Помеченная запись ключа FSRDP не найдена",StringComparison.OrdinalIgnoreCase)>=0||
            message.IndexOf("MANAGED_KEY_NOT_FOUND",StringComparison.Ordinal)>=0||
            message.IndexOf("MANAGED_KEY_FILE_MISSING",StringComparison.Ordinal)>=0)
            return message+Ui("\n\nСохранённые сведения могли устареть после переустановки. Другие ключи не удалялись. Проверьте или восстановите ключ профиля; если он утрачен, восстановите парольный вход через локальный Deploy и создайте новый профиль для подключения.","\n\nSaved information may be stale after reinstall. Other keys were not removed. Verify or restore the profile key; if it was lost, restore password access using local Deploy and create a new connection profile.");
        return message;
    }

    private void Close_Click(object sender,RoutedEventArgs e){Close();}
    protected override void OnClosing(CancelEventArgs e){if(_busy){_operationCts?.Cancel();e.Cancel=true;BusyText.Text=LocalizationService.Translate("Отменяем текущую операцию…");return;}_verifiedPassword="";_service.ClearSudoPassword();base.OnClosing(e);}
}
