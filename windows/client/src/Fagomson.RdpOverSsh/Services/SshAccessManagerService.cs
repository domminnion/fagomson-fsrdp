using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

public enum SshServerPlatform
{
    Unknown,
    Unix,
    Windows
}

public enum ManagedKeyAlgorithm
{
    Ed25519,
    Rsa3072
}

public sealed class SshAccessInspection
{
    public SshServerPlatform Platform { get; set; }
    public bool HasAdministrativeAccess { get; set; }
    public string AdministrativeAccessMode { get; set; } = "";
    public bool RequiresSudoPassword => AdministrativeAccessMode.Equals("password",StringComparison.OrdinalIgnoreCase)&&!HasAdministrativeAccess;
    public bool SudoAuthenticationFailed => AdministrativeAccessMode.Equals("denied",StringComparison.OrdinalIgnoreCase);
    public bool SudoPasswordRejected { get; set; }
    public bool SudoPermissionDenied { get; set; }
    public bool? PasswordAuthenticationEnabled { get; set; }
    public bool? PublicKeyAuthenticationEnabled { get; set; }
    public string AuthenticationMethods { get; set; } = "";
    public string AuthorizedKeysPath { get; set; } = "";
    public bool? KeyboardInteractiveAuthenticationEnabled { get; set; }
    public bool PolicyChangeSupported { get; set; }
    public string PolicyError { get; set; } = "";
    public bool? AnyPasswordAuthenticationEnabled =>
        PasswordAuthenticationEnabled==true||KeyboardInteractiveAuthenticationEnabled==true?true:
        PasswordAuthenticationEnabled==false&&KeyboardInteractiveAuthenticationEnabled==false?false:(bool?)null;
}

public enum ProfileKeyInstallDisposition
{
    Installed,
    AlreadyManaged,
    AlreadyPresent
}

public sealed class ProfileKeyInstallResult
{
    public string Fingerprint { get; set; } = "";
    public ProfileKeyInstallDisposition Disposition { get; set; }
    public bool ManagedByFsrdp => Disposition!=ProfileKeyInstallDisposition.AlreadyPresent;
    public bool ServerChanged => Disposition==ProfileKeyInstallDisposition.Installed;
}

public sealed partial class SshAccessManagerService
{
    private readonly LiveConnectionSession _session;
    private readonly ConnectionProfile _profile;
    private readonly Action<string> _log;
    private SshServerPlatform _platform;
    private string _sudoPassword="";
    private const int SafeWindowsCommandLength=7000;
    private const int PowerShellTransferChunkLength=1800;

    public SshAccessManagerService(LiveConnectionSession session,ConnectionProfile profile,Action<string> log)
    {
        _session=session;_profile=profile;_log=log;_connection=session.Tunnel.Capabilities;
        if(_profile.ManagedSshAccess==null)_profile.ManagedSshAccess=new ManagedSshAccessState();
    }

    public void SetSudoPassword(string password){_sudoPassword=password??"";}
    public void ClearSudoPassword(){_sudoPassword="";}
    public bool HasSudoPassword => !string.IsNullOrEmpty(_sudoPassword);

    public Task<SshAccessInspection> InspectAsync(CancellationToken token) => InspectCoreAsync(token, true);

    internal Task<SshAccessInspection> InspectPrivilegesAsync(CancellationToken token) => InspectCoreAsync(token, false);

    private async Task<SshAccessInspection> InspectCoreAsync(CancellationToken token, bool inspectOpenSsh)
    {
        if (inspectOpenSsh) RequireCurrentOpenSsh();
        var platform=await DetectPlatformAsync(token);
        var values=platform==SshServerPlatform.Windows
            ? await RunMarkedAsync(inspectOpenSsh ? BuildWindowsInspectionCommand() : EncodePowerShell(@"$p=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent()); if($p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){'__FSRDP_ADMIN__=yes'}else{'__FSRDP_ADMIN__=no'}"),token)
            : await RunMarkedAsync(inspectOpenSsh ? BuildUnixInspectionCommand() : UnixPrivilegeInspection(""),token,true);
        if (inspectOpenSsh) RequireCurrentOpenSsh();
        var administrativeAccess=Read(values,"ADMIN_MODE");
        if(string.IsNullOrWhiteSpace(administrativeAccess))administrativeAccess=platform==SshServerPlatform.Windows?(ReadYes(values,"ADMIN")?"administrator":"none"):"none";
        var inspection=new SshAccessInspection
        {
            Platform=platform,
            HasAdministrativeAccess=ReadYes(values,"ADMIN"),
            AdministrativeAccessMode=administrativeAccess,
            PasswordAuthenticationEnabled=ReadNullableYes(values,"PASSWORD"),
            PublicKeyAuthenticationEnabled=ReadNullableYes(values,"PUBKEY"),
            AuthenticationMethods=Read(values,"AUTHMETHODS"),
            AuthorizedKeysPath=Read(values,"AUTHORIZED_KEYS"),
            KeyboardInteractiveAuthenticationEnabled=ReadNullableYes(values,"KBD"),
            PolicyChangeSupported=ReadYes(values,"POLICY_SAFE"),
            PolicyError=Read(values,"POLICY_ERROR")
        };
        if (inspectOpenSsh)
        {
            _profile.ManagedSshAccess.ServerPlatform=platform.ToString();
            _profile.ManagedSshAccess.PasswordAuthenticationEnabled=inspection.PasswordAuthenticationEnabled;
        }
        if(platform==SshServerPlatform.Unix&&!inspection.PolicyChangeSupported&&!string.IsNullOrWhiteSpace(inspection.PolicyError))
        {
            // Keep the original diagnostics in the log, not in notification panels.
            var detail=inspection.PolicyError;
            _log("Проверка конфигурации Linux SSH: "+detail);
            var error=detail.ToLowerInvariant();
            inspection.SudoPermissionDenied=inspection.SudoAuthenticationFailed&&
                (error.Contains("not in the sudoers")||error.Contains("not allowed to execute")||
                 error.Contains("not allowed to run sudo")||error.Contains("may not run sudo")||
                 error.Contains("not permitted to run sudo"));
            inspection.SudoPasswordRejected=inspection.SudoAuthenticationFailed&&
                !inspection.SudoPermissionDenied&&
                !error.Contains("not in the sudoers")&&!error.Contains("not allowed")&&
                (error.Contains("authentication failed")||error.Contains("authentication failure")||
                 error.Contains("incorrect password")||error.Contains("sorry, try again"));
            var english=LocalizationService.IsEnglish;
            inspection.PolicyError=inspection.SudoPermissionDenied
                ?(english?"Insufficient sudo privileges.":"Недостаточно прав sudo.")
                :inspection.SudoPasswordRejected
                ?(english?"Incorrect sudo password. Check the keyboard layout and Caps Lock.":"Неверный пароль sudo. Проверьте раскладку и Caps Lock.")
                :inspection.RequiresSudoPassword
                ?(english?"Enter the sudo password to check the settings.":"Для проверки настроек нужен пароль sudo.")
                :inspection.SudoAuthenticationFailed
                ?(english?"Sudo privileges could not be confirmed. Details are in the log.":"Не удалось подтвердить права sudo. Подробности в журнале.")
                :(english?"SSH settings could not be checked. Details are in the log.":"Не удалось проверить настройки SSH. Подробности в журнале.");
        }
        return inspection;
    }

    public async Task<string> GenerateAndInstallKeyAsync(ManagedKeyAlgorithm algorithm,string passphrase,CancellationToken token)
    {
        EnsureConnected();
        using var keyOperation=await EnterManagedKeyOperationAsync(token);
        await RequireOwnKeyWriteAsync(token);
        var inspection=await InspectAsync(token);
        if(inspection.Platform==SshServerPlatform.Windows&&!SupportsStandalonePublicKey(inspection.AuthenticationMethods))
            throw new InvalidOperationException("Windows OpenSSH использует ограничение AuthenticationMethods "+inspection.AuthenticationMethods+". Оно не допускает отдельный вход по ключу, поэтому FSRDP не будет изменять эту пользовательскую политику автоматически.");
        if(inspection.Platform==SshServerPlatform.Windows&&inspection.PublicKeyAuthenticationEnabled==false)
        {
            _log("Вход по ключу отключён в Windows OpenSSH. Безопасно включаем PubkeyAuthentication, сохраняя парольный вход.");
            await SetPasswordAuthenticationAsync(true,passphrase,token);
            inspection=await InspectAsync(token);
            if(inspection.PublicKeyAuthenticationEnabled!=true)throw new InvalidOperationException("Windows OpenSSH не подтвердил включение PubkeyAuthentication. Создание ключа остановлено без изменения authorized_keys.");
        }
        var generated=await GenerateLocalKeyAsync(algorithm,passphrase,token);
        var platform=inspection.Platform;
        var tag="fsrdp:"+_profile.Id;
        var transaction=Guid.NewGuid().ToString("N");
        var pendingTag="fsrdp-pending:"+transaction;
        var publicKey=NormalizePublicKey(generated.PublicKey,pendingTag);
        var finalPublicKey=NormalizePublicKey(generated.PublicKey,tag);
        Dictionary<string,string> installed;
        try
        {
            installed=platform==SshServerPlatform.Windows
                ? await RunMarkedAsync(BuildWindowsInstallKeyCommand(publicKey,tag),token)
                : await RunMarkedAsync(BuildUnixInstallKeyCommand(publicKey,tag,RequireKeyTarget(inspection)),token);
        }
        catch
        {
            TryDeleteGeneratedKey(generated.AbsolutePrivateKeyPath);throw;
        }
        var generatedInstallMode=Read(installed,"EXISTING");
        if(!generatedInstallMode.Equals("installed",StringComparison.OrdinalIgnoreCase))
        {
            TryDeleteGeneratedKey(generated.AbsolutePrivateKeyPath);
            throw new InvalidOperationException("На сервере уже существует запись этого ключа или идентификатора профиля. Новый ключ не создан, чтобы не получить неоднозначное управление authorized_keys.");
        }

        var probe=CloneForAuthentication(_profile);
        probe.Authentication=AuthenticationMode.PrivateKeyFile;probe.PrivateKeyPath=generated.RelativePrivateKeyPath;probe.PrivateKeyPassphrase=passphrase;
        try
        {
            if(platform==SshServerPlatform.Windows)await Task.Delay(750,token);
            await _session.Tunnel.VerifyAuthenticationAsync(probe,_log,token);
        }
        catch(Exception ex)
        {
            try{await RestoreAuthorizedKeysAsync(platform,Read(installed,"TARGET"),Read(installed,"BACKUP"),ReadYes(installed,"CREATED"),pendingTag,generated.Fingerprint,CancellationToken.None);}catch(Exception rollback){throw new InvalidOperationException("Новый ключ не прошёл проверку. Не удалось точечно удалить его временную запись из authorized_keys: "+rollback.Message,ex);}
            var reason=EnsureReadableRemoteError(ex.GetBaseException().Message);
            throw new InvalidOperationException("Новый ключ установлен, но независимый вход по нему не выполнен. Его запись точечно удалена, остальные ключи сохранены. Причина проверки: "+reason,ex);
        }
        try
        {
            await CommitManagedKeyRotationAsync(
                platform,Read(installed,"TARGET"),pendingTag,tag,finalPublicKey,token);
        }
        catch(Exception ex)
        {
            try{await RestoreAuthorizedKeysAsync(platform,Read(installed,"TARGET"),Read(installed,"BACKUP"),ReadYes(installed,"CREATED"),pendingTag,generated.Fingerprint,CancellationToken.None);}catch{}
            throw new InvalidOperationException("Новый ключ прошёл проверку, но безопасная фиксация единственного активного FSRDP-ключа не завершена. Прежний ключ сохранён.",ex);
        }

        var state=_profile.ManagedSshAccess;
        state.PreviousAuthentication=_profile.Authentication;state.PreviousPrivateKeyPath=_profile.PrivateKeyPath;
        state.ServerPlatform=platform.ToString();state.KeyTag=tag;state.KeyFingerprint=generated.Fingerprint;
        state.AuthorizedKeysPath=Read(installed,"TARGET");state.AuthorizedKeysBackupPath=Read(installed,"BACKUP");state.AuthorizedKeysFileCreated=ReadYes(installed,"CREATED");state.LastChangedUtc=DateTime.UtcNow;
        _profile.Authentication=AuthenticationMode.PrivateKeyFile;_profile.PrivateKeyPath=generated.RelativePrivateKeyPath;_profile.PrivateKeyPassphrase=passphrase;
        _session.UpdateProfile(_profile);
        _log("Новый SSH-ключ установлен и проверен: "+generated.Fingerprint+".");
        return generated.Fingerprint;
    }

    public async Task<ProfileKeyInstallResult> InstallProfileKeyAsync(string passphrase,CancellationToken token)
    {
        EnsureConnected();
        using var keyOperation=await EnterManagedKeyOperationAsync(token);
        await RequireOwnKeyWriteAsync(token);
        if(string.IsNullOrWhiteSpace(_profile.PrivateKeyPath))throw new InvalidOperationException("В профиле не выбран закрытый SSH-ключ.");
        var resolvedPrivateKey=PortableStorage.ResolvePath(_profile.PrivateKeyPath);
        if(string.IsNullOrWhiteSpace(resolvedPrivateKey)||!File.Exists(resolvedPrivateKey))throw new FileNotFoundException("Закрытый ключ профиля не найден. Подключите прежнюю папку Data или импортируйте профиль вместе с ключом.",resolvedPrivateKey);

        var keyInformation=await Task.Run(() => SshLocalKeyService.OpenPrivateKeyInformation(_profile.PrivateKeyPath, passphrase), token);
        if(string.IsNullOrWhiteSpace(keyInformation.PublicKey)||string.IsNullOrWhiteSpace(keyInformation.Fingerprint))throw new InvalidOperationException("Не удалось получить публичную часть выбранного закрытого ключа. Проверьте формат ключа и парольную фразу.");

        var inspection=await InspectAsync(token);
        if(inspection.Platform==SshServerPlatform.Windows&&!SupportsStandalonePublicKey(inspection.AuthenticationMethods))
            throw new InvalidOperationException("Windows OpenSSH использует ограничение AuthenticationMethods "+inspection.AuthenticationMethods+". Оно не допускает отдельный вход по ключу, поэтому FSRDP не будет изменять эту пользовательскую политику автоматически.");
        if(inspection.Platform==SshServerPlatform.Windows&&inspection.PublicKeyAuthenticationEnabled==false)
        {
            _log("Вход по ключу отключён в Windows OpenSSH. Безопасно включаем PubkeyAuthentication, сохраняя парольный вход.");
            await SetPasswordAuthenticationAsync(true,passphrase,token);
            inspection=await InspectAsync(token);
            if(inspection.PublicKeyAuthenticationEnabled!=true)throw new InvalidOperationException("Windows OpenSSH не подтвердил включение PubkeyAuthentication. Установка ключа остановлена без изменения authorized_keys.");
        }

        var state=_profile.ManagedSshAccess;
        var hadManagedKey=state.HasManagedKey;
        var previousAuthentication=_profile.Authentication;
        var previousPrivateKeyPath=_profile.PrivateKeyPath;
        if(previousAuthentication==AuthenticationMode.PrivateKeyFile&&hadManagedKey)
        {
            previousAuthentication=state.PreviousAuthentication;
            previousPrivateKeyPath=state.PreviousPrivateKeyPath;
        }

        var platform=inspection.Platform;
        var tag="fsrdp:"+_profile.Id;
        var transaction=Guid.NewGuid().ToString("N");
        var pendingTag="fsrdp-pending:"+transaction;
        var publicKey=NormalizePublicKey(keyInformation.PublicKey,pendingTag);
        var finalPublicKey=NormalizePublicKey(keyInformation.PublicKey,tag);
        var installed=platform==SshServerPlatform.Windows
            ? await RunMarkedAsync(BuildWindowsInstallKeyCommand(publicKey,tag),token)
            : await RunMarkedAsync(BuildUnixInstallKeyCommand(publicKey,tag,RequireKeyTarget(inspection)),token);
        var installMode=Read(installed,"EXISTING").ToLowerInvariant();
        if(string.IsNullOrWhiteSpace(installMode))installMode="installed";
        var serverChanged=installMode=="installed";

        var probe=CloneForAuthentication(_profile);
        probe.Authentication=AuthenticationMode.PrivateKeyFile;probe.PrivateKeyPath=_profile.PrivateKeyPath;probe.PrivateKeyPassphrase=passphrase;
        try
        {
            if(platform==SshServerPlatform.Windows)await Task.Delay(750,token);
            await _session.Tunnel.VerifyAuthenticationAsync(probe,_log,token);
        }
        catch(Exception ex)
        {
            if(serverChanged)
            {
                try{await RestoreAuthorizedKeysAsync(platform,Read(installed,"TARGET"),Read(installed,"BACKUP"),ReadYes(installed,"CREATED"),pendingTag,keyInformation.Fingerprint,CancellationToken.None);}
                catch(Exception rollback){throw new InvalidOperationException("Ключ профиля не прошёл проверку. Не удалось точечно удалить добавленную запись из authorized_keys: "+rollback.Message,ex);}
            }
            var reason=EnsureReadableRemoteError(ex.GetBaseException().Message);
            throw new InvalidOperationException(serverChanged?"Ключ профиля установлен, но независимый вход по нему не выполнен. Добавленная запись удалена, остальные ключи сохранены. Причина проверки: "+reason:"Найденная на сервере запись ключа не прошла независимую проверку. Серверные файлы не изменены. Причина проверки: "+reason,ex);
        }
        if(serverChanged)
        {
            try
            {
                await CommitManagedKeyRotationAsync(
                    platform,Read(installed,"TARGET"),pendingTag,tag,finalPublicKey,token);
            }
            catch(Exception ex)
            {
                try{await RestoreAuthorizedKeysAsync(platform,Read(installed,"TARGET"),Read(installed,"BACKUP"),ReadYes(installed,"CREATED"),pendingTag,keyInformation.Fingerprint,CancellationToken.None);}catch{}
                throw new InvalidOperationException("Ключ профиля проверен, но безопасная фиксация единственного активного FSRDP-ключа не завершена. Прежний ключ сохранён.",ex);
            }
        }

        if(hadManagedKey&&!installMode.Equals("managed",StringComparison.OrdinalIgnoreCase))
        {
            state.SshConfigPath="";state.SshConfigBackupPath="";state.PreviousPasswordAuthenticationEnabled=null;
        }
        if(installMode.Equals("external",StringComparison.OrdinalIgnoreCase))
        {
            ClearManagedKeyTracking(state);
        }
        else
        {
            state.PreviousAuthentication=previousAuthentication;state.PreviousPrivateKeyPath=previousPrivateKeyPath;
            state.ServerPlatform=platform.ToString();state.KeyTag=tag;state.KeyFingerprint=keyInformation.Fingerprint;
            state.AuthorizedKeysPath=Read(installed,"TARGET");state.AuthorizedKeysBackupPath=Read(installed,"BACKUP");state.AuthorizedKeysFileCreated=ReadYes(installed,"CREATED");state.LastChangedUtc=DateTime.UtcNow;
        }
        state.ServerPlatform=platform.ToString();state.PasswordAuthenticationEnabled=inspection.PasswordAuthenticationEnabled;state.LastChangedUtc=DateTime.UtcNow;
        _profile.Authentication=AuthenticationMode.PrivateKeyFile;_profile.PrivateKeyPassphrase=passphrase;
        _session.UpdateProfile(_profile);

        var disposition=installMode.Equals("managed",StringComparison.OrdinalIgnoreCase)?ProfileKeyInstallDisposition.AlreadyManaged:installMode.Equals("external",StringComparison.OrdinalIgnoreCase)?ProfileKeyInstallDisposition.AlreadyPresent:ProfileKeyInstallDisposition.Installed;
        _log(disposition==ProfileKeyInstallDisposition.Installed?"Публичная часть ключа профиля установлена и независимый вход подтверждён: "+keyInformation.Fingerprint+".":disposition==ProfileKeyInstallDisposition.AlreadyManaged?"Помеченная запись ключа FSRDP уже была на сервере; независимый вход повторно подтверждён: "+keyInformation.Fingerprint+".":"Этот публичный ключ уже присутствует на сервере без метки FSRDP; независимый вход подтверждён, существующая запись не изменена.");
        return new ProfileKeyInstallResult{Fingerprint=keyInformation.Fingerprint,Disposition=disposition};
    }

    public async Task VerifyKeyAsync(string passphrase,CancellationToken token)
    {
        EnsureConnected();
        if(string.IsNullOrWhiteSpace(_profile.PrivateKeyPath))throw new InvalidOperationException("В профиле не выбран закрытый SSH-ключ.");
        var probe=CloneForAuthentication(_profile);probe.Authentication=AuthenticationMode.PrivateKeyFile;probe.PrivateKeyPassphrase=passphrase;
        await _session.Tunnel.VerifyAuthenticationAsync(probe,_log,token);
        _profile.PrivateKeyPassphrase=passphrase;
        _log("Независимый вход по ключу выполнен успешно.");
    }

    public async Task VerifyPasswordAsync(string password,CancellationToken token)
    {
        EnsureConnected();
        if(string.IsNullOrEmpty(password))throw new ArgumentException("Введите пароль SSH для проверки.",nameof(password));
        var probe=CreatePasswordProbe(password);
        try{await _session.Tunnel.VerifyAuthenticationAsync(probe,_log,token);}
        catch(Exception ex) when(SshTunnelService.IsCredentialFailure(ex)){throw new UnauthorizedAccessException("Сервер отклонил указанный пароль SSH.",ex);}
        _log("Фактический вход по паролю выполнен успешно. Проверочное соединение закрыто, пароль не сохранён.");
    }

    public string GetAvailableVerificationPassword()
    {
        var password=_profile.SshPassword;
        if(string.IsNullOrEmpty(password))password=CredentialProtector.UnprotectSshPassword(_profile.ProtectedSshPassword);
        if(string.IsNullOrEmpty(password))
            password=CredentialProtector.UnprotectPortableSshPasswordCurrent(_profile.PortableProtectedSshPassword,_profile.PortableCredentialKeyId);
        return password;
    }

    public async Task EnablePasswordAndVerifyAsync(string keyPassphrase,string password,CancellationToken token)
    {
        if(string.IsNullOrEmpty(password))
            throw new ArgumentException("Для включения с проверкой нужен пароль SSH. Настройки сервера не изменены.",nameof(password));
        var verified=await SetPasswordAuthenticationAsync(true,keyPassphrase,password,token);
        if(!verified)throw new InvalidOperationException("Включение парольного входа не подтверждено отдельным подключением.");
        UseVerifiedPasswordForProfile(_profile,password,rememberPassword:true);
        _session.UpdateProfile(_profile);
    }

    public Task<bool> SetPasswordAuthenticationAsync(bool enabled,string keyPassphrase,CancellationToken token)
    {
        return SetPasswordAuthenticationAsync(enabled,keyPassphrase,"",token);
    }

    public async Task<bool> SetPasswordAuthenticationAsync(bool enabled,string keyPassphrase,string verificationPassword,CancellationToken token)
    {
        EnsureConnected();
        if(_session.HasRdpClient||_session.Tools.Count>0)throw new InvalidOperationException("Перед изменением политики закройте RDP, терминалы и SFTP этого профиля. Перезапуск SSH-службы может разорвать их соединения.");
        var inspection=await InspectAsync(token);
        RequireKnownPolicy(inspection);
        if((enabled?inspection.PasswordAuthenticationEnabled:inspection.AnyPasswordAuthenticationEnabled)==enabled&&inspection.PublicKeyAuthenticationEnabled==true)
        {
            if(!enabled)
            {
                var keyProbe=CloneForAuthentication(_profile);keyProbe.Authentication=AuthenticationMode.PrivateKeyFile;keyProbe.PrivateKeyPassphrase=keyPassphrase;
                await _session.Tunnel.VerifyAuthenticationAsync(keyProbe,_log,token);
                _log("PasswordAuthentication уже отключён. Конфигурация и контрольная точка не изменялись; вход по ключу подтверждён.");
            }
            else if(!string.IsNullOrEmpty(verificationPassword))
            {
                try{await VerifyPasswordAcceptedAsync(CreatePasswordProbe(verificationPassword),token);}
                catch(SshPasswordRejectedException rejected)
                {
                    rejected.Recovery=SshPasswordRetryRecovery.Unchanged;
                    throw;
                }
                _profile.ManagedSshAccess.PasswordAuthenticationEnabled=true;
                _log("Парольный вход уже разрешён и подтверждён новым подключением. Настройки не изменялись.");
                return true;
            }
            else _log("PasswordAuthentication уже включён в эффективной конфигурации. Повторное изменение и новая резервная копия не создавались.");
            _profile.ManagedSshAccess.PasswordAuthenticationEnabled=enabled;
            return false;
        }
        ConnectionProfile verificationProfile;
        var passwordProbe=string.IsNullOrEmpty(verificationPassword)?CloneForAuthentication(_profile):CreatePasswordProbe(verificationPassword);passwordProbe.Authentication=AuthenticationMode.Password;
        ConnectionProfile? verifiedPasswordProfile=null;
        if(!enabled)
        {
            verificationProfile=CloneForAuthentication(_profile);verificationProfile.Authentication=AuthenticationMode.PrivateKeyFile;verificationProfile.PrivateKeyPassphrase=keyPassphrase;
            await _session.Tunnel.VerifyAuthenticationAsync(verificationProfile,_log,token);
            if(!HasStoredPasswordCredential(passwordProbe))
                throw new InvalidOperationException("Для отключения с полной проверкой нужен пароль SSH. Настройки сервера не изменены.");
            try
            {
                await _session.Tunnel.VerifyAuthenticationAsync(passwordProbe,_log,token);
                verifiedPasswordProfile=passwordProbe;
                _log("Перед изменением подтверждено: сервер принимает пароль SSH.");
            }
            catch(Exception ex) when(SshTunnelService.IsCredentialFailure(ex))
            {
                throw new UnauthorizedAccessException("Сервер отклонил пароль до изменения настроек. Отключение отменено, настройки сервера не изменены. Укажите актуальный пароль и повторите действие.",ex);
            }
        }
        else
        {
            verificationProfile=CloneForAuthentication(_profile);
            if(HasStoredPasswordCredential(passwordProbe))
            {
                verifiedPasswordProfile=passwordProbe;
                if(verificationProfile.Authentication==AuthenticationMode.Password)verificationProfile=passwordProbe;
            }
        }

        var change=await ApplyAndVerifyPasswordPolicyAsync(inspection.Platform,enabled,verificationProfile,verifiedPasswordProfile,token);
        var state=_profile.ManagedSshAccess;state.ServerPlatform=inspection.Platform.ToString();state.SshConfigPath=change.ConfigPath;state.SshConfigBackupPath=change.BackupPath;
        state.PreviousPasswordAuthenticationEnabled=inspection.PasswordAuthenticationEnabled;state.PasswordAuthenticationEnabled=enabled;state.LastChangedUtc=DateTime.UtcNow;
        await ReconnectManagementTunnelIfNeededAsync(verificationProfile,token);
        var passwordActuallyVerified=verifiedPasswordProfile!=null;
        if(enabled)_log(passwordActuallyVerified?"Вход по паролю SSH включён и подтверждён отдельным подключением.":"Вход по паролю SSH включён по конфигурации сервера; фактический вход не проверялся.");
        else _log(passwordActuallyVerified?"Вход по паролю SSH отключён. Ранее принятый пароль отклонён, вход по ключу повторно проверен.":"Вход по паролю SSH отключён по конфигурации сервера. Вход по ключу проверен; фактический отказ пароля не проверялся.");
        return passwordActuallyVerified;
    }

    private async Task<PolicyChangeInfo> ApplyAndVerifyPasswordPolicyAsync(SshServerPlatform platform,bool enabled,
        ConnectionProfile verificationProfile,ConnectionProfile? verifiedPasswordProfile,CancellationToken token,
        (string ConfigPath,string BackupPath)? restore=null)
    {
        PolicyChangeInfo? change=null;
        var policyStage="создание контрольной точки";
        try
        {
            _log("Сохраняем конфигурацию SSH и создаём контрольную точку автоматического отката.");
            change=platform==SshServerPlatform.Windows
                ? await ApplyWindowsPolicyAsync(enabled,token,restore)
                : await ApplyUnixPolicyAsync(enabled,token,restore);
            if(platform==SshServerPlatform.Unix)
            {
                policyStage="проверка применённой конфигурации Linux";
                _log("Контрольная точка получена. Проверяем применённую конфигурацию Linux.");
                await VerifyUnixEffectivePasswordPolicyAsync(change,enabled,token,restore.HasValue);
            }
            if(platform==SshServerPlatform.Windows)
            {
                policyStage="планирование перезапуска Windows OpenSSH";
                _log("Контрольная точка получена. Планируем отдельный перезапуск Windows OpenSSH.");
                await ScheduleWindowsPolicyRestartAsync(change,token);
                _log("Перезапуск поставлен в очередь. Ожидаем новый процесс Windows OpenSSH.");
            }
            policyStage="независимый вход после перезапуска SSH";
            await VerifyAuthenticationAfterPolicyRestartAsync(verificationProfile,platform,token,
                stopOnPasswordRejection:enabled&&verificationProfile.Authentication==AuthenticationMode.Password);
            if(platform==SshServerPlatform.Windows)
            {
                policyStage="проверка эффективной конфигурации Windows OpenSSH";
                _log("Контрольный вход после перезапуска подтверждён. Проверяем эффективную конфигурацию Windows OpenSSH.");
                await VerifyWindowsEffectivePasswordPolicyAsync(enabled,verificationProfile,change,token);
            }
            if(enabled&&verifiedPasswordProfile!=null)
            {
                policyStage="проверка нового парольного входа";
                await VerifyPasswordAcceptedAsync(verifiedPasswordProfile,token);
            }
            if(enabled&&verifiedPasswordProfile==null)_log("PasswordAuthentication включён. Фактический вход по паролю не проверялся: пароль для проверки не предоставлен.");
            if(!enabled&&verifiedPasswordProfile!=null)
            {
                policyStage="проверка отказа ранее принятого пароля";
                _log("Проверяем, что сервер отклоняет новое подключение с ранее принятым паролем.");
                await VerifyPasswordRejectedAsync(verifiedPasswordProfile,token);
            }
            if(platform==SshServerPlatform.Unix)
            {
                policyStage="подтверждение контрольной точки Linux";
                _log("Проверки выполнены. Подтверждаем контрольную точку Linux.");
                await FinishUnixPolicyAsync(change,true,token);
            }
            if(platform==SshServerPlatform.Windows&&!string.IsNullOrWhiteSpace(change.CommitPath))
            {
                policyStage="подтверждение контрольной точки Windows OpenSSH";
                _log("Проверки выполнены. Подтверждаем контрольную точку Windows OpenSSH.");
                var commitCommand=EncodePowerShell("$ErrorActionPreference='Stop';$path="+PowerShellLiteral(change.CommitPath)+";New-Item -ItemType File -Force -Path $path | Out-Null;if(!(Test-Path -LiteralPath $path)){throw 'Policy commit marker was not created'};$actual=(Get-Item -LiteralPath $path).FullName;if($actual -ne $path){throw ('Policy commit marker path mismatch: '+$actual)}");
                var committed=await _session.Tunnel.ExecuteWithAuthenticationAsync(verificationProfile,commitCommand,
                    AccessCommandTimeout(TimeSpan.FromSeconds(15)),_log,token,requireOpenSsh:true,responseTimeout:AccessResponseTimeout);
                ParseMarkedCommandResult(committed.Output,committed.Error,committed.Success,committed.ExitStatus.ToString());
            }
        }
        catch(Exception ex)
        {
            var rejected=SshPasswordRejectedException.Find(ex);
            if(platform==SshServerPlatform.Unix)
            {
                var reason=ex is OperationCanceledException?"операция отменена":ex.Message;
                var failure="Изменение политики SSH не подтверждено. Этап: "+policyStage+". Причина: "+reason;
                if(change==null)
                    throw new InvalidOperationException(failure+"\n\nКлиент не получил контрольную точку. Нельзя подтвердить применение или откат по одному этому сообщению.",ex);
                string recoveryState;
                try
                {
                    using(var recovery=new CancellationTokenSource(TimeSpan.FromSeconds(45)))
                        recoveryState=await FinishUnixPolicyAsync(change,false,recovery.Token);
                }
                catch(Exception rollback)
                {
                    throw new InvalidOperationException(failure+"\n\nНе удалось подтвердить откат: "+rollback.Message+
                        "\nСерверный защитный откат был запланирован через 90 секунд от создания контрольной точки. Проверьте доступ и состояние сервера; его выполнение пока не подтверждено. Резервная копия: "+change.BackupPath,ex);
                }
                if(rejected!=null)rejected.Recovery=recoveryState=="rolledback"
                    ?SshPasswordRetryRecovery.Restored:SshPasswordRetryRecovery.Committed;
                throw new InvalidOperationException(failure+
                    (recoveryState=="rolledback"?"\n\nСервер подтвердил возврат прежней конфигурации.":"\n\nСервер уже подтвердил новую конфигурацию; откат не выполнялся. Обновите состояние сервера.")+
                    "\nРезервная копия: "+change.BackupPath,ex);
            }
            if(change!=null&&platform==SshServerPlatform.Windows)
            {
                if(rejected!=null)rejected.Recovery=SshPasswordRetryRecovery.Pending;
                var reason=ex is OperationCanceledException?"операция отменена":ex.Message;
                throw new InvalidOperationException("Новая политика не подтверждена. Этап: "+policyStage+". Причина: "+reason+
                    "\n\nЗащитный откат Windows OpenSSH запланирован примерно через 90 секунд от создания контрольной точки, а не от появления этого сообщения. Дождитесь отката и проверьте вход. Резервная копия: "+change.BackupPath,ex);
            }
            throw;
        }

        return change??throw new InvalidOperationException("Сервер не вернул сведения об изменённой конфигурации.");
    }

    public async Task RollbackLastChangeAsync(string keyPassphrase,string verificationPassword,CancellationToken token)
    {
        EnsureConnected();var state=_profile.ManagedSshAccess;
        if(state.CanRollbackPolicy)
        {
            await RollbackPasswordPolicyAsync(keyPassphrase,verificationPassword,token);
            _log("Последнее изменение политики SSH отменено.");return;
        }
        if(!state.CanRollbackKey)throw new InvalidOperationException("Для этого профиля нет изменения, которое можно откатить.");
        await RestorePreviousAuthenticationAndKeyAsync(token);
    }

    private async Task RollbackPasswordPolicyAsync(string keyPassphrase,string verificationPassword,CancellationToken token)
    {
        if(_session.HasRdpClient||_session.Tools.Count>0)
            throw new InvalidOperationException("Перед изменением политики закройте RDP, терминалы и SFTP этого профиля. Перезапуск SSH-службы может разорвать их соединения.");
        var state=_profile.ManagedSshAccess;
        var restorePassword=state.PreviousPasswordAuthenticationEnabled??
            throw new InvalidOperationException("В резервной записи отсутствуют сведения о прежнем парольном входе. Настройки сервера не изменены.");
        if(restorePassword&&string.IsNullOrEmpty(verificationPassword))
            throw new InvalidOperationException("Для отката с проверкой нужен пароль SSH. Настройки сервера не изменены.");

        var expectedPlatform=ParsePlatform(state.ServerPlatform);
        var inspection=await InspectAsync(token);
        RequireKnownPolicy(inspection);
        if(inspection.Platform!=expectedPlatform)
            throw new InvalidOperationException("Резервная копия создана для другой платформы SSH. Настройки сервера не изменены.");

        var recoveryProbe=CloneForAuthentication(_profile);
        recoveryProbe.PrivateKeyPassphrase=keyPassphrase;
        await _session.Tunnel.VerifyAuthenticationAsync(recoveryProbe,_log,token);

        var verificationProfile=restorePassword?CreatePasswordProbe(verificationPassword):CloneForAuthentication(_profile);
        if(!restorePassword)
        {
            verificationProfile.Authentication=AuthenticationMode.PrivateKeyFile;
            verificationProfile.PrivateKeyPassphrase=keyPassphrase;
            if(recoveryProbe.Authentication!=AuthenticationMode.PrivateKeyFile)
                await _session.Tunnel.VerifyAuthenticationAsync(verificationProfile,_log,token);
        }

        await ApplyAndVerifyPasswordPolicyAsync(inspection.Platform,restorePassword,verificationProfile,
            restorePassword?verificationProfile:null,token,(state.SshConfigPath,state.SshConfigBackupPath));
        CompleteVerifiedPolicyRollback(_profile,verificationProfile);
        _session.UpdateProfile(_profile);
        try{await ReconnectManagementTunnelIfNeededAsync(verificationProfile,token);}
        catch(Exception ex){_log("Восстановленный вход проверен, но управляющее соединение не возобновилось: "+ex.Message);}
    }

    internal static void CompleteVerifiedPolicyRollback(ConnectionProfile profile,ConnectionProfile verified)
    {
        var state=profile.ManagedSshAccess;
        if(verified.Authentication==AuthenticationMode.Password)
            UseVerifiedPasswordForProfile(profile,verified.SshPassword,profile.RememberSshPassword);
        else
        {
            profile.Authentication=AuthenticationMode.PrivateKeyFile;
            profile.PrivateKeyPassphrase=verified.PrivateKeyPassphrase;
        }
        state.PasswordAuthenticationEnabled=state.PreviousPasswordAuthenticationEnabled;
        state.PreviousPasswordAuthenticationEnabled=null;
        state.SshConfigPath="";
        state.SshConfigBackupPath="";
        state.LastChangedUtc=DateTime.UtcNow;
    }

    internal static void UseVerifiedPasswordForProfile(ConnectionProfile profile,string password,bool rememberPassword)
    {
        profile.Authentication=AuthenticationMode.Password;
        profile.SshPassword=password;
        profile.RememberSshPassword=rememberPassword;
        if(rememberPassword&&CredentialProtector.UnprotectSshPassword(profile.ProtectedSshPassword)!=password)
            profile.ProtectedSshPassword="";
    }

    public async Task RemoveManagedKeyAsync(CancellationToken token)
    {
        EnsureConnected();
        if(!_profile.ManagedSshAccess.CanRollbackKey)throw new InvalidOperationException("FSRDP не устанавливал ключ для этого профиля или сведения об установке отсутствуют.");
        await RestorePreviousAuthenticationAndKeyAsync(token);
    }

    private async Task RestorePreviousAuthenticationAndKeyAsync(CancellationToken token)
    {
        await RequireOwnKeyWriteAsync(token);
        var state=_profile.ManagedSshAccess;
        if(state.KeyTag!="fsrdp:"+_profile.Id||string.IsNullOrWhiteSpace(state.KeyFingerprint))
            throw new InvalidOperationException("Сведения о ключе неполны. Удаление на сервере запрещено; сначала проверьте или очистите устаревшую привязку.");
        var inspection=await InspectAsync(token);
        if(!string.Equals(RequireKeyTarget(inspection),state.AuthorizedKeysPath,inspection.Platform==SshServerPlatform.Windows?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal))
            throw new InvalidOperationException("Файл ключей изменился после прежней установки. Серверные ключи не удалены.");
        var previous=CloneForAuthentication(_profile);previous.Authentication=state.PreviousAuthentication;
        if(previous.Authentication==AuthenticationMode.PrivateKeyFile)
        {
            previous.PrivateKeyPath=state.PreviousPrivateKeyPath;
            var info=await SshLocalKeyService.EnsurePublicInformationAsync(previous.PrivateKeyPath,previous.PrivateKeyPassphrase,token);
            if(string.IsNullOrWhiteSpace(info.Fingerprint)||info.Fingerprint==state.KeyFingerprint)
                throw new InvalidOperationException("Запасной вход должен использовать другой ключ либо пароль. Удаление остановлено.");
        }
        await _session.Tunnel.VerifyAuthenticationAsync(previous,_log,token);
        var platform=inspection.Platform;
        await RestoreAuthorizedKeysAsync(platform,state.AuthorizedKeysPath,state.AuthorizedKeysBackupPath,state.AuthorizedKeysFileCreated,state.KeyTag,state.KeyFingerprint,token);
        _profile.Authentication=state.PreviousAuthentication;
        if(_profile.Authentication==AuthenticationMode.PrivateKeyFile)_profile.PrivateKeyPath=state.PreviousPrivateKeyPath;
        state.KeyTag="";state.KeyFingerprint="";state.AuthorizedKeysPath="";state.AuthorizedKeysBackupPath="";state.AuthorizedKeysFileCreated=false;state.PreviousPrivateKeyPath="";state.LastChangedUtc=DateTime.UtcNow;
        _session.UpdateProfile(_profile);_log("Установленный FSRDP ключ удалён, предыдущий способ входа проверен и восстановлен.");
    }

    private async Task<SshServerPlatform> DetectPlatformAsync(CancellationToken token)
    {
        if(_platform!=SshServerPlatform.Unknown)return _platform;
        var windows=await ExecuteAccessCommandAsync("cmd.exe /d /c echo __FSRDP_PLATFORM__=Windows",TimeSpan.FromSeconds(8),token);
        if(windows.Success&&windows.Output.IndexOf("__FSRDP_PLATFORM__=Windows",StringComparison.OrdinalIgnoreCase)>=0){_platform=SshServerPlatform.Windows;return _platform;}
        var unix=await ExecuteAccessCommandAsync("uname -s",TimeSpan.FromSeconds(8),token);
        if(unix.Success&&!string.IsNullOrWhiteSpace(unix.Output)){_platform=SshServerPlatform.Unix;return _platform;}
        throw new NotSupportedException("Не удалось определить операционную систему SSH-сервера. Автоматическое управление ключами поддерживает OpenSSH в Linux/Unix и Windows.");
    }

    private async Task<Dictionary<string,string>> RunMarkedAsync(string command,CancellationToken token,bool administrative=false)
    {
        if (!UseFastMaintenanceTransport) RequireCurrentOpenSsh();
        string wrappedScript;
        if(TryDecodePowerShellCommand(command,out wrappedScript))
            return await RunChunkedPowerShellAsync(wrappedScript,token);
        var useSudoInput=administrative&&_platform==SshServerPlatform.Unix&&!string.IsNullOrEmpty(_sudoPassword);
        if(useSudoInput)command="FSRDP_SUDO_STDIN=1 "+command;
        var result=await ExecuteAccessCommandAsync(command,TimeSpan.FromSeconds(35),token,useSudoInput?_sudoPassword+"\n":null);
        return ParseMarkedCommandResult(result.Output,result.Error,result.Success,result.ExitStatus.ToString());
    }

    private Task<Dictionary<string,string>> RunChunkedPowerShellAsync(string wrappedScript,CancellationToken token)
    {
        if(UseFastMaintenanceTransport)return RunMaintenancePowerShellTransportAsync(wrappedScript,token);
        if(AccessResponseTimeout is TimeSpan responseTimeout)
            return _session.Tunnel.ExecuteAccessCommandsAsync(responseTimeout,execute=>RunChunkedPowerShellAsync(
                wrappedScript,(command,timeout,commandToken)=>
                {
                    RequireCurrentOpenSsh();
                    return execute(command,null,AccessCommandTimeout(timeout),commandToken);
                },token),_log,token);
        return RunChunkedPowerShellAsync(wrappedScript,(command,timeout,commandToken)=>
        {
            RequireCurrentOpenSsh();
            return _session.Tunnel.ExecuteCommandAsync(command,timeout,commandToken);
        },token);
    }

    private async Task<Dictionary<string,string>> RunChunkedPowerShellAsync(string wrappedScript,Func<string,TimeSpan,CancellationToken,Task<SshCommandExecutionResult>> execute,CancellationToken token)
    {
        var payload=Convert.ToBase64String(Encoding.Unicode.GetBytes(wrappedScript));
        var remoteFileName="fsrdp-remote-"+Guid.NewGuid().ToString("N")+".b64";
        var pathExpression="(Join-Path $env:TEMP '"+remoteFileName+"')";
        _log("Передаём служебный сценарий Windows безопасными блоками.");
        try
        {
            var initializeScript="$ErrorActionPreference='Stop';[IO.File]::WriteAllText("+pathExpression+",'', [Text.Encoding]::ASCII)";
            var initialize=await execute(EncodeRawPowerShell(initializeScript),TimeSpan.FromSeconds(15),token);
            if(!initialize.Success)throw BuildTransferException("создать временный файл",initialize.Error,initialize.ExitStatus.ToString());

            for(var offset=0;offset<payload.Length;offset+=PowerShellTransferChunkLength)
            {
                var length=Math.Min(PowerShellTransferChunkLength,payload.Length-offset);
                var chunk=payload.Substring(offset,length);
                var appendScript="$ErrorActionPreference='Stop';[IO.File]::AppendAllText("+pathExpression+",'"+chunk+"',[Text.Encoding]::ASCII)";
                var append=await execute(EncodeRawPowerShell(appendScript),TimeSpan.FromSeconds(15),token);
                if(!append.Success)throw BuildTransferException("передать блок сценария",append.Error,append.ExitStatus.ToString());
            }

            var runnerScript="$payloadPath="+pathExpression+";try{$encoded=[IO.File]::ReadAllText($payloadPath,[Text.Encoding]::ASCII);$source=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($encoded));& ([ScriptBlock]::Create($source))}finally{Remove-Item -LiteralPath $payloadPath -Force -ErrorAction SilentlyContinue}";
            var result=await execute(EncodeRawPowerShell(runnerScript),TimeSpan.FromSeconds(35),token);
            return ParseMarkedCommandResult(result.Output,result.Error,result.Success,result.ExitStatus.ToString());
        }
        finally
        {
            try
            {
                var cleanupScript="Remove-Item -LiteralPath "+pathExpression+" -Force -ErrorAction SilentlyContinue";
                await execute(EncodeRawPowerShell(cleanupScript),TimeSpan.FromSeconds(8),CancellationToken.None);
            }
            catch{}
        }
    }

    private static InvalidOperationException BuildTransferException(string operation,string error,string exitStatus)
    {
        var detail=CleanPowerShellError(error);
        if(string.IsNullOrWhiteSpace(detail))detail="код завершения "+exitStatus;
        return new InvalidOperationException("Не удалось "+operation+" на Windows SSH-сервере: "+detail+".");
    }

    private static Dictionary<string,string> ParseMarkedCommandResult(string output,string error,bool success,string exitStatus)
    {
        // Parse streams separately so stderr cannot become a continuation of stdout.
        var values=SshCommandMarkerReader.Parse(output);
        foreach(var marker in SshCommandMarkerReader.Parse(error))values[marker.Key]=marker.Value;
        if(values.ContainsKey("PSVERSION"))
            ClientDiagnostics.Event("ssh.remote.environment","powershell",Read(values,"PSVERSION"),
                "clr",Read(values,"CLRVERSION"),"process_bits",Read(values,"PROCESSBITS"),
                "acl_profile",Read(values,"ACLPROFILE"),"get_acl_literal",Read(values,"GETACLLITERAL"),
                "set_acl_literal",Read(values,"SETACLLITERAL"));
        if(success)return values;
        var detail=Read(values,"ERROR");
        if(detail=="MANAGED_KEY_CONFLICT")throw new ManagedKeyConflictException();
        if(detail=="ADMIN_REQUIRED")throw new UnauthorizedAccessException("Для изменения SSH-сервера нужны права root/Administrator или доступ sudo.");
        if(detail=="SUDO_AUTH_FAILED")throw new UnauthorizedAccessException("Пароль sudo не принят или эта учётная запись не имеет права выполнять административные команды.");
        var encodedDetail=Read(values,"ERROR64");
        if(!string.IsNullOrWhiteSpace(encodedDetail))
        {
            var decodedDetail=DecodeUtf8Marker(encodedDetail);
            var encodedCommand=Read(values,"ERROR_CMD64");
            var encodedId=Read(values,"ERROR_ID64");
            ClientDiagnostics.Event("ssh.remote.error","message",decodedDetail,
                "command_name",encodedCommand.Length==0?"":DecodeUtf8Marker(encodedCommand),
                "error_id",encodedId.Length==0?"":DecodeUtf8Marker(encodedId),
                "script_line",Read(values,"ERROR_LINE"),"exit",exitStatus);
            throw new InvalidOperationException(decodedDetail);
        }
        var readableError=CleanPowerShellError(error);
        throw new InvalidOperationException(string.IsNullOrWhiteSpace(readableError)?"Команда SSH завершилась с кодом "+exitStatus+".":readableError);
    }

    private static bool TryDecodePowerShellCommand(string command,out string wrappedScript)
    {
        wrappedScript="";
        const string marker=" -EncodedCommand ";
        var markerIndex=command.LastIndexOf(marker,StringComparison.OrdinalIgnoreCase);
        if(markerIndex<0)return false;
        var encoded=command.Substring(markerIndex+marker.Length).Trim();
        const string nullInputSuffix="< NUL";
        if(encoded.EndsWith(nullInputSuffix,StringComparison.OrdinalIgnoreCase))
            encoded=encoded.Substring(0,encoded.Length-nullInputSuffix.Length).TrimEnd();
        try
        {
            wrappedScript=Encoding.Unicode.GetString(Convert.FromBase64String(encoded));
            return !string.IsNullOrWhiteSpace(wrappedScript);
        }
        catch{return false;}
    }

    private static string DecodeUtf8Marker(string value)
    {
        try{return EnsureReadableRemoteError(Encoding.UTF8.GetString(Convert.FromBase64String(value.Trim())));}
        catch(Exception ex)
        {
            ClientDiagnostics.Failure("ssh.marker.decode",ex,includeMessage:false);
            ClientDiagnostics.Event("ssh.marker.invalid","encoded_chars",value.Length);
            return "Удалённый PowerShell завершил операцию с ошибкой, но не передал читаемое описание.";
        }
    }

    private static string CleanPowerShellError(string error)
    {
        if(string.IsNullOrWhiteSpace(error))return "";
        var source=error.Trim();
        if(source.IndexOf("CLIXML",StringComparison.OrdinalIgnoreCase)<0&&source.IndexOf("<Objs",StringComparison.OrdinalIgnoreCase)<0)return EnsureReadableRemoteError(source);
        var matches=System.Text.RegularExpressions.Regex.Matches(source,"<S\\s+S=\"Error\"[^>]*>(.*?)</S>",System.Text.RegularExpressions.RegexOptions.IgnoreCase|System.Text.RegularExpressions.RegexOptions.Singleline);
        var messages=new System.Collections.Generic.List<string>();
        foreach(System.Text.RegularExpressions.Match match in matches)
        {
            var text=System.Net.WebUtility.HtmlDecode(match.Groups[1].Value);
            text=System.Text.RegularExpressions.Regex.Replace(text,"_x([0-9A-Fa-f]{4})_",m=>((char)Convert.ToInt32(m.Groups[1].Value,16)).ToString());
            text=text.Trim();
            if(text.Length>0&&!messages.Contains(text))messages.Add(text);
        }
        return EnsureReadableRemoteError(messages.Count==0
            ? "Удалённый PowerShell завершил операцию с ошибкой без читаемого описания."
            : string.Join(Environment.NewLine,messages));
    }

    private static string EnsureReadableRemoteError(string value)
    {
        if(string.IsNullOrWhiteSpace(value))return "";
        var replacements=0;
        foreach(var character in value)if(character=='\uFFFD')replacements++;
        return replacements>=2
            ? "Удалённый Windows OpenSSH разорвал управляющее соединение во время перезапуска службы. Изменение не подтверждено; дождитесь автоматического отката и обновите состояние сервера."
            : value.Trim();
    }

    private async Task<PolicyChangeInfo> ApplyUnixPolicyAsync(bool enabled,CancellationToken token,
        (string ConfigPath,string BackupPath)? restore)
    {
        var values=await RunMarkedAsync(SafeUnixPolicy(enabled,restore?.ConfigPath??"",restore?.BackupPath??""),token,true);
        return new PolicyChangeInfo(Read(values,"CONFIG"),Read(values,"BACKUP"),"",Read(values,"TRANSACTION_PATH"));
    }

    private async Task VerifyUnixEffectivePasswordPolicyAsync(PolicyChangeInfo change,bool enabled,CancellationToken token,bool restoring)
    {
        if(string.IsNullOrWhiteSpace(change.GuardPath))throw new InvalidOperationException("Linux не вернул контрольную точку отката.");
        // Reuse the checkpoint's exact executable and config; do not rediscover the service after reload.
        var script="set -eu\n"+UnixSessionContext+
            "tx="+ShellQuote(change.GuardPath)+"\n"+
            "[ -d \"$tx\" ] && [ ! -L \"$tx\" ] && [ \"$(stat -c %u \"$tx\")\" = 0 ] || exit 78\n"+
            "cfg=$(cat \"$tx/config\")\nSSHD=$(cat \"$tx/executable\")\n"+
            "[ \"$cfg\" = "+ShellQuote(change.ConfigPath)+" ] || { echo 'Policy checkpoint configuration mismatch.' >&2; exit 78; }\n"+
            "[ \"$(cat \"$tx/state\")\" = applied ] || { echo 'Policy checkpoint is no longer awaiting confirmation.' >&2; exit 82; }\n"+
            "[ \"$(sha256sum < \"$cfg\" | cut -d ' ' -f 1)\" = \"$(cat \"$tx/expected\")\" ] || { echo 'Configuration changed after policy application.' >&2; exit 83; }\n"+
            "effective=$(\"$SSHD\" -T -f \"$cfg\" -C \"$context\")\n"+
            "printf '%s\\n' \"$effective\" | awk '$1==\"passwordauthentication\"{print \"__FSRDP_PASSWORD__=\" $2} $1==\"pubkeyauthentication\"{print \"__FSRDP_PUBKEY__=\" $2} $1==\"kbdinteractiveauthentication\"||$1==\"challengeresponseauthentication\"{print \"__FSRDP_KBD__=\" $2} $1==\"authenticationmethods\"{$1=\"\";sub(/^ /,\"\");print \"__FSRDP_AUTHMETHODS__=\" $0}'\n";
        var effective=await RunMarkedAsync(UnixRootCommand(script),token,true);
        if(ReadNullableYes(effective,"PASSWORD")!=enabled||
            ((!restoring||!enabled)&&ReadNullableYes(effective,"PUBKEY")!=true)||
            (!restoring&&!enabled&&ReadNullableYes(effective,"KBD")!=false)||
            !Read(effective,"AUTHMETHODS").Equals("any",StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Применённая конфигурация SSH не соответствует запрошенной политике: PasswordAuthentication="+Read(effective,"PASSWORD")+
                ", PubkeyAuthentication="+Read(effective,"PUBKEY")+", дополнительный парольный вход="+Read(effective,"KBD")+
                ", AuthenticationMethods="+Read(effective,"AUTHMETHODS")+". Изменение не подтверждено.");
        _log("Эффективная конфигурация Linux подтверждена: PasswordAuthentication "+(enabled?"yes":"no")+".");
    }

    private async Task<PolicyChangeInfo> ApplyWindowsPolicyAsync(bool enabled,CancellationToken token,
        (string ConfigPath,string BackupPath)? restore)
    {
        var values=await RunMarkedAsync(BuildWindowsPolicyCommand(enabled,restore),token);
        var config=Read(values,"CONFIG");
        var transaction=Read(values,"TRANSACTION");
        if(string.IsNullOrWhiteSpace(config))throw new InvalidOperationException("Windows OpenSSH не вернул путь к sshd_config.");
        if(!System.Text.RegularExpressions.Regex.IsMatch(transaction,"^[0-9a-fA-F]{32}$"))throw new InvalidOperationException("Windows OpenSSH вернул повреждённый идентификатор контрольной точки.");
        var directory=System.IO.Path.GetDirectoryName(config);
        if(string.IsNullOrWhiteSpace(directory))throw new InvalidOperationException("Не удалось определить каталог конфигурации Windows OpenSSH.");
        var backup=config+".fsrdp-backup-"+transaction;
        var commit=System.IO.Path.Combine(directory,"fsrdp-policy-"+transaction+".commit");
        var guard=System.IO.Path.Combine(directory,"fsrdp-policy-active.token");
        return new PolicyChangeInfo(config,backup,commit,guard,transaction,Read(values,"OLDPID"));
    }

    private async Task ScheduleWindowsPolicyRestartAsync(PolicyChangeInfo change,CancellationToken token)
    {
        var values=await RunMarkedAsync(BuildWindowsScheduleRestartCommand(change.GuardPath,change.TransactionId),token);
        if(!Read(values,"RESTART").Equals("scheduled",StringComparison.OrdinalIgnoreCase))throw new InvalidOperationException("Windows OpenSSH не подтвердил постановку перезапуска службы в очередь.");
    }

    private async Task RestoreAuthorizedKeysAsync(SshServerPlatform platform,string target,string backup,bool created,string tag,string fingerprint,CancellationToken token)
    {
        if(string.IsNullOrWhiteSpace(target)||tag!="fsrdp:"+_profile.Id||
            !System.Text.RegularExpressions.Regex.IsMatch(fingerprint??"",@"^SHA256:[A-Za-z0-9+/]{43}$"))
            throw new InvalidOperationException("Неполные сведения о ключе. Файл сервера не изменён.");
        var command=platform==SshServerPlatform.Windows?BuildWindowsRestoreKeyCommand(target,backup,created,tag,fingerprint):BuildUnixRestoreKeyCommand(target,backup,created,tag,fingerprint);
        await RunMarkedAsync(command,token);
    }

    private static void ClearManagedKeyTracking(ManagedSshAccessState state)
    {
        state.KeyTag="";state.KeyFingerprint="";state.AuthorizedKeysPath="";state.AuthorizedKeysBackupPath="";state.AuthorizedKeysFileCreated=false;state.PreviousPrivateKeyPath="";
    }

    private async Task ReconnectManagementTunnelIfNeededAsync(ConnectionProfile authenticationProfile,CancellationToken token)
    {
        if(_session.Tunnel.IsConnected)return;
        var endpoint=_session.Tunnel.CurrentEndpoint??_session.ActiveAddress??throw new InvalidOperationException("SSH-служба перезапущена, но адрес для восстановления сессии неизвестен.");
        var localPort=await _session.Tunnel.ConnectAsync(authenticationProfile,endpoint,_log,token);
        _session.MarkConnected(endpoint,localPort);
        _connection = _session.Tunnel.Capabilities;
        RequireCurrentOpenSsh();
    }

    private async Task VerifyAuthenticationAfterPolicyRestartAsync(ConnectionProfile profile,SshServerPlatform platform,CancellationToken token,bool stopOnPasswordRejection=false)
    {
        var attempts=platform==SshServerPlatform.Windows?15:1;
        Exception? last=null;
        for(var attempt=1;attempt<=attempts;attempt++)
        {
            await Task.Delay(platform==SshServerPlatform.Windows?(attempt==1?8000:2000):1200,token);
            try{await _session.Tunnel.VerifyAuthenticationAsync(profile,_log,token);return;}
            catch(Exception ex) when(stopOnPasswordRejection&&SshPasswordRejectedException.IsAuthenticationRejection(ex))
            {
                // Retrying a rejected password after a restart is not a network retry.
                throw new SshPasswordRejectedException(ex);
            }
            catch(Exception ex){last=ex;if(attempt<attempts)continue;}
        }
        throw new InvalidOperationException("SSH-служба не приняла контрольное подключение после применения политики.",last);
    }

    private async Task VerifyWindowsEffectivePasswordPolicyAsync(bool enabled,ConnectionProfile authenticationProfile,PolicyChangeInfo change,CancellationToken token)
    {
        string wrappedScript;
        if(!TryDecodePowerShellCommand(BuildWindowsEffectivePolicyCheckCommand(),out wrappedScript))
            throw new InvalidOperationException("Не удалось подготовить сценарий проверки эффективной конфигурации Windows OpenSSH.");
        var values=await _session.Tunnel.ExecuteBatchWithAuthenticationAsync<Dictionary<string,string>>(
            authenticationProfile,execute=>RunChunkedPowerShellAsync(wrappedScript,
                (command,timeout,commandToken)=>execute(command,AccessCommandTimeout(timeout),commandToken),token),
            _log,token,AccessResponseTimeout);
        var actual=Read(values,"PASSWORD");var expected=enabled?"yes":"no";var currentPid=Read(values,"PID");
        if(!string.IsNullOrWhiteSpace(change.OldProcessId)&&currentPid.Equals(change.OldProcessId,StringComparison.OrdinalIgnoreCase))throw new InvalidOperationException("Процесс Windows OpenSSH не был заменён после изменения конфигурации.");
        if(!actual.Equals(expected,StringComparison.OrdinalIgnoreCase))throw new InvalidOperationException("Windows OpenSSH сообщает PasswordAuthentication "+(string.IsNullOrWhiteSpace(actual)?"unknown":actual)+", ожидалось "+expected+".");
        _log("Новый процесс Windows OpenSSH подтверждён: PID "+currentPid+", PasswordAuthentication "+expected+".");
    }

    private async Task VerifyPasswordRejectedAsync(ConnectionProfile passwordProfile,CancellationToken token)
    {
        try{await _session.Tunnel.VerifyAuthenticationAsync(passwordProfile,_log,token);}
        catch(Exception ex) when(SshTunnelService.IsCredentialFailure(ex))
        {
            _log("Контроль пройден: новое подключение с прежним паролем отклонено сервером.");return;
        }
        throw new InvalidOperationException("Сервер продолжает принимать пароль после применения PasswordAuthentication no. Изменение не будет подтверждено и будет автоматически откачено.");
    }

    private async Task VerifyPasswordAcceptedAsync(ConnectionProfile passwordProfile,CancellationToken token)
    {
        try
        {
            await _session.Tunnel.VerifyAuthenticationAsync(passwordProfile,_log,token);
            _log("Контроль пройден: новое подключение с указанным паролем принято сервером.");
        }
        catch(Exception ex) when(SshPasswordRejectedException.IsAuthenticationRejection(ex))
        {
            throw new SshPasswordRejectedException(ex);
        }
    }

    private static bool HasStoredPasswordCredential(ConnectionProfile profile)
    {
        return !string.IsNullOrEmpty(profile.SshPassword)
            ||!string.IsNullOrEmpty(profile.ProtectedSshPassword)
            ||!string.IsNullOrEmpty(profile.PortableProtectedSshPassword);
    }

    private ConnectionProfile CreatePasswordProbe(string password)
    {
        var probe=CloneForAuthentication(_profile);probe.Authentication=AuthenticationMode.Password;probe.SshPassword=password;probe.ProtectedSshPassword="";probe.PortableProtectedSshPassword="";probe.PortableCredentialKeyId="";return probe;
    }

    private static bool SupportsStandalonePublicKey(string authenticationMethods)
    {
        if(string.IsNullOrWhiteSpace(authenticationMethods)||authenticationMethods.Equals("unknown",StringComparison.OrdinalIgnoreCase)||authenticationMethods.Equals("any",StringComparison.OrdinalIgnoreCase))return true;
        return authenticationMethods.Split((char[])null,StringSplitOptions.RemoveEmptyEntries).Any(item=>item.Equals("publickey",StringComparison.OrdinalIgnoreCase));
    }

    private void EnsureConnected()
    {
        if(!_session.IsConnected||!_session.Tunnel.IsConnected)throw new InvalidOperationException("Сначала подключите выбранный SSH-профиль.");
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string,SemaphoreSlim> ManagedKeyOperations=new(StringComparer.OrdinalIgnoreCase);

    private async Task<IDisposable> EnterManagedKeyOperationAsync(CancellationToken token)
    {
        var identity=_profile.SshHost+":"+_profile.SshPort+":"+_profile.Username;
        var semaphore=ManagedKeyOperations.GetOrAdd(identity,static _=>new SemaphoreSlim(1,1));
        if(!await semaphore.WaitAsync(TimeSpan.Zero,token))
            throw new InvalidOperationException("Для этой учётной записи уже выполняется выпуск, перевыпуск или отзыв FSRDP-доступа.");
        return new ManagedKeyOperationLease(semaphore);
    }

    private sealed class ManagedKeyOperationLease(SemaphoreSlim semaphore):IDisposable
    {
        private SemaphoreSlim? _semaphore=semaphore;
        public void Dispose()=>Interlocked.Exchange(ref _semaphore,null)?.Release();
    }

    private static ConnectionProfile CloneForAuthentication(ConnectionProfile source)
    {
        return new ConnectionProfile
        {
            Id=source.Id,Name=source.Name,TransportMode=source.TransportMode,SshHost=source.SshHost,SshPort=source.SshPort,Username=source.Username,
            Authentication=source.Authentication,PrivateKeyPath=source.PrivateKeyPath,PrivateKeyPassphrase=source.PrivateKeyPassphrase,
            SshPassword=source.SshPassword,ProtectedSshPassword=source.ProtectedSshPassword,PortableProtectedSshPassword=source.PortableProtectedSshPassword,PortableCredentialKeyId=source.PortableCredentialKeyId,
            SshTimeoutSeconds=source.SshTimeoutSeconds,RdpEnabled=source.RdpEnabled,DestinationHost=source.DestinationHost,DestinationPort=source.DestinationPort,LocalPort=source.LocalPort
        };
    }

    private static async Task<GeneratedKey> GenerateLocalKeyAsync(ManagedKeyAlgorithm algorithm,string passphrase,CancellationToken token)
    {
        var executable=FindSshKeygen();
        if(string.IsNullOrWhiteSpace(executable))throw new FileNotFoundException(SshKeygenLocator.MissingMessage);
        Directory.CreateDirectory(PortableStorage.KeysDirectory);
        var stem="fsrdp-"+DateTime.Now.ToString("yyyyMMdd-HHmmss")+"-"+Guid.NewGuid().ToString("N").Substring(0,6);
        var privatePath=Path.Combine(PortableStorage.KeysDirectory,stem);
        var type=algorithm==ManagedKeyAlgorithm.Ed25519?"ed25519":"rsa";
        var bits=algorithm==ManagedKeyAlgorithm.Rsa3072?" -b 3072":"";
        var arguments="-q -t "+type+bits+" -a 64 -f "+QuoteProcessArgument(privatePath)+" -N "+QuoteProcessArgument(passphrase)+" -C "+QuoteProcessArgument("FSRDP managed key");
        var generated=await RunProcessAsync(executable,arguments,token);
        if(generated.ExitCode!=0)throw new InvalidOperationException("ssh-keygen не создал ключ: "+FirstNotEmpty(generated.Error,generated.Output,"неизвестная ошибка"));
        var publicPath=privatePath+".pub";
        if(!File.Exists(privatePath)||!File.Exists(publicPath))throw new InvalidOperationException("ssh-keygen завершился без ожидаемых файлов ключа.");
        var publicKey=File.ReadAllText(publicPath,Encoding.ASCII).Trim();
        var fingerprintResult=await RunProcessAsync(executable,"-lf "+QuoteProcessArgument(publicPath)+" -E sha256",token);
        var fingerprint=ExtractFingerprint(fingerprintResult.Output);
        if(string.IsNullOrWhiteSpace(fingerprint))fingerprint=ComputeFingerprint(publicKey);
        return new GeneratedKey(privatePath,PortableStorage.ToRelativePath(privatePath),publicKey,fingerprint);
    }

    private static string FindSshKeygen() => SshKeygenLocator.Find();

    private static async Task<ProcessResult> RunProcessAsync(string fileName,string arguments,CancellationToken token)
    {
        using(var process=new Process{StartInfo=new ProcessStartInfo{FileName=fileName,Arguments=arguments,UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true}})
        {
            if(!process.Start())throw new InvalidOperationException("Не удалось запустить "+Path.GetFileName(fileName)+".");
            var outputTask=process.StandardOutput.ReadToEndAsync();var errorTask=process.StandardError.ReadToEndAsync();
            using(token.Register(()=>{try{if(!process.HasExited)process.Kill();}catch{}}))await Task.Run(()=>process.WaitForExit(),token);
            return new ProcessResult(process.ExitCode,await outputTask,await errorTask);
        }
    }

    private static string BuildUnixInspectionCommand() => SafeUnixInspection();

    private static string BuildUnixInstallKeyCommand(string publicKey,string tag,string targetPath)
    {
        var parts=publicKey.Split((char[])null,StringSplitOptions.RemoveEmptyEntries);if(parts.Length<2)throw new InvalidDataException("Некорректный публичный ключ.");
        var stamp=DateTime.UtcNow.ToString("yyyyMMddHHmmss")+"-"+Guid.NewGuid().ToString("N");
        var script="set -eu\numask 077\ntarget="+ShellQuote(targetPath)+"\ndir=$(dirname \"$target\")\nbackup=\"\"\ncreated=no\n[ \"$(readlink -m \"$dir\")\" = \"$dir\" ] || exit 81\nmkdir -p \"$dir\"\n[ ! -e \"$target\" ] || { [ -f \"$target\" ] && [ \"$(stat -c %h \"$target\")\" = 1 ]; } || exit 81\ncommand -v flock >/dev/null 2>&1 || { echo 'FLOCK_REQUIRED' >&2; exit 81; }\n[ ! -L \"$target\" ] && [ ! -L \"$dir/.fsrdp-key-operation.lock\" ] || exit 81\nexec 9>\"$dir/.fsrdp-key-operation.lock\"\nflock -w 5 9 || { echo 'KEY_FILE_BUSY' >&2; exit 81; }\nif [ -f \"$target\" ]; then tagged=$(awk -v t="+ShellQuote(tag)+" '{for(i=1;i<=NF;i++)if($i==t){c++;break}}END{print c+0}' \"$target\"); same=$(awk -v a="+ShellQuote(parts[0])+" -v b="+ShellQuote(parts[1])+" '{for(i=1;i<NF;i++)if($i==a&&$(i+1)==b){c++;break}}END{print c+0}' \"$target\"); same_tagged=$(awk -v a="+ShellQuote(parts[0])+" -v b="+ShellQuote(parts[1])+" -v t="+ShellQuote(tag)+" 'NF==3&&$1==a&&$2==b&&$3==t{c++}END{print c+0}' \"$target\"); if [ \"$tagged\" -gt 0 ]; then if [ \"$tagged\" -eq 1 ] && [ \"$same_tagged\" -eq 1 ]; then printf '__FSRDP_TARGET__=%s\\n__FSRDP_BACKUP__=\\n__FSRDP_CREATED__=no\\n__FSRDP_EXISTING__=managed\\n' \"$target\"; exit 0; fi; echo '__FSRDP_ERROR__=MANAGED_KEY_CONFLICT'; exit 81; fi; if [ \"$same\" -gt 0 ]; then printf '__FSRDP_TARGET__=%s\\n__FSRDP_BACKUP__=\\n__FSRDP_CREATED__=no\\n__FSRDP_EXISTING__=external\\n' \"$target\"; exit 0; fi; backup=\"$target.fsrdp-backup-"+stamp+"\"; cp -p \"$target\" \"$backup\"; else : > \"$target\"; created=yes; fi\ntmp=$(mktemp \"$target.fsrdp-tmp.XXXXXXXX\")\ncat \"$target\" > \"$tmp\"\nif [ -s \"$tmp\" ] && [ \"$(tail -c 1 \"$tmp\" | wc -l)\" -eq 0 ]; then printf '\\n' >> \"$tmp\"; fi\nprintf '%s\\n' "+ShellQuote(publicKey)+" >> \"$tmp\"\nmv \"$tmp\" \"$target\"\nchmod 600 \"$target\"\nprintf '__FSRDP_TARGET__=%s\\n__FSRDP_BACKUP__=%s\\n__FSRDP_CREATED__=%s\\n__FSRDP_EXISTING__=installed\\n' \"$target\" \"$backup\" \"$created\"";
        return "sh -lc "+ShellQuote(GuardUnixKeyWrite+script);
    }

    private static string BuildUnixRestoreKeyCommand(string target,string backup,bool created,string tag,string fingerprint)
        => SafeUnixRemoveKey(target,tag,fingerprint);

    private static string BuildWindowsInspectionCommand() => SafeWindowsInspection();

    private static string BuildWindowsInstallKeyCommand(string publicKey,string tag)
    {
        var key64=ToBase64(publicKey);var tag64=ToBase64(tag);var stamp=DateTime.UtcNow.ToString("yyyyMMddHHmmss")+"-"+Guid.NewGuid().ToString("N");
        var script=@"$ErrorActionPreference='Stop'
function Decode([string]$v){[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($v))}
$key=Decode('"+key64+@"');$tag=Decode('"+tag64+@"')
"+WindowsServerContext+@"
if(!$target){throw 'The effective AuthorizedKeysFile is unknown'}
if($adminFile){throw 'Общий administrators_authorized_keys не обеспечивает привязку FSRDP-ключа к выбранному администратору. Сначала включите персональные ключи в серверном менеджере.'}
$directory=Split-Path $target -Parent;New-Item -ItemType Directory -Force -Path $directory | Out-Null
$existingLines=@();if(Test-Path $target){$existingLines=@(Get-Content $target)}
$keyParts=@($key -split '\s+');if($keyParts.Count -lt 2){throw 'Некорректный публичный ключ.'}
$tagged=@();$same=@();$sameTagged=@()
foreach($line in $existingLines){$lineParts=@($line.Trim() -split '\s+');$hasTag=$lineParts -ccontains $tag;$sameKey=$lineParts -ccontains $keyParts[1];if($hasTag){$tagged+=$line};if($sameKey){$same+=$line};if($hasTag -and $sameKey -and $lineParts.Count -eq 3 -and $lineParts[2] -ceq $tag){$sameTagged+=$line}}
if($tagged.Count -gt 0){if($tagged.Count -eq 1 -and $sameTagged.Count -eq 1){Write-Output ('__FSRDP_TARGET__='+$target);Write-Output '__FSRDP_BACKUP__=';Write-Output '__FSRDP_CREATED__=no';Write-Output '__FSRDP_EXISTING__=managed';return};Write-Output '__FSRDP_ERROR__=MANAGED_KEY_CONFLICT';throw 'Для идентификатора этого профиля на сервере существует другая помеченная запись ключа FSRDP.'}
if($same.Count -gt 0){Write-Output ('__FSRDP_TARGET__='+$target);Write-Output '__FSRDP_BACKUP__=';Write-Output '__FSRDP_CREATED__=no';Write-Output '__FSRDP_EXISTING__=external';return}
$backup='';$created=!(Test-Path $target)
$originalSddl=''
if(!$created){$originalSddl=(Get-Acl -Path $target).Sddl;$backup=$target+'.fsrdp-backup-"+stamp+@"';Copy-Item $target $backup -Force}
try{
    $lines=@();if(Test-Path $target){$lines=@(Get-Content $target)};$lines+=$key
    Set-Content -Path $target -Value $lines -Encoding Ascii
    if($adminFile){$sddl='D:P(A;;FA;;;SY)(A;;FA;;;BA)'}else{$sid=$identity.User.Value;$sddl='D:P(A;;FA;;;SY)(A;;FA;;;'+$sid+')'}
    $acl=New-Object Security.AccessControl.FileSecurity
    $acl.SetSecurityDescriptorSddlForm($sddl,[System.Security.AccessControl.AccessControlSections]::Access)
    [IO.File]::SetAccessControl($target,$acl)
    $actualAcl=(Get-Acl -Path $target).Sddl;if(!$actualAcl){throw ('Не удалось подтвердить безопасные права на '+$target)}
}catch{
    $failure=$_.Exception
    if($created){Remove-Item -Path $target -Force -ErrorAction SilentlyContinue}
    elseif($backup -and (Test-Path $backup)){
        Copy-Item $backup $target -Force
        if($originalSddl){$restoreAcl=New-Object Security.AccessControl.FileSecurity;$restoreAcl.SetSecurityDescriptorSddlForm($originalSddl,[System.Security.AccessControl.AccessControlSections]::Access);[IO.File]::SetAccessControl($target,$restoreAcl)}
        Remove-Item -Path $backup -Force -ErrorAction SilentlyContinue
    }
    throw $failure
}
$createdValue='no';if($created){$createdValue='yes'}
Write-Output ('__FSRDP_TARGET__='+$target);Write-Output ('__FSRDP_BACKUP__='+$backup);Write-Output ('__FSRDP_CREATED__='+$createdValue);Write-Output '__FSRDP_EXISTING__=installed'";
        return EncodePowerShell(GuardWindowsKeyWrite(script));
    }

    private static string BuildWindowsRestoreKeyCommand(string target,string backup,bool created,string tag,string fingerprint)
        => SafeWindowsRemoveKey(target,tag,fingerprint);

    private async Task CommitManagedKeyRotationAsync(
        SshServerPlatform platform,string target,string pendingTag,string finalTag,string finalPublicKey,CancellationToken token)
    {
        var command=platform==SshServerPlatform.Windows
            ? BuildWindowsCommitKeyRotationCommand(target,pendingTag,finalTag,finalPublicKey)
            : BuildUnixCommitKeyRotationCommand(target,pendingTag,finalTag,finalPublicKey);
        var result=await RunMarkedAsync(command,token);
        if(!Read(result,"ROTATION").Equals("committed",StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Сервер не подтвердил фиксацию нового FSRDP-ключа.");
    }

    private static string BuildUnixCommitKeyRotationCommand(
        string target,string pendingTag,string finalTag,string finalPublicKey)
    {
        var script="set -eu\numask 077\ntarget="+ShellQuote(target)+"\npending="+ShellQuote(pendingTag)+"\nfinal_tag="+ShellQuote(finalTag)+"\nfinal_line="+ShellQuote(finalPublicKey)+"\ndir=$(dirname \"$target\")\n[ -f \"$target\" ] && [ ! -L \"$target\" ] || { echo 'UNSAFE_AUTHORIZED_KEYS' >&2; exit 81; }\ncommand -v flock >/dev/null 2>&1 || { echo 'FLOCK_REQUIRED' >&2; exit 81; }\nexec 9>\"$dir/.fsrdp-key-operation.lock\"\nflock -n 9 || { echo 'FSRDP_KEY_OPERATION_BUSY' >&2; exit 82; }\ntmp=$(mktemp \"$target.fsrdp-commit.XXXXXXXX\")\ntrap 'rm -f \"$tmp\"' EXIT HUP INT TERM\nawk -v pending=\"$pending\" -v final_tag=\"$final_tag\" -v final_line=\"$final_line\" '\nBEGIN{seen=0}\n{\n  is_pending=0\n  for(i=1;i<=NF;i++){\n    field=$i;sub(/\\r$/,\"\",field)\n    if(field==pending)is_pending=1\n    if(field==final_tag)existing=1\n  }\n  if(is_pending){seen++;print final_line;next}\n  print\n}\nEND{if(seen!=1||existing)exit 42}\n' \"$target\" > \"$tmp\" || { echo 'PENDING_KEY_CHANGED' >&2; exit 81; }\nchmod 600 \"$tmp\"\nmv \"$tmp\" \"$target\"\ntrap - EXIT HUP INT TERM\nprintf '__FSRDP_ROTATION__=committed\\n'";
        return "sh -lc "+ShellQuote(GuardUnixKeyWrite+script);
    }

    private static string BuildWindowsCommitKeyRotationCommand(
        string target,string pendingTag,string finalTag,string finalPublicKey)
    {
        var script=WindowsServerContext+@"
if($adminFile){throw 'Shared administrators_authorized_keys cannot isolate an FSRDP key by account'}
$expectedTarget="+PowerShellLiteral(target)+@"
if(![string]::Equals([IO.Path]::GetFullPath($target),[IO.Path]::GetFullPath($expectedTarget),[StringComparison]::OrdinalIgnoreCase)){throw 'KEY_TARGET_CHANGED'}
$pending="+PowerShellLiteral(pendingTag)+@"
$finalTag="+PowerShellLiteral(finalTag)+@"
$finalLine=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+ToBase64(finalPublicKey)+@"'))
$directory=Split-Path $target -Parent
$lockPath=Join-Path $directory '.fsrdp-key-operation.lock'
$lock=[IO.File]::Open($lockPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
try{
    $lines=@(Get-Content -LiteralPath $target)
    $updated=New-Object Collections.Generic.List[string]
    $seen=0
    foreach($line in $lines){
        $fields=@($line.Trim() -split '\s+')
        $isPending=$fields -ccontains $pending
        if($fields -ccontains $finalTag){throw 'The existing profile key must be verified and replaced explicitly.'}
        if($isPending){$seen++;$updated.Add($finalLine);continue}
        $updated.Add($line)
    }
    if($seen -ne 1){throw 'PENDING_KEY_CHANGED'}
    $temporary=$target+'.fsrdp-commit-'+[Guid]::NewGuid().ToString('N')+'.tmp'
    try{
        [IO.File]::WriteAllLines($temporary,$updated,(New-Object Text.UTF8Encoding($false)))
        $acl=Get-Acl -LiteralPath $target
        [IO.File]::SetAccessControl($temporary,$acl)
        [IO.File]::Replace($temporary,$target,$null)
    }finally{Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue}
    Write-Output '__FSRDP_ROTATION__=committed'
}finally{$lock.Dispose()}";
        return EncodePowerShell(GuardWindowsKeyWrite(script));
    }

    private static string BuildWindowsPolicyCommand(bool enabled,(string ConfigPath,string BackupPath)? restore)
    {
        var value=enabled?"yes":"no";var transaction=Guid.NewGuid().ToString("N");
        var rollbackTaskName="Fagomson-FSRDP-Policy-Rollback-"+transaction;
        var robustRestart=BuildWindowsSshdRestartScript(0);
        var watchdog="$ErrorActionPreference='SilentlyContinue';$task='{TASK}';Start-Sleep -Seconds 90;try{$guard='{GUARD}';$transaction='{TRANSACTION}';$commit='{COMMIT}';$active=if(Test-Path $guard){[IO.File]::ReadAllText($guard).Trim()}else{''};if($active -eq $transaction){if(!(Test-Path $commit)){Copy-Item '{BACKUP}' '{CONFIG}' -Force;try{"+robustRestart+"}catch{}};if((Test-Path $guard)-and([IO.File]::ReadAllText($guard).Trim() -eq $transaction)){Remove-Item $guard -Force -ErrorAction SilentlyContinue}};Remove-Item $commit -Force -ErrorAction SilentlyContinue}finally{& schtasks.exe /Delete /TN $task /F | Out-Null;Remove-Item $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue}";
        var watchdog64=ToBase64(watchdog);
        var restoreInput=restore is {} source?@"
$expectedConfig=[IO.Path]::GetFullPath("+PowerShellLiteral(source.ConfigPath)+@");$restoreBackup=[IO.Path]::GetFullPath("+PowerShellLiteral(source.BackupPath)+@")
if(![string]::Equals([IO.Path]::GetFullPath($config),$expectedConfig,[StringComparison]::OrdinalIgnoreCase)){throw 'The active configuration path has changed'}
$backupItem=Get-Item -LiteralPath $restoreBackup
if($backupItem.PSIsContainer -or ($backupItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $backupItem.DirectoryName -ne [IO.Path]::GetDirectoryName($expectedConfig) -or !$restoreBackup.StartsWith($expectedConfig+'.fsrdp-backup-',[StringComparison]::OrdinalIgnoreCase)){throw 'Backup does not belong to the active configuration'}
":"";
        var candidate=restore.HasValue?@"
[IO.File]::Copy($restoreBackup,$temp,$true)
if(!(Audit-Config $temp 0)){throw 'The backup contains custom authentication rules'}
$effective=@(& $sshd -T -f $temp -C $context 2>&1)
if($LASTEXITCODE -ne 0 -or (Effective-Value 'passwordauthentication') -ne '"+value+@"'){throw 'The backup password policy could not be confirmed'}
"+(!enabled?"if((Effective-Value 'pubkeyauthentication') -ne 'yes'){throw 'The backup does not allow key authentication'}\n":""):@"
$lines=[IO.File]::ReadAllLines($config);$out=New-Object Collections.Generic.List[string];$out.Add('PubkeyAuthentication yes');$out.Add('PasswordAuthentication "+value+@"');$match=$false;$pass=$true;$pub=$true
foreach($line in $lines){if(!$match -and $line -match '^\s*Match\s+') {if(!$pub){$out.Add('PubkeyAuthentication yes');$pub=$true};if(!$pass){$out.Add('PasswordAuthentication "+value+@"');$pass=$true};$match=$true;$out.Add($line);continue};if(!$match -and $line -match '^\s*#?\s*PubkeyAuthentication\s+') {if(!$pub){$out.Add('PubkeyAuthentication yes');$pub=$true};continue};if(!$match -and $line -match '^\s*#?\s*PasswordAuthentication\s+') {if(!$pass){$out.Add('PasswordAuthentication "+value+@"');$pass=$true};continue};$out.Add($line)}
if(!$match){if(!$pub){$out.Add('PubkeyAuthentication yes')};if(!$pass){$out.Add('PasswordAuthentication "+value+@"')}}
[IO.File]::WriteAllText($temp,($out -join ""`r`n"")+""`r`n"",(New-Object Text.UTF8Encoding($false)))
";
        var script=@"$ErrorActionPreference='Stop'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent();$admin=$false;foreach($group in $identity.Groups){if($group.Value -eq 'S-1-5-32-544'){$admin=$true;break}};if(!$admin){Write-Output '__FSRDP_ERROR__=ADMIN_REQUIRED';exit 77}
"+WindowsServerContext+@"
if(!$policySafe){throw 'Custom authentication rules require manual management'}
if(![string]::Equals([IO.Path]::GetFullPath($config),[IO.Path]::GetFullPath((Join-Path $env:ProgramData 'ssh\sshd_config')),[StringComparison]::OrdinalIgnoreCase)){throw 'Non-default Windows sshd configuration requires manual policy management'}
"+restoreInput+@"
$guard=Join-Path $env:ProgramData 'ssh\fsrdp-policy-active.token'
if(Test-Path $guard){$active=[IO.File]::ReadAllText($guard).Trim();$activeCommit=Join-Path $env:ProgramData ('ssh\fsrdp-policy-'+$active+'.commit');if($active -and (Test-Path $activeCommit)){& schtasks.exe /Delete /TN ('Fagomson-FSRDP-Policy-Rollback-'+$active) /F | Out-Null;Remove-Item $activeCommit,$guard -Force -ErrorAction SilentlyContinue}else{throw 'Another FSRDP policy change is awaiting automatic rollback'}}
$transaction='"+transaction+@"';$backup=$config+'.fsrdp-backup-'+$transaction;$commit=Join-Path $env:ProgramData ('ssh\fsrdp-policy-'+$transaction+'.commit');Copy-Item $config $backup -Force
$temp=$config+'.fsrdp-new'
try{
"+candidate+@"
& $sshd -t -f $temp;if($LASTEXITCODE -ne 0){throw 'sshd -t rejected configuration'}
}catch{Remove-Item -LiteralPath $temp,$backup -Force -ErrorAction SilentlyContinue;throw}
Set-Content -Path $guard -Value $transaction -Encoding Ascii
$watchdogTemplate=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+watchdog64+@"'))
$watchdog=$watchdogTemplate.Replace('{TASK}','"+rollbackTaskName+@"').Replace('{COMMIT}',$commit).Replace('{BACKUP}',$backup).Replace('{CONFIG}',$config).Replace('{GUARD}',$guard).Replace('{TRANSACTION}',$transaction)
$watchdogPath=Join-Path $env:ProgramData ('ssh\fsrdp-policy-'+$transaction+'-rollback.ps1');Set-Content -Path $watchdogPath -Value $watchdog -Encoding Unicode
$taskName='"+rollbackTaskName+@"';$taskCommand=(Join-Path $PSHOME 'powershell.exe')+' -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '+$watchdogPath
& schtasks.exe /Create /TN $taskName /TR $taskCommand /SC ONSTART /RU SYSTEM /RL HIGHEST /F | Out-Null;if($LASTEXITCODE -ne 0){Remove-Item $watchdogPath,$guard,$temp,$backup -Force -ErrorAction SilentlyContinue;throw ('schtasks create failed: '+$LASTEXITCODE)}
& schtasks.exe /Run /TN $taskName | Out-Null;if($LASTEXITCODE -ne 0){& schtasks.exe /Delete /TN $taskName /F | Out-Null;Remove-Item $watchdogPath,$guard,$temp,$backup -Force -ErrorAction SilentlyContinue;throw ('schtasks run failed: '+$LASTEXITCODE)}
Move-Item $temp $config -Force
$service=Get-WmiObject Win32_Service -Filter ""Name='sshd'"" -ErrorAction Stop;$oldPid=[uint32]$service.ProcessId
Write-Output ('__FSRDP_CONFIG__='+$config);Write-Output ('__FSRDP_TRANSACTION__='+$transaction);Write-Output ('__FSRDP_OLDPID__='+$oldPid)";
        return EncodePowerShell(script);
    }

    private static string BuildWindowsScheduleRestartCommand(string guard,string transaction)
    {
        var taskName="Fagomson-FSRDP-Policy-Restart-"+transaction;
        var restartScript="$task="+PowerShellLiteral(taskName)+";try{"+BuildWindowsSshdRestartScript(3)+"}finally{& schtasks.exe /Delete /TN $task /F | Out-Null;Remove-Item $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue}";
        var restart64=Convert.ToBase64String(Encoding.Unicode.GetBytes(restartScript));
        var script="$ErrorActionPreference='Stop';$guard="+PowerShellLiteral(guard)+";$transaction="+PowerShellLiteral(transaction)+";if(!(Test-Path $guard)-or([IO.File]::ReadAllText($guard).Trim() -ne $transaction)){throw 'Policy transaction is no longer active'};$taskName="+PowerShellLiteral(taskName)+";$scriptPath=Join-Path $env:ProgramData ('ssh\\fsrdp-policy-'+$transaction+'-restart.ps1');$scriptContent=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('"+restart64+"'));Set-Content -Path $scriptPath -Value $scriptContent -Encoding Unicode;$taskCommand=(Join-Path $PSHOME 'powershell.exe')+' -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '+$scriptPath;& schtasks.exe /Create /TN $taskName /TR $taskCommand /SC ONSTART /RU SYSTEM /RL HIGHEST /F | Out-Null;if($LASTEXITCODE -ne 0){Remove-Item $scriptPath -Force -ErrorAction SilentlyContinue;throw ('schtasks create failed: '+$LASTEXITCODE)};& schtasks.exe /Run /TN $taskName | Out-Null;if($LASTEXITCODE -ne 0){& schtasks.exe /Delete /TN $taskName /F | Out-Null;Remove-Item $scriptPath -Force -ErrorAction SilentlyContinue;throw ('schtasks run failed: '+$LASTEXITCODE)};Write-Output '__FSRDP_RESTART__=scheduled'";
        return EncodePowerShell(script);
    }

    private static string BuildWindowsEffectivePolicyCheckCommand()
    {
        return EncodePowerShell(WindowsServerContext+"\nWrite-Output ('__FSRDP_PASSWORD__='+$password);Write-Output ('__FSRDP_PID__='+$service.ProcessId)");
    }

    private static string BuildWindowsSshdRestartScript(int initialDelaySeconds)
    {
        var delay=initialDelaySeconds>0?"Start-Sleep -Seconds "+initialDelaySeconds+";":"";
        return "$ErrorActionPreference='Stop';"+delay+
            "$beforeService=Get-WmiObject Win32_Service -Filter \"Name='sshd'\" -ErrorAction Stop;$beforePid=[uint32]$beforeService.ProcessId;"+
            "Stop-Service -Name 'sshd' -Force -ErrorAction SilentlyContinue;Start-Sleep -Milliseconds 500;$deadline=(Get-Date).AddSeconds(12);"+
            "do{$service=Get-WmiObject Win32_Service -Filter \"Name='sshd'\" -ErrorAction Stop;if($service.State -eq 'Stopped'){break};$servicePid=[uint32]$service.ProcessId;if($servicePid -gt 0){$process=Get-Process -Id $servicePid -ErrorAction SilentlyContinue;if($null -ne $process){Stop-Process -InputObject $process -Force -ErrorAction SilentlyContinue}};Start-Sleep -Milliseconds 500}while((Get-Date) -lt $deadline);"+
            "$service=Get-WmiObject Win32_Service -Filter \"Name='sshd'\" -ErrorAction Stop;if($service.State -ne 'Stopped'){throw ('sshd remained '+$service.State)};"+
            "Set-Service -Name 'sshd' -StartupType Automatic;Start-Service -Name 'sshd' -ErrorAction Stop;(Get-Service -Name 'sshd').WaitForStatus('Running',[TimeSpan]::FromSeconds(20));"+
            "$after=Get-WmiObject Win32_Service -Filter \"Name='sshd'\" -ErrorAction Stop;if($after.State -ne 'Running' -or [uint32]$after.ProcessId -eq 0){throw 'sshd did not start'};if($beforePid -gt 0 -and [uint32]$after.ProcessId -eq $beforePid){throw 'sshd process was not replaced'}";
    }

    private static string EncodePowerShell(string script)
    {
        var wrapped=
            "$ProgressPreference='SilentlyContinue';$InformationPreference='SilentlyContinue';"+
            "try{$utf8=New-Object Text.UTF8Encoding($false);[Console]::OutputEncoding=$utf8;$OutputEncoding=$utf8;"+script+"}catch{"+
            "$message=$_.Exception.Message;"+
            "[Console]::Out.WriteLine('__FSRDP_ERROR64__='+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($message)));"+
            "exit 1}";
        return EncodeRawPowerShell(wrapped);
    }

    private static string EncodeRawPowerShell(string script)
    {
        return "powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -EncodedCommand "+Convert.ToBase64String(Encoding.Unicode.GetBytes(script))+" < NUL";
    }

    private static string NormalizePublicKey(string value,string tag)
    {
        var parts=value.Split((char[])null,StringSplitOptions.RemoveEmptyEntries);
        if(parts.Length<2)throw new InvalidDataException("ssh-keygen создал некорректный публичный ключ.");
        return parts[0]+" "+parts[1]+" "+tag;
    }

    private static Dictionary<string,string> ParseMarkers(string text)
    {
        var result=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        foreach(var raw in text.Replace("\r","").Split('\n'))
        {
            var line=raw.Trim();if(!line.StartsWith("__FSRDP_",StringComparison.Ordinal))continue;var end=line.IndexOf("__=",StringComparison.Ordinal);if(end<9)continue;
            result[line.Substring(8,end-8)]=line.Substring(end+3);
        }
        return result;
    }

    private static string Read(IReadOnlyDictionary<string,string> values,string key){string value;return values.TryGetValue(key,out value!)?value:"";}
    private static bool ReadYes(IReadOnlyDictionary<string,string> values,string key){return Read(values,key).Equals("yes",StringComparison.OrdinalIgnoreCase);}
    private static bool? ReadNullableYes(IReadOnlyDictionary<string,string> values,string key){var value=Read(values,key);if(value.Equals("yes",StringComparison.OrdinalIgnoreCase))return true;if(value.Equals("no",StringComparison.OrdinalIgnoreCase))return false;return null;}
    private static SshServerPlatform ParsePlatform(string value){SshServerPlatform platform;return Enum.TryParse(value,true,out platform)?platform:SshServerPlatform.Unix;}
    private static string ToBase64(string value){return Convert.ToBase64String(Encoding.UTF8.GetBytes(value??""));}
    private static string ShellQuote(string value){return "'"+(value??"").Replace("'","'\"'\"'")+"'";}
    private static string ShellQuoteFragment(string value){return "\""+(value??"").Replace("\\","\\\\").Replace("\"","\\\"")+"\"";}
    private static string PowerShellLiteral(string value){return "'"+(value??"").Replace("'","''")+"'";}
    private static string FirstNotEmpty(params string[] values){return values.FirstOrDefault(value=>!string.IsNullOrWhiteSpace(value))??"";}

    private static string ExtractFingerprint(string output)
    {
        foreach(var part in (output??"").Split((char[])null,StringSplitOptions.RemoveEmptyEntries))if(part.StartsWith("SHA256:",StringComparison.OrdinalIgnoreCase))return part;
        return "";
    }

    private static string ComputeFingerprint(string publicKey)
    {
        var parts=publicKey.Split((char[])null,StringSplitOptions.RemoveEmptyEntries);if(parts.Length<2)return "SHA256:неизвестен";
        using(var sha=SHA256.Create()){return "SHA256:"+Convert.ToBase64String(sha.ComputeHash(Convert.FromBase64String(parts[1]))).TrimEnd('=');}
    }

    private static string QuoteProcessArgument(string value)
    {
        if(string.IsNullOrEmpty(value))return "\"\"";
        if(value.All(ch=>!char.IsWhiteSpace(ch)&&ch!='\"'))return value;
        var result=new StringBuilder("\"");var slashes=0;
        foreach(var ch in value)
        {
            if(ch=='\\'){slashes++;continue;}
            if(ch=='\"'){result.Append('\\',slashes*2+1);result.Append(ch);slashes=0;continue;}
            result.Append('\\',slashes);slashes=0;result.Append(ch);
        }
        result.Append('\\',slashes*2);result.Append('\"');return result.ToString();
    }

    private static void TryDeleteGeneratedKey(string privatePath)
    {
        try{if(File.Exists(privatePath))File.Delete(privatePath);}catch{}
        try{if(File.Exists(privatePath+".pub"))File.Delete(privatePath+".pub");}catch{}
    }

    private sealed class GeneratedKey
    {
        public GeneratedKey(string absolute,string relative,string publicKey,string fingerprint){AbsolutePrivateKeyPath=absolute;RelativePrivateKeyPath=relative;PublicKey=publicKey;Fingerprint=fingerprint;}
        public string AbsolutePrivateKeyPath { get; }
        public string RelativePrivateKeyPath { get; }
        public string PublicKey { get; }
        public string Fingerprint { get; }
    }

    private sealed class ProcessResult
    {
        public ProcessResult(int exitCode,string output,string error){ExitCode=exitCode;Output=output;Error=error;}
        public int ExitCode { get; } public string Output { get; } public string Error { get; }
    }

    private sealed class PolicyChangeInfo
    {
        public PolicyChangeInfo(string configPath,string backupPath,string commitPath,string guardPath="",string transactionId="",string oldProcessId=""){ConfigPath=configPath;BackupPath=backupPath;CommitPath=commitPath;GuardPath=guardPath;TransactionId=transactionId;OldProcessId=oldProcessId;}
        public string ConfigPath { get; } public string BackupPath { get; } public string CommitPath { get; } public string GuardPath { get; } public string TransactionId { get; } public string OldProcessId { get; }
    }
}
