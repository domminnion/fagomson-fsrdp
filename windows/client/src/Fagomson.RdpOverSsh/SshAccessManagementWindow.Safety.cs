using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class SshAccessManagementWindow
{
    private async Task<SshAccessInspection> InspectWithSudoRetryAsync(
        bool requestPassword,CancellationToken token,bool keyContextOnly=false)
    {
        var host=_session.ActiveAddress?.ToString()??_profile.SshHost;
        var attemptKey=PasswordAttemptLimiter.ForSudo(host,_profile.SshPort,_profile.Username);
        if(PasswordAttemptLimiter.GetStatus(attemptKey).CooldownSeconds>0)_service.ClearSudoPassword();
        var hadPassword=_service.HasSudoPassword;
        SshAccessInspection inspection;
        try{inspection=await _service.InspectAsync(token);}
        catch{_service.ClearSudoPassword();throw;}
        if(inspection.SudoPermissionDenied)
        {
            _service.ClearSudoPassword();
            if(requestPassword&&!(keyContextOnly&&!string.IsNullOrWhiteSpace(inspection.AuthorizedKeysPath)&&inspection.PublicKeyAuthenticationEnabled.HasValue))
                throw new SudoPermissionDeniedException(inspection.PolicyError);
            return inspection;
        }
        if(hadPassword&&inspection.SudoPasswordRejected)
        {
            _service.ClearSudoPassword();
            PasswordAttemptLimiter.RecordFailure(attemptKey);
        }
        else if(hadPassword&&inspection.HasAdministrativeAccess)
            PasswordAttemptLimiter.RecordSuccess(attemptKey);
        else if(inspection.SudoAuthenticationFailed)_service.ClearSudoPassword();

        if(!requestPassword||inspection.HasAdministrativeAccess||
            (keyContextOnly&&!string.IsNullOrWhiteSpace(inspection.AuthorizedKeysPath)&&inspection.PublicKeyAuthenticationEnabled.HasValue)||
            (!inspection.RequiresSudoPassword&&!inspection.SudoPasswordRejected))return inspection;

        while(true)
        {
            token.ThrowIfCancellationRequested();
            var dialog=new SshPasswordDialog(_profile,false,true){Owner=this};
            dialog.UseSudoAttemptLimit(attemptKey);
            if(dialog.ShowDialog()!=true||!dialog.PasswordAccepted)throw new OperationCanceledException();
            token.ThrowIfCancellationRequested();
            if(PasswordAttemptLimiter.GetStatus(attemptKey).CooldownSeconds>0)continue;
            _service.SetSudoPassword(dialog.EnteredPassword);
            try{inspection=await _service.InspectAsync(token);}
            catch{_service.ClearSudoPassword();throw;}
            if(inspection.HasAdministrativeAccess)
            {
                PasswordAttemptLimiter.RecordSuccess(attemptKey);
                return inspection;
            }
            _service.ClearSudoPassword();
            if(inspection.SudoPermissionDenied)
            {
                if(keyContextOnly&&!string.IsNullOrWhiteSpace(inspection.AuthorizedKeysPath)&&inspection.PublicKeyAuthenticationEnabled.HasValue)
                    return inspection;
                throw new SudoPermissionDeniedException(inspection.PolicyError);
            }
            if(!inspection.SudoPasswordRejected)return inspection;
            var status=PasswordAttemptLimiter.RecordFailure(attemptKey);
            AppendOperation(status.CooldownSeconds>0
                ?Ui("Три неверных ввода пароля sudo. Повторный ввод доступен через одну минуту.",
                    "Three incorrect sudo passwords. Password entry will be available again in one minute.")
                :Ui("Неверный пароль sudo. Проверьте раскладку и Caps Lock. Осталось попыток: ",
                    "Incorrect sudo password. Check the keyboard layout and Caps Lock. Attempts remaining: ")+status.AttemptsRemaining+".");
        }
    }

    private async Task EnsureKeyContextAsync(CancellationToken token)
    {
        var inspection=await InspectWithSudoRetryAsync(true,token,true);
        SetInspectionSummary(inspection);
        if(string.IsNullOrWhiteSpace(inspection.AuthorizedKeysPath))
            throw new InvalidOperationException(Ui("Действующий файл ключей не определён. Серверные файлы не изменены. Нажмите «Проверить» и проверьте настройки службы.",
                "The effective authorized keys file is unknown. Server files are unchanged. Click Check and inspect the service configuration."));
    }

    private async Task RefreshPolicyForUiAsync(CancellationToken token)
    {
        if (_service.Implementation == SshImplementation.Bitvise)
        {
            await RefreshBitvisePolicyAsync(token);
            ApplyNativeKeyButtons();
            return;
        }
        try
        {
            SetInspectionSummary(await _service.InspectAsync(token));
            _changed=true;
        }
        catch(Exception error)
        {
            _lastInspection=null;
            AppendOperation(Ui("Вход проверен отдельно, но состояние политики обновить не удалось: ",
                "Authentication was checked separately, but policy refresh failed: ")+Friendly(error));
        }
        ApplyAdministrativeActionAvailability();
    }
}
