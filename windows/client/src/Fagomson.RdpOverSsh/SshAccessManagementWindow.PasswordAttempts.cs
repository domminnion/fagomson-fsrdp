using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class SshAccessManagementWindow
{
    private async Task<string> RunWithPasswordVerificationAsync(Func<string,CancellationToken,Task> operation,
        CancellationToken token,bool restoringPassword=false)
    {
        var host=_session.ActiveAddress?.ToString()??_profile.SshHost;
        var attemptKey=PasswordAttemptLimiter.ForSshPassword(host,_profile.SshPort,_profile.Username);
        var status=PasswordAttemptLimiter.GetStatus(attemptKey);
        var password=status.Failures==0&&status.CooldownSeconds==0
            ?(string.IsNullOrEmpty(_verifiedPassword)?_service.GetAvailableVerificationPassword():_verifiedPassword):"";
        try
        {
            while(true)
            {
                token.ThrowIfCancellationRequested();
                if(string.IsNullOrEmpty(password)||PasswordAttemptLimiter.GetStatus(attemptKey).CooldownSeconds>0)
                {
                    password="";
                    var dialog=new SshPasswordDialog(_profile,verificationOnly:true,enablingPassword:!restoringPassword,
                        restoringPassword:restoringPassword){Owner=this};
                    dialog.UseSshAttemptLimit(attemptKey);
                    if(dialog.ShowDialog()!=true||!dialog.PasswordAccepted)throw new OperationCanceledException();
                    password=dialog.EnteredPassword;
                }
                token.ThrowIfCancellationRequested();
                if(PasswordAttemptLimiter.GetStatus(attemptKey).CooldownSeconds>0){password="";continue;}
                if (_service.Implementation != SshImplementation.Bitvise) await EnsureAdministrativeAccessAsync(token);
                token.ThrowIfCancellationRequested();
                // Another window may have exhausted the shared attempts while sudo was requested.
                if(PasswordAttemptLimiter.GetStatus(attemptKey).CooldownSeconds>0){password="";continue;}
                _passwordAcceptedUtc=null;
                try
                {
                    await operation(password,token);
                    PasswordAttemptLimiter.RecordSuccess(attemptKey);
                    return password;
                }
                catch(Exception error) when(SshPasswordRejectedException.Find(error)!=null)
                {
                    var rejected=SshPasswordRejectedException.Find(error)!;
                    password="";
                    _verifiedPassword="";
                    _passwordAcceptedUtc=null;
                    status=PasswordAttemptLimiter.RecordFailure(attemptKey);
                    // Keep stage, server diagnostics and rollback details in the operation log.
                    AppendOperation(error.Message);
                    var notice=Ui("Сервер отклонил пароль SSH. Проверьте раскладку и Caps Lock. ",
                        "The server rejected the SSH password. Check the keyboard layout and Caps Lock. ");
                    notice+=status.CooldownSeconds>0
                        ?Ui("Три попытки закончились. Повторный ввод доступен через одну минуту. ",
                            "All three attempts have been used. Password entry will be available again in one minute. ")
                        :Ui("Осталось попыток: ","Attempts remaining: ")+status.AttemptsRemaining+". ";
                    notice+=PasswordRetryRecoveryText(rejected.Recovery);
                    SetPasswordVerificationState(notice,false);
                    if(!rejected.CanRetry)throw new InvalidOperationException(notice);
                    await RefreshPolicyForUiAsync(token);
                }
            }
        }
        finally{password="";}
    }

    private static string PasswordRetryRecoveryText(SshPasswordRetryRecovery recovery)
    {
        switch(recovery)
        {
            case SshPasswordRetryRecovery.Unchanged:
                return Ui("Настройки сервера не изменялись.",
                    "The server settings were not changed.");
            case SshPasswordRetryRecovery.Restored:
                return Ui("Сервер подтвердил возврат прежних настроек.",
                    "The server confirmed that its previous settings were restored.");
            case SshPasswordRetryRecovery.Pending:
                return Ui("Windows ещё ожидает автоматического отката. Дождитесь его и обновите состояние сервера перед повторной попыткой. Срок отката указан в журнале.",
                    "Windows is still awaiting automatic rollback. Wait for it and refresh the server state before retrying. The rollback timing is recorded in the log.");
            case SshPasswordRetryRecovery.Committed:
                return Ui("Сервер уже подтвердил изменение настроек. Обновите его состояние; автоматический повтор остановлен.",
                    "The server has already committed the settings change. Refresh its state; automatic retry has been stopped.");
            default:
                return Ui("Возврат прежних настроек пока не подтверждён. Проверьте доступ и состояние сервера перед повторной попыткой. Подробности в журнале.",
                    "Restoration of the previous settings has not been confirmed. Check access and the server state before retrying. Details are in the log.");
        }
    }
}
