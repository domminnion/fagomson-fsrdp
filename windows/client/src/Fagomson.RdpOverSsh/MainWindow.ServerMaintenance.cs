using System.Windows;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private bool _maintenanceBusy;
    private static string MaintenanceText(string ru,string en) => LocalizationService.IsEnglish?en:ru;

    private void UpdateServerMaintenanceUi(ConnectionProfile? profile,LiveConnectionSession? session)
    {
        if(UpdateOpenSshButton==null || ManageRdpServerButton==null)return;
        var available=profile?.TransportMode==ConnectionTransportMode.SshTunnel && session?.CanOpenSshTools==true && !session.IsRouterOs;
        UpdateOpenSshButton.Content=MaintenanceText("Обновить OpenSSH...","Update OpenSSH...");
        var ssh = session?.OpenSsh ?? OpenSshCapabilities.Disconnected;
        var savedSshProfile = profile?.TransportMode == ConnectionTransportMode.SshTunnel && !_draftProfileIds.Contains(profile.Id);
        ManageOpenSshButton.IsEnabled = savedSshProfile && !_openingSshAccess && !_maintenanceBusy && !_isBusy &&
            session?.State is not (LiveSessionState.Connecting or LiveSessionState.Disconnecting);
        ManageOpenSshButton.ToolTip = session?.CanOpenSshTools == true
            ? MaintenanceText("Ключи и проверка входа для текущей учётной записи SSH.", "Keys and sign-in checks for the current SSH account.")
            : savedSshProfile
                ? MaintenanceText("Подключиться по SSH и открыть управление ключами этого профиля.", "Connect over SSH and open key management for this profile.")
                : MaintenanceText("Сначала сохраните профиль подключения через SSH.", "Save an SSH profile first.");
        UpdateOpenSshButton.IsEnabled = available && ssh.CanUpdate && !_maintenanceBusy && !_isBusy;
        ManageRdpServerButton.IsEnabled=available && !_maintenanceBusy && !_isBusy;
        ManageRdpServerButton.Visibility=available?Visibility.Visible:Visibility.Collapsed;
        if(RemoveLinuxComponentsButton!=null)
        {
            var linux=available && session?.OperatingSystem!=null &&
                !session.OperatingSystem.ShortName.StartsWith("Win",StringComparison.OrdinalIgnoreCase);
            RemoveLinuxComponentsButton.Visibility=linux?Visibility.Visible:Visibility.Collapsed;
            RemoveLinuxComponentsButton.IsEnabled=linux && !_maintenanceBusy && !_isBusy;
            RemoveLinuxComponentsButton.Content=MaintenanceText("Удалить компоненты...","Remove components...");
            RemoveLinuxComponentsButton.ToolTip=MaintenanceText(
                "Удалить xrdp отдельно или вместе с установленным FSRDP рабочим столом Linux. Сначала показывается точный план; SSH и пользовательские файлы сохраняются.",
                "Remove xrdp alone or with the FSRDP-installed Linux desktop. An exact plan is shown first; SSH and user files are preserved.");
        }
        ManageRdpServerButton.Content=session?.RdpAvailability==LiveRdpAvailabilityState.Available
            ?MaintenanceText("Отключить RDP...","Disable RDP...")
            :session?.OperatingSystem?.ShortName.StartsWith("Win",StringComparison.OrdinalIgnoreCase)==true
                ?MaintenanceText("Включить RDP...","Enable RDP...")
                :MaintenanceText("Установить / включить RDP...","Install / enable RDP...");
        ManageRdpServerButton.ToolTip=MaintenanceText(
            "Проверить компоненты и управлять RDP на самом SSH-сервере. Флажок использования RDP в профиле не изменяется.",
            "Inspect components and manage RDP on the SSH server itself. The profile's RDP checkbox is not changed.");
        UpdateOpenSshButton.ToolTip = ssh.Reason(true);
    }

    private async void ManageRdpServer_Click(object sender,RoutedEventArgs e) => await RunServerMaintenanceAsync("rdp");
    private async void UpdateOpenSsh_Click(object sender,RoutedEventArgs e) => await RunServerMaintenanceAsync("ssh");

    private async Task EnsureMaintenanceAdminAsync(SshAccessManagerService access,LiveConnectionSession session,CancellationToken token)
    {
        var key=PasswordAttemptLimiter.ForSudo(session.ActiveAddress?.ToString()??session.Profile.SshHost,session.Profile.SshPort,session.Profile.Username);
        while(true)
        {
            var inspection=await access.InspectPrivilegesAsync(token);
            if(inspection.HasAdministrativeAccess)
            {
                if(access.HasSudoPassword)PasswordAttemptLimiter.RecordSuccess(key);
                return;
            }
            if(inspection.Platform==SshServerPlatform.Windows)
                throw new InvalidOperationException(MaintenanceText("Подключитесь по SSH учётной записью администратора Windows.","Connect through SSH using a Windows administrator account."));
            if(inspection.SudoPermissionDenied)
            {
                access.ClearSudoPassword();
                throw new SudoPermissionDeniedException(inspection.PolicyError);
            }
            if(inspection.SudoPasswordRejected){PasswordAttemptLimiter.RecordFailure(key);access.ClearSudoPassword();}
            else if(!inspection.RequiresSudoPassword)
                throw new InvalidOperationException(inspection.PolicyError);
            var dialog=new SshPasswordDialog(session.Profile,sudoPassword:true){Owner=ProfileDialogOwner};
            dialog.UseSudoAttemptLimit(key);
            if(dialog.ShowDialog()!=true || !dialog.PasswordAccepted)throw new OperationCanceledException();
            access.SetSudoPassword(dialog.EnteredPassword);
        }
    }

    private async Task StoreGnomeRemoteLoginCredentialsAsync(LiveConnectionSession session,GnomeRemoteLoginCredentials credentials)
    {
        var profile=_profiles.FirstOrDefault(item=>item.Id==session.ProfileId)??session.Profile;
        var loginInfo=GnomeRemoteLoginInfo.Capture(session.Profile,session.OperatingSystem?.ShortName);
        if(!loginInfo.MatchesEndpoint(profile))throw new InvalidOperationException(MaintenanceText(
            "Адрес профиля изменился во время проверки. Повторите проверку RDP для нового адреса.",
            "The profile endpoint changed during the check. Check RDP again for the new endpoint."));
        profile.GnomeRemoteLogin=loginInfo;
        profile.UseSshCredentialsForRdp=false;
        profile.RdpUsername=credentials.Username;
        profile.RdpPassword=credentials.Password;
        profile.RememberRdpPassword=true;
        profile.ProtectedRdpPassword="";
        profile.PortableProtectedRdpPassword="";
        session.UpdateProfile(profile);
        await SaveProfilesAsync();
        if(SameProfile(ProfilesList.SelectedItem as ConnectionProfile,profile)&&!_profileDirty)LoadProfile(profile);
        ProfilesList.Items.Refresh();
        UpdateProfileContextUi();
        AppendLog(MaintenanceText(
            "Технические данные GNOME Remote Login синхронизированы и сохранены в профиле.",
            "GNOME Remote Login credentials were synchronized and saved in the profile."));
        AppendLog(LocalizationService.Translate(
            "Служебные данные GNOME открывают приглашение входа. Затем выберите своего пользователя и введите личный пароль системы. Данные SSH не менялись."));
        UpdateGnomeRemoteLoginNotice();
    }

    private async Task<bool> SynchronizeGnomeRemoteLoginCredentialsAsync(LiveConnectionSession session,SshAccessManagerService access,ServerMaintenanceService service,CancellationToken token,bool ensureAdmin)
    {
        if(!await service.IsGnomeRemoteLoginActiveAsync(token))
        {
            await ClearGnomeRemoteLoginNoticeAsync(session);
            return false;
        }
        if(_profileDirty)throw new InvalidOperationException(MaintenanceText(
            "Сначала сохраните изменения профиля, затем повторите проверку RDP.",
            "Save the profile changes before checking RDP again."));
        AppendLog(MaintenanceText(
            "Обнаружен GNOME Remote Login. Проверяем технические данные входа.",
            "GNOME Remote Login detected. Checking its technical credentials."));
        // Ordinary SSH users can reuse locally protected, endpoint-bound data.
        // Reading new credentials from the server still requires root/sudo.
        var cached=ensureAdmin?GnomeProfileCredentials.FindCached(session.Profile,_profiles):null;
        if(cached!=null){await StoreGnomeRemoteLoginCredentialsAsync(session,cached);return true;}
        if(ensureAdmin)await EnsureMaintenanceAdminAsync(access,session,token);
        var credentials=await service.ReadGnomeRemoteLoginCredentialsAsync(token);
        if(credentials==null)
        {
            await ClearGnomeRemoteLoginNoticeAsync(session);
            return false;
        }
        await StoreGnomeRemoteLoginCredentialsAsync(session,credentials);
        return true;
    }

    private async Task<bool> SynchronizeGnomeRemoteLoginCredentialsAsync(LiveConnectionSession session,CancellationToken token)
    {
        var access=new SshAccessManagerService(session,session.Profile,AppendLog);
        var service=new ServerMaintenanceService(session,access,AppendLog);
        ConfigureLinuxMaintenanceDialogs(service);
        try{return await SynchronizeGnomeRemoteLoginCredentialsAsync(session,access,service,token,true);}
        finally{access.ClearSudoPassword();}
    }

    private async Task<bool> WaitForRdpMaintenanceStateAsync(LiveConnectionSession session,bool expected,CancellationToken token)
    {
        const int limitSeconds=30;
        const int maxAttempts=10;
        var tunnel=session.Tunnel;
        var localPort=session.LocalPort;
        using var trace=ClientDiagnostics.Begin("maintenance.rdp-readiness","profile",session.ProfileId,
            "endpoint",session.ActiveAddress,"local_port",localPort,"expected_available",expected,
            "limit_seconds",limitSeconds);
        using var budget=CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(limitSeconds));
        AppendLog(MaintenanceText("Серверное задание завершено. Проверяем итоговое состояние RDP через туннель, до 30 секунд.",
            "The server job completed. Checking the final RDP state through the tunnel, for up to 30 seconds."));
        try
        {
            for(var attempt=1;attempt<=maxAttempts;attempt++)
            {
                token.ThrowIfCancellationRequested();
                if(budget.IsCancellationRequested)break;
                if(!ReferenceEquals(session.Tunnel,tunnel) || session.LocalPort!=localPort || localPort<=0 || !tunnel.IsConnected)
                {
                    trace.Note("tunnel-not-current","attempt",attempt,"connected",tunnel.IsConnected,
                        "current_port",session.LocalPort);
                    return false;
                }
                var available=await CheckRdpAvailabilityAsync(session,budget.Token);
                token.ThrowIfCancellationRequested();
                if(budget.IsCancellationRequested)break;
                if(!ReferenceEquals(session.Tunnel,tunnel) || session.LocalPort!=localPort || !tunnel.IsConnected)
                {
                    trace.Note("tunnel-changed-during-probe","attempt",attempt);
                    return false;
                }
                trace.Note("attempt","number",attempt,"available",available,"expected_available",expected);
                if(available==expected)
                {
                    trace.Note("confirmed","attempt",attempt);
                    return true;
                }
                if(attempt<maxAttempts)await Task.Delay(2000,budget.Token);
            }
        }
        catch(OperationCanceledException) when(budget.IsCancellationRequested && !token.IsCancellationRequested)
        {
            trace.Note("deadline","limit_seconds",limitSeconds);
        }
        trace.Note("unconfirmed","server_job_completed",true);
        return false;
    }

    private async Task RunServerMaintenanceAsync(string operation)
    {
        if(_maintenanceBusy || _isBusy)return;
        var profile=ProfilesList.SelectedItem as ConnectionProfile;
        var session=profile==null?null:_sessionManager.Find(profile.Id);
        if(session?.CanOpenSshTools!=true || session.IsRouterOs)return;
        if (operation == "ssh" && !session.OpenSsh.CanUpdate) return;
        var title=operation=="ssh"?MaintenanceText("Обновление OpenSSH","OpenSSH update"):MaintenanceText("Управление RDP","RDP management");
        _maintenanceBusy=true;
        SetBusy(true);
        UpdateServerMaintenanceUi(profile,session);
        var access=new SshAccessManagerService(session,session.Profile,AppendLog);
        var service=new ServerMaintenanceService(session,access,AppendLog);
        ConfigureLinuxMaintenanceDialogs(service);
        var serverApplyCompleted=false;
        using var trace=ClientDiagnostics.Begin("maintenance.action","profile",session.ProfileId,"kind",operation,
            "endpoint",session.ActiveAddress,"ssh_port",session.Profile.SshPort,"transport",session.Tunnel.GetHashCode());
        try
        {
            var token=CancellationToken.None;
            AppendLog(title+": "+MaintenanceText("проверяем сервер и права управления.","checking the server and administrative access."));
            await EnsureMaintenanceAdminAsync(access,session,token);
            var plan=await PrepareMaintenanceWithRepositoryRepairAsync(service,operation,token);
            if(plan.NoChange)
            {
                trace.Note("nochange","release",plan.Release);
                MessageBox.Show(ProfileDialogOwner,MaintenanceText("Доступных обновлений OpenSSH нет. Сервер не переустанавливался.","No OpenSSH updates are available. The server was not reinstalled."),title);
                return;
            }
            var action=plan.Mode=="rdp-install"?MaintenanceText("Установить RDP","Install RDP")
                :plan.Mode=="rdp-enable"?MaintenanceText("Включить RDP","Enable RDP")
                :plan.Mode=="rdp-disable"?MaintenanceText("Отключить RDP","Disable RDP")
                :MaintenanceText("Обновить OpenSSH","Update OpenSSH");
            var description=session.ProfileName+" | "+session.Profile.Username+"@"+session.ActiveAddress+":"+session.Profile.SshPort+"\n\n";
            if(operation=="ssh")
            {
                description+=MaintenanceText(
                    "Будут обновлены только выбранные компоненты OpenSSH и необходимые зависимости. SSH может отключиться. Нужен резервный доступ через RDP или консоль. Задание продолжит работу на сервере; версия пакетов автоматически не откатывается.",
                    "Only the selected OpenSSH components and required dependencies will be updated. SSH may disconnect. Keep alternative RDP or console access. The job continues on the server; package versions are not automatically rolled back.");
                if(plan.Windows)description+="\n"+MaintenanceText("Источник: официальный Win32-OpenSSH, выпуск ","Source: official Win32-OpenSSH, release ")+plan.Release+
                    MaintenanceText(". Выпуск может иметь статус Preview/Beta.",". The release may be labelled Preview/Beta.");
            }
            else if(plan.Mode=="rdp-disable")
                description+=MaintenanceText("Активные RDP-сеансы могут завершиться. SSH остаётся каналом управления. Компоненты и пользовательские данные не удаляются.",
                    "Active RDP sessions may be terminated. SSH remains the management channel. Components and user data are not removed.");
            else
                description+=MaintenanceText(
                    "Установка или включение RDP выполняется на SSH-сервере. Учётные записи и пароли не меняются. Windows: правила брандмауэра остаются прежними; при уже разрешённом порте RDP может стать доступен вне туннеля. xrdp: прослушивание только 127.0.0.1.",
                    "RDP will be installed or enabled on the SSH server. Accounts and passwords are unchanged. Windows firewall rules stay unchanged; if the port is already allowed, RDP may become reachable outside the tunnel. xrdp listens on 127.0.0.1 only.");
            var confirmation=new MaintenancePlanDialog(title,description,plan.Description,action,operation=="ssh"){Owner=ProfileDialogOwner};
            if(confirmation.ShowDialog()!=true){trace.Note("confirmation-cancelled");AppendLog(MaintenanceText("Применение отменено. Настройки сервера не менялись.","Apply cancelled. Server settings were not changed."));return;}
            trace.Note("confirmed","plan",plan.Id,"mode",plan.Mode);
            AppendLog(action+": "+MaintenanceText("задание выполняется на сервере.","the job is running on the server."));
            await service.ApplyAsync(plan,token);
            serverApplyCompleted=true;
            trace.Note("server-applied","plan",plan.Id,"mode",plan.Mode);
            if(operation=="rdp"&&plan.Mode!="rdp-disable")
            {
                try{await SynchronizeGnomeRemoteLoginCredentialsAsync(session,access,service,token,false);}
                catch(Exception ex)
                {
                    AppendLog(MaintenanceText(
                        "RDP настроен, но технические данные GNOME Remote Login не синхронизированы: ",
                        "RDP was configured, but GNOME Remote Login credentials were not synchronized: ")+ex.Message);
                }
            }
            string result;
            var resultIcon=MessageBoxImage.Information;
            bool? rdpProbeConfirmed=null;
            if(operation=="ssh")
            {
                if(!session.Tunnel.IsConnected)await RecoverSessionAsync(session,token);
                result=MaintenanceText("Обновление завершено. Новое SSH-подключение успешно проверено. Настройки и ключи сохранены.",
                    "Update completed. A new SSH connection was verified successfully. Settings and keys were preserved.");
            }
            else if(session.Profile.RdpEnabled && session.LocalPort>0)
            {
                var expected=plan.Mode!="rdp-disable";
                rdpProbeConfirmed=await WaitForRdpMaintenanceStateAsync(session,expected,token);
                if(rdpProbeConfirmed==true)
                    result=expected?MaintenanceText("RDP включён и отвечает через SSH-туннель. Вход на рабочий стол нужно проверить подключением.",
                        "RDP is enabled and responds through the SSH tunnel. Connect to verify desktop sign-in.")
                        :MaintenanceText("RDP отключён. SSH-доступ сохранён.","RDP is disabled. SSH access is preserved.");
                else
                {
                    resultIcon=MessageBoxImage.Warning;
                    result=expected?MaintenanceText(
                        "Установка или включение RDP на сервере завершены успешно, но доступность через SSH-туннель пока не подтверждена. Установка повторно не запускалась. Выполните проверку доступности позже; переустанавливать пакеты только из-за этого предупреждения не нужно.",
                        "RDP installation or enabling completed successfully on the server, but availability through the SSH tunnel is not yet confirmed. Installation was not repeated. Check availability later; this warning alone does not require reinstalling packages.")
                        :MaintenanceText(
                            "Серверное задание отключения RDP завершено, но проверка через SSH-туннель пока не подтвердила ожидаемое состояние. Команда повторно не отправлялась. Повторите только проверку доступности; состояние службы и туннеля записано в журнале.",
                            "The server job to disable RDP completed, but the tunnel probe has not confirmed the expected state. The command was not repeated. Retry only the availability check; service and tunnel state are recorded in the log.");
                }
            }
            else result=MaintenanceText(
                "Операция RDP на сервере завершена. В этом профиле RDP не используется, поэтому проверка через туннель не выполнялась. Для подключения включите соответствующий флажок и переподключите профиль.",
                "The RDP server operation completed. This profile does not use RDP, so no tunnel probe was performed. Enable the profile's RDP checkbox and reconnect to use it.");
            AppendLog(result);
            trace.Note("completed","plan",plan.Id,"mode",plan.Mode,"server_apply_completed",serverApplyCompleted,
                "rdp_probe_confirmed",rdpProbeConfirmed?.ToString()??"not-requested");
            MessageBox.Show(ProfileDialogOwner,result,title,MessageBoxButton.OK,resultIcon);
        }
        catch(OperationCanceledException)
        {
            trace.Note("cancelled","apply_dispatched",service.ApplyMayBeRunning,"server_apply_completed",serverApplyCompleted);
            AppendLog(serverApplyCompleted && operation=="rdp"
                ?MaintenanceText("Серверное задание RDP завершено. Отменена только завершающая проверка; повторная установка не запускалась.",
                    "The RDP server job completed. Only the final probe was cancelled; installation was not repeated.")
                :service.ApplyMayBeRunning?MaintenanceText("Наблюдение прервано. Серверное задание может продолжать работу.","Monitoring stopped. The server job may still be running.")
                :MaintenanceText("Операция отменена.","Operation cancelled."));
        }
        catch(SudoPermissionDeniedException ex)
        {
            trace.Failure(ex);
            trace.Note("sudo-permission-denied","apply_dispatched",service.ApplyMayBeRunning);
            AppendLog(title+": "+ex.Message);
            AppDialog.ShowSudoPermissionDenied(this,session.Profile.Username,session.OperatingSystem?.ShortName);
        }
        catch(Exception ex)
        {
            trace.Failure(ex);
            var failureStage=serverApplyCompleted && operation=="rdp"
                ?MaintenanceText("завершающая проверка RDP","final RDP verification"):service.Stage;
            trace.Note("failed","stage",failureStage,"apply_dispatched",service.ApplyMayBeRunning,
                "server_apply_completed",serverApplyCompleted);
            AppendLog(title+". "+MaintenanceText("Этап: ","Stage: ")+failureStage+". "+ex.Message);
            var notice=serverApplyCompleted && operation=="rdp"
                ?MaintenanceText("Серверное задание RDP завершено, но завершающая проверка не выполнена. Это не означает ошибку установки. Повторите только проверку доступности; автоматически команды установки не повторялись.",
                    "The RDP server job completed, but final verification could not be performed. This does not indicate an installation failure. Retry only the availability check; installation commands were not automatically repeated.")
                :service.ApplyMayBeRunning
                ?operation=="ssh"
                    ?MaintenanceText("Результат обновления OpenSSH пока не подтверждён. Не запускайте обновление повторно, пока не проверен результат задания.",
                        "The OpenSSH update result has not been confirmed. Do not start another update until the job result is known.")
                    :MaintenanceText("Результат изменения RDP пока не подтверждён. Проверьте состояние RDP повторной проверкой.",
                        "The RDP change result has not been confirmed. Run the RDP availability check again.")
                :operation=="ssh"
                    ?MaintenanceText("Подготовка обновления OpenSSH не завершена. Установщик не запускался; настройки SSH не менялись.",
                        "OpenSSH update preparation failed. The installer was not started; SSH settings were not changed.")
                    :MaintenanceText("Подготовка управления RDP не завершена. Команды изменения RDP не запускались.",
                        "RDP management preparation failed. No RDP change commands were started.");
            notice+="\n\n"+ex.Message+"\n\n"+MaintenanceText("Этап: ","Stage: ")+failureStage+".\n"+
                MaintenanceText("Техническая причина указана в журнале.","The technical reason is recorded in the log.");
            MessageBox.Show(ProfileDialogOwner,notice,title,MessageBoxButton.OK,MessageBoxImage.Warning);
        }
        finally
        {
            access.ClearSudoPassword();
            _maintenanceBusy=false;
            SetBusy(false);
            UpdateProfileContextUi();
        }
    }
}
