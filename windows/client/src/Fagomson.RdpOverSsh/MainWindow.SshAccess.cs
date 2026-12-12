using System.Windows;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private bool _openingSshAccess;

    private async void ManageSshAccessButton_Click(object sender,RoutedEventArgs e)
    {
        if (TryActivateSshManagementWindow() || _openingSshAccess || _maintenanceBusy || _isBusy) return;
        if (ProfilesList.SelectedItem is not ConnectionProfile selected || _draftProfileIds.Contains(selected.Id)) return;
        _openingSshAccess = true;
        try
        {
            if (!await ResolveUnsavedProfileAsync() || ProfilesList.SelectedItem is not ConnectionProfile profile ||
                profile.Id != selected.Id) return;
            if(profile.TransportMode!=ConnectionTransportMode.SshTunnel){MessageBox.Show(ProfileDialogOwner,"Доступ SSH можно настраивать только для профиля через SSH-туннель.","Доступ SSH этого профиля",MessageBoxButton.OK,MessageBoxImage.Information);return;}
            var session = _sessionManager.Find(profile.Id);
            if (session?.CanOpenSshTools != true || !session.Tunnel.IsConnectedToSshAccount(profile))
            {
                if (session?.IsConnected == true && !MessageBox.Confirm(ProfileDialogOwner,
                    MaintenanceText("Параметры подключения изменились. Закрыть соединения этого профиля и подключиться с сохранёнными параметрами?",
                        "The connection settings have changed. Close this profile’s connections and reconnect with the saved settings?"),
                    MaintenanceText("Доступ SSH этого профиля", "SSH access for this profile"),
                    MaintenanceText("Переподключиться", "Reconnect"), MaintenanceText("Отмена", "Cancel"))) return;
                if (!await EnsureToolSessionAsync(MaintenanceText("открыть управление ключами", "open SSH key management"))) return;
                session = _sessionManager.Find(profile.Id);
                if (session?.CanOpenSshTools != true || !SameProfile(ProfilesList.SelectedItem as ConnectionProfile, profile)) return;
            }
            profile=session.Profile;
            async Task PersistNativeKeyAsync()
            {
                var saved = _profiles.First(p => p.Id == profile.Id);
                saved.PendingBitviseKey = profile.PendingBitviseKey;
                saved.Authentication = profile.Authentication;
                saved.PrivateKeyPath = profile.PrivateKeyPath;
                saved.SshKeyId = profile.SshKeyId;
                saved.PrivateKeyPassphrase = profile.PrivateKeyPassphrase;
                _draftProfileIds.Remove(saved.Id);
                await SaveProfilesAsync();
            }
            var dialog=new SshAccessManagementWindow(session,profile,AppendLog,_profiles.Where(p => !_draftProfileIds.Contains(p.Id)).ToArray(),PersistNativeKeyAsync){Owner=ProfileDialogOwner};
            BeginSshManagementInteraction(dialog,session);
            StatusText.Text=LocalizationService.IsEnglish
                ?"SSH management is open. Help, the log, terminal and SFTP remain available; profile changes are temporarily locked."
                :"Открыто управление SSH. Справка, журнал, терминал и SFTP доступны; изменение профиля временно заблокировано.";
            dialog.Closed+=async delegate
            {
                _sshAccessManagementWindow=null;
                var profileSaved=false;
                try
                {
                    if(!dialog.ProfileChanged&&!dialog.DuplicateAfterKeyConflict)return;
                    var catalogStore=new SshKeyCatalogStore();var catalog=await catalogStore.LoadAsync();await catalogStore.SynchronizeProfilesAsync(catalog,_profiles);SetSelectedCatalogKey(profile.SshKeyId,profile.PrivateKeyPath);
                    _suppressProfileSelectionChanged=true;_suppressProfileChangeTracking=true;
                    try
                    {
                        UpdateSelectedProfile(profile);
                        LoadProfile(profile);
                        if(profile.Authentication==AuthenticationMode.Password&&!profile.RememberSshPassword)
                        {
                            _suppressProfileChangeTracking=true;
                            SshPasswordBox.Password=profile.SshPassword;
                        }
                    }
                    finally{_suppressProfileChangeTracking=false;_suppressProfileSelectionChanged=false;}
                    _loadedProfileId=profile.Id;SetProfileDirty(false);_draftProfileIds.Remove(profile.Id);await SaveProfilesAsync();ProfilesList.Items.Refresh();UpdateEmptyState();
                    AppendLog("Изменения управления SSH-доступом сохранены в профиле «"+profile.Name+"».");
                    profileSaved=true;
                }
                catch(Exception ex){MessageBox.Show(ProfileDialogOwner,FriendlyError(ex),"Доступ SSH этого профиля",MessageBoxButton.OK,MessageBoxImage.Warning);}
                finally{EndSshManagementInteraction();UpdateProfileContextUi();}
                if(profileSaved&&dialog.DuplicateAfterKeyConflict)await DuplicateProfileAfterKeyConflictAsync(profile);
            };
            try{dialog.Show();}catch{EndSshManagementInteraction();throw;}
        }
        catch(OperationCanceledException){AppendLog(MaintenanceText("Открытие управления SSH отменено.", "Opening SSH management was cancelled."));}
        catch(Exception ex){var message=FriendlyError(ex);AppendLog(message);MessageBox.Show(ProfileDialogOwner,message,"Доступ SSH этого профиля",MessageBoxButton.OK,MessageBoxImage.Warning);}
        finally{_openingSshAccess=false;UpdateProfileContextUi();}
    }
}
