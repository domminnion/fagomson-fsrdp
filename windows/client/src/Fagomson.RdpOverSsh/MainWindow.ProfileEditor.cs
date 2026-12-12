using System.Windows;
using System.Windows.Data;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private ProfileEditorWindow? _profileEditorWindow;
    private bool _profileEditorOpening;
    private bool _preserveLiveProfileWhileSaving;
    private Window ProfileDialogOwner=>(Window?)_profileEditorWindow??this;

    private async Task EditManagedProfileAsync(ConnectionProfile requestedProfile)
    {
        if(_profileEditorWindow!=null){WindowActivation.RestoreAndActivate(_profileEditorWindow);return;}
        if(_profileEditorOpening||_isBusy||_managedProfileConnectPending||TryActivateSshManagementWindow())return;
        _profileEditorOpening=true;
        try
        {
            if(!await ResolveUnsavedProfileAsync())return;
            var profile=_profiles.FirstOrDefault(item=>item.Id==requestedProfile.Id&&!_draftProfileIds.Contains(item.Id));
            if(profile==null)throw new InvalidOperationException(MaintenanceText(
                "Этот сохранённый профиль больше недоступен.","This saved profile is no longer available."));
            _suppressProfileSelectionChanged=true;
            try{ProfilesList.SelectedItem=profile;LoadProfile(profile);}
            finally{_suppressProfileSelectionChanged=false;}
            ProfilesList.ScrollIntoView(profile);
            SelectSessionContext(profile);UpdateEmptyState();UpdateProfileContextUi();
            await UiSettingsStore.SaveSelectedProfileAsync(profile.Id);

            var window=new ProfileEditorWindow(_uiScalePercent){Owner=_connectionManagerWindow??(Window)this};
            window.SaveRequested=SaveSharedProfileEditorAsync;
            window.SaveAndConnectRequested=SaveAndConnectSharedProfileEditorAsync;
            window.CloseRequested=CloseSharedProfileEditorAsync;
            window.SetConnected(_sessionManager.Find(profile.Id)?.IsConnected==true);
            window.SetBinding(ProfileEditorWindow.IsProfileInteractionEnabledProperty,
                new Binding(nameof(IsProfileInteractionEnabled)){Source=this});
            var name=ProfileNameEditorHost.Content;
            var settings=ProfileSettingsEditorHost.Content;
            _profileEditorWindow=window;
            try
            {
                // Move the actual form, not a copy: its named fields and handlers remain shared.
                ProfileNameEditorHost.Content=null;ProfileSettingsEditorHost.Content=null;
                window.AttachEditor(name,settings);
                window.ShowDialog();
            }
            finally
            {
                window.DetachEditor();
                ProfileNameEditorHost.Content=name;ProfileSettingsEditorHost.Content=settings;
                _profileEditorWindow=null;
                UpdateProfileContextUi();
            }
            if(window.ConnectAfterClose&&ProfilesList.SelectedItem is ConnectionProfile saved)
            {
                var session=_sessionManager.Find(saved.Id);
                if(session?.IsConnected==true)await DisconnectManagedSessionAsync(session);
                await ConnectManagedProfileAsync(saved);
            }
        }
        finally
        {
            _profileEditorOpening=false;
            if(_connectionManagerWindow?.IsVisible==true)_connectionManagerWindow.Activate();
            if(_profileEditorWindow==null)
                while(_pendingExternalLaunches.Count>0)HandleExternalLaunch(_pendingExternalLaunches.Dequeue());
        }
    }

    private bool CanFinishProfileEditorAction()
    {
        if(TryActivateSshManagementWindow())return false;
        if(!_isBusy&&!_maintenanceBusy&&!_managedProfileConnectPending)return true;
        MessageBox.Show(ProfileDialogOwner,MaintenanceText("Дождитесь завершения текущей операции.",
            "Wait for the current operation to finish."),MaintenanceText("Редактирование профиля","Edit profile"),
            MessageBoxButton.OK,MessageBoxImage.Information);
        return false;
    }

    private async Task<bool> SaveSharedProfileEditorAsync()
    {
        if(!CanFinishProfileEditorAction())return false;
        var previous=ProfilesList.SelectedItem as ConnectionProfile;
        var wasDirty=_profileDirty;
        var wasDirtyOutsideAuthentication=_profileDirtyOutsideAuthentication;
        _preserveLiveProfileWhileSaving=true;
        try
        {
            var saved=await TrySaveCurrentProfileAsync();
            if(!saved&&previous!=null)
            {
                // A persistence failure must not turn unsaved form data into the stored baseline.
                var index=_profiles.ToList().FindIndex(item=>item.Id==previous.Id);
                if(index>=0&&!ReferenceEquals(_profiles[index],previous))
                {
                    _suppressProfileSelectionChanged=true;
                    try{_profiles[index]=previous;ProfilesList.SelectedItem=previous;}
                    finally{_suppressProfileSelectionChanged=false;}
                    _loadedProfileId=previous.Id;
                }
                SetProfileDirty(wasDirty);
                _profileDirtyOutsideAuthentication=wasDirtyOutsideAuthentication;
            }
            if(saved&&ProfilesList.SelectedItem is ConnectionProfile current)
                _profileEditorWindow?.SetConnected(_sessionManager.Find(current.Id)?.IsConnected==true);
            UpdateProfileContextUi();
            return saved;
        }
        finally{_preserveLiveProfileWhileSaving=false;}
    }

    private async Task<bool> SaveAndConnectSharedProfileEditorAsync()
    {
        if(!CanFinishProfileEditorAction())return false;
        var profile=ProfilesList.SelectedItem as ConnectionProfile;
        if(profile==null)return false;
        if(_sessionManager.Find(profile.Id)?.IsConnected==true&&!MessageBox.Confirm(ProfileDialogOwner,
            MaintenanceText("Переподключить профиль «","Reconnect profile “")+profile.Name+
            MaintenanceText("»? Его текущие подключения и окна инструментов будут закрыты. Остальные профили продолжат работать.",
                "”? Its current connections and tool windows will close. Other profiles will keep working."),
            MaintenanceText("Переподключение профиля","Reconnect profile"),
            MaintenanceText("Сохранить и переподключить","Save and reconnect"),MaintenanceText("Отмена","Cancel")))return false;
        return await SaveSharedProfileEditorAsync() &&
            SameProfile(profile, ProfilesList.SelectedItem as ConnectionProfile);
    }

    private async Task<bool> CloseSharedProfileEditorAsync()
    {
        if(!CanFinishProfileEditorAction())return false;
        return await ResolveUnsavedProfileAsync(SaveSharedProfileEditorAsync);
    }
}
