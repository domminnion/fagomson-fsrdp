using System.Windows;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private SshKeyCatalogWindow? _standaloneKeyCatalog;
    private SshKnownInstallationsWindow? _knownInstallationsWindow;

    internal async void OpenStandaloneSshKeyCatalog()
    {
        if (TryActivateSshManagementWindow()) return;
        if (_standaloneKeyCatalog?.IsVisible == true) { WindowActivation.RestoreAndActivate(_standaloneKeyCatalog); return; }
        if (!await ResolveUnsavedProfileAsync()) return;
        var window = new SshKeyCatalogWindow(_profiles) { Owner=ProfileDialogOwner };
        _standaloneKeyCatalog = window;
        window.Closed += async (_, _) =>
        {
            _standaloneKeyCatalog = null;
            if (window.CatalogChanged)
            {
                try { await SaveProfilesAsync(); ProfilesList.Items.Refresh(); }
                catch (Exception ex) { AppendLog(ex.Message); }
            }
        };
        window.Show();
    }

    internal async void OpenKnownInstallations(string keyId, string? installationId)
    {
        if (TryActivateSshManagementWindow()) return;
        if (!await ResolveUnsavedProfileAsync()) return;
        if (_sessionManager.Sessions.Any(session => session.State == LiveSessionState.Connecting || session.State == LiveSessionState.Disconnecting))
        {
            MessageBox.Show(ProfileDialogOwner, LocalizationService.IsEnglish ? "Wait for the connection operation to finish." : "Дождитесь завершения подключения или отключения.",
                LocalizationService.IsEnglish ? "Known installations" : "Известные установки", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        try
        {
            var catalog = await new SshKeyCatalogStore().LoadAsync();
            if (!IsProfileInteractionEnabled || _profileDirty) return;
            var key = catalog.Keys.FirstOrDefault(item => item.Id == keyId);
            if (key == null || !catalog.Deployments.Any(item => item.KeyId == keyId)) return;
            // Catalog synchronization can assign SshKeyId even without a dirty form.
            // Persist that binding before a password proof captures the profile scope.
            await SaveProfilesAsync();
            if(!IsProfileInteractionEnabled||_profileDirty)return;
            var window = new SshKnownInstallationsWindow(_profiles, catalog, key, installationId, (result, profile) =>
            {
                _standaloneKeyCatalog?.AcceptCleanup(result.Catalog);
                if (result.ProfileBindingCleared)
                {
                    foreach (var session in _sessionManager.Sessions.Where(item => item.ProfileId == profile.Id))
                    {
                        if (!ReferenceEquals(session.Profile, profile))
                            KnownInstallationCleanupService.ClearBinding(session.Profile, profile.SshPassword);
                        session.UpdateProfile(profile);
                    }
                }
                if (ProfilesList.SelectedItem is ConnectionProfile selected && selected.Id == profile.Id) LoadProfile(profile);
                ProfilesList.Items.Refresh(); UpdateProfileContextUi();
                AppendLog(LocalizationService.IsEnglish ? "Obsolete installation reference cleared; server keys and local key files are unchanged."
                    : "Устаревшая привязка очищена; ключи на сервере и локальные файлы ключей не изменены.");
            }) { Owner=ProfileDialogOwner };
            _knownInstallationsWindow = window;
            IsProfileInteractionEnabled = false;
            if (_connectionManagerWindow?.Content is UIElement managerContent)
            {
                _sshAccessManagerContent = managerContent;
                _sshAccessManagerContentWasEnabled = managerContent.IsEnabled;
                managerContent.SetCurrentValue(UIElement.IsEnabledProperty, false);
            }
            if (_standaloneKeyCatalog != null) _standaloneKeyCatalog.IsEnabled = false;
            if (_settingsWindow != null) _settingsWindow.IsEnabled = false;
            window.Closed += (_, _) =>
            {
                _knownInstallationsWindow = null;
                EndSshManagementInteraction();
                if (_standaloneKeyCatalog != null) _standaloneKeyCatalog.IsEnabled = true;
                if (_settingsWindow != null) _settingsWindow.IsEnabled = true;
                UpdateProfileContextUi();
            };
            window.Show();
        }
        catch (Exception ex)
        {
            _knownInstallationsWindow = null;
            EndSshManagementInteraction();
            if (_standaloneKeyCatalog != null) _standaloneKeyCatalog.IsEnabled = true;
            if (_settingsWindow != null) _settingsWindow.IsEnabled = true;
            MessageBox.Show(ProfileDialogOwner, ex.Message, LocalizationService.IsEnglish ? "Known installations" : "Известные установки",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }
}
