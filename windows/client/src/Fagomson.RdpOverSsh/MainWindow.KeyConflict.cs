using System.Windows;
using Newtonsoft.Json;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    // Invoked after the access window closes and releases its profile-editing guard.
    private async Task DuplicateProfileAfterKeyConflictAsync(ConnectionProfile source)
    {
        if (_shutdownInProgress) return;
        try
        {
            var copy = JsonConvert.DeserializeObject<ConnectionProfile>(JsonConvert.SerializeObject(source))
                ?? throw new InvalidOperationException("Could not duplicate the connection profile.");
            copy.Id = Guid.NewGuid().ToString("N");
            copy.FormatVersion = ConnectionProfile.CurrentFormatVersion;
            copy.Name = GetUniqueImportedProfileName(source.Name + (LocalizationService.IsEnglish ? " - copy" : " - копия"),
                new HashSet<string>(_profiles.Select(p => p.Name), StringComparer.CurrentCultureIgnoreCase));
            copy.Authentication = AuthenticationMode.Password;
            copy.SshPassword = source.SshPassword; copy.RdpPassword = source.RdpPassword;
            copy.PrivateKeyPath = ""; copy.PrivateKeyPassphrase = ""; copy.SshKeyId = "";
            copy.ManagedSshAccess = new ManagedSshAccessState();
            copy.LastSuccessfulIp = ""; copy.IsActive = false;
            _profiles.Add(copy);
            try { await SaveProfilesAsync(); }
            catch { _profiles.Remove(copy); throw; }
            ProfilesList.SelectedItem = copy; ProfilesList.ScrollIntoView(copy);
            UpdateEmptyState(); UpdateProfileContextUi();
            AppendLog(LocalizationService.IsEnglish
                ? "A password profile copy with a new ID was created. The original profile and server keys were not changed."
                : "Создана копия для парольного входа с новым идентификатором. Исходный профиль и серверные ключи не изменены.");
            MessageBox.Show(ProfileDialogOwner, LocalizationService.IsEnglish
                ? "Connect using this copy with a password, then create a new key in its SSH access settings. The previous server key was not revoked."
                : "Подключитесь этой копией по паролю, затем создайте новый ключ в её управлении SSH. Прежний серверный ключ не отозван.",
                LocalizationService.IsEnglish ? "Profile copy created" : "Копия профиля создана",
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(ProfileDialogOwner, FriendlyError(ex), LocalizationService.IsEnglish
                ? "Could not duplicate profile" : "Не удалось дублировать профиль", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }
}
