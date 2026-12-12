using System.Windows;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class SshAccessManagementWindow
{
    internal bool DuplicateAfterKeyConflict { get; private set; }

    // Only a detected conflict may open this recovery dialog.
    private async Task ResolveManagedKeyConflictAsync(ManagedKeyAlgorithm algorithm, string passphrase, bool useProfileKey = false)
    {
        ManagedKeyConflict? conflict = null;
        await RunOperationAsync(Ui("Проверяем конфликтующую запись этого профиля...",
            "Inspecting this profile's conflicting key entry..."),
            async token => { await EnsureKeyContextAsync(token); conflict = await _service.InspectManagedKeyConflictAsync(token); });
        if (conflict == null || !IsVisible) return;

        var selectedKeyNote=useProfileKey?Ui("\n\nДля замены будет использован выбранный ключ профиля: ","\n\nReplacement will use the selected profile key: ")+_profile.PrivateKeyPath+
            Ui(". Новый файл ключа не создаётся.",". No new key file will be generated."):"";
        var description = selectedKeyNote + Ui("На сервере остался другой ключ с идентификатором этого профиля.",
            "A different key with this profile ID remains on the server.") +
            "\n\n" + _profile.Name + "\n" + _profile.Username + "@" + _profile.SshHost + ":" + _profile.SshPort +
            "\n" + Ui("Прежний ключ: ", "Previous key: ") + conflict.Fingerprint +
            Ui("\n\nДублировать профиль: создать копию с новым идентификатором. Серверные ключи не изменяются; затем подключитесь копией по паролю.",
                "\n\nDuplicate profile: create a copy with a new ID. Server keys remain unchanged; connect with the copy using a password.") +
            Ui("\n\nЗаменить прежний ключ: проверить парольный вход, установить и проверить новый ключ, затем удалить только показанную прежнюю запись. Другие устройства, использующие прежний ключ этой записи, могут потерять доступ.",
                "\n\nReplace previous key: verify password access, install and verify a new key, then remove only the displayed previous entry. Other devices relying on that entry's previous key may lose access.") +
            Ui("\n\nОтмена: ничего не менять и использовать другие инструменты. Парольная политика автоматически не меняется.",
                "\n\nCancel: change nothing and use other tools. Password policy is not changed automatically.");
        var choice = MessageBox.Choose(this, description, Ui("Конфликт ключа профиля", "Profile key conflict"),
            Ui("Дублировать профиль", "Duplicate profile"), Ui("Заменить прежний ключ", "Replace previous key"),
            Ui("Отмена", "Cancel"));
        if (choice == MessageBoxResult.Cancel)
        {
            RecordAccessEvent(Ui("Конфликт оставлен без изменений по выбору пользователя.",
                "The conflict was left unchanged at the user's request."), AccessTone.Info);
            return;
        }
        if (choice == MessageBoxResult.Yes)
        {
            DuplicateAfterKeyConflict = true;
            Close();
            return;
        }
        if (choice != MessageBoxResult.No) return;
        var passwordDialog = new SshPasswordDialog(_profile, true) { Owner = this };
        if (passwordDialog.ShowDialog() != true || !passwordDialog.PasswordAccepted) return;
        var password = passwordDialog.EnteredPassword;
        await RunOperationAsync(Ui("Проверяем запасной вход и безопасно заменяем прежнюю запись...",
            "Verifying fallback access and safely replacing the previous entry..."), async token =>
        {
            var result = await _service.ReplaceConflictingKeyAsync(conflict, algorithm, passphrase, password, token, useProfileKey);
            _changed = true; _keyCheckRecorded = true;
            UpdateProfileState();
            SetKeyAccessState(Ui("новый ключ принят отдельным подключением: ", "a new key signed in independently: ") +
                result.Fingerprint, AccessTone.Success);
            RecordAccessEvent(Ui("Прежняя помеченная запись заменена. Другие серверные ключи и парольная политика не изменены.",
                "The previous marked entry was replaced. Other server keys and password policy were not changed."), AccessTone.Success);
            AppendOperation(Ui("Резервная копия: ", "Backup: ") + result.BackupPath);
            AppendOperation(Ui("Сведения восстановления: ", "Recovery information: ") + result.RecoveryRecordPath);
            try { await RecordKeyReplacementAsync(conflict); }
            catch (Exception error)
            {
                AppendOperation(Ui("Ключ на сервере заменён, но сведения каталога сохранить не удалось: ",
                    "The server key was replaced, but catalog information could not be saved: ") + error.Message);
                MessageBox.Show(this, Ui(
                    "Замена на сервере выполнена и новый ключ проверен, но сохранение каталога завершилось ошибкой. Файл нового ключа сохранён. Не удаляйте его и не повторяйте замену вслепую.\n\n",
                    "Server replacement succeeded and the new key was verified, but saving the catalog failed. The new key file is preserved. Do not delete it or blindly repeat replacement.\n\n") +
                    _profile.PrivateKeyPath + "\n" + error.Message, Ui("Проверьте сохранение профиля", "Check profile persistence"),
                    MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            MessageBox.Show(this, Ui(
                "Новый ключ установлен и проверен. Только прежняя помеченная запись этого профиля удалена. Остальные серверные ключи сохранены, парольный вход автоматически не отключался.\n\nРезервная копия: ",
                "The new key was installed and verified. Only this profile's previous marked entry was removed. Other server keys were preserved and password authentication was not disabled automatically.\n\nBackup: ") +
                result.BackupPath, Ui("Ключ профиля заменён", "Profile key replaced"), MessageBoxButton.OK, MessageBoxImage.Information);
        });
    }

    private async Task RecordKeyReplacementAsync(ManagedKeyConflict conflict)
    {
        var store = new SshKeyCatalogStore();
        var catalog = await store.LoadAsync();
        var previousIds = new HashSet<string>(catalog.Keys.Where(k => k.Fingerprint == conflict.Fingerprint).Select(k => k.Id));
        foreach (var entry in catalog.Deployments.Where(d => d.ProfileId == conflict.ProfileId &&
            d.Host == conflict.Host && d.Port == conflict.Port && d.Username == conflict.Username &&
            d.AuthorizedKeysPath == conflict.Target && d.KeyTag == conflict.Tag && previousIds.Contains(d.KeyId)))
        {
            entry.Status = SshKeyDeploymentStatus.Revoked;
            entry.RevokedUtc = DateTime.UtcNow; entry.LastVerifiedUtc = DateTime.UtcNow;
        }
        var key = await store.RegisterExistingPathAsync(catalog, _profile.PrivateKeyPath, _profile.Name + " - SSH",
            Ui("Замена конфликтующего ключа", "Conflicting key replacement"), _profile.ManagedSshAccess.KeyFingerprint);
        _profile.SshKeyId = key.Id;
        catalog.Deployments.Add(new SshKeyDeploymentRecord
        {
            KeyId = key.Id, ProfileId = _profile.Id, ProfileName = _profile.Name,
            Host = _profile.SshHost, Port = _profile.SshPort, Username = _profile.Username,
            Platform = _profile.ManagedSshAccess.ServerPlatform, KeyTag = _profile.ManagedSshAccess.KeyTag,
            AuthorizedKeysPath = _profile.ManagedSshAccess.AuthorizedKeysPath,
            InstalledUtc = DateTime.UtcNow, LastVerifiedUtc = DateTime.UtcNow, Status = SshKeyDeploymentStatus.Installed
        });
        await store.SaveAsync(catalog);
    }
}
