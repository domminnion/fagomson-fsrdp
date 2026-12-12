using System.Net;
using System.Windows;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private async Task<int> ConnectWithPreviousKeyAsync(ConnectionProfile profile, SshTunnelService tunnel,
        VerifiedSshKey previous, IPAddress address, SshImplementation implementation, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var service = implementation switch { SshImplementation.Bitvise => "Bitvise", SshImplementation.OpenSsh => "OpenSSH", _ => "SSH" };
        var target = $"{profile.Username}@{previous.Host}:{previous.Port}";
        string T(string ru, string en) => LocalizationService.IsEnglish ? en : ru;
        var message = T($"{service} отклонил выбранный ключ. Ранее вход в {target} прошёл с этим ключом:",
            $"{service} rejected the selected key. This key previously worked for {target}:") +
            $"\n{Path.GetFileName(previous.Path)}\n{previous.Fingerprint}\n\n" +
            T($"После успешного входа FSRDP сохранит адрес, порт и ключ в профиле «{profile.Name}».",
                $"After a successful sign-in, FSRDP will save this endpoint and key in profile “{profile.Name}”.");
        if (!MessageBox.Confirm(ProfileDialogOwner, message, T("Ранее проверенный SSH-ключ", "Previously verified SSH key"),
            T("Подключиться этим ключом", "Connect with this key"), T("Отмена", "Cancel")))
            throw new OperationCanceledException(token);

        var candidate = ServerPackageReceiveService.Clone(profile);
        candidate.PrivateKeyPath = previous.Path;
        var key = await PackageKeyPassphraseDialog.UnlockAsync(ProfileDialogOwner, candidate, token, fromPackage: false);
        if (key.Fingerprint != previous.Fingerprint)
            throw new InvalidDataException(T("Файл прежнего ключа изменился. Выберите ключ в профиле.",
                "The previous key file has changed. Select a key in the profile."));
        var store = new SshKeyCatalogStore();
        var catalog = await store.LoadAsync();
        candidate.SshKeyId = store.FindKey(catalog, "", previous.Path)?.Id ?? "";
        var port = await tunnel.ConnectAsync(candidate, address, AppendLog, token, previous);
        try
        {
            token.ThrowIfCancellationRequested();
            var stored = _profiles.Single(p => p.Id == profile.Id);
            var updated = ServerPackageReceiveService.Clone(stored);
            ApplyVerifiedLogin(updated, candidate);
            await _profileStore.SaveAsync(_profiles.Where(p => p.Id == profile.Id || !_draftProfileIds.Contains(p.Id))
                .Select(p => p.Id == profile.Id ? updated : p));
            ApplyVerifiedLogin(stored, candidate);
            ApplyVerifiedLogin(profile, candidate);
            _draftProfileIds.Remove(profile.Id);
            if (_loadedProfileId == profile.Id && UsernameBox.Text.Trim() == profile.Username &&
                string.Equals(SshHostBox.Text.Trim(), profile.SshHost, StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(SshPortBox.Text, out var shownPort) && shownPort == profile.SshPort)
            {
                var suppressed = _suppressProfileChangeTracking;
                _suppressProfileChangeTracking = true;
                try
                {
                    PrivateKeyBox.Text = candidate.PrivateKeyPath;
                    KeyPassphraseBox.Password = candidate.PrivateKeyPassphrase;
                    SetSelectedCatalogKey(candidate.SshKeyId, candidate.PrivateKeyPath);
                }
                finally { _suppressProfileChangeTracking = suppressed; }
            }
            AppendLog(T($"Вход в {target} подтверждён. Прежний ключ сохранён в профиле «{profile.Name}».",
                $"Sign-in to {target} verified. The previous key was saved in profile “{profile.Name}”."));
            return port;
        }
        catch { await tunnel.StopAsync(); throw; }
    }

    internal static void ApplyVerifiedLogin(ConnectionProfile target, ConnectionProfile verified)
    {
        target.SshHost = verified.SshHost;
        target.SshPort = verified.SshPort;
        target.Username = verified.Username;
        target.Authentication = AuthenticationMode.PrivateKeyFile;
        target.PrivateKeyPath = verified.PrivateKeyPath;
        target.SshKeyId = verified.SshKeyId;
        target.PrivateKeyPassphrase = verified.PrivateKeyPassphrase;
    }
}
