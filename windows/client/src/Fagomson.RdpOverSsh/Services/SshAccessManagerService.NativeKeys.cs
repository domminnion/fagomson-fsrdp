using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

internal enum NativeKeyMethod { Unavailable, PublicKeySubsystem, RouterOs, Dropbear }

public sealed partial class SshAccessManagerService
{
    private void RequireNativeConnection()
    {
        if (!IsCurrentConnection || _connection.CanManage || _session.Tunnel.ConnectedSshPort != _profile.SshPort ||
            !string.Equals(_session.Tunnel.AuthenticatedUser, _profile.Username, StringComparison.Ordinal))
            throw new InvalidOperationException(ServerMaintenanceService.Text("Подключите выбранную учётную запись заново.", "Reconnect the selected SSH account."));
    }

    internal async Task<(NativeKeyMethod Method, string Target)> InspectNativeKeysAsync(CancellationToken token)
    {
        RequireNativeConnection();
        var tunnel = _session.Tunnel;
        if (_connection.Implementation == SshImplementation.RouterOs)
        {
            var result = await tunnel.ExecuteCommandAsync(":put (\"FSRDP-KEYS:\" . [/user ssh-keys print count-only])", TimeSpan.FromSeconds(8), token);
            if (result.Success && Regex.IsMatch(result.Output.Trim(), @"\AFSRDP-KEYS:\d+\z"))
                return (NativeKeyMethod.RouterOs, "/user ssh-keys");
        }
        else if (_connection.Implementation == SshImplementation.Dropbear)
        {
            var result = await tunnel.ExecuteCommandAsync("sh -c " + ShellQuote("(\n" + GuardUnixKeyWrite + "\n) || { echo FSRDP-PANEL-GUARD; exit 81; }\n" + DropbearTarget + "\nprintf '%s' \"$target\""), TimeSpan.FromSeconds(8), token);
            if (result.Output.Trim() == "FSRDP-PANEL-GUARD")
                return (NativeKeyMethod.Unavailable, ServerMaintenanceService.Text("Проверьте в Fagomson SSH Server Manager политику ключей и папку выдачи этой учётной записи.", "Check account key policy and pending delivery in Fagomson SSH Server Manager."));
            if (result.Success && Regex.IsMatch(result.Output.Trim(), @"\A/[^\r\n]+/authorized_keys\z"))
                return (NativeKeyMethod.Dropbear, result.Output.Trim());
        }
        else
        {
            try
            {
                if (await tunnel.UsePublicKeySubsystemAsync(null, token))
                    return (NativeKeyMethod.PublicKeySubsystem, "SSH publickey (RFC 4819)");
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested && IsCurrentConnection) { }
        }
        return (NativeKeyMethod.Unavailable, "");
    }

    internal PendingBitviseKey? PendingBitviseRegistration
    {
        get
        {
            var pending = _profile.PendingBitviseKey;
            if (Implementation != SshImplementation.Bitvise || pending == null || !pending.Matches(_profile)) return null;
            try { return File.Exists(PortableStorage.ResolvePath(pending.Path)) ? pending : null; }
            catch (Exception e) when (e is ArgumentException or NotSupportedException or IOException) { return null; }
        }
    }

    internal async Task<string> InstallNativeKeyAsync(ManagedKeyAlgorithm? generate, string passphrase, CancellationToken token,
        string? selectedKey = null, Func<Task>? persist = null)
    {
        RequireNativeConnection();
        using var gate = await EnterManagedKeyOperationAsync(token);
        if (_profile.ManagedSshAccess?.HasManagedKey == true) throw new InvalidOperationException(ServerMaintenanceService.Text(
            "В профиле есть прежняя привязка управляемого ключа.", "The profile already has a managed key binding."));
        var pending = PendingBitviseRegistration;
        if (pending != null && (generate.HasValue || (selectedKey != null && selectedKey != pending.Path)))
            throw new InvalidOperationException(BvText("Сначала проверьте уже добавленный ключ.", "Verify the previously registered key first."));
        var method = pending == null ? await InspectNativeKeysAsync(token) : (Method: NativeKeyMethod.PublicKeySubsystem, Target: "");
        if (method.Method == NativeKeyMethod.Unavailable)
            throw new InvalidOperationException(ServerMaintenanceService.Text("Сервер не подтвердил способ установки ключа.", "The server did not confirm a key registration method."));
        RequireNativeConnection();
        var path = pending?.Path ?? selectedKey ?? _profile.PrivateKeyPath;
        string publicKey, fingerprint;
        if (generate.HasValue)
        {
            var key = await GenerateLocalKeyAsync(generate.Value, passphrase, token);
            path = key.RelativePrivateKeyPath;
            publicKey = key.PublicKey;
            fingerprint = key.Fingerprint;
            _log(ServerMaintenanceService.Text("Создан локальный ключ: ", "Created local key: ") + path + " (" + fingerprint + ")");
        }
        else
        {
            var key = await Task.Run(() => SshLocalKeyService.OpenPrivateKeyInformation(path, passphrase), token);
            publicKey = key.PublicKey;
            fingerprint = key.Fingerprint;
        }
        publicKey = NormalizePublicKey(publicKey, "FSRDP");
        if (pending != null && pending.Fingerprint != fingerprint)
            throw new InvalidOperationException(BvText("Локальный ключ изменился. Восстановите файл ранее добавленного ключа.", "The local key changed. Restore the previously registered key file."));
        RequireNativeConnection();
        var candidate = CloneForAuthentication(_profile);
        candidate.Authentication = AuthenticationMode.PrivateKeyFile;
        candidate.PrivateKeyPath = path;
        candidate.PrivateKeyPassphrase = passphrase;
        bool alreadyAccepted = false;
        if (method.Method == NativeKeyMethod.RouterOs)
        {
            try
            {
                await _session.Tunnel.VerifyAuthenticationAsync(candidate, _log, token);
                alreadyAccepted = true;
            }
            catch (Exception ex) when (SshTunnelService.IsCredentialFailure(ex)) { }
            RequireNativeConnection();
        }
        if (method.Method == NativeKeyMethod.PublicKeySubsystem)
        {
            if (pending == null && !await _session.Tunnel.UsePublicKeySubsystemAsync(publicKey, token))
                throw new InvalidOperationException("SSH publickey subsystem unavailable.");
            if (Implementation == SshImplementation.Bitvise && pending == null)
            {
                _profile.PendingBitviseKey = new PendingBitviseKey { ProfileId = _profile.Id, Host = _profile.SshHost,
                    Port = _profile.SshPort, Username = _profile.Username, Path = path, Fingerprint = fingerprint };
                if (persist != null) await persist();
                _log(BvText("Bitvise подтвердил регистрацию ключа. Проверяем отдельный вход.", "Bitvise acknowledged the key. Verifying an independent sign-in."));
            }
        }
        else if (method.Method == NativeKeyMethod.RouterOs)
        {
            if (!alreadyAccepted) await ImportRouterKeyAsync(publicKey, token);
        }
        else
        {
            var script = GuardUnixKeyWrite + DropbearTarget + "\n[ \"$target\" = " + ShellQuote(method.Target) + " ] || exit 1\n" +
                "key=" + ShellQuote(publicKey) + "\nblob=" + ShellQuote(publicKey.Split(' ')[1]) + "\n" + AppendDropbearKey;
            var result = await _session.Tunnel.ExecuteCommandAsync("sh -c " + ShellQuote(script), TimeSpan.FromSeconds(10), token);
            if (!result.Success || result.Output.Trim() != "FSRDP-KEY-OK") throw new IOException(
                ServerMaintenanceService.Text("Dropbear: проверьте путь и права на файл ключей.", "Dropbear: check the authorized keys path and permissions."));
        }

        RequireNativeConnection();
        try
        {
            if (Implementation == SshImplementation.Bitvise)
                await VerifyRegisteredBitviseKeyAsync(candidate, token);
            else if (!alreadyAccepted)
                await _session.Tunnel.VerifyAuthenticationAsync(candidate, _log, token);
        }
        catch (Exception ex) when (!(ex is OperationCanceledException))
        {
            if (Implementation == SshImplementation.Bitvise)
                throw new InvalidOperationException(BvText("Вход по добавленному ключу не подтверждён. Чтобы продолжить с тем же ключом, нажмите «Проверить и применить ключ».",
                    "Sign-in with the registered key was not verified. Use Verify and apply key to continue with the same key."), ex);
            throw new InvalidOperationException(ServerMaintenanceService.Text(
                "Ключ передан серверу, но отдельный вход не подтверждён. Для повтора используйте локальный ключ ",
                "The key was submitted, but separate sign-in was not verified. Retry with the local key ") + path, ex);
        }
        RequireNativeConnection();
        if (path != _profile.PrivateKeyPath) _profile.SshKeyId = "";
        _profile.Authentication = candidate.Authentication;
        _profile.PrivateKeyPath = path;
        _profile.PrivateKeyPassphrase = passphrase;
        if (Implementation == SshImplementation.Bitvise) _profile.PendingBitviseKey = null;
        _session.UpdateProfile(_profile);
        if (Implementation == SshImplementation.Bitvise && persist != null) await persist();
        if (Implementation == SshImplementation.Bitvise)
            _log(BvText("Вход по ключу подтверждён, профиль переведён на ключ.", "Key sign-in verified. The profile now uses the key."));
        return fingerprint;
    }

    private async Task VerifyRegisteredBitviseKeyAsync(ConnectionProfile candidate, CancellationToken token)
    {
        // A newly acknowledged key can take a moment to become effective for new connections.
        for (int attempt = 0; ; attempt++)
        {
            token.ThrowIfCancellationRequested();
            RequireNativeConnection();
            try
            {
                await _session.Tunnel.VerifyAuthenticationAsync(candidate, _log, token);
                return;
            }
            catch (Renci.SshNet.Common.SshAuthenticationException) when (attempt < 2)
            {
                _log(BvText("Bitvise пока не принял ключ. Повторяем проверку того же ключа.", "Bitvise has not accepted the key yet. Retrying with the same key."));
                await Task.Delay(attempt == 0 ? 1000 : 3000, token);
            }
        }
    }

    private async Task ImportRouterKeyAsync(string publicKey, CancellationToken token)
    {
        if (_profile.Username.Any(char.IsControl)) throw new ArgumentException("Invalid RouterOS username.");
        var user = _profile.Username.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("$", "\\$");
        var name = "fsrdp-" + Guid.NewGuid().ToString("N") + ".pub";
        using var sftp = await _session.Tunnel.CreateSftpClientAsync(_log, token);
        sftp.OperationTimeout = TimeSpan.FromSeconds(8);
        var created = false;
        try
        {
            await Task.Run(() =>
            {
                using var file = sftp.Open(name, FileMode.CreateNew, FileAccess.Write);
                created = true;
                var bytes = Encoding.ASCII.GetBytes(publicKey + "\n");
                file.Write(bytes, 0, bytes.Length);
            }, token);
            RequireNativeConnection();
            var result = await _session.Tunnel.ExecuteCommandAsync(
                "/user ssh-keys import public-key-file=\"" + name + "\" user=\"" + user + "\"; :put \"FSRDP-KEY-OK\"", TimeSpan.FromSeconds(12), token);
            if (!result.Success || !result.Output.Split('\n').Any(line => line.Trim() == "FSRDP-KEY-OK"))
                throw new IOException(ServerMaintenanceService.Text("RouterOS отклонил импорт ключа. Проверьте права учётной записи.", "RouterOS rejected the key import. Check the account permissions."));
        }
        finally
        {
            if (created) await Task.Run(() =>
            {
                try { if (sftp.Exists(name)) sftp.DeleteFile(name); }
                catch (Exception ex) { _log(ServerMaintenanceService.Text("Остался временный публичный ключ ", "Temporary public key remains: ") + name + " (" + ex.Message + ")"); }
            });
        }
    }

    private const string DropbearTarget = """
set -eu
umask 077
uid=$(id -u)
home=$(awk -F: -v u="$(id -un)" '$1==u {print $6}' /etc/passwd)
[ -n "$home" ] && [ "$home" = "$HOME" ] && [ "$(readlink -f "$home")" = "$home" ] || exit 1
p=$$
found=0
dir=
while [ "$p" -ge 1 ]; do
    if [ "$(cat "/proc/$p/comm")" = dropbear ]; then
        args=$(tr '\000' '\n' <"/proc/$p/cmdline") || exit 1
        option=$(printf '%s\n' "$args" | awk '$0=="-D" {if(getline>0)print;else exit 1;next} /^-D./ {print substr($0,3)}')
        [ -z "$dir" ] || [ -z "$option" ] || [ "$dir" = "$option" ] || exit 1
        [ -z "$option" ] || dir=$option
        found=1
    fi
    [ "$p" != 1 ] || break
    p=$(awk '/^PPid:/ {print $2}' "/proc/$p/status")
done
[ "$found" = 1 ]
case "$dir" in
    '') if [ "$uid" = 0 ] && [ -f /etc/openwrt_release ]; then dir=/etc/dropbear; else dir=$home/.ssh; fi ;;
    '~/'*) dir="$home/$(printf '%s' "$dir" | cut -c3-)" ;;
esac
case "$dir" in "$home"/*) ;; /etc/dropbear) [ "$uid" = 0 ] ;; *) exit 1 ;; esac
[ "$(readlink -f "$dir")" = "$dir" ]
target=$dir/authorized_keys
[ ! -L "$target" ] && { [ ! -e "$target" ] || [ -f "$target" ]; } || exit 1
""";

    private const string AppendDropbearKey = """
if [ ! -d "$dir" ]; then [ "$dir" = "$home/.ssh" ] && mkdir -m 700 "$dir" || exit 1; fi
safe() { [ "$(stat -c %u "$1")" = "$uid" ] && [ $((0$(stat -c %a "$1") & 022)) = 0 ]; }
ancestor=$dir
while [ "$ancestor" != / ]; do
    safe "$ancestor" || exit 1
    [ "$ancestor" != "$home" ] || break
    ancestor=$(dirname "$ancestor")
done
lock=$dir/.fsrdp-add-key.lock
mkdir "$lock" || exit 1
trap 'rmdir "$lock"' EXIT
if [ -e "$target" ]; then
    safe "$target" && [ "$(stat -c %h "$target")" = 1 ] || exit 1
else
    (set -C; : >"$target") || exit 1
fi
[ ! -L "$target" ] || exit 1
found=$(awk -v b="$blob" '{for(i=2;i<=NF;i++)if($i==b)seen=1}END{print seen+0}' "$target") || exit 1
if [ "$found" = 0 ]; then
    printf '\n%s\n' "$key" >> "$target"
fi
echo FSRDP-KEY-OK
""";
}
