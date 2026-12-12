using System.Net;
using System.Text;
using Newtonsoft.Json;
using Renci.SshNet;
using Renci.SshNet.Common;
using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

internal static class KeyStateWriteGate
{
    internal static readonly SemaphoreSlim Gate = new SemaphoreSlim(1, 1);
}

internal sealed class InstallationPasswordProof
{
    internal string Scope { get; set; } = "";
    internal string HostFingerprint { get; set; } = "";
    internal IPAddress Address { get; set; } = IPAddress.None;
    internal DateTime VerifiedUtc { get; set; }
    internal bool IsFresh => DateTime.UtcNow >= VerifiedUtc && DateTime.UtcNow - VerifiedUtc < TimeSpan.FromSeconds(90);
}

internal sealed class InstallationCleanupResult
{
    internal SshKeyCatalogDocument Catalog { get; set; } = new SshKeyCatalogDocument();
    internal string BackupDirectory { get; set; } = "";
    internal bool ProfileBindingCleared { get; set; }
}

internal static class KnownInstallationCleanupService
{
    internal static string ReadSavedPassword(ConnectionProfile profile)
    {
        var value = profile.SshPassword;
        if (string.IsNullOrEmpty(value)) value = ReadStoredPassword(profile);
        return value;
    }

    private static string ReadStoredPassword(ConnectionProfile profile)
    {
        var value = CredentialProtector.UnprotectSshPassword(profile.ProtectedSshPassword);
        if (string.IsNullOrEmpty(value))
            value = CredentialProtector.UnprotectPortableSshPasswordCurrent(profile.PortableProtectedSshPassword, profile.PortableCredentialKeyId);
        return value;
    }

    internal static void ValidateTarget(ConnectionProfile profile, SshKeyDeploymentRecord deployment)
    {
        if (profile.TransportMode != ConnectionTransportMode.SshTunnel || profile.Id != deployment.ProfileId ||
            profile.SshPort != deployment.Port || !string.Equals(profile.Username, deployment.Username, StringComparison.Ordinal) ||
            EndpointAddressList.GetComparisonKey(profile.SshHost) != EndpointAddressList.GetComparisonKey(deployment.Host))
            throw new InvalidOperationException(Ui("Установка больше не соответствует серверу и пользователю профиля. Очистка заблокирована.",
                "This installation no longer matches the profile server and user. Cleanup is blocked."));
        if (profile.SshPort < 1 || profile.SshPort > 65535 || string.IsNullOrWhiteSpace(profile.Username))
            throw new InvalidOperationException(Ui("Адрес, порт и пользователь должны быть заполнены в профиле.", "Complete the address, port and username in the profile."));
    }

    internal static string Scope(ConnectionProfile profile, SshKeyDeploymentRecord deployment) =>
        JsonConvert.SerializeObject(profile) + "\n" + JsonConvert.SerializeObject(deployment);

    internal static async Task<InstallationPasswordProof> VerifyPasswordAsync(ConnectionProfile profile,
        SshKeyDeploymentRecord deployment, string password, CancellationToken token, InstallationPasswordProof? previous = null)
    {
        ValidateTarget(profile, deployment);
        if (string.IsNullOrEmpty(password)) throw new InvalidOperationException(Ui("Введите пароль SSH.", "Enter the SSH password."));
        var scope = Scope(profile, deployment);
        if (previous != null && (!previous.IsFresh || previous.Scope != scope))
            throw new InvalidOperationException(Ui("Проверка доступа устарела. Проверьте парольный вход ещё раз.", "The access check has expired. Verify password authentication again."));
        IPAddress[] addresses;
        if (previous != null) addresses = new[] { previous.Address };
        else
        {
            var resolution = new EndpointResolver().ResolveAsync(profile.SshHost, token);
            _ = resolution.ContinueWith(failed => { var ignored = failed.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
            if (await Task.WhenAny(resolution, Task.Delay(TimeSpan.FromSeconds(5), token)) != resolution)
            {
                token.ThrowIfCancellationRequested();
                throw new TimeoutException(Ui("Не удалось вовремя определить адрес сервера.", "Server address lookup timed out."));
            }
            addresses = (await resolution).Take(4).ToArray();
        }
        if (addresses.Length == 0) throw new InvalidOperationException(Ui("Адрес сервера не найден.", "The server address was not found."));
        Exception? last = null;
        var compatibilityRetried = false;
        foreach (var address in addresses)
        {
            for (var attempt = 0; attempt < 2; attempt++)
            {
                token.ThrowIfCancellationRequested();
                var rejectedHost = false;
                var fingerprint = "";
                var auth = new PasswordAuthenticationMethod(profile.Username, password);
                var info = new ConnectionInfo(address.ToString(), profile.SshPort, profile.Username, auth)
                {
                    Timeout = TimeSpan.FromSeconds(Math.Max(8, Math.Min(20, profile.SshTimeoutSeconds)))
                };
                if (attempt == 1)
                {
                    SshTunnelService.ConfigureAesGcmCompatibility(info);
                    compatibilityRetried = true;
                }
                using (var client = new SshClient(info))
                using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(token))
                {
                    deadline.CancelAfter(TimeSpan.FromSeconds(25));
                    client.HostKeyReceived += (_, e) =>
                    {
                        var known = new KnownHostStore().Check(EndpointAddressList.GetPrimary(profile.SshHost), profile.SshPort, e.HostKeyName, e.HostKey);
                        fingerprint = known.PresentedFingerprint;
                        e.CanTrust = known.Decision == HostKeyDecision.Trusted &&
                            (previous == null || previous.HostFingerprint == fingerprint);
                        rejectedHost = !e.CanTrust;
                    };
                    try
                    {
                        await Task.Run(() =>
                        {
                            using (deadline.Token.Register(() => { try { client.Dispose(); } catch { } }))
                            {
                                client.Connect();
                                deadline.Token.ThrowIfCancellationRequested();
                                if (!client.IsConnected) throw new SshConnectionException("SSH connection closed.");
                            }
                        }, deadline.Token);
                        token.ThrowIfCancellationRequested();
                        if (scope != Scope(profile, deployment))
                            throw new InvalidOperationException(Ui("Профиль изменился во время проверки. Повторите её.", "The profile changed during verification. Repeat the check."));
                        return new InstallationPasswordProof { Scope = scope, HostFingerprint = fingerprint, Address = address, VerifiedUtc = DateTime.UtcNow };
                    }
                    catch (Exception ex)
                    {
                        token.ThrowIfCancellationRequested();
                        if (rejectedHost) throw new InvalidOperationException(Ui(
                            "Ключ SSH-сервера неизвестен или изменился. Сначала подключитесь обычным способом и отдельно подтвердите личность сервера. Очистка не выполнена.",
                            "The SSH host key is unknown or changed. Connect normally and explicitly verify the server identity first. Cleanup was not performed."));
                        for (var cause = ex; cause != null; cause = cause.InnerException)
                            if (cause is SshAuthenticationException) throw new InvalidOperationException(Ui(
                                "Сервер не принял пароль. Очистка заблокирована; сведения и файлы ключей не изменены.",
                                "The server rejected the password. Cleanup is blocked; records and key files are unchanged."));
                        var timedOut = deadline.IsCancellationRequested;
                        last = timedOut ? new TimeoutException("SSH verification deadline elapsed.", ex) : ex;
                        // Match the normal connection's narrowly scoped retry, on the same address and credentials.
                        // Never retry a rejected password/host key or fall back to an existing key-authenticated session.
                        if (attempt == 0 && !timedOut && SshTunnelService.IsMacError(ex)) continue;
                        break;
                    }
                }
            }
        }
        var detail = DescribeConnectionFailure(last);
        if (compatibilityRetried) detail += Ui(
            "\nПовтор в совместимом режиме AES-GCM также не подтвердил вход.",
            "\nA retry in AES-GCM compatibility mode did not confirm authentication either.");
        throw new InvalidOperationException(Ui(
            "Не удалось подтвердить отдельный парольный вход. Ничего не очищено.\nПричина: ",
            "Independent password authentication could not be confirmed. Nothing was cleared.\nReason: ") + detail, last);
    }

    private static string DescribeConnectionFailure(Exception? exception)
    {
        // Only fixed descriptions and enum/type names are displayed. Never expose server text or credentials.
        if (exception == null) return Ui("Ошибка проверки SSH [SSH_CHECK_FAILED].", "SSH verification failed [SSH_CHECK_FAILED].");
        for (var current = exception; current != null; current = current.InnerException)
        {
            if (current is TimeoutException || current is SshOperationTimeoutException)
                return Ui("Истекло время ожидания проверочного SSH-соединения [SSH_TIMEOUT].",
                    "The verification SSH connection timed out [SSH_TIMEOUT].");
            if (current is System.Net.Sockets.SocketException socket)
                return Ui("Сетевая ошибка [SOCKET: ", "Network error [SOCKET: ") + socket.SocketErrorCode + "].";
            if (current is System.Security.Cryptography.CryptographicException)
                return Ui("Ошибка криптографической операции SSH [SSH_CRYPTO_ERROR].",
                    "An SSH cryptographic operation failed [SSH_CRYPTO_ERROR].");
        }
        if (SshTunnelService.IsMacError(exception))
            return Ui("Ошибка проверки целостности SSH-пакета [SSH_MAC_ERROR].",
                "SSH packet integrity verification failed [SSH_MAC_ERROR].");
        for (var current = exception; current != null; current = current.InnerException)
            if (current is SshConnectionException connection)
                return Ui("SSH-соединение прервано [SSH_DISCONNECT: ", "The SSH connection was interrupted [SSH_DISCONNECT: ") +
                    connection.DisconnectReason + "].";
        return Ui("Проверка не завершилась [", "Verification did not complete [") + exception.GetType().Name + "].";
    }

    internal static async Task<InstallationCleanupResult> ClearAsync(ConnectionProfile profile,
        SshKeyDeploymentRecord deployment, string password, InstallationPasswordProof proof, CancellationToken token)
    {
        // Reauthenticate immediately before changing any local record. Never rely on an open key session.
        var fresh = await VerifyPasswordAsync(profile, deployment, password, token, proof);
        await KeyStateWriteGate.Gate.WaitAsync(token);
        try
        {
            token.ThrowIfCancellationRequested();
            if (fresh.Scope != Scope(profile, deployment)) throw new InvalidOperationException(Ui("Профиль изменился. Повторите проверку.", "The profile changed. Repeat verification."));
            var result = Commit(profile, deployment, password, token);
            return result;
        }
        finally { KeyStateWriteGate.Gate.Release(); }
    }

    private static InstallationCleanupResult Commit(ConnectionProfile profile, SshKeyDeploymentRecord deployment, string password, CancellationToken token)
    {
        var profilePath = PortableStorage.ProfilesPath;
        var catalogPath = PortableStorage.SshKeyCatalogPath;
        // Strict reads: a damaged/missing document must never become an empty replacement.
        var profileBytes = File.ReadAllBytes(profilePath);
        var catalogBytes = File.ReadAllBytes(catalogPath);
        var profiles = JsonConvert.DeserializeObject<List<ConnectionProfile>>(Encoding.UTF8.GetString(profileBytes).TrimStart('\uFEFF'))
            ?? throw new InvalidDataException(Ui("Файл профилей повреждён.", "The profile file is invalid."));
        var catalog = JsonConvert.DeserializeObject<SshKeyCatalogDocument>(Encoding.UTF8.GetString(catalogBytes).TrimStart('\uFEFF'))
            ?? throw new InvalidDataException(Ui("Хранилище ключей повреждено.", "The key catalog is invalid."));
        var saved = profiles.SingleOrDefault(p => p.Id == profile.Id)
            ?? throw new InvalidOperationException(Ui("Сохранённый профиль не найден.", "The saved profile was not found."));
        var savedDeployment = catalog.Deployments.SingleOrDefault(d => d.Id == deployment.Id)
            ?? throw new InvalidOperationException(Ui("Установка уже удалена или изменена. Откройте хранилище заново.", "The installation was removed or changed. Reopen the catalog."));
        ValidateTarget(saved, savedDeployment);
        if (BindingStamp(saved) != BindingStamp(profile) ||
            JsonConvert.SerializeObject(savedDeployment) != JsonConvert.SerializeObject(deployment))
            throw new InvalidOperationException(Ui("Сохранённые сведения изменились. Ничего не очищено; откройте хранилище заново.",
                "Saved records changed. Nothing was cleared; reopen the catalog."));
        var key = catalog.Keys.SingleOrDefault(k => k.Id == deployment.KeyId)
            ?? throw new InvalidDataException(Ui("Запись ключа не найдена.", "The key record was not found."));
        var clearsCurrent = RefersToCurrentBinding(saved, savedDeployment, key);
        if (clearsCurrent) ClearBinding(saved, password);
        catalog.Deployments.Remove(savedDeployment);

        var id = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N");
        var backup = Path.Combine(PortableStorage.DataDirectory, "Backups", "installation-cleanup-" + id);
        var profileTemp = profilePath + "." + id + ".tmp";
        var catalogTemp = catalogPath + "." + id + ".tmp";
        var profileBackup = Path.Combine(backup, "profiles.json");
        var catalogBackup = Path.Combine(backup, "ssh-key-catalog.json");
        var profileCommitted = false;
        try
        {
            Directory.CreateDirectory(backup);
            File.WriteAllBytes(profileBackup, profileBytes);
            File.WriteAllBytes(catalogBackup, catalogBytes);
            File.WriteAllText(profileTemp, JsonConvert.SerializeObject(profiles, Formatting.Indented), new UTF8Encoding(false));
            File.WriteAllText(catalogTemp, JsonConvert.SerializeObject(catalog, Formatting.Indented), new UTF8Encoding(false));
            token.ThrowIfCancellationRequested();
            if (!File.ReadAllBytes(profilePath).SequenceEqual(profileBytes) || !File.ReadAllBytes(catalogPath).SequenceEqual(catalogBytes))
                throw new IOException(Ui("Файлы изменены другим окном или процессом. Очистка отменена.", "Another window or process changed the files. Cleanup was cancelled."));
            // Do not interrupt between the two replacements. Keep both original documents for recovery.
            File.Replace(profileTemp, profilePath, null);
            profileCommitted = true;
            try { File.Replace(catalogTemp, catalogPath, null); }
            catch
            {
                var restore = profilePath + "." + id + ".restore";
                File.WriteAllBytes(restore, profileBytes);
                try { File.Replace(restore, profilePath, null); profileCommitted = false; }
                finally { try { if (File.Exists(restore)) File.Delete(restore); } catch { } }
                throw;
            }
            if (clearsCurrent) ClearBinding(profile, password);
            return new InstallationCleanupResult { Catalog = catalog, BackupDirectory = backup, ProfileBindingCleared = clearsCurrent };
        }
        catch (Exception ex)
        {
            throw new IOException(profileCommitted
                ? Ui("Сохранение не завершено. Не продолжайте очистку; исходные сведения сохранены в: ", "Saving did not complete. Stop cleanup; original records are saved in: ") + backup
                : Ui("Очистка не сохранена. Исходные файлы сохранены; резервная копия: ", "Cleanup was not saved. Original records are preserved; backup: ") + backup, ex);
        }
        finally
        {
            try { if (File.Exists(profileTemp)) File.Delete(profileTemp); } catch { }
            try { if (File.Exists(catalogTemp)) File.Delete(catalogTemp); } catch { }
        }
    }

    internal static string BindingStamp(ConnectionProfile profile) => JsonConvert.SerializeObject(new
    {
        profile.Id, profile.SshHost, profile.SshPort, profile.Username, profile.TransportMode,
        profile.SshKeyId, profile.PrivateKeyPath, profile.ManagedSshAccess
    });

    internal static bool RefersToCurrentBinding(ConnectionProfile profile, SshKeyDeploymentRecord deployment, SshKeyRecord key)
    {
        var sameKey = profile.SshKeyId == key.Id;
        if (!sameKey && !string.IsNullOrWhiteSpace(profile.PrivateKeyPath))
        {
            try { sameKey = string.Equals(Path.GetFullPath(PortableStorage.ResolvePath(profile.PrivateKeyPath)),
                Path.GetFullPath(PortableStorage.ResolvePath(key.PrivateKeyPath)), StringComparison.OrdinalIgnoreCase); }
            catch { }
        }
        return sameKey && (string.IsNullOrWhiteSpace(deployment.KeyTag) || deployment.KeyTag == profile.ManagedSshAccess?.KeyTag);
    }

    internal static void ClearBinding(ConnectionProfile profile, string verifiedPassword)
    {
        // Keep all key material and other profiles. Reset only this profile's obsolete server-management metadata.
        var stored = ReadStoredPassword(profile);
        if (!profile.RememberSshPassword || string.IsNullOrEmpty(stored) || stored != verifiedPassword)
        {
            profile.RememberSshPassword = false;
            profile.ProtectedSshPassword = "";
            profile.PortableProtectedSshPassword = "";
        }
        profile.Authentication = AuthenticationMode.Password;
        profile.SshPassword = verifiedPassword;
        profile.PrivateKeyPath = "";
        profile.PrivateKeyPassphrase = "";
        profile.SshKeyId = "";
        profile.ManagedSshAccess = new ManagedSshAccessState { PasswordAuthenticationEnabled = true };
    }

    private static string Ui(string ru, string en) => LocalizationService.IsEnglish ? en : ru;
}
