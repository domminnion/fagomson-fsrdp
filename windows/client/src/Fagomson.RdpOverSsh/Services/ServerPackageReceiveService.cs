using System.IO;
using System.Security.Cryptography;
using Fagomson.RdpOverSsh.Models;
using Newtonsoft.Json;
using Renci.SshNet;

namespace Fagomson.RdpOverSsh.Services;

// Shared by the GUI and the console front end. No windows or console prompts here.
internal static class ServerPackageReceiveService
{
    internal const long MaximumBytes = 64L * 1024 * 1024;

    internal sealed class Presence
    {
        internal ServerProfilePresence State { get; set; }
        internal string Reason { get; set; } = "";
    }

    internal static Task<Presence> InspectPresenceAsync(SftpClient sftp, ConnectionProfile current,
        CancellationToken token)
    {
        return Task.Run(() =>
        {
            token.ThrowIfCancellationRequested();
            const string directory = "FSRDP-Profile-Transfer";
            if (!sftp.Exists(directory))
                return new Presence { State = ServerProfilePresence.Missing, Reason = "directory-missing" };
            var directoryAttributes = sftp.GetAttributes(directory);
            if (!directoryAttributes.IsDirectory || directoryAttributes.IsSymbolicLink)
                return new Presence { State = ServerProfilePresence.Invalid, Reason = "invalid-directory" };
            var files = sftp.ListDirectory(directory).Where(file =>
                !file.IsDirectory && file.Name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                .Take(2).ToArray();
            if (files.Length == 0)
                return new Presence { State = ServerProfilePresence.Missing, Reason = "package-missing" };
            if (files.Length != 1)
                return new Presence { State = ServerProfilePresence.Invalid, Reason = "multiple-packages" };
            var file = files[0];
            if (file.IsSymbolicLink || file.Length <= 0 || file.Length > MaximumBytes)
                return new Presence { State = ServerProfilePresence.Invalid, Reason = "invalid-package-file" };
            var before = sftp.GetAttributes(file.FullName);
            if (before.IsDirectory || before.IsSymbolicLink || before.Size <= 0 || before.Size > MaximumBytes)
                return new Presence { State = ServerProfilePresence.Invalid, Reason = "invalid-package-file" };
            try
            {
                PortableProfilePackage.Structure structure;
                using (var source = sftp.OpenRead(file.FullName))
                    structure = PortableProfilePackage.InspectStructure(source, token);
                ValidateProfile(structure.Profiles, current);
                token.ThrowIfCancellationRequested();
                var after = sftp.GetAttributes(file.FullName);
                if (after.IsDirectory || after.IsSymbolicLink || after.Size != before.Size ||
                    after.LastWriteTimeUtc != before.LastWriteTimeUtc)
                    return new Presence { State = ServerProfilePresence.Unknown, Reason = "package-changed" };
                return new Presence { State = ServerProfilePresence.Present,
                    Reason = structure.Legacy ? "valid-legacy-package" : "valid-package" };
            }
            catch (Exception error) when (error is InvalidDataException || error is JsonException ||
                error is System.Text.DecoderFallbackException || error is NotSupportedException ||
                error is OverflowException)
            {
                return new Presence { State = ServerProfilePresence.Invalid,
                    Reason = "invalid-structure-" + error.GetType().Name };
            }
        }, token);
    }

    internal sealed class Download
    {
        public string RemotePath { get; set; } = "";
        public string Digest { get; set; } = "";
        public ConnectionProfile Profile { get; set; } = new ConnectionProfile();
    }

    internal sealed class Result
    {
        public bool KeyReplaced { get; set; }
        public bool ServerCopyDeleted { get; set; }
        public string CleanupError { get; set; } = "";
    }

    internal static async Task<Download> DownloadAsync(SftpClient sftp, ConnectionProfile current,
        string destination, CancellationToken token)
    {
        const string directory = "FSRDP-Profile-Transfer";
        if (!await Task.Run(() => sftp.Exists(directory), token))
            throw new FileNotFoundException("На сервере нет папки передачи комплекта текущего пользователя.");
        var files = await Task.Run(() => sftp.ListDirectory(directory)
            .Where(file => !file.IsDirectory && !file.IsSymbolicLink &&
                file.Name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)).Take(2).ToArray(), token);
        if (files.Length != 1)
            throw new InvalidDataException("В папке выдачи должен быть ровно один ZIP-комплект. Найдено: " + files.Length + ".");
        var remote = files[0];
        if (remote.Length <= 0 || remote.Length > MaximumBytes)
            throw new InvalidDataException("Недопустимый размер ZIP-комплекта.");
        Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
        await Task.Run(() =>
        {
            using var input = sftp.OpenRead(remote.FullName);
            using var output = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            CopyBounded(input, output, token);
        }, token);
        token.ThrowIfCancellationRequested();
        // Validate the account and archive layout before any key is copied into local storage.
        using (var packageStream = File.OpenRead(destination))
            ValidateProfile(PortableProfilePackage.InspectStructure(packageStream, token).Profiles, current);
        var profiles = await PortableProfilePackage.ImportAsync(destination);
        var imported = ValidateProfile(profiles, current);
        using var source = File.OpenRead(destination);
        using var sha = SHA256.Create();
        return new Download { RemotePath = remote.FullName, Profile = imported,
            Digest = Convert.ToBase64String(sha.ComputeHash(source)) };
    }

    internal static ConnectionProfile ValidateProfile(IReadOnlyList<ConnectionProfile> profiles, ConnectionProfile current)
    {
        if (profiles.Count != 1) throw new InvalidDataException("Комплект должен содержать ровно один профиль.");
        var imported = profiles[0];
        if (imported.TransportMode != ConnectionTransportMode.SshTunnel ||
            imported.Authentication != AuthenticationMode.PrivateKeyFile ||
            string.IsNullOrWhiteSpace(imported.PrivateKeyPath))
            throw new InvalidDataException("Комплект не содержит SSH-профиль с закрытым ключом.");
        if (!string.Equals(imported.Username, current.Username, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Учётная запись комплекта не совпадает с текущим профилем.");
        return imported;
    }

    internal static void UseConnectedEndpoint(ConnectionProfile imported, ConnectionProfile current)
    {
        imported.SshHost = current.SshHost;
        imported.SshPort = current.SshPort;
        imported.Username = current.Username;
    }

    internal static string CurrentFingerprint(ConnectionProfile current)
    {
        // A sidecar or stale metadata must not cause a different private key to be kept.
        try { return SshLocalKeyService.OpenPrivateKeyInformation(current.PrivateKeyPath, current.PrivateKeyPassphrase).Fingerprint; }
        catch { return ""; }
    }

    internal static bool KeysMatch(string current, string incoming) =>
        !string.IsNullOrWhiteSpace(current) && !string.IsNullOrWhiteSpace(incoming) &&
        string.Equals(current.Trim(), incoming.Trim(), StringComparison.Ordinal);

    internal static ConnectionProfile Clone(ConnectionProfile source)
    {
        var clone = JsonConvert.DeserializeObject<ConnectionProfile>(JsonConvert.SerializeObject(source))!;
        clone.PrivateKeyPassphrase = source.PrivateKeyPassphrase;
        clone.SshPassword = source.SshPassword;
        clone.RdpPassword = source.RdpPassword;
        return clone;
    }

    private static void ApplyKey(ConnectionProfile target, ConnectionProfile imported, bool initializeRdpFromPackage)
    {
        target.Authentication = AuthenticationMode.PrivateKeyFile;
        target.PrivateKeyPath = imported.PrivateKeyPath;
        target.SshKeyId = imported.SshKeyId;
        target.PrivateKeyPassphrase = imported.PrivateKeyPassphrase;
        target.ManagedSshAccess = imported.ManagedSshAccess;
        if (!initializeRdpFromPackage) return;

        target.RdpEnabled = imported.RdpEnabled;
        target.DestinationHost = imported.DestinationHost;
        target.DestinationPort = imported.DestinationPort;
        target.RdpUsername = imported.RdpUsername;
        if (imported.RememberRdpPassword)
        {
            target.RememberRdpPassword = true;
            target.RdpPassword = imported.RdpPassword;
            target.ProtectedRdpPassword = imported.ProtectedRdpPassword;
            target.PortableCredentialKeyId = imported.PortableCredentialKeyId;
            target.PortableCredentialKey = imported.PortableCredentialKey;
            target.PortableProtectedRdpPassword = imported.PortableProtectedRdpPassword;
        }
    }

    internal static async Task<Result> CompleteAsync(ConnectionProfile current, ConnectionProfile imported,
        bool sameKey, Func<ConnectionProfile, CancellationToken, Task> verify,
        Func<ConnectionProfile, CancellationToken, Task> persist,
        Func<CancellationToken, Task> delete, CancellationToken token, bool initializeRdpFromPackage = false)
    {
        ValidateProfile(new[] { imported }, current);
        UseConnectedEndpoint(imported, current);
        token.ThrowIfCancellationRequested();
        await verify(imported, token);
        token.ThrowIfCancellationRequested();
        var candidate = Clone(current);
        if (!sameKey) ApplyKey(candidate, imported, initializeRdpFromPackage);
        // The caller must durably save the profile (and any requested export) before removal.
        await persist(candidate, token);
        if (!sameKey) ApplyKey(current, candidate, initializeRdpFromPackage);
        var result = new Result { KeyReplaced = !sameKey };
        try
        {
            token.ThrowIfCancellationRequested();
            await delete(token);
            result.ServerCopyDeleted = true;
        }
        catch (Exception error)
        {
            // Local commit succeeded. Report partial success instead of pretending nothing changed.
            result.CleanupError = error.Message;
        }
        return result;
    }

    internal static List<ConnectionProfile> ReadProfiles()
    {
        if (!File.Exists(PortableStorage.ProfilesPath)) return new List<ConnectionProfile>();
        if (new FileInfo(PortableStorage.ProfilesPath).Length > 16L * 1024 * 1024)
            throw new InvalidDataException("Список профилей слишком большой.");
        return JsonConvert.DeserializeObject<List<ConnectionProfile>>(File.ReadAllText(PortableStorage.ProfilesPath))
            ?? throw new InvalidDataException("Не удалось прочитать список профилей.");
    }

    internal static async Task PersistAsync(ConnectionProfile candidate, ConnectionProfile previous,
        bool sameKey, bool allowCreate, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var profiles = ReadProfiles();
        var matches = profiles.Where(item => item.Id == candidate.Id).ToArray();
        if (matches.Length > 1 || (matches.Length == 0 && !allowCreate))
            throw new InvalidDataException("Текущий профиль не найден однозначно. Серверная копия сохранена.");
        if (!sameKey)
        {
            var catalogStore = new SshKeyCatalogStore();
            var catalog = await catalogStore.LoadAsync();
            var oldKey = catalogStore.FindKey(catalog, previous.SshKeyId, previous.PrivateKeyPath);
            var changed = false;
            if (oldKey != null)
                foreach (var deployment in catalog.Deployments.Where(item =>
                    item.KeyId == oldKey.Id && item.ProfileId == previous.Id && item.Status != SshKeyDeploymentStatus.Revoked))
                { deployment.Status = SshKeyDeploymentStatus.Unknown; deployment.LastVerifiedUtc = null; changed = true; }
            if (changed) await catalogStore.SaveAsync(catalog);
        }
        if (matches.Length == 0) profiles.Add(candidate);
        else profiles[profiles.IndexOf(matches[0])] = candidate;
        token.ThrowIfCancellationRequested();
        await new ProfileStore().SaveAsync(profiles);
    }

    internal static async Task DeleteUnchangedAsync(SftpClient sftp, Download package, CancellationToken token)
    {
        await Task.Run(() =>
        {
            // A manager may have reissued the package while the confirmation was open.
            var attributes = sftp.GetAttributes(package.RemotePath);
            if (attributes.IsDirectory || attributes.IsSymbolicLink || attributes.Size > MaximumBytes)
                throw new IOException("Серверный комплект изменился. Копия оставлена на сервере.");
            var digest = ReadDigestAndClose(() => sftp.OpenRead(package.RemotePath), token);
            if (!string.Equals(package.Digest, digest, StringComparison.Ordinal))
                throw new IOException("Серверный комплект изменился. Новая копия не удалена.");
            token.ThrowIfCancellationRequested();
            sftp.DeleteFile(package.RemotePath);
        }, token);
    }

    internal static string ReadDigestAndClose(Func<Stream> open, CancellationToken token)
    {
        // Windows cannot remove the ZIP while our SFTP read handle is still open.
        // Keep ownership in this scope so disposal completes before DeleteFile.
        using var input = open();
        using var bytes = new MemoryStream();
        CopyBounded(input, bytes, token);
        bytes.Position = 0;
        using var sha = SHA256.Create();
        return Convert.ToBase64String(sha.ComputeHash(bytes));
    }

    private static void CopyBounded(Stream input, Stream output, CancellationToken token)
    {
        var buffer = new byte[32768];
        long total = 0;
        int count;
        while ((count = input.Read(buffer, 0, buffer.Length)) > 0)
        {
            token.ThrowIfCancellationRequested();
            total += count;
            if (total > MaximumBytes) throw new InvalidDataException("ZIP-комплект превышает 64 МиБ.");
            output.Write(buffer, 0, count);
        }
    }
}
