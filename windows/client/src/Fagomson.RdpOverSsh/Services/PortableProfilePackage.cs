using System.IO.Compression;
using Fagomson.RdpOverSsh.Models;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using System.Text;

namespace Fagomson.RdpOverSsh.Services;

public static class PortableProfilePackage
{
    private const long MaximumExtractedSize = 64L * 1024 * 1024;
    private const int MaximumEntries = 256;
    private const int MaximumProfileMetadataBytes = 1024 * 1024;
    private const int MaximumManifestBytes = 64 * 1024;

    internal sealed class Structure
    {
        internal List<ConnectionProfile> Profiles { get; set; } = new List<ConnectionProfile>();
        internal bool Legacy { get; set; }
    }

    // Only reads archive metadata and JSON. It does not extract or import private keys.
    internal static Structure InspectStructure(Stream source, CancellationToken token)
    {
        if (!source.CanSeek) throw new InvalidDataException("Не поддерживается чтение структуры ZIP.");
        if (source.Length <= 0 || source.Length > MaximumExtractedSize)
            throw new InvalidDataException("Недопустимый размер ZIP-комплекта.");
        using var archive = new ZipArchive(source, ZipArchiveMode.Read, true);
        return ValidateArchiveStructure(archive, token);
    }

    private static Structure ValidateArchiveStructure(ZipArchive archive, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (archive.Entries.Count == 0 || archive.Entries.Count > MaximumEntries)
            throw new InvalidDataException("Недопустимое количество файлов ZIP-комплекта.");
        var entries = new Dictionary<string, ZipArchiveEntry>(StringComparer.OrdinalIgnoreCase);
        long total = 0;
        foreach (var entry in archive.Entries)
        {
            token.ThrowIfCancellationRequested();
            total = checked(total + entry.Length);
            if (total > MaximumExtractedSize)
                throw new InvalidDataException("ZIP-комплект превышает допустимый размер.");
            var path = NormalizeArchivePath(entry.FullName);
            if (entries.ContainsKey(path))
                throw new InvalidDataException("ZIP-комплект содержит повторяющийся путь.");
            // Unix symbolic links are not package assets.
            if (((entry.ExternalAttributes >> 16) & 0xF000) == 0xA000)
                throw new InvalidDataException("ZIP-комплект содержит символическую ссылку.");
            entries.Add(path, entry);
        }

        var legacy = true;
        if (entries.TryGetValue("package.json", out var manifestEntry))
        {
            var manifest = ReadMetadata(manifestEntry, MaximumManifestBytes, token) as JObject;
            if (manifest == null) throw new InvalidDataException("Неверный манифест ZIP-комплекта.");
            var format = manifest.GetValue("Format", StringComparison.OrdinalIgnoreCase);
            var version = manifest.GetValue("Version", StringComparison.OrdinalIgnoreCase);
            if (format?.Type != JTokenType.String || version?.Type != JTokenType.Integer)
                throw new InvalidDataException("В манифесте отсутствует формат или версия.");
            var formatName = format.Value<string>();
            var formatVersion = version.Value<long>();
            if (formatName != ProductIdentity.ProfilePackageFormat &&
                formatName != ProductIdentity.LegacyProfilePackageFormat)
                throw new InvalidDataException("ZIP-комплект другого формата.");
            if (formatVersion < 1 || formatVersion > 2)
                throw new InvalidDataException("Версия ZIP-комплекта не поддерживается.");
            legacy = formatName == ProductIdentity.LegacyProfilePackageFormat || formatVersion == 1;
        }

        if (!entries.TryGetValue("profile.json", out var profileEntry))
            throw new InvalidDataException("В ZIP-комплекте не найден profile.json.");
        var json = ReadMetadata(profileEntry, MaximumProfileMetadataBytes, token);
        if (!(json is JArray array) || array.Count == 0 || array.Count > MaximumEntries ||
            array.Any(item => !(item is JObject)))
            throw new InvalidDataException("Неверный список профилей ZIP-комплекта.");
        var serializer = new JsonSerializer { TypeNameHandling = TypeNameHandling.None,
            MetadataPropertyHandling = MetadataPropertyHandling.Ignore, MaxDepth = 32 };
        var profiles = array.ToObject<List<ConnectionProfile>>(serializer)
            ?? throw new InvalidDataException("Не удалось прочитать профили ZIP-комплекта.");
        foreach (var profile in profiles)
        {
            token.ThrowIfCancellationRequested();
            if (profile.FormatVersion < 0 || profile.FormatVersion > ConnectionProfile.CurrentFormatVersion ||
                !Enum.IsDefined(typeof(ConnectionTransportMode), profile.TransportMode) ||
                !Enum.IsDefined(typeof(AuthenticationMode), profile.Authentication))
                throw new InvalidDataException("Версия или режим профиля не поддерживаются.");
            ValidateArchiveReference(profile.PrivateKeyPath, "Keys", entries,
                profile.TransportMode == ConnectionTransportMode.SshTunnel &&
                profile.Authentication == AuthenticationMode.PrivateKeyFile);
            ValidateArchiveReference(profile.BitviseSourceProfilePath, "BitviseProfiles", entries, false);
        }
        // Missing manifests are accepted only as legacy packages with the same safe profile/asset layout.
        return new Structure { Profiles = profiles, Legacy = legacy };
    }

    private static string NormalizeArchivePath(string path)
    {
        var normalized = path.Replace('\\', '/').TrimEnd('/');
        var parts = normalized.Split('/');
        if (string.IsNullOrWhiteSpace(normalized) || normalized.StartsWith("/", StringComparison.Ordinal) ||
            parts.Any(part => part.Length == 0 || part == "." || part == ".." ||
                part.IndexOf(':') >= 0 || part.IndexOf('\0') >= 0))
            throw new InvalidDataException("ZIP-комплект содержит небезопасный путь.");
        return normalized;
    }

    private static void ValidateArchiveReference(string path, string directory,
        Dictionary<string, ZipArchiveEntry> entries, bool required)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            if (required) throw new InvalidDataException("В ZIP-комплекте отсутствует закрытый SSH-ключ.");
            return;
        }
        var normalized = NormalizeArchivePath(path);
        if (!normalized.StartsWith(directory + "/", StringComparison.OrdinalIgnoreCase) ||
            !entries.TryGetValue(normalized, out var asset) || asset.Length <= 0 ||
            asset.FullName.EndsWith("/", StringComparison.Ordinal) || asset.FullName.EndsWith("\\", StringComparison.Ordinal))
            throw new InvalidDataException("В ZIP-комплекте недопустимая или отсутствующая ссылка на файл.");
    }

    private static JToken ReadMetadata(ZipArchiveEntry entry, int limit, CancellationToken token)
    {
        if (entry.Length <= 0 || entry.Length > limit)
            throw new InvalidDataException("Недопустимый размер метаданных ZIP-комплекта.");
        using var input = entry.Open();
        using var bytes = new MemoryStream();
        var buffer = new byte[8192];
        int count;
        while ((count = input.Read(buffer, 0, buffer.Length)) > 0)
        {
            token.ThrowIfCancellationRequested();
            if (bytes.Length + count > limit)
                throw new InvalidDataException("Метаданные ZIP-комплекта превышают допустимый размер.");
            bytes.Write(buffer, 0, count);
        }
        bytes.Position = 0;
        using var text = new StreamReader(bytes, new UTF8Encoding(false, true), true);
        using var reader = new JsonTextReader(text) { MaxDepth = 32, DateParseHandling = DateParseHandling.None };
        var value = JToken.Load(reader, new JsonLoadSettings {
            DuplicatePropertyNameHandling = DuplicatePropertyNameHandling.Error });
        while (reader.Read())
            if (reader.TokenType != JsonToken.Comment)
                throw new InvalidDataException("Лишние данные в метаданных ZIP-комплекта.");
        return value;
    }

    public static void Export(ConnectionProfile profile, string outputPath)
    {
        var temporaryRoot = Path.Combine(Path.GetTempPath(), ProductIdentity.Name, "ProfileExport", Guid.NewGuid().ToString("N"));
        var contentRoot = Path.Combine(temporaryRoot, "content");
        var temporaryZip = Path.Combine(temporaryRoot, "profile.zip");
        try
        {
            Directory.CreateDirectory(contentRoot);
            var copy = JsonConvert.DeserializeObject<ConnectionProfile>(JsonConvert.SerializeObject(profile))!;
            copy.PendingBitviseKey = null; // An unfinished local registration is not part of the exported key kit.
            copy.ProtectedRdpPassword = "";
            copy.ProtectedSshPassword = "";
            copy.PrivateKeyPassphrase = "";
            copy.FormatVersion = ConnectionProfile.CurrentFormatVersion;

            if (profile.TransportMode == ConnectionTransportMode.SshTunnel && profile.Authentication == AuthenticationMode.PrivateKeyFile)
            {
                var keySource = PortableStorage.ResolvePath(profile.PrivateKeyPath);
                if (string.IsNullOrWhiteSpace(keySource) || !File.Exists(keySource)) throw new FileNotFoundException("Не найден закрытый SSH-ключ для ZIP-пакета.", keySource);
                var keyDirectory = Path.Combine(contentRoot, "Keys"); Directory.CreateDirectory(keyDirectory);
                var keyTarget = Path.Combine(keyDirectory, Path.GetFileName(keySource)); File.Copy(keySource, keyTarget, true);
                if (File.Exists(keySource + ".pub")) File.Copy(keySource + ".pub", keyTarget + ".pub", true);
                copy.PrivateKeyPath = Path.Combine("Keys", Path.GetFileName(keyTarget));
            }
            else copy.PrivateKeyPath = "";

            var bitviseSource = profile.TransportMode == ConnectionTransportMode.SshTunnel ? PortableStorage.ResolvePath(profile.BitviseSourceProfilePath) : "";
            if (!string.IsNullOrWhiteSpace(bitviseSource) && File.Exists(bitviseSource))
            {
                var bitviseDirectory = Path.Combine(contentRoot, "BitviseProfiles"); Directory.CreateDirectory(bitviseDirectory);
                var bitviseTarget = Path.Combine(bitviseDirectory, Path.GetFileName(bitviseSource)); File.Copy(bitviseSource, bitviseTarget, true);
                copy.BitviseSourceProfilePath = Path.Combine("BitviseProfiles", Path.GetFileName(bitviseTarget));
            }
            else copy.BitviseSourceProfilePath = "";

            File.WriteAllText(Path.Combine(contentRoot, "profile.json"), JsonConvert.SerializeObject(new[] { copy }, Formatting.Indented));
            File.WriteAllText(Path.Combine(contentRoot, "package.json"), JsonConvert.SerializeObject(new { Format = ProductIdentity.ProfilePackageFormat, Version = 2 }, Formatting.Indented));
            Directory.CreateDirectory(temporaryRoot);
            ZipFile.CreateFromDirectory(contentRoot, temporaryZip, CompressionLevel.Optimal, false);
            File.Copy(temporaryZip, outputPath, true);
        }
        finally
        {
            try { if (Directory.Exists(temporaryRoot)) Directory.Delete(temporaryRoot, true); } catch { }
        }
    }

    public static async Task<List<ConnectionProfile>> ImportAsync(string packagePath)
    {
        var temporaryRoot = Path.Combine(Path.GetTempPath(), ProductIdentity.Name, "ProfileImport", Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(temporaryRoot);
            ExtractValidated(packagePath, temporaryRoot);
            var profilePath = Path.Combine(temporaryRoot, "profile.json");
            if (!File.Exists(profilePath)) throw new InvalidDataException("В ZIP-пакете не найден profile.json.");
            ValidateProfileReferences(profilePath, temporaryRoot);
            return await new ProfileStore().LoadFromFileAsync(profilePath);
        }
        finally
        {
            try { if (Directory.Exists(temporaryRoot)) Directory.Delete(temporaryRoot, true); } catch { }
        }
    }

    private static void ExtractValidated(string packagePath, string destinationRoot)
    {
        var destinationPrefix = Path.GetFullPath(destinationRoot).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase); long totalSize = 0;
        using (var archive = ZipFile.OpenRead(packagePath))
        {
            ValidateArchiveStructure(archive, CancellationToken.None);
            if (archive.Entries.Count > MaximumEntries) throw new InvalidDataException("В ZIP-пакете слишком много файлов.");
            foreach (var entry in archive.Entries)
            {
                totalSize = checked(totalSize + entry.Length); if (totalSize > MaximumExtractedSize) throw new InvalidDataException("ZIP-пакет профиля слишком большой.");
                var relative = entry.FullName.Replace('/', Path.DirectorySeparatorChar);
                if (string.IsNullOrWhiteSpace(relative) || Path.IsPathRooted(relative)) continue;
                var target = Path.GetFullPath(Path.Combine(destinationRoot, relative));
                if (!target.StartsWith(destinationPrefix, StringComparison.OrdinalIgnoreCase) || !seen.Add(target)) throw new InvalidDataException("ZIP-пакет содержит небезопасный или повторяющийся путь.");
                if (entry.FullName.EndsWith("/", StringComparison.Ordinal) || entry.FullName.EndsWith("\\", StringComparison.Ordinal)) { Directory.CreateDirectory(target); continue; }
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                using (var source = entry.Open()) using (var output = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None)) source.CopyTo(output);
            }
        }
    }

    private static void ValidateProfileReferences(string profilePath, string packageRoot)
    {
        var profiles = JsonConvert.DeserializeObject<List<ConnectionProfile>>(File.ReadAllText(profilePath)) ?? new List<ConnectionProfile>();
        if (profiles.Count == 0) throw new InvalidDataException("В ZIP-пакете нет профиля.");
        foreach (var profile in profiles)
        {
            ValidateAssetReference(profile.PrivateKeyPath, "Keys", packageRoot, profile.TransportMode == ConnectionTransportMode.SshTunnel && profile.Authentication == AuthenticationMode.PrivateKeyFile);
            ValidateAssetReference(profile.BitviseSourceProfilePath, "BitviseProfiles", packageRoot, false);
        }
    }

    private static void ValidateAssetReference(string relativePath, string expectedDirectory, string packageRoot, bool required)
    {
        if (string.IsNullOrWhiteSpace(relativePath)) { if (required) throw new InvalidDataException("В ZIP-пакете отсутствует закрытый SSH-ключ."); return; }
        if (Path.IsPathRooted(relativePath)) throw new InvalidDataException("ZIP-пакет содержит недопустимую ссылку на внешний файл.");
        var expectedPrefix = Path.GetFullPath(Path.Combine(packageRoot, expectedDirectory)).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var resolved = Path.GetFullPath(Path.Combine(packageRoot, relativePath));
        if (!resolved.StartsWith(expectedPrefix, StringComparison.OrdinalIgnoreCase) || !File.Exists(resolved)) throw new InvalidDataException("ZIP-пакет содержит недопустимую или отсутствующую ссылку на файл.");
    }
}
