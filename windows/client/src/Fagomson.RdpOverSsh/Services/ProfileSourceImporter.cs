using System.IO.Compression;
using Fagomson.RdpOverSsh.Models;
using SharpCompress.Archives;
using SharpCompress.Readers;

namespace Fagomson.RdpOverSsh.Services;

public sealed class ProfileSourceImportResult
{
    public ProfileSourceImportResult(List<ConnectionProfile> profiles, string notice,
        bool rdpPasswordInputRequired = false, bool sshPasswordInputRequired = false)
    {
        Profiles = profiles;
        Notice = notice;
        RdpPasswordInputRequired = rdpPasswordInputRequired;
        SshPasswordInputRequired = sshPasswordInputRequired;
    }

    public List<ConnectionProfile> Profiles { get; }
    public string Notice { get; }
    public bool RdpPasswordInputRequired { get; }
    public bool SshPasswordInputRequired { get; }
}

public static class ProfileSourceImporter
{
    private const int MaximumEntries = 256;
    private const long MaximumExtractedSize = 64L * 1024 * 1024;

    public static async Task<ProfileSourceImportResult> ImportAsync(string sourcePath, string keyPassphrase = "")
    {
        if (Directory.Exists(sourcePath)) return await ImportDirectoryAsync(sourcePath, keyPassphrase, "папки");
        if (!File.Exists(sourcePath)) throw new FileNotFoundException("Источник профиля не найден.", sourcePath);

        var extension = Path.GetExtension(sourcePath).ToLowerInvariant();
        if (extension == ".tlp" || extension == ".bscp")
        {
            var result = BitviseProfileImporter.Import(sourcePath, keyPassphrase);
            return new ProfileSourceImportResult(new List<ConnectionProfile> { result.Profile }, result.Notice,
                result.RdpPasswordInputRequired, result.SshPasswordInputRequired);
        }
        if (extension == ".reg")
        {
            var result = PuttyProfileImporter.Import(sourcePath);
            return new ProfileSourceImportResult(result.Profiles, result.Notice,
                sshPasswordInputRequired: result.SshPasswordInputRequired);
        }
        if (extension == ".json")
            return new ProfileSourceImportResult(await new ProfileStore().LoadFromFileAsync(sourcePath), "Профиль FSRDP загружен из JSON.");
        if (extension == ".zip" && IsPortableProfilePackage(sourcePath))
            return new ProfileSourceImportResult(await PortableProfilePackage.ImportAsync(sourcePath),
                "ZIP-пакет FSRDP распакован: профиль и закрытый ключ готовы к работе.");
        if (extension == ".zip" || extension == ".rar" || extension == ".7z")
            return await ImportArchiveAsync(sourcePath, keyPassphrase);

        throw new InvalidDataException("Поддерживаются ZIP, RAR, 7z, JSON, профили Bitvise TLP/BSCP и экспортированные сеансы PuTTY REG.");
    }

    private static bool IsPortableProfilePackage(string path)
    {
        try
        {
            using (var archive = ZipFile.OpenRead(path))
                return archive.Entries.Any(x => x.FullName.Replace('\\', '/').Equals("package.json", StringComparison.OrdinalIgnoreCase));
        }
        catch { return false; }
    }

    private static async Task<ProfileSourceImportResult> ImportArchiveAsync(string archivePath, string keyPassphrase)
    {
        var temporaryRoot = Path.Combine(Path.GetTempPath(), ProductIdentity.Name, "ArchiveImport", Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(temporaryRoot);
            ExtractValidated(archivePath, temporaryRoot);
            var result = await ImportDirectoryAsync(temporaryRoot, keyPassphrase,
                Path.GetExtension(archivePath).TrimStart('.').ToUpperInvariant() + "-архива");
            return result;
        }
        finally
        {
            try { if (Directory.Exists(temporaryRoot)) Directory.Delete(temporaryRoot, true); } catch { }
        }
    }

    private static async Task<ProfileSourceImportResult> ImportDirectoryAsync(string directory, string keyPassphrase, string sourceName)
    {
        var files = Directory.GetFiles(directory, "*", SearchOption.AllDirectories);
        var json = files.Where(x => Path.GetFileName(x).Equals("profile.json", StringComparison.OrdinalIgnoreCase) ||
                                    Path.GetFileName(x).Equals("profiles.json", StringComparison.OrdinalIgnoreCase)).ToArray();
        if (json.Length == 1)
        {
            var profiles = await new ProfileStore().LoadFromFileAsync(json[0]);
            if (profiles.Count > 0)
                return new ProfileSourceImportResult(profiles, "Профиль FSRDP и связанные файлы загружены из " + sourceName + ".");
        }

        var bitvise = files.Where(x => x.EndsWith(".tlp", StringComparison.OrdinalIgnoreCase) ||
                                       x.EndsWith(".bscp", StringComparison.OrdinalIgnoreCase)).ToArray();
        if (bitvise.Length == 0)
        {
            var putty = files.Where(x => x.EndsWith(".reg", StringComparison.OrdinalIgnoreCase)).ToArray();
            if (putty.Length == 1)
            {
                var puttyResult = PuttyProfileImporter.Import(putty[0]);
                return new ProfileSourceImportResult(puttyResult.Profiles,
                    puttyResult.Notice + " Источник: " + sourceName + ".",
                    sshPasswordInputRequired: puttyResult.SshPasswordInputRequired);
            }
            if (putty.Length > 1)
                throw new InvalidDataException("В " + sourceName + " найдено несколько экспортов PuTTY REG. Импортируйте их по очереди.");
            throw new InvalidDataException("В " + sourceName + " не найден профиль FSRDP, Bitvise или экспорт PuTTY REG.");
        }
        if (bitvise.Length > 1)
            throw new InvalidDataException("В " + sourceName + " найдено несколько профилей Bitvise. Оставьте один профиль либо импортируйте файлы по очереди: " +
                                           string.Join(", ", bitvise.Take(5).Select(Path.GetFileName).ToArray()));

        var imported = BitviseProfileImporter.Import(bitvise[0], keyPassphrase);
        return new ProfileSourceImportResult(new List<ConnectionProfile> { imported.Profile },
            imported.Notice + " Источник: " + sourceName + ".", imported.RdpPasswordInputRequired,
            imported.SshPasswordInputRequired);
    }

    private static void ExtractValidated(string archivePath, string destinationRoot)
    {
        var destinationPrefix = Path.GetFullPath(destinationRoot).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long totalWritten = 0;
        var fileCount = 0;
        using (var archive = ArchiveFactory.OpenArchive(archivePath, new ReaderOptions()))
        {
            foreach (var entry in archive.Entries)
            {
                if (entry.IsDirectory) continue;
                if (++fileCount > MaximumEntries) throw new InvalidDataException("В архиве слишком много файлов.");
                var relative = (entry.Key ?? "").Replace('/', Path.DirectorySeparatorChar).Replace('\\', Path.DirectorySeparatorChar);
                if (string.IsNullOrWhiteSpace(relative) || Path.IsPathRooted(relative))
                    throw new InvalidDataException("Архив содержит недопустимый путь.");
                var target = Path.GetFullPath(Path.Combine(destinationRoot, relative));
                if (!target.StartsWith(destinationPrefix, StringComparison.OrdinalIgnoreCase) || !seen.Add(target))
                    throw new InvalidDataException("Архив содержит небезопасный или повторяющийся путь.");

                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                using (var input = entry.OpenEntryStream())
                using (var output = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    var buffer = new byte[81920];
                    int read;
                    while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        totalWritten = checked(totalWritten + read);
                        if (totalWritten > MaximumExtractedSize) throw new InvalidDataException("Распакованный архив слишком большой.");
                        output.Write(buffer, 0, read);
                    }
                }
            }
        }
        if (fileCount == 0) throw new InvalidDataException("Архив пуст.");
    }
}
