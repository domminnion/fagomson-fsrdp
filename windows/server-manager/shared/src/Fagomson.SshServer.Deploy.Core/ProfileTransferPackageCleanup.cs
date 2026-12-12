using System.IO.Compression;
using System.Text.Json;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Core;

public sealed record ProfileTransferCleanupResult(int RemovedCount, IReadOnlyList<string> Warnings)
{
    public bool RequiresRetry { get; init; }
}

public static class ProfileTransferPackageCleanup
{
    private const long MaximumArchiveSize = 64L * 1024 * 1024;
    private const int MaximumProfileSize = 1024 * 1024;

    public static ProfileTransferCleanupResult KeepLatest(
        string userHome, string currentPackagePath, string userName, string profileId)
    {
        var warnings = new List<string>();
        var removedCount = 0;
        try
        {
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            var home = Path.TrimEndingDirectorySeparator(Path.GetFullPath(userHome));
            if (string.Equals(home, Path.GetPathRoot(home), comparison))
                throw new InvalidDataException("A user home directory is required.");

            var directory = Path.Combine(home, "FSRDP-Profile-Transfer");
            var current = Path.GetFullPath(currentPackagePath);
            if (!string.Equals(Path.GetDirectoryName(current), directory, comparison))
                throw new InvalidDataException("The new package must belong to the user's transfer directory.");

            RequirePlainDirectoryTree(directory);
            var currentIdentity = ReadPackageIdentity(current);
            if (!string.Equals(currentIdentity.UserName, userName, comparison) ||
                !string.Equals(currentIdentity.ProfileId, profileId, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("The new package does not match the deployment.");

            // Ignore old endpoint values: reinstalling can change both the address and the port.
            var candidates = Directory.EnumerateFiles(directory, "*", SearchOption.TopDirectoryOnly)
                .Where(path => path.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                .Where(path => !string.Equals(Path.GetFullPath(path), current, comparison))
                .ToArray();

            foreach (var candidate in candidates)
            {
                var name = Path.GetFileName(candidate);
                try
                {
                    RequirePlainDirectoryTree(directory);
                    if (!string.Equals(Path.GetDirectoryName(Path.GetFullPath(candidate)), directory, comparison))
                        throw new InvalidDataException("A package is outside the transfer directory.");
                    var identity = ReadPackageIdentity(candidate);
                    if (!string.Equals(identity.UserName, userName, comparison))
                    {
                        warnings.Add(DeployLanguage.Text(
                            $"ZIP «{name}» оставлен: он относится к другому пользователю.",
                            $"ZIP '{name}' was kept: it belongs to another user."));
                        continue;
                    }

                    // Delete individual packages only, never directories or external/manual copies.
                    RequirePlainDirectoryTree(directory);
                    RequirePlainFile(current);
                    RequirePlainFile(candidate);
                    File.Delete(candidate);
                    removedCount++;
                }
                catch (Exception)
                {
                    warnings.Add(DeployLanguage.Text(
                        $"ZIP «{name}» не удалён: файл недоступен, является ссылкой или не распознан как комплект FSRDP. Проверьте папку передачи вручную.",
                        $"ZIP '{name}' was not removed: it is inaccessible, is a link, or is not a recognized FSRDP package. Review the transfer directory manually."));
                }
            }
        }
        catch (Exception)
        {
            warnings.Add(DeployLanguage.Text(
                "Очистка прежних ZIP-комплектов не выполнена: не удалось безопасно проверить новый комплект или папку передачи. Проверьте папку передачи вручную.",
                "Previous ZIP packages were not cleaned up: the new package or transfer directory could not be safely checked. Review the transfer directory manually."));
        }

        return new ProfileTransferCleanupResult(removedCount, warnings);
    }

    public static ProfileTransferCleanupResult RemoveAllForUser(string userHome, string userName)
    {
        var warnings = new List<string>();
        var removedCount = 0;
        var requiresRetry = false;
        try
        {
            if (string.IsNullOrWhiteSpace(userHome) || !Path.IsPathFullyQualified(userHome) ||
                string.IsNullOrWhiteSpace(userName))
                throw new InvalidDataException("A known user and absolute home directory are required.");

            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            var home = Path.TrimEndingDirectorySeparator(Path.GetFullPath(userHome));
            if (string.Equals(home, Path.GetPathRoot(home), comparison))
                throw new InvalidDataException("A user home directory is required.");

            var directory = Path.Combine(home, "FSRDP-Profile-Transfer");
            try
            {
                _ = File.GetAttributes(directory);
            }
            catch (FileNotFoundException)
            {
                return new ProfileTransferCleanupResult(0, warnings);
            }
            catch (DirectoryNotFoundException)
            {
                // Account removal may already have removed the user's home directory.
                return new ProfileTransferCleanupResult(0, warnings);
            }

            RequirePlainDirectoryTree(directory);
            var candidates = Directory.EnumerateFiles(directory, "*", SearchOption.TopDirectoryOnly)
                .Where(path => path.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                .ToArray();

            foreach (var candidate in candidates)
            {
                var name = Path.GetFileName(candidate);
                var matchedUser = false;
                try
                {
                    RequirePlainDirectoryTree(directory);
                    if (!string.Equals(Path.GetDirectoryName(Path.GetFullPath(candidate)), directory, comparison))
                        throw new InvalidDataException("A package is outside the transfer directory.");

                    var identity = ReadPackageIdentity(candidate);
                    if (!string.Equals(identity.UserName, userName, comparison))
                    {
                        warnings.Add(DeployLanguage.Text(
                            $"ZIP «{name}» оставлен: он относится к другому пользователю.",
                            $"ZIP '{name}' was kept: it belongs to another user."));
                        continue;
                    }

                    matchedUser = true;
                    // Old ports and profile IDs must not exclude packages from previous installations.
                    RequirePlainDirectoryTree(directory);
                    RequirePlainFile(candidate);
                    File.Delete(candidate);
                    removedCount++;
                }
                catch (Exception)
                {
                    // Unknown personal ZIPs are preserved without blocking removal of deployment state.
                    requiresRetry |= matchedUser || HasManagedPackageFileName(name);
                    warnings.Add(DeployLanguage.Text(
                        $"ZIP «{name}» не удалён: файл недоступен, является ссылкой или не распознан как комплект FSRDP. Проверьте папку передачи вручную.",
                        $"ZIP '{name}' was not removed: it is inaccessible, is a link, or is not a recognized FSRDP package. Review the transfer directory manually."));
                }
            }

            RequirePlainDirectoryTree(directory);
            if (!Directory.EnumerateFileSystemEntries(directory).Any())
                Directory.Delete(directory, recursive: false);
        }
        catch (Exception)
        {
            requiresRetry = true;
            warnings.Add(DeployLanguage.Text(
                "Очистка ZIP-комплектов не завершена: не удалось безопасно определить владельца или проверить папку передачи. Неизвестные пути не очищались.",
                "ZIP package cleanup is incomplete: the owner or transfer directory could not be safely checked. Unknown paths were not cleaned."));
        }

        return new ProfileTransferCleanupResult(removedCount, warnings) { RequiresRetry = requiresRetry };
    }

    private static bool HasManagedPackageFileName(string name)
    {
        const string prefix = "FSRDP-Profile-";
        var stem = Path.GetFileNameWithoutExtension(name);
        return stem.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
            Guid.TryParse(stem[prefix.Length..], out _);
    }

    private static (string UserName, string ProfileId) ReadPackageIdentity(string path)
    {
        RequirePlainFile(path);
        var file = new FileInfo(path);
        if (file.Length <= 0 || file.Length > MaximumArchiveSize)
            throw new InvalidDataException("Invalid package size.");

        using var archive = ZipFile.OpenRead(path);
        using var manifest = ReadJsonEntry(archive, "package.json", 16 * 1024);
        if (GetText(manifest.RootElement, "Format") != "FSRDP.ProfilePackage")
            throw new InvalidDataException("Unknown package format.");

        using var profiles = ReadJsonEntry(archive, "profile.json", MaximumProfileSize);
        if (profiles.RootElement.ValueKind != JsonValueKind.Array || profiles.RootElement.GetArrayLength() != 1)
            throw new InvalidDataException("A transfer package must contain one profile.");

        var profile = profiles.RootElement[0];
        var user = GetText(profile, "Username");
        var id = GetText(profile, "Id");
        var keyPath = GetText(profile, "PrivateKeyPath").Replace('\\', '/');
        if (string.IsNullOrWhiteSpace(user) || !Guid.TryParse(id, out _) || string.IsNullOrWhiteSpace(keyPath))
            throw new InvalidDataException("Incomplete package identity.");
        var key = archive.GetEntry(keyPath);
        if (key is null || key.Length <= 0 || key.Length > MaximumProfileSize)
            throw new InvalidDataException("The package private key is missing.");

        return (user, id);
    }

    private static JsonDocument ReadJsonEntry(ZipArchive archive, string name, int maximumSize)
    {
        var entry = archive.GetEntry(name);
        if (entry is null || entry.Length <= 0 || entry.Length > maximumSize)
            throw new InvalidDataException("Invalid package metadata.");
        var buffer = new byte[(int)entry.Length];
        using var stream = entry.Open();
        var offset = 0;
        while (offset < buffer.Length)
        {
            var count = stream.Read(buffer, offset, buffer.Length - offset);
            if (count == 0) throw new InvalidDataException("Truncated package metadata.");
            offset += count;
        }
        if (stream.ReadByte() != -1) throw new InvalidDataException("Oversized package metadata.");
        return JsonDocument.Parse(buffer, new JsonDocumentOptions { MaxDepth = 32 });
    }

    private static string GetText(JsonElement element, string name)
    {
        if (element.ValueKind != JsonValueKind.Object) return string.Empty;
        foreach (var property in element.EnumerateObject())
            if (string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase) &&
                property.Value.ValueKind == JsonValueKind.String)
                return property.Value.GetString() ?? string.Empty;
        return string.Empty;
    }

    private static void RequirePlainDirectoryTree(string path)
    {
        for (DirectoryInfo? directory = new DirectoryInfo(path); directory is not null; directory = directory.Parent)
        {
            if (!directory.Exists || directory.LinkTarget is not null ||
                (directory.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Linked or inaccessible transfer directory.");
        }
    }

    private static void RequirePlainFile(string path)
    {
        var file = new FileInfo(path);
        if (!file.Exists || file.LinkTarget is not null ||
            (file.Attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
            throw new IOException("Linked or inaccessible transfer file.");
    }
}
