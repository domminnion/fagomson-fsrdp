using Fagomson.SshServer.Deploy.Core.Localization;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// This vault is deliberately outside user profiles and is never searched by the client.
internal static class WindowsPackageStorage
{
    public static string Root => Path.Combine(Environment.GetFolderPath(
        Environment.SpecialFolder.CommonApplicationData), "Fagomson", "SSHServerManager", "Packages");

    public static string AdministratorDirectory(string sid)
    {
        var identity = new SecurityIdentifier(sid);
        if (!identity.Value.Equals(sid, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Invalid account identity.");
        return Path.Combine(Root, identity.Value);
    }

    public static void RequirePlainPath(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal))
            throw new IOException("A local absolute path is required.");
        for (string? current = Path.GetFullPath(path); current is not null; current = Path.GetDirectoryName(current))
        {
            try
            {
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    throw new IOException(DeployLanguage.Text(
                        "Путь содержит ссылку. Операция с комплектом остановлена.",
                        "The path contains a link. The package operation was stopped."));
            }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }
        }
    }

    private static FileSecurity PrivateFileSecurity()
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(true, false);
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        security.SetOwner(administrators);
        security.AddAccessRule(new FileSystemAccessRule(administrators, FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl, AccessControlType.Allow));
        return security;
    }

    public static void CreateProtectedDirectory(string path)
    {
        RequirePlainPath(path);
        Directory.CreateDirectory(path);
        RequirePlainPath(path);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        security.SetOwner(administrators);
        foreach (var sid in new[] { administrators, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null) })
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(path).SetAccessControl(security);
    }

    public static FileStream AcquireMutationLock()
    {
        CreateProtectedDirectory(Root);
        var path = Path.Combine(Root, ".operation.lock");
        RequirePlainPath(path);
        try { return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
        catch (IOException)
        {
            throw new InvalidOperationException(DeployLanguage.Text(
                "Другая операция с ключами или комплектами ещё выполняется. Повторите после её завершения.",
                "Another key or package operation is still running. Retry when it finishes."));
        }
    }

    public static void PublishPrivatePackage(string source, string destination)
    {
        RequirePlainPath(source);
        RequirePlainPath(destination);
        using var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read);
        // Supply the protected ACL at creation, before any private key bytes are written.
        // A regular read/write FileStream handle cannot change a DACL or owner.
        using var output = new FileInfo(destination).Create(FileMode.CreateNew,
            FileSystemRights.Read | FileSystemRights.Write | FileSystemRights.Synchronize,
            FileShare.None, 4096, FileOptions.None, PrivateFileSecurity());
        input.CopyTo(output);
        output.Flush(true);
    }

    public static bool IsPackageName(string path)
    {
        var name = Path.GetFileName(path);
        const string prefix = "FSRDP-Profile-";
        return name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
            name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase) &&
            name.Length == prefix.Length + 32 + 4 &&
            Guid.TryParseExact(name.Substring(prefix.Length, 32), "N", out _);
    }

    private static HashSet<string> ActiveIds(string sid)
    {
        var profile = WindowsFsrdpProfileService.ReadProfileDirectory(sid);
        var userKeys = Path.GetFullPath(Path.Combine(profile, ".ssh", "authorized_keys"));
        var sharedKeys = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "ssh", "administrators_authorized_keys");
        var active = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var key in WindowsManagedKeyRegistry.GetMonitoringKeys().Where(k =>
                     k.UserSid.Equals(sid, StringComparison.OrdinalIgnoreCase)))
        {
            var path = Path.GetFullPath(key.AuthorizedKeysPath);
            if (!path.Equals(userKeys, StringComparison.OrdinalIgnoreCase) &&
                !path.Equals(sharedKeys, StringComparison.OrdinalIgnoreCase)) continue;
            RequirePlainPath(path);
            if (key.KeyTag.StartsWith("fsrdp:", StringComparison.OrdinalIgnoreCase) &&
                Guid.TryParseExact(key.KeyTag[6..], "N", out _) && File.Exists(path) &&
                File.ReadLines(path).Any(line => WindowsManagedKeyRegistry.LineHasTag(line, key.KeyTag)))
                active.Add(key.KeyTag[6..]);
        }
        return active;
    }

    public static IReadOnlyList<string> AvailableIn(string directory, string sid)
    {
        RequirePlainPath(directory);
        if (!Directory.Exists(directory)) return Array.Empty<string>();
        var ids = ActiveIds(sid);
        return Directory.EnumerateFiles(directory, "FSRDP-Profile-*.zip", SearchOption.TopDirectoryOnly)
            .Where(IsPackageName)
            .Where(path => ids.Contains(Path.GetFileNameWithoutExtension(path)["FSRDP-Profile-".Length..]))
            .Where(path => { RequirePlainPath(path); return true; })
            .OrderByDescending(File.GetLastWriteTimeUtc).ToArray();
    }

    internal static IReadOnlyList<string> MissingReserves(IEnumerable<string> transfer, IEnumerable<string> archived)
    {
        var archivedNames = archived.Select(Path.GetFileName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return transfer.Where(path => !archivedNames.Contains(Path.GetFileName(path))).ToArray();
    }

    // Only generated ZIP names within this SID's vault are eligible. Never recurse.
    public static int RemoveArchivedExcept(string sid, string? keepPath)
    {
        var directory = AdministratorDirectory(sid);
        RequirePlainPath(directory);
        if (!Directory.Exists(directory)) return 0;
        var removed = 0;
        foreach (var file in Directory.EnumerateFiles(directory, "*", SearchOption.TopDirectoryOnly).Where(IsPackageName))
        {
            if (keepPath is not null && Path.GetFullPath(file).Equals(Path.GetFullPath(keepPath), StringComparison.OrdinalIgnoreCase)) continue;
            if (!Path.GetDirectoryName(Path.GetFullPath(file))!.Equals(directory, StringComparison.OrdinalIgnoreCase))
                throw new IOException("Package is outside its vault.");
            RequirePlainPath(file);
            File.Delete(file);
            removed++;
        }
        return removed;
    }
}
