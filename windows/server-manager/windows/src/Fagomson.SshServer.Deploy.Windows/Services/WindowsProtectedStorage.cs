using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// A protected file must not be replaceable through any ancestor or writable by
// an untrusted identity. Shared ancestors may grant creation and attribute rights;
// those do not grant access to an existing child with a protected ACL. Ancestors
// must still prevent deletion, replacement and ACL takeover. The storage directory
// itself and its files require the stricter mutation check before any data is used.
internal static partial class WindowsProtectedStorage
{
    private const string SystemSid = "S-1-5-18";
    private const string AdministratorsSid = "S-1-5-32-544";
    private const string TrustedInstallerSid = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    private const FileSystemRights FileMutation = FileSystemRights.Write | FileSystemRights.Delete |
        FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership | FileSystemRights.DeleteSubdirectoriesAndFiles;
    private const FileSystemRights AncestorMutation = FileSystemRights.Delete | FileSystemRights.ChangePermissions |
        FileSystemRights.TakeOwnership | FileSystemRights.DeleteSubdirectoriesAndFiles;

    private static string DataRoot => LocalPath(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));

    private static string LocalPath(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal))
            throw new IOException("Protected storage requires a local absolute path.");
        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
    }

    private static HashSet<string> Trusted(string? additionalSid = null)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var current = identity.User?.Value ?? throw new UnauthorizedAccessException("Current account identity is unavailable.");
        var trusted = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { SystemSid, AdministratorsSid, TrustedInstallerSid, current };
        if (additionalSid is not null)
            trusted.Add(new SecurityIdentifier(additionalSid).Value);
        return trusted;
    }

    private static void RequireSecurity(FileSystemSecurity security, HashSet<string> trusted,
        FileSystemRights mutation, string path)
    {
        var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        if (owner is null || !trusted.Contains(owner.Value) || descriptor.DiscretionaryAcl is null)
            throw new UnauthorizedAccessException("Protected storage has an untrusted owner or unrestricted ACL: " + path);
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            // Explicit generic ACEs must not bypass the specific-rights mask.
            var rights = rule.FileSystemRights;
            if (((uint)rights & 0x10000000u) != 0) rights |= FileSystemRights.FullControl;
            if (((uint)rights & 0x40000000u) != 0) rights |= FileSystemRights.Write;
            if (rule.AccessControlType == AccessControlType.Allow &&
                (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 &&
                (rights & mutation) != 0 && !trusted.Contains(rule.IdentityReference.Value))
                throw new UnauthorizedAccessException("Protected storage can be modified by an untrusted identity: " +
                    path + " (" + rule.IdentityReference.Value + ").");
        }
    }

    private static DirectorySecurity DirectoryAcl()
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        security.SetOwner(new SecurityIdentifier(AdministratorsSid));
        foreach (var sid in new[] { AdministratorsSid, SystemSid })
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        return security;
    }

    private static FileSecurity FileAcl()
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(true, false);
        security.SetOwner(new SecurityIdentifier(AdministratorsSid));
        foreach (var sid in new[] { AdministratorsSid, SystemSid })
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid),
                FileSystemRights.FullControl, AccessControlType.Allow));
        return security;
    }

    internal static void RequireProgramDataSecurity(DirectorySecurity security, HashSet<string> trusted,
        FileSystemRights mutation, string path, Func<string, bool> isRegisteredPanelOwner)
    {
        var owner = security.GetOwner(typeof(SecurityIdentifier))?.Value;
        if (owner is not null && !trusted.Contains(owner) && isRegisteredPanelOwner(owner))
        {
            // Trust this SID on the shared root only; descendants keep the original checks.
            trusted = new HashSet<string>(trusted, trusted.Comparer) { owner };
        }
        RequireSecurity(security, trusted, mutation, path);
    }

    internal static bool IsProtectedOwnershipAnchor(RegistrySecurity security)
    {
        const int mutation = (int)(RegistryRights.SetValue | RegistryRights.CreateSubKey | RegistryRights.CreateLink |
            RegistryRights.Delete | RegistryRights.ChangePermissions | RegistryRights.TakeOwnership) |
            0x10000000 | 0x40000000; // GENERIC_ALL | GENERIC_WRITE
        static bool IsSystemIdentity(string sid) => sid is SystemSid or AdministratorsSid or TrustedInstallerSid;

        var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        return descriptor.Owner is { } owner && IsSystemIdentity(owner.Value) &&
            descriptor.DiscretionaryAcl is { } acl && acl.Cast<GenericAce>().All(ace =>
                (ace.AceFlags & AceFlags.InheritOnly) != 0 ||
                ace is QualifiedAce { AceQualifier: AceQualifier.AccessDenied } ||
                ace is QualifiedAce { AceQualifier: AceQualifier.AccessAllowed } allow &&
                    ((allow.AccessMask & mutation) == 0 || IsSystemIdentity(allow.SecurityIdentifier.Value)));
    }

    private static DirectoryInfo DirectoryTree(string path, string root, HashSet<string> trusted,
        bool create, bool installation = false, bool allowMissing = false, DirectorySecurity? rootPreview = null,
        string? dataRootActorSid = null, bool allowRegisteredDataRootOwner = true)
    {
        var full = LocalPath(path);
        var anchor = LocalPath(root);
        if (!full.Equals(anchor, StringComparison.OrdinalIgnoreCase) &&
            !full.StartsWith(anchor + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Path is outside the protected storage root.");
        var chain = new List<DirectoryInfo>();
        for (var item = new DirectoryInfo(full); item is not null; item = item.Parent) chain.Add(item);
        chain.Reverse();
        var inside = false;
        foreach (var item in chain)
        {
            var isRoot = item.FullName.Equals(anchor, StringComparison.OrdinalIgnoreCase);
            if (isRoot) inside = true;
            if (!item.Exists)
            {
                if (allowMissing && inside && !isRoot)
                {
                    try { _ = File.GetAttributes(item.FullName); }
                    catch (FileNotFoundException) { continue; }
                    catch (DirectoryNotFoundException) { continue; }
                    throw new IOException("Protected storage requires a directory: " + item.FullName);
                }
                if (!create || !inside || isRoot)
                    throw new DirectoryNotFoundException("Protected storage ancestor is missing: " + item.FullName);
                item.Create(DirectoryAcl());
                item.Refresh();
            }
            if ((item.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new UnauthorizedAccessException("Reparse point in protected storage: " + item.FullName);
            // ProgramData and intermediate shared directories can have the normal
            // Users Write ACE, including attributes. Never accept that ACE on the
            // actual storage directory or anywhere inside the installation payload.
            var mutation = (installation && inside) || item.FullName.Equals(full, StringComparison.OrdinalIgnoreCase)
                ? FileMutation : AncestorMutation;
            var security = isRoot && rootPreview is not null ? rootPreview : item.GetAccessControl();
            var trustedHere = isRoot && dataRootActorSid is not null ? Trusted(dataRootActorSid) : trusted;
            if (isRoot && !installation && allowRegisteredDataRootOwner)
                RequireProgramDataSecurity(security, trustedHere, mutation, item.FullName,
                    WindowsManagerOwnership.IsRegisteredProgramDataOwner);
            else
                RequireSecurity(security, trustedHere, mutation, item.FullName);
        }
        return new DirectoryInfo(full);
    }

    internal static void EnsureDirectory(string path, bool allowRegisteredDataRootOwner = true) =>
        DirectoryTree(path, DataRoot, Trusted(), true, allowRegisteredDataRootOwner: allowRegisteredDataRootOwner);

    internal static void RequireDirectory(string path, string? dataRootActorSid = null) =>
        DirectoryTree(path, DataRoot, Trusted(), false, dataRootActorSid: dataRootActorSid);

    private static void RequireFileMetadata(string path, HashSet<string> trusted)
    {
        var attributes = File.GetAttributes(path);
        if ((attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
            throw new UnauthorizedAccessException("Protected storage requires a regular non-linked file.");
        RequireSecurity(new FileInfo(path).GetAccessControl(), trusted, FileMutation, path);
    }

    internal static void RequireFile(string path, string? dataRootActorSid = null)
    {
        var full = LocalPath(path);
        DirectoryTree(Path.GetDirectoryName(full) ?? throw new IOException("File parent is unavailable."),
            DataRoot, Trusted(), false, dataRootActorSid: dataRootActorSid);
        RequireFileMetadata(full, Trusted());
    }

    internal static FileStream CreateFile(string path, FileOptions options = FileOptions.None, int bufferSize = 4096,
        string? dataRootActorSid = null)
    {
        var full = LocalPath(path);
        DirectoryTree(Path.GetDirectoryName(full) ?? throw new IOException("File parent is unavailable."),
            DataRoot, Trusted(), true, dataRootActorSid: dataRootActorSid);
        return new FileInfo(full).Create(FileMode.CreateNew,
            FileSystemRights.Read | FileSystemRights.Write | FileSystemRights.Synchronize,
            FileShare.None, bufferSize, options, FileAcl());
    }

    internal static FileStream OpenRead(string path, bool allowAtomicReplacement = false, string? dataRootActorSid = null)
    {
        RequireFile(path, dataRootActorSid);
        var stream = new FileStream(path, FileMode.Open, FileAccess.Read, allowAtomicReplacement ? FileShare.Read | FileShare.Delete : FileShare.Read,
            81920, FileOptions.Asynchronous | FileOptions.SequentialScan);
        try
        {
            // Validate both the named entry and the opened object before reading any bytes.
            RequireFile(path, dataRootActorSid);
            RequireSecurity(stream.GetAccessControl(), Trusted(), FileMutation, path);
            return stream;
        }
        catch { stream.Dispose(); throw; }
    }

    internal static void RequireInstallationPayload(string path, string actorSid)
    {
        var root = LocalPath(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        var full = LocalPath(path);
        if (full.Equals(root, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("A dedicated protected installation directory is required.");
        var trusted = Trusted(actorSid);
        var directory = DirectoryTree(full, root, trusted, false, installation: true);
        foreach (var file in directory.EnumerateFiles())
            if (file.Extension.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
                file.Extension.Equals(".dll", StringComparison.OrdinalIgnoreCase) ||
                file.Extension.Equals(".json", StringComparison.OrdinalIgnoreCase))
                RequireFileMetadata(file.FullName, trusted);
    }
}
