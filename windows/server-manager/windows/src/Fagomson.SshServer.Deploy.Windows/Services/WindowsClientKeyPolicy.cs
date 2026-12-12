using Microsoft.Win32;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// A read-only projection for SSH users. No private state, package paths or key
// contents are published. A positive assignment persists for the lifetime of a SID.
internal static class WindowsClientKeyPolicy
{
    internal const string Path = @"SOFTWARE\Fagomson\SSHServerManager\ClientKeyPolicy";
    private const string Accounts = "Accounts";
    private const string System = "S-1-5-18";
    private const string Administrators = "S-1-5-32-544";
    private const string AuthenticatedUsers = "S-1-5-11";

    internal static void Publish(Func<(string Registration, string[] Managed)> read)
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var root = OpenPolicy(machine);
        Publish(root, read);
    }

    internal static void Publish(RegistryKey root, Func<(string Registration, string[] Managed)> read)
    {
        root.SetValue("ReadyRegistration", "", RegistryValueKind.String);
        var state = read();
        using var accounts = OpenAccounts(root);
        foreach (var sid in state.Managed.Distinct(StringComparer.OrdinalIgnoreCase))
            MarkManaged(accounts, sid);
        root.SetValue("ReadyRegistration", state.Registration, RegistryValueKind.String);
    }

    internal static void MarkManaged(IEnumerable<string> sids)
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var root = OpenPolicy(machine);
        using var accounts = OpenAccounts(root);
        foreach (var sid in sids.Distinct(StringComparer.OrdinalIgnoreCase))
            MarkManaged(accounts, sid);
    }

    private static RegistryKey OpenPolicy(RegistryKey machine)
    {
        return ProtectedKey(machine, Path, AuthenticatedUsers, RegistryRights.ReadKey);
    }

    private static RegistryKey OpenAccounts(RegistryKey root)
    {
        // SSH users can check this key's ACL, but cannot list the other accounts.
        return ProtectedKey(root, Accounts, AuthenticatedUsers, RegistryRights.ReadPermissions | RegistryRights.QueryValues);
    }

    private static void MarkManaged(RegistryKey accounts, string sid)
    {
        using var entry = ProtectedKey(accounts, new SecurityIdentifier(sid).Value, sid, RegistryRights.ReadKey);
        entry.SetValue("Managed", 1, RegistryValueKind.DWord);
    }

    private static RegistryKey ProtectedKey(RegistryKey parent, string name, string reader, RegistryRights rights)
    {
        using var created = parent.CreateSubKey(name, true) ?? throw new IOException("Cannot create the client key policy.");
        var key = parent.OpenSubKey(name, RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryRights.FullControl)
            ?? throw new IOException("Cannot open the client key policy.");
        try
        {
            const AccessControlSections sections = AccessControlSections.Owner | AccessControlSections.Access;
            if (!WindowsProtectedStorage.IsProtectedOwnershipAnchor(key.GetAccessControl(sections)))
                throw new UnauthorizedAccessException("The client key policy registry key is writable by an untrusted account.");
            var permissions = new RegistrySecurity();
            permissions.SetAccessRuleProtection(true, false);
            // Preserve a trusted owner provided by the Windows token.
            foreach (var sid in new[] { System, Administrators })
                permissions.AddAccessRule(new RegistryAccessRule(new SecurityIdentifier(sid), RegistryRights.FullControl,
                    InheritanceFlags.ContainerInherit, PropagationFlags.None, AccessControlType.Allow));
            permissions.AddAccessRule(new RegistryAccessRule(new SecurityIdentifier(reader), rights, AccessControlType.Allow));
            key.SetAccessControl(permissions);
            return key;
        }
        catch { key.Dispose(); throw; }
    }
}
