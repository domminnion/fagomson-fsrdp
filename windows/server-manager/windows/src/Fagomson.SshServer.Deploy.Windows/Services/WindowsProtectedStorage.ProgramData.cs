using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static partial class WindowsProtectedStorage
{
    private const string AuthenticatedUsersSid = "S-1-5-11";
    private const uint DaclInformation = 4;
    private const uint OwnerInformation = 1;
    private const uint ProtectDacl = 0x80000000;
    private const uint UnprotectDacl = 0x20000000;
    private const string RepairKey = @"SOFTWARE\Fagomson\SSHServerManager\ProgramDataRepair";
    internal sealed record ProgramDataRepairReceipt(string Before, string After, string Parent);
    internal sealed record ProgramDataOwnerRepair(string Path, string Account, string Before);

    private static bool IsStandardDataRoot =>
        string.Equals(DataRoot, Path.Combine(Path.GetPathRoot(Environment.SystemDirectory)!, "ProgramData"),
            StringComparison.OrdinalIgnoreCase);

    private static void CheckOwnershipStorage(string ownershipDirectory, DirectorySecurity? preview = null,
        bool allowRegisteredDataRootOwner = false) =>
        DirectoryTree(ownershipDirectory, DataRoot, Trusted(), create: false, allowMissing: true, rootPreview: preview,
            allowRegisteredDataRootOwner: allowRegisteredDataRootOwner);

    internal static (string? Error, bool CanRepair) InspectOwnershipStorage(string ownershipDirectory)
    {
        try
        {
            CheckOwnershipStorage(ownershipDirectory, allowRegisteredDataRootOwner: true);
            return (null, false);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            if (!IsStandardDataRoot) return (error.Message, false);
            try
            {
                var current = new DirectoryInfo(DataRoot).GetAccessControl();
                var candidate = BuildProgramDataRepair(new RawSecurityDescriptor(current.GetSecurityDescriptorBinaryForm(), 0));
                if (candidate is null) return (error.Message, false);
                CheckOwnershipStorage(ownershipDirectory, DescribeDirectory(candidate));
                return (error.Message, true);
            }
            catch (Exception previewError) when (previewError is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                return (error.Message, false);
            }
        }
    }

    internal static void RepairOwnershipStorage(string ownershipDirectory)
    {
        if (!IsStandardDataRoot)
            throw new UnauthorizedAccessException("Automatic repair requires the standard Windows ProgramData directory.");
        RepairInheritedDelete(new DirectoryInfo(DataRoot), preview =>
            CheckOwnershipStorage(ownershipDirectory, preview), SaveProgramDataRepairReceipt);
    }

    internal static ProgramDataOwnerRepair? PlanProgramDataOwnerRepair(string ownershipDirectory, string actorSid)
    {
        // Windows 7 may use a different system owner. This repair is for Windows 10 and 11.
        if (!IsStandardDataRoot || !OperatingSystem.IsWindowsVersionAtLeast(10)) return null;
        using var handle = OpenPlainDirectory(DataRoot);
        var original = ReadDirectoryDescriptor(handle);
        if (original.Owner?.Value != actorSid || BuildProgramDataOwnerRepair(original) is not { } repaired)
            return null;
        CheckOwnershipStorage(ownershipDirectory, DescribeDirectory(repaired));
        return new(DataRoot, original.Owner.Translate(typeof(NTAccount)).Value, PackDescriptor(original));
    }

    internal static void ApplyProgramDataOwnerRepair(string ownershipDirectory, ProgramDataOwnerRepair plan, string actorSid)
    {
        if (!IsStandardDataRoot || !OperatingSystem.IsWindowsVersionAtLeast(10) || plan.Path != DataRoot)
            throw new UnauthorizedAccessException("ProgramData repair is available only for the standard local directory.");
        using var handle = OpenPlainDirectory(DataRoot);
        var original = ReadDirectoryDescriptor(handle);
        if (original.Owner?.Value != actorSid || PackDescriptor(original) != plan.Before ||
            BuildProgramDataOwnerRepair(original) is not { } repaired)
            throw new InvalidOperationException("ProgramData changed since the repair was proposed.");
        CheckOwnershipStorage(ownershipDirectory, DescribeDirectory(repaired));
        WriteVerifiedProgramDataPermissions(handle, original, repaired, DataRoot, changeOwner: true,
            () => { CheckOwnershipStorage(ownershipDirectory); SaveProgramDataRepairReceipt(original, ReadDirectoryDescriptor(handle)); });
    }

    internal static RawSecurityDescriptor? BuildProgramDataOwnerRepair(RawSecurityDescriptor original)
    {
        if (original.Owner is not { } owner || !owner.Value.StartsWith("S-1-5-21-", StringComparison.Ordinal) ||
            original.DiscretionaryAcl is not { } acl ||
            acl.Cast<GenericAce>().Any(ace => ace is not CommonAce { AceQualifier: AceQualifier.AccessAllowed, IsCallback: false }))
            return null;
        var direct = Enumerable.Range(0, acl.Count).Where(index =>
            acl[index] is CommonAce entry && entry.SecurityIdentifier == owner &&
            entry.AceFlags == AceFlags.None && entry.AccessMask == (int)FileSystemRights.FullControl).ToArray();
        if (direct.Length != 1) return null;
        var repaired = UnpackDescriptor(PackDescriptor(original));
        repaired.DiscretionaryAcl!.RemoveAce(direct[0]);
        repaired.Owner = new SecurityIdentifier(SystemSid);
        try
        {
            // Verify the root as another administrator would see it, without trusting the old owner.
            RequireSecurity(DescribeDirectory(repaired), new HashSet<string> { SystemSid, AdministratorsSid, TrustedInstallerSid },
                AncestorMutation, DataRoot);
        }
        catch (UnauthorizedAccessException) { return null; }
        return repaired;
    }

    // The caller fixes the path and validates the complete storage chain with the proposed
    // descriptor before writing. The final verification uses the actual directory ACL.
    private static void RepairInheritedDelete(DirectoryInfo directory, Action<DirectorySecurity?> validate,
        Action<RawSecurityDescriptor, RawSecurityDescriptor>? save = null)
    {
        using var handle = OpenPlainDirectory(directory.FullName);
        var original = ReadDirectoryDescriptor(handle);
        var repaired = BuildProgramDataRepair(original) ??
            throw new InvalidOperationException("The expected inherited ProgramData permission is no longer present.");
        validate(DescribeDirectory(repaired));
        WriteVerifiedProgramDataPermissions(handle, original, repaired, directory.FullName, changeOwner: false, () =>
        {
            validate(null);
            save?.Invoke(original, ReadDirectoryDescriptor(handle));
        });
    }

    private static void WriteVerifiedProgramDataPermissions(SafeFileHandle handle, RawSecurityDescriptor original,
        RawSecurityDescriptor repaired, string path, bool changeOwner, Action? afterWrite = null)
    {
        try
        {
            WriteDirectoryPermissions(handle, repaired, path, changeOwner, IsProtected(original) != IsProtected(repaired));
            if (!SameDirectoryPermissions(repaired, ReadDirectoryDescriptor(handle)))
                throw new IOException("Windows did not apply the expected ProgramData permissions.");
            afterWrite?.Invoke();
        }
        catch (Exception error)
        {
            try
            {
                var current = ReadDirectoryDescriptor(handle);
                if (!SameDirectoryPermissions(original, current))
                    WriteDirectoryPermissions(handle, original, path, changeOwner, IsProtected(current) != IsProtected(original));
                if (!SameDirectoryPermissions(original, ReadDirectoryDescriptor(handle)))
                    throw new IOException("Restored ProgramData permissions differ from the original.");
            }
            catch (Exception rollbackError)
            {
                throw new AggregateException(
                    "ProgramData repair failed and its original permissions could not be verified. " + rollbackError.Message,
                    error, rollbackError);
            }
            throw;
        }
    }

    private static SafeFileHandle OpenPlainDirectory(string path)
    {
        // MAXIMUM_ALLOWED suppresses the automatic propagation of ACEs to existing children.
        const uint maximumAllowed = 0x02000000, openDirectoryWithoutFollowingLinks = 0x02200000;
        var handle = OpenDirectory(path, maximumAllowed, 3, IntPtr.Zero, 3, openDirectoryWithoutFollowingLinks, IntPtr.Zero);
        try
        {
            if (handle.IsInvalid || !GetFileInformationByHandleEx(handle, 9, out var attributes, (uint)Marshal.SizeOf<AttributeTagInfo>()))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if ((attributes.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
                throw new IOException("Repair requires a plain directory.");
            return handle;
        }
        catch { handle.Dispose(); throw; }
    }

    private static string PackDescriptor(RawSecurityDescriptor descriptor)
    {
        var data = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(data, 0);
        return Convert.ToBase64String(data);
    }

    private static RawSecurityDescriptor UnpackDescriptor(string encoded) =>
        new(Convert.FromBase64String(encoded), 0);

    private static string ReadDataRootParent()
    {
        var parent = new DirectoryInfo(Path.GetDirectoryName(DataRoot)!);
        return PackDescriptor(new RawSecurityDescriptor(parent.GetAccessControl().GetSecurityDescriptorBinaryForm(), 0));
    }

    private static void SaveProgramDataRepairReceipt(RawSecurityDescriptor before, RawSecurityDescriptor after)
    {
        var parent = ReadDataRootParent();
        var original = PackDescriptor(before);
        var previous = ReadProgramDataRepairReceipt();
        if (previous is not null && !SameDirectoryPermissions(UnpackDescriptor(previous.Before), before))
        {
            VerifyProgramDataReceipt(previous, before, undo: false);
            original = previous.Before;
        }
        var receipt = new ProgramDataRepairReceipt(original, PackDescriptor(after), parent);
        VerifyProgramDataReceipt(receipt, after, undo: false);
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.CreateSubKey(RepairKey, writable: true) ?? throw new IOException("Cannot save the ProgramData rollback record.");
        key.SetValue("Permissions", JsonSerializer.Serialize(receipt), RegistryValueKind.String);
        key.Flush();
    }

    private static ProgramDataRepairReceipt? ReadProgramDataRepairReceipt()
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(RepairKey);
        if (key is null) return null;
        var text = key.GetValue("Permissions") as string;
        if (text is null || text.Length > 128 * 1024) throw new InvalidDataException("Invalid ProgramData rollback record.");
        return JsonSerializer.Deserialize<ProgramDataRepairReceipt>(text) ??
            throw new InvalidDataException("Missing ProgramData rollback record.");
    }

    internal static ProgramDataRepairReceipt? InspectProgramDataRepairForUninstall()
    {
        var receipt = ReadProgramDataRepairReceipt();
        if (receipt is null) return null;
        using var root = OpenPlainDirectory(DataRoot);
        VerifyProgramDataReceipt(receipt, ReadDirectoryDescriptor(root), undo: false);
        return receipt;
    }

    private static void VerifyProgramDataReceipt(ProgramDataRepairReceipt receipt, RawSecurityDescriptor current, bool undo)
    {
        var original = UnpackDescriptor(receipt.Before);
        var applied = UnpackDescriptor(receipt.After);
        var inheritedRepair = BuildProgramDataRepair(original);
        var ownerRepair = BuildProgramDataOwnerRepair(original);
        var candidates = new[] { inheritedRepair, ownerRepair,
            inheritedRepair is null ? null : BuildProgramDataOwnerRepair(inheritedRepair),
            ownerRepair is null ? null : BuildProgramDataRepair(ownerRepair) };
        if (!IsStandardDataRoot || !candidates.Any(candidate => candidate is not null && SameDirectoryPermissions(candidate, applied)) ||
            ReadDataRootParent() != receipt.Parent ||
            !SameDirectoryPermissions(undo ? original : applied, current))
            throw new InvalidOperationException("ProgramData or its parent permissions have changed since the panel repaired them.");
    }

    internal static void RestoreProgramDataRepairForUninstall(ProgramDataRepairReceipt receipt, bool undo)
    {
        var current = UnpackDescriptor(undo ? receipt.Before : receipt.After);
        var target = UnpackDescriptor(undo ? receipt.After : receipt.Before);
        var changeOwner = current.Owner != target.Owner;
        using var root = OpenPlainDirectory(DataRoot);
        VerifyProgramDataReceipt(receipt, ReadDirectoryDescriptor(root), undo);
        WriteVerifiedProgramDataPermissions(root, current, target, DataRoot, changeOwner);
    }

    internal static RawSecurityDescriptor? BuildProgramDataRepair(RawSecurityDescriptor original)
    {
        if (original.DiscretionaryAcl is null || IsProtected(original))
            return null;

        var bytes = new byte[original.BinaryLength];
        original.GetBinaryForm(bytes, 0);
        var repaired = new RawSecurityDescriptor(bytes, 0);
        var found = false;
        foreach (var entry in repaired.DiscretionaryAcl!)
        {
            // With deny, callback or object-specific ACEs, making inherited entries explicit can
            // change their ordering and effect. Limit repair to ordinary allow-only ACLs.
            if (entry is not CommonAce { AceQualifier: AceQualifier.AccessAllowed, IsCallback: false } ace)
                return null;
            if (ace.SecurityIdentifier.Value == AuthenticatedUsersSid && (ace.AceFlags & AceFlags.InheritOnly) == 0 &&
                ((FileSystemRights)ace.AccessMask & AncestorMutation) != 0)
            {
                if (found || ace.AceFlags != AceFlags.Inherited ||
                    ((FileSystemRights)ace.AccessMask & AncestorMutation) != FileSystemRights.Delete)
                    return null;
                ace.AccessMask &= ~(int)FileSystemRights.Delete;
                found = true;
            }
            ace.AceFlags &= ~AceFlags.Inherited;
        }
        if (!found) return null;
        repaired.SetFlags(repaired.ControlFlags | ControlFlags.DiscretionaryAclProtected);
        return repaired;
    }

    private static DirectorySecurity DescribeDirectory(RawSecurityDescriptor descriptor)
    {
        var binary = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(binary, 0);
        var result = new DirectorySecurity();
        result.SetSecurityDescriptorBinaryForm(binary, AccessControlSections.Access | AccessControlSections.Owner |
            AccessControlSections.Group);
        return result;
    }

    private static bool IsProtected(RawSecurityDescriptor descriptor) =>
        (descriptor.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0;

    private static bool SameDirectoryPermissions(RawSecurityDescriptor expected, RawSecurityDescriptor actual)
    {
        if (IsProtected(expected) != IsProtected(actual) || expected.Owner != actual.Owner ||
            expected.Group != actual.Group || actual.DiscretionaryAcl is null)
            return false;

        // Windows may coalesce identical allow entries when inherited rules become explicit.
        static Dictionary<(string, AceFlags), int> Rights(RawAcl acl)
        {
            var result = new Dictionary<(string, AceFlags), int>();
            foreach (CommonAce ace in acl)
            {
                var scope = (ace.SecurityIdentifier.Value, ace.AceFlags);
                result[scope] = result.GetValueOrDefault(scope) | ace.AccessMask;
            }
            return result;
        }
        if (actual.DiscretionaryAcl.Cast<GenericAce>().Any(ace =>
            ace is not CommonAce { AceQualifier: AceQualifier.AccessAllowed, IsCallback: false }))
            return false;
        var left = Rights(expected.DiscretionaryAcl!);
        var right = Rights(actual.DiscretionaryAcl);
        return left.Count == right.Count && left.All(rule =>
            right.TryGetValue(rule.Key, out var mask) && mask == rule.Value);
    }

    private static RawSecurityDescriptor ReadDirectoryDescriptor(SafeFileHandle handle)
    {
        var status = GetSecurityInfo(handle, 1, 3 | DaclInformation, out _, out _, out _, out _, out var descriptor);
        if (status != 0) throw new Win32Exception((int)status);
        try
        {
            var length = GetSecurityDescriptorLength(descriptor);
            if (length == 0 || length > 1024 * 1024)
                throw new IOException("Invalid ProgramData security descriptor.");
            var bytes = new byte[(int)length];
            Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            return new RawSecurityDescriptor(bytes, 0);
        }
        finally { LocalFree(descriptor); }
    }

    private static void WriteDirectoryPermissions(SafeFileHandle handle, RawSecurityDescriptor descriptor,
        string path, bool changeOwner, bool changeProtection)
    {
        var acl = descriptor.DiscretionaryAcl ?? throw new IOException("A directory DACL is required.");
        var bytes = new byte[acl.BinaryLength];
        acl.GetBinaryForm(bytes, 0);
        var flags = DaclInformation;
        if (changeProtection) flags |= IsProtected(descriptor) ? ProtectDacl : UnprotectDacl;
        var status = changeOwner ? WindowsKeyFileAccessScope.WithBackupAndRestore(() =>
        {
            var owner = descriptor.Owner ?? throw new IOException("ProgramData owner is required.");
            var sid = new byte[owner.BinaryLength];
            owner.GetBinaryForm(sid, 0);
            var pinned = GCHandle.Alloc(sid, GCHandleType.Pinned);
            try { return SetSecurityInfo(handle, 1, flags | OwnerInformation, pinned.AddrOfPinnedObject(), IntPtr.Zero, bytes, IntPtr.Zero); }
            finally { pinned.Free(); }
        }, path) : SetSecurityInfo(handle, 1, flags, IntPtr.Zero, IntPtr.Zero, bytes, IntPtr.Zero);
        if (status != 0) throw new Win32Exception((int)status);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AttributeTagInfo { public FileAttributes Attributes; public uint ReparseTag; }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle OpenDirectory(string path, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int infoClass,
        out AttributeTagInfo attributes, uint size);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityInfo(SafeFileHandle handle, int type, uint flags,
        out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport("advapi32.dll")]
    private static extern uint SetSecurityInfo(SafeFileHandle handle, int type, uint flags,
        IntPtr owner, IntPtr group, byte[] dacl, IntPtr sacl);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}
