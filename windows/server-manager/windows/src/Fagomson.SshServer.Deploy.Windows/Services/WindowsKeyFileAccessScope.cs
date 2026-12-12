using Fagomson.SshServer.Deploy.Core.Localization;
using Microsoft.Win32.SafeHandles;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// A lease over the already validated authorized-key paths. Never changes ownership,
// never walks a profile recursively, and never grants access to unprivileged users.
internal sealed class WindowsKeyFileAccessScope : IDisposable
{
    private const uint ReadControlWriteDac = 0x00060000;
    private const uint BackupAndNoFollow = 0x02200000;
    private const uint DaclInformation = 4;
    private sealed record Entry(string Path, bool Directory, SafeFileHandle Handle, byte[] Original);
    private readonly List<Entry> _entries = new();
    private bool _allowAtomicReplacement;
    internal IReadOnlyDictionary<string, string> OriginalPermissions => _entries.ToDictionary(
        entry => entry.Path, entry => Convert.ToBase64String(entry.Original), StringComparer.OrdinalIgnoreCase);

    public static WindowsKeyFileAccessScope Open(IEnumerable<string> keyPaths, bool allowAtomicReplacement = false)
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new InvalidOperationException(DeployLanguage.Text(
                "Запустите менеджер с правами администратора.", "Run the manager as administrator."));
        var scope = new WindowsKeyFileAccessScope { _allowAtomicReplacement = allowAtomicReplacement };
        try
        {
            var paths = keyPaths.Select(Path.GetFullPath).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            foreach (var directory in paths.Select(path => Path.GetDirectoryName(path)!)
                .Distinct(StringComparer.OrdinalIgnoreCase))
                scope.Add(directory, directory: true);
            foreach (var path in paths) scope.Add(path, directory: false);
            return scope;
        }
        catch (Exception error)
        {
            try { scope.Restore(); }
            catch (Exception restoreError) { throw new AggregateException(
                "Key access preparation failed and the original permissions could not be fully restored.", error, restoreError); }
            finally { scope.Dispose(); }
            throw;
        }
    }

    private void Add(string path, bool directory)
    {
        WindowsPackageStorage.RequirePlainPath(path);
        var handle = OpenSecurityHandle(path, _allowAtomicReplacement && !directory);
        if (handle is null) return; // Only an actual FILE/PATH_NOT_FOUND means absent.
        try
        {
            if (!GetFileInformationByHandle(handle, out var info)) throw NativeError(path);
            if ((info.Attributes & 0x400U) != 0 ||
                ((info.Attributes & 0x10U) != 0) != directory ||
                (!directory && info.NumberOfLinks != 1))
                throw new IOException(DeployLanguage.Text(
                    "Файл ключей является ссылкой или имеет неожиданный тип: ",
                    "The key path is a link or has an unexpected type: ") + path);
            WindowsPackageStorage.RequirePlainPath(path);
            var entry = new Entry(path, directory, handle, ReadDescriptor(handle, path));
            _entries.Add(entry); // Track before the first ACL change, including partial failure.
            handle = null;
            Grant(entry);
        }
        finally { handle?.Dispose(); }
    }

    public void GrantForRollback()
    {
        var errors = new List<Exception>();
        foreach (var entry in _entries)
            try { Grant(entry); }
            catch (Exception error) { errors.Add(error); }
        if (errors.Count > 0) throw new AggregateException("Could not prepare key rollback access.", errors);
    }

    public void Restore(string? keepFile = null, IReadOnlySet<string>? removedFiles = null)
    {
        var errors = new List<Exception>();
        // Files first, then their directories. Keep the normal final ACL only for the
        // successfully installed current key file; every other lease is temporary.
        foreach (var entry in _entries.AsEnumerable().Reverse())
        {
            if (!entry.Directory && (removedFiles?.Contains(entry.Path) == true || keepFile is not null &&
                entry.Path.Equals(Path.GetFullPath(keepFile), StringComparison.OrdinalIgnoreCase))) continue;
            try
            {
                if (!_allowAtomicReplacement || entry.Directory) WriteDescriptor(entry.Handle, entry.Original, entry.Path);
                else
                {
                    WindowsPackageStorage.RequirePlainPath(entry.Path);
                    using var current = OpenSecurityHandle(entry.Path);
                    if (current is null) throw new IOException("A replaced original key file is missing: " + entry.Path);
                    if (!GetFileInformationByHandle(current, out var info)) throw NativeError(entry.Path);
                    if ((info.Attributes & 0x410U) != 0 || info.NumberOfLinks != 1)
                        throw new IOException("The replaced key path is not a plain file: " + entry.Path);
                    WriteDescriptor(current, entry.Original, entry.Path);
                }
            }
            catch (Exception error) { errors.Add(error); }
        }
        if (errors.Count > 0) throw new AggregateException("Could not restore original key permissions.", errors);
    }

    internal static string? ReadFilePermissions(string path)
    {
        WindowsPackageStorage.RequirePlainPath(path);
        using var handle = OpenSecurityHandle(path, allowAtomicReplacement: true);
        if (handle is null) return null;
        RequireOrdinaryFile(handle, path);
        return Convert.ToBase64String(ReadDescriptor(handle, path));
    }

    internal static void RestoreFilePermissions(string path, string permissions)
    {
        WindowsPackageStorage.RequirePlainPath(path);
        var saved = Convert.FromBase64String(permissions);
        var original = new RawSecurityDescriptor(saved, 0);
        using var handle = OpenSecurityHandle(path, allowAtomicReplacement: true) ??
            throw new IOException("The file to restore is missing: " + path);
        RequireOrdinaryFile(handle, path);
        var current = new RawSecurityDescriptor(ReadDescriptor(handle, path), 0);
        if (current.Owner == original.Owner && current.Group == original.Group)
        {
            WriteDescriptor(handle, saved, path);
            return;
        }

        // ReplaceFile preserves the destination DACL, but may leave the replacement
        // file's owner. Use restore privileges only for the already-validated file.
        WithBackupAndRestore(() =>
        {
            using var ownerHandle = CreateFile(path, ReadControlWriteDac | 0x00080000, 7U, IntPtr.Zero, 3,
                BackupAndNoFollow, IntPtr.Zero);
            if (ownerHandle.IsInvalid) throw NativeError(path);
            RequireOrdinaryFile(ownerHandle, path);
            WriteDescriptor(ownerHandle, saved, path, restoreIdentity: true);
            return true;
        }, path);
    }

    private static void RequireOrdinaryFile(SafeFileHandle handle, string path)
    {
        if (!GetFileInformationByHandle(handle, out var info)) throw NativeError(path);
        if ((info.Attributes & 0x410U) != 0 || info.NumberOfLinks != 1)
            throw new IOException("A plain key or configuration file is required: " + path);
    }

    private static void Grant(Entry entry)
    {
        var current = ReadDescriptor(entry.Handle, entry.Path);
        FileSystemSecurity security = entry.Directory ? new DirectorySecurity() : new FileSecurity();
        security.SetSecurityDescriptorBinaryForm(current, AccessControlSections.Access);
        foreach (var sid in new[] { WellKnownSidType.BuiltinAdministratorsSid, WellKnownSidType.LocalSystemSid })
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null),
                FileSystemRights.FullControl, InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow));
        WriteDescriptor(entry.Handle, security.GetSecurityDescriptorBinaryForm(), entry.Path);
    }

    private static SafeFileHandle? OpenSecurityHandle(string path, bool allowAtomicReplacement = false)
    {
        // Share ordinary content reads/writes, but not deletion/renaming while the lease
        // is active. The handle itself requests only security-descriptor access.
        var share = allowAtomicReplacement ? 7U : 3U;
        var handle = CreateFile(path, ReadControlWriteDac, share, IntPtr.Zero, 3, BackupAndNoFollow, IntPtr.Zero);
        if (!handle.IsInvalid) return handle;
        var error = Marshal.GetLastWin32Error();
        handle.Dispose();
        if (error is 2 or 3) return null;
        if (error != 5) throw new Win32Exception(error, "Cannot open key security: " + path);

        return WithBackupAndRestore(() =>
        {
            var privileged = CreateFile(path, ReadControlWriteDac, share, IntPtr.Zero, 3, BackupAndNoFollow, IntPtr.Zero);
            if (!privileged.IsInvalid) return privileged;
            var failure = Marshal.GetLastWin32Error();
            privileged.Dispose();
            if (failure is 2 or 3) return null;
            throw new Win32Exception(failure, DeployLanguage.Text(
                "Windows не предоставила административный доступ к файлу ключей: ",
                "Windows did not grant administrative access to the key file: ") + path);
        }, path);
    }

    internal static T WithBackupAndRestore<T>(Func<T> action, string path)
    {
        using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query | TokenAccessLevels.Duplicate);
        if (!DuplicateTokenEx(identity.AccessToken, 0x002E, IntPtr.Zero, 2, 2, out var token))
            throw NativeError(path);
        using (token)
        {
            EnablePrivilege(token, "SeBackupPrivilege");
            EnablePrivilege(token, "SeRestorePrivilege");
            return WindowsIdentity.RunImpersonated(token, action);
        }
    }

    private static void EnablePrivilege(SafeAccessTokenHandle token, string name)
    {
        if (!LookupPrivilegeValue(null, name, out var luid)) throw NativeError(name);
        var privileges = new TokenPrivileges { Count = 1, Luid = luid, Attributes = 2 };
        if (!AdjustTokenPrivileges(token, false, ref privileges, 0, IntPtr.Zero, IntPtr.Zero))
            throw NativeError(name);
        var error = Marshal.GetLastWin32Error();
        if (error != 0)
            throw new Win32Exception(error, DeployLanguage.Text(
                "Для работы с защищённым файлом ключей недоступна привилегия: ",
                "A privilege needed for the protected key file is unavailable: ") + name);
    }

    private static byte[] ReadDescriptor(SafeFileHandle handle, string path)
    {
        var code = GetSecurityInfo(handle, 1, DaclInformation | 3U, out _, out _, out _, out _, out var descriptor);
        if (code != 0) throw new Win32Exception(unchecked((int)code), "Cannot read key permissions: " + path);
        try
        {
            var size = GetSecurityDescriptorLength(descriptor);
            if (size == 0 || size > 1024 * 1024) throw new IOException("Invalid key security descriptor.");
            var result = new byte[checked((int)size)];
            Marshal.Copy(descriptor, result, 0, result.Length);
            return result;
        }
        finally { LocalFree(descriptor); }
    }

    private static void WriteDescriptor(SafeFileHandle handle, byte[] descriptor, string path, bool restoreIdentity = false)
    {
        var raw = new RawSecurityDescriptor(descriptor, 0);
        var flags = DaclInformation | ((raw.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0
            ? 0x80000000U : 0x20000000U);
        var acl = raw.DiscretionaryAcl;
        IntPtr memory = IntPtr.Zero;
        IntPtr owner = IntPtr.Zero, group = IntPtr.Zero;
        try
        {
            if (acl is not null)
            {
                var bytes = new byte[acl.BinaryLength];
                acl.GetBinaryForm(bytes, 0);
                memory = Marshal.AllocHGlobal(bytes.Length);
                Marshal.Copy(bytes, 0, memory, bytes.Length);
            }
            if (restoreIdentity)
            {
                owner = AllocateSid(raw.Owner);
                group = AllocateSid(raw.Group);
                flags |= 3;
            }
            // Null is used only when restoring an originally null DACL.
            var code = SetSecurityInfo(handle, 1, flags, owner, group, memory, IntPtr.Zero);
            if (code != 0) throw new Win32Exception(unchecked((int)code), "Cannot set key permissions: " + path);
        }
        finally
        {
            if (memory != IntPtr.Zero) Marshal.FreeHGlobal(memory);
            if (owner != IntPtr.Zero) Marshal.FreeHGlobal(owner);
            if (group != IntPtr.Zero) Marshal.FreeHGlobal(group);
        }
    }

    private static IntPtr AllocateSid(SecurityIdentifier? sid)
    {
        if (sid is null) throw new IOException("Original security identity is missing.");
        var bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        var pointer = Marshal.AllocHGlobal(bytes.Length);
        Marshal.Copy(bytes, 0, pointer, bytes.Length);
        return pointer;
    }

    private static Win32Exception NativeError(string context) =>
        new(Marshal.GetLastWin32Error(), "Windows key-access operation failed: " + context);

    public void Dispose()
    {
        foreach (var entry in _entries) entry.Handle.Dispose();
        _entries.Clear();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid { public uint Low; public int High; }
    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivileges { public uint Count; public Luid Luid; public uint Attributes; }
    [StructLayout(LayoutKind.Sequential)]
    private struct FileInformation
    {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime, LastAccessTime, LastWriteTime;
        public uint VolumeSerialNumber, SizeHigh, SizeLow, NumberOfLinks, IndexHigh, IndexLow;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation information);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DuplicateTokenEx(SafeAccessTokenHandle existing, uint access, IntPtr attributes,
        int impersonationLevel, int tokenType, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", EntryPoint = "LookupPrivilegeValueW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupPrivilegeValue(string? system, string name, out Luid luid);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle token,
        [MarshalAs(UnmanagedType.Bool)] bool disableAll, ref TokenPrivileges newState,
        uint bufferLength, IntPtr previousState, IntPtr returnLength);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityInfo(SafeFileHandle handle, int objectType, uint information,
        out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport("advapi32.dll")]
    private static extern uint SetSecurityInfo(SafeFileHandle handle, int objectType, uint information,
        IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}
