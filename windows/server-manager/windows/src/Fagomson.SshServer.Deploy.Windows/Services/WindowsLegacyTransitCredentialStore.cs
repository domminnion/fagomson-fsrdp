using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// The password is written directly from SecureString to the user's Windows vault.
// No password is serialized into settings, RDP files, logs or process arguments.
internal static class WindowsLegacyTransitCredentialStore
{
    private const uint Generic = 1, LocalMachine = 2;
    private const int NotFound = 1168, MaxSecretBytes = 2560;
    private static readonly object Gate = new();
    private static string T(string ru, string en) => WindowsLegacyShadowBridge.T(ru, en);
    internal sealed record State(string Account, bool Saved, bool Foreign,
        bool CanReplace = false, string? ReplacementStamp = null);

    private static (string Account, string Owner, string Sid) Identity()
    {
        if (Environment.OSVersion.Version != new Version(6, 1) &&
            !(Environment.OSVersion.Version.Major == 6 && Environment.OSVersion.Version.Minor == 1))
            throw new InvalidOperationException(T("Транзитный вход предназначен только для Windows 7.",
                "Transit logon is available only on Windows 7."));
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException(T("Требуются права администратора.", "Administrator rights are required."));
        var sid = identity.User!.Value;
        return (identity.Name, "Fagomson.W7.Transit:" + sid, sid);
    }

    private static string Target(int port)
    {
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        return "TERMSRV/127.0.0.2" + (port == 3389 ? "" : ":" + port);
    }

    internal static string PolicyBlockReason()
    {
        const string path = @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var policy = machine.OpenSubKey(path);
        using var user = Registry.CurrentUser.OpenSubKey(path);
        if (WindowsLegacyShadowBridge.ReadDword(policy, "DisablePasswordSaving") == 1 ||
            WindowsLegacyShadowBridge.ReadDword(user, "DisablePasswordSaving") == 1)
            return T("Политика Windows запрещает сохранение паролей RDP. Используйте штатное окно входа.",
                "Windows policy prohibits saving RDP passwords. Use the native logon window.");
        using var listener = machine.OpenSubKey(WindowsLegacyShadowBridge.TerminalPath + @"\WinStations\RDP-Tcp");
        if (WindowsLegacyShadowBridge.ReadDword(policy, "fPromptForPassword") == 1 ||
            WindowsLegacyShadowBridge.ReadDword(user, "fPromptForPassword") == 1 ||
            WindowsLegacyShadowBridge.ReadDword(listener, "fPromptForPassword") == 1)
            return T("Windows требует ручной ввод пароля при входе RDP. Политика не изменяется.",
                "Windows requires a password prompt for RDP logon. The policy is not changed.");
        return "";
    }

    internal static State Inspect(int port)
    {
        var identity = Identity();
        lock (Gate)
        {
            return Read(Target(port), credential =>
            {
                var owned = credential.Type == Generic && credential.Persist == LocalMachine &&
                    Marshal.PtrToStringUni(credential.Comment) == identity.Owner &&
                    string.Equals(Marshal.PtrToStringUni(credential.UserName), identity.Account, StringComparison.OrdinalIgnoreCase) &&
                    credential.CredentialBlob != IntPtr.Zero && credential.CredentialBlobSize is > 0 and <= MaxSecretBytes &&
                    credential.CredentialBlobSize % 2 == 0;
                var replaceable = !owned && credential.Type == Generic &&
                    SameAdministrator(Marshal.PtrToStringUni(credential.UserName), identity.Account, identity.Sid) &&
                    credential.CredentialBlobSize <= MaxSecretBytes &&
                    (credential.CredentialBlobSize == 0 || credential.CredentialBlob != IntPtr.Zero);
                return new State(identity.Account, owned, !owned, replaceable,
                    replaceable ? ReplacementStamp(credential) : null);
            }) ?? new State(identity.Account, false, false);
        }
    }

    internal static bool CanAutoLogin(int port) => PolicyBlockReason().Length == 0 && Inspect(port).Saved;

    internal static void Save(int port, SecureString password, string? replacementApproval = null)
    {
        var identity = Identity();
        var reason = PolicyBlockReason();
        if (reason.Length != 0) throw new InvalidOperationException(reason);
        var bytes = checked(password.Length * 2);
        if (bytes is <= 0 or > MaxSecretBytes)
            throw new ArgumentException(T("Введите непустой пароль допустимой длины.", "Enter a nonempty password of a supported length."));
        var replaced = false;
        lock (Gate)
        {
            // Re-read after the UI confirmation; approval is tied to this exact record.
            var existing = Inspect(port);
            if (existing.Foreign)
            {
                if (!existing.CanReplace) throw ForeignCredential();
                if (replacementApproval is null)
                    throw new InvalidOperationException(T(
                        "Для замены существующей записи этого администратора требуется отдельное подтверждение.",
                        "Replacing this administrator's existing credential requires explicit confirmation."));
                if (!string.Equals(existing.ReplacementStamp, replacementApproval, StringComparison.Ordinal))
                    throw new InvalidOperationException(T(
                        "Сохранённая запись изменилась после подтверждения. Повторите сохранение.",
                        "The saved credential changed after confirmation. Save again."));
                replaced = true;
            }
            var target = IntPtr.Zero;
            var owner = IntPtr.Zero;
            var account = IntPtr.Zero;
            var secret = IntPtr.Zero;
            try
            {
                target = Marshal.StringToCoTaskMemUni(Target(port));
                owner = Marshal.StringToCoTaskMemUni(identity.Owner);
                account = Marshal.StringToCoTaskMemUni(identity.Account);
                secret = Marshal.SecureStringToGlobalAllocUnicode(password);
                var credential = new Credential { Type = Generic, TargetName = target, Comment = owner,
                    CredentialBlobSize = (uint)bytes, CredentialBlob = secret, Persist = LocalMachine, UserName = account };
                if (!CredWriteW(ref credential, 0)) throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            finally
            {
                if (secret != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(secret);
                if (account != IntPtr.Zero) Marshal.FreeCoTaskMem(account);
                if (owner != IntPtr.Zero) Marshal.FreeCoTaskMem(owner);
                if (target != IntPtr.Zero) Marshal.FreeCoTaskMem(target);
            }
        }
        WindowsManagerAudit.Write("session.shadow.transit.credentials", replaced ? "replaced-existing" : "saved");
    }

    internal static void Forget(int port)
    {
        lock (Gate)
        {
            var state = Inspect(port);
            if (state.Foreign) throw ForeignCredential();
            if (!state.Saved) return;
            if (!CredDeleteW(Target(port), Generic, 0))
            {
                var error = Marshal.GetLastWin32Error();
                if (error != NotFound) throw new Win32Exception(error);
            }
        }
        WindowsManagerAudit.Write("session.shadow.transit.credentials", "forgotten");
    }

    private static InvalidOperationException ForeignCredential() => new(T(
        "Для локального адреса RDP сохранена запись другой или неподтверждённой учётной записи. Менеджер не заменяет и не удаляет её. Проверьте диспетчер учётных данных Windows.",
        "The local RDP address has credentials for another or unverified account. The manager will not replace or delete them. Check Windows Credential Manager."));

    private static bool SameAdministrator(string? account, string currentAccount, string currentSid)
    {
        if (string.IsNullOrWhiteSpace(account) || account.Length > 513 || account.Any(char.IsControl)) return false;
        var qualified = account.StartsWith(@".\", StringComparison.Ordinal)
            ? Environment.MachineName + account[1..]
            : !account.Contains('\\') && !account.Contains('@') ? Environment.MachineName + "\\" + account : account;
        // Avoid looking up unrelated domains or adopting a similarly named account.
        if (!string.Equals(qualified, currentAccount, StringComparison.OrdinalIgnoreCase)) return false;
        try
        {
            var sid = (SecurityIdentifier)new NTAccount(qualified).Translate(typeof(SecurityIdentifier));
            return string.Equals(sid.Value, currentSid, StringComparison.Ordinal);
        }
        catch (SystemException) { return false; }
    }

    // Kept only in memory while the confirmation dialog is open. Never log it.
    private static string ReplacementStamp(Credential credential)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (var value in new[] { Marshal.PtrToStringUni(credential.TargetName),
            Marshal.PtrToStringUni(credential.UserName), Marshal.PtrToStringUni(credential.Comment) })
        {
            var bytes = Encoding.Unicode.GetBytes(value ?? "");
            hash.AppendData(BitConverter.GetBytes(bytes.Length));
            hash.AppendData(bytes);
        }
        hash.AppendData(BitConverter.GetBytes(credential.Flags));
        hash.AppendData(BitConverter.GetBytes(credential.Type));
        hash.AppendData(BitConverter.GetBytes(credential.LastWritten));
        hash.AppendData(BitConverter.GetBytes(credential.Persist));
        hash.AppendData(BitConverter.GetBytes(credential.AttributeCount));
        hash.AppendData(BitConverter.GetBytes(credential.CredentialBlobSize));
        var secret = new byte[checked((int)credential.CredentialBlobSize)];
        try
        {
            if (secret.Length != 0) Marshal.Copy(credential.CredentialBlob, secret, 0, secret.Length);
            hash.AppendData(secret);
            return Convert.ToHexString(hash.GetHashAndReset());
        }
        finally { CryptographicOperations.ZeroMemory(secret); }
    }

    private static TResult? Read<TResult>(string target, Func<Credential, TResult> inspect) where TResult : class
    {
        if (!CredReadW(target, Generic, 0, out var pointer))
        {
            var error = Marshal.GetLastWin32Error();
            if (error == NotFound) return null;
            throw new Win32Exception(error);
        }
        Credential credential = default;
        try
        {
            credential = Marshal.PtrToStructure<Credential>(pointer);
            return inspect(credential);
        }
        finally
        {
            if (credential.CredentialBlob != IntPtr.Zero && credential.CredentialBlobSize <= MaxSecretBytes)
                for (var index = 0; index < credential.CredentialBlobSize; index++)
                    Marshal.WriteByte(credential.CredentialBlob, index, 0);
            CredFree(pointer);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Credential
    {
        internal uint Flags, Type;
        internal IntPtr TargetName, Comment;
        internal long LastWritten;
        internal uint CredentialBlobSize;
        internal IntPtr CredentialBlob;
        internal uint Persist, AttributeCount;
        internal IntPtr Attributes, TargetAlias, UserName;
    }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CredReadW(string target, uint type, uint flags, out IntPtr credential);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CredWriteW(ref Credential credential, uint flags);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CredDeleteW(string target, uint type, uint flags);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern void CredFree(IntPtr credential);
}
