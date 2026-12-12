using Fagomson.SshServer.Deploy.Core.Localization;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static class WindowsUserAccountActions
{
    public static void RequireTarget(string userName, string expectedSid, bool protectAccount = false)
    {
        WindowsManagerOwnership.RequireAccountAccess(expectedSid);
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new InvalidOperationException(DeployLanguage.Text(
                "Запустите менеджер с правами администратора.", "Run the manager as administrator."));
        var account = WindowsAccountService.GetLocalAccounts().SingleOrDefault(a =>
            a.Name.Equals(userName, StringComparison.OrdinalIgnoreCase));
        if (account is null || !account.Sid.Equals(expectedSid, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException(DeployLanguage.Text(
                "Учётная запись изменилась после выбора. Закройте окно и обновите список.",
                "The account changed after selection. Close this window and refresh the list."));
        if (account.ServiceAccount || (protectAccount && (account.BuiltIn ||
            WindowsUserSessionService.IsProtected(account.Name, account.Sid))))
            throw new InvalidOperationException(DeployLanguage.Text(
                "Это действие недоступно для текущей, встроенной или служебной учётной записи.",
                "This action is unavailable for the current, built-in or service account."));
    }

    public static void ResetPassword(string userName, string expectedSid, string password)
    {
        if (password.Length == 0 || password.Length > 256 || password.Contains('\0'))
            throw new ArgumentException(DeployLanguage.Text(
                "Введите непустой пароль длиной до 256 символов.", "Enter a nonempty password of up to 256 characters."));
        RequireTarget(userName, expectedSid, protectAccount: true);
        var value = new PasswordInfo { Password = Marshal.StringToHGlobalUni(password) };
        try
        {
            Check(SetPassword(null, userName, 1003, ref value, out _));
        }
        finally { Marshal.ZeroFreeGlobalAllocUnicode(value.Password); }
    }

    public static void SetEnabled(string userName, string expectedSid, bool enabled)
    {
        if (!enabled) WindowsManagerOwnership.RequireAccountDeletion(expectedSid);
        RequireTarget(userName, expectedSid, protectAccount: true);
        Check(NetUserGetInfo(null, userName, 1, out var buffer));
        uint flags;
        try { flags = Marshal.PtrToStructure<UserInfo>(buffer).Flags; }
        finally { NetApiBufferFree(buffer); }
        var desired = enabled ? flags & ~0x0002U : flags | 0x0002U;
        if (flags == desired) return;
        RequireTarget(userName, expectedSid, protectAccount: true);
        var value = new FlagsInfo { Flags = desired };
        Check(SetFlags(null, userName, 1008, ref value, out _));
    }

    private static void Check(uint result)
    {
        if (result != 0)
            throw new Win32Exception(unchecked((int)result), DeployLanguage.Text(
                "Windows отклонила изменение. Проверьте права и локальную политику паролей. Код: ",
                "Windows rejected the change. Check permissions and local password policy. Code: ") + result);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PasswordInfo { public IntPtr Password; }
    [StructLayout(LayoutKind.Sequential)]
    private struct FlagsInfo { public uint Flags; }
    [StructLayout(LayoutKind.Sequential)]
    private struct UserInfo
    {
        public IntPtr Name, Password;
        public uint PasswordAge, Privilege;
        public IntPtr HomeDirectory, Comment;
        public uint Flags;
        public IntPtr ScriptPath;
    }

    [DllImport("Netapi32.dll", EntryPoint = "NetUserSetInfo", CharSet = CharSet.Unicode)]
    private static extern uint SetPassword(string? server, string user, uint level, ref PasswordInfo info, out uint parameterError);
    [DllImport("Netapi32.dll", EntryPoint = "NetUserSetInfo", CharSet = CharSet.Unicode)]
    private static extern uint SetFlags(string? server, string user, uint level, ref FlagsInfo info, out uint parameterError);
    [DllImport("Netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserGetInfo(string? server, string user, uint level, out IntPtr buffer);
    [DllImport("Netapi32.dll")]
    private static extern uint NetApiBufferFree(IntPtr buffer);
}
