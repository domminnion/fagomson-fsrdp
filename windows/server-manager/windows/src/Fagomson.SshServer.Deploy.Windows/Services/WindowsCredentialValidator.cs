using Microsoft.Win32.SafeHandles;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static class WindowsCredentialValidator
{
    private const int Logon32LogonNetwork = 3;
    private const int Logon32ProviderDefault = 0;

    public static void ValidateExistingAdministrator(string accountName, string password) =>
        ValidateExistingUser(accountName, password, requireAdministrator: true);

    public static void ValidateExistingUser(string accountName, string password, bool requireAdministrator = false)
    {
        var (userName, domain) = SplitAccountName(accountName);
        if (!LogonUser(
                userName,
                domain,
                password,
                Logon32LogonNetwork,
                Logon32ProviderDefault,
                out var token))
        {
            var error = Marshal.GetLastWin32Error();
            throw new InvalidOperationException(GetFriendlyCredentialError(accountName, error));
        }

        using (token)
        using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
        {
            var isAdministrator = identity.Groups?.Any(group =>
                group is SecurityIdentifier sid &&
                sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) == true;
            if (requireAdministrator && !isAdministrator)
            {
                throw new InvalidOperationException(
                    $"Учётная запись {accountName} существует и пароль принят, но пользователь не входит в локальную группу Администраторы.");
            }
        }
    }

    private static (string UserName, string? Domain) SplitAccountName(string accountName)
    {
        var separator = accountName.IndexOf('\\');
        if (separator > 0 && separator < accountName.Length - 1)
        {
            return (accountName[(separator + 1)..], accountName[..separator]);
        }

        return accountName.Contains('@', StringComparison.Ordinal)
            ? (accountName, null)
            : (accountName, Environment.MachineName);
    }

    private static string GetFriendlyCredentialError(string accountName, int error)
    {
        return error switch
        {
            1326 => $"Учётная запись {accountName} не прошла проверку: имя пользователя или пароль неверны.",
            1330 => $"Срок действия пароля учётной записи {accountName} истёк.",
            1331 => $"Учётная запись {accountName} отключена.",
            1385 => $"Учётной записи {accountName} запрещён сетевой вход политикой Windows.",
            1909 => $"Учётная запись {accountName} заблокирована.",
            _ => $"Не удалось проверить учётную запись {accountName}: {new Win32Exception(error).Message} (код {error})."
        };
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LogonUser(
        string userName,
        string? domain,
        string password,
        int logonType,
        int logonProvider,
        out SafeAccessTokenHandle token);
}

