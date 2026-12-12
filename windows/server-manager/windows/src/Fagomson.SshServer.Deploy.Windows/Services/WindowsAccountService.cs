using Microsoft.Win32;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static class WindowsAccountService
{
    private const uint NerrSuccess = 0;
    private const uint NerrUserNotFound = 2221;
    private const uint NerrUserExists = 2224;
    private const uint ErrorMemberInAlias = 1378;
    private const uint UserPrivUser = 1;
    private const uint UfScript = 0x0001;
    private const uint UfNormalAccount = 0x0200;
    private const uint UfDontExpirePassword = 0x10000;
    private const uint LgIncludeIndirect = 0x0001;
    private const uint MaxPreferredLength = uint.MaxValue;

    public static string GetInteractiveUserName()
    {
        var buffer = IntPtr.Zero;
        try
        {
            using var process = System.Diagnostics.Process.GetCurrentProcess();
            if (WTSQuerySessionInformation(IntPtr.Zero, process.SessionId, 5, out buffer, out var bytes) &&
                bytes > sizeof(char))
                return Marshal.PtrToStringUni(buffer) ?? Environment.UserName;
        }
        finally
        {
            if (buffer != IntPtr.Zero) WTSFreeMemory(buffer);
        }
        return Environment.UserName;
    }

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSQuerySessionInformation(
        IntPtr server, int sessionId, int infoClass, out IntPtr buffer, out int bytesReturned);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr memory);

    public static IReadOnlyList<string> GetUsersWithReadyProfiles()
    {
        var users = new List<string>();
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var profileList = baseKey.OpenSubKey(
            @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",
            writable: false);
        if (profileList is null)
        {
            return users;
        }

        var localPrefix = Environment.MachineName + "\\";
        foreach (var sidValue in profileList.GetSubKeyNames())
        {
            try
            {
                var sid = new SecurityIdentifier(sidValue);
                var account = (NTAccount)sid.Translate(typeof(NTAccount));
                if (!account.Value.StartsWith(localPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var userName = account.Value[localPrefix.Length..];
                var profileDirectory = WindowsFsrdpProfileService.ReadProfileDirectory(sidValue);
                if (Directory.Exists(profileDirectory) && AccountExists(userName))
                {
                    users.Add(userName);
                }
            }
            catch
            {
                // Ignore stale, system, and unresolvable profile entries.
            }
        }

        return users
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(userName => userName, StringComparer.CurrentCultureIgnoreCase)
            .ToArray();
    }

    public static IReadOnlyList<string> GetLocalUsers() => GetLocalAccounts()
        .Where(account => !account.Disabled && !account.ServiceAccount)
        .Select(account => account.Name).ToArray();

    public static IReadOnlyList<WindowsLocalAccount> GetLocalAccounts()
    {
        // Read flags, not just names. Keep the full inventory separate from the UI filter.
        var accounts = new List<WindowsLocalAccount>();
        uint resume = 0, result;
        do
        {
            result = NetUserEnum(null, 1, 2, out var buffer, MaxPreferredLength, out var read, out _, ref resume);
            try
            {
                if (result != 0 && result != 234)
                    throw CreateNetApiException(result, "Не удалось прочитать локальных пользователей");
                var stride = Marshal.SizeOf<UserInfo1>();
                for (var i = 0; i < read; i++)
                {
                    var info = Marshal.PtrToStructure<UserInfo1>(IntPtr.Add(buffer, checked((int)i * stride)));
                    if (string.IsNullOrEmpty(info.Name)) continue;
                    accounts.Add(ClassifyLocalAccount(info.Name, GetAccountSid(info.Name), info.Flags));
                }
            }
            finally { if (buffer != IntPtr.Zero) NetApiBufferFree(buffer); }
        } while (result == 234);
        return accounts.OrderBy(account => account.Name, StringComparer.CurrentCultureIgnoreCase).ToArray();
    }

    internal static WindowsLocalAccount ClassifyLocalAccount(string name, string sid, uint flags)
    {
        if (!uint.TryParse(sid[(sid.LastIndexOf('-') + 1)..], out var rid))
            throw new InvalidOperationException("Не удалось определить тип SID: " + name);
        var service = (rid < 1000 && rid != 500) ||
            name.Equals("HomeGroupUser$", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("sshd", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("sshd_server", StringComparison.OrdinalIgnoreCase) ||
            (rid >= 1000 && name.Equals("___VMware_Conv_SA___", StringComparison.OrdinalIgnoreCase));
        return new WindowsLocalAccount(name, sid, (flags & 2) != 0, (flags & 0x10) != 0, rid < 1000, service);
    }

    [DllImport("Netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserEnum(string? server, uint level, uint filter, out IntPtr buffer,
        uint preferredLength, out uint read, out uint total, ref uint resume);

    public static bool HasReadyUserProfile(string userName)
    {
        if (string.IsNullOrWhiteSpace(userName))
        {
            return false;
        }

        try
        {
            ValidateUserName(userName);
            if (!AccountExists(userName))
            {
                return false;
            }

            var account = new NTAccount(Environment.MachineName, userName);
            var sid = (SecurityIdentifier)account.Translate(typeof(SecurityIdentifier));
            return Directory.Exists(WindowsFsrdpProfileService.ReadProfileDirectory(sid.Value));
        }
        catch
        {
            return false;
        }
    }

    public static bool UserExists(string userName)
    {
        ValidateUserName(userName);
        return AccountExists(userName);
    }

    public static string GetAccountSid(string userName)
    {
        ValidateUserName(userName);
        if (!AccountExists(userName))
        {
            throw new InvalidOperationException($"Локальная учётная запись {userName} не найдена.");
        }

        var account = new NTAccount(Environment.MachineName, userName);
        return ((SecurityIdentifier)account.Translate(typeof(SecurityIdentifier))).Value;
    }

    public static string GetProfileDirectory(string userName) =>
        WindowsFsrdpProfileService.ReadProfileDirectory(GetAccountSid(userName));

    public static bool IsAdministrator(string userName)
    {
        ValidateUserName(userName);
        return AccountExists(userName) &&
               IsMemberOfLocalGroup(userName, WellKnownSidType.BuiltinAdministratorsSid);
    }

    public static bool HasAnotherAdministratorWithReadyProfile(string excludedUserName) =>
        GetUsersWithReadyProfiles().Any(userName =>
            !userName.Equals(excludedUserName, StringComparison.OrdinalIgnoreCase) &&
            IsAdministrator(userName));

    public static bool IsManagerCreatedAccount(string userName)
    {
        ValidateUserName(userName);
        var result = NetUserGetInfo(null, userName, 1, out var buffer);
        try
        {
            if (result == NerrUserNotFound)
            {
                return false;
            }

            if (result != NerrSuccess)
            {
                throw CreateNetApiException(result, $"Не удалось прочитать учётную запись {userName}");
            }

            var info = Marshal.PtrToStructure<UserInfo1>(buffer);
            return info.Comment?.StartsWith("Fagomson SSH Server ", StringComparison.Ordinal) == true;
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                NetApiBufferFree(buffer);
            }
        }
    }

    public static void ValidateExistingAdministratorForProvisioning(string userName, string password) =>
        ValidateExistingUserForProvisioning(userName, password, requireAdministrator: true);

    public static void ValidateExistingUserForProvisioning(
        string userName, string password, bool requireAdministrator = false, bool allowProfilePreparation = false)
    {
        ValidateUserName(userName);
        if (!AccountExists(userName))
        {
            throw new InvalidOperationException($"Локальная учётная запись {userName} не найдена.");
        }

        if (!string.IsNullOrEmpty(password))
        {
            WindowsCredentialValidator.ValidateExistingUser(userName, password, requireAdministrator);
            return;
        }

        if (!allowProfilePreparation && !HasReadyUserProfile(userName))
        {
            throw new InvalidOperationException(
                $"Для учётной записи {userName} ещё нет готового профиля Windows. Введите текущий пароль пользователя.");
        }

        if (requireAdministrator && !IsMemberOfLocalGroup(userName, WellKnownSidType.BuiltinAdministratorsSid))
        {
            throw new InvalidOperationException(
                $"Учётная запись {userName} существует, но пользователь не входит в локальную группу Администраторы.");
        }
    }

    public static bool EnsureAccount(string userName, string password, bool createAccount, bool administrator = false)
    {
        WindowsManagerOwnership.RequirePanelAccess();
        ValidateUserName(userName);
        if (createAccount && string.IsNullOrWhiteSpace(password))
        {
            throw new InvalidOperationException("Введите пароль учётной записи Windows.");
        }

        var exists = AccountExists(userName);
        if (!createAccount)
        {
            if (!exists)
            {
                throw new InvalidOperationException($"Локальная учётная запись {userName} не найдена.");
            }

            WindowsManagerOwnership.RequireAccountAccess(GetAccountSid(userName));
            return false;
        }

        if (exists)
        {
            throw new InvalidOperationException(
                $"Пользователь с таким именем уже существует. Укажите другое имя. Для существующей учётной записи используйте выпуск комплекта в управлении пользователями.");
        }

        if (password.Length < 8)
        {
            throw new InvalidOperationException("Для новой учётной записи задайте пароль длиной не менее 8 символов.");
        }

        var userInfo = new UserInfo1
        {
            Name = userName,
            Password = password,
            Privilege = UserPrivUser,
            Comment = administrator ? "Fagomson SSH Server administrator" : "Fagomson SSH Server user",
            Flags = UfScript | UfNormalAccount | UfDontExpirePassword
        };

        var result = NetUserAdd(null, 1, ref userInfo, out var parameterError);
        if (result == NerrUserExists)
        {
            throw new InvalidOperationException($"Пользователь с таким именем уже существует. Укажите другое имя. Для существующей учётной записи используйте выпуск комплекта в управлении пользователями.");
        }

        if (result != NerrSuccess)
        {
            throw CreateNetApiException(result, $"Не удалось создать учётную запись {userName}; поле {parameterError}");
        }

        try
        {
            AddToLocalGroup(userName, administrator ? WellKnownSidType.BuiltinAdministratorsSid : WellKnownSidType.BuiltinUsersSid);
            if (!administrator)
                AddToLocalGroup(userName, WellKnownSidType.BuiltinRemoteDesktopUsersSid);
            WindowsManagerOwnership.RegisterCreatedAccount(userName, GetAccountSid(userName));
        }
        catch
        {
            NetUserDel(null, userName);
            throw;
        }

        return true;
    }

    public static void DeleteCreatedAccount(string userName)
    {
        WindowsManagerOwnership.RequirePanelAccess();
        ValidateUserName(userName);
        if (AccountExists(userName)) WindowsManagerOwnership.RequireAccountDeletion(GetAccountSid(userName));
        var result = NetUserDel(null, userName);
        if (result != NerrSuccess && result != NerrUserNotFound)
        {
            throw CreateNetApiException(result, $"Не удалось удалить созданную учётную запись {userName}");
        }

    }

    private static bool AccountExists(string userName)
    {
        var result = NetUserGetInfo(null, userName, 0, out var buffer);
        try
        {
            if (result == NerrSuccess)
            {
                return true;
            }

            if (result == NerrUserNotFound)
            {
                return false;
            }

            throw CreateNetApiException(result, $"Не удалось проверить учётную запись {userName}");
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                NetApiBufferFree(buffer);
            }
        }
    }


    private static void AddToLocalGroup(string userName, WellKnownSidType groupSid)
    {
        var administratorsSid = new SecurityIdentifier(groupSid, null);
        var translated = (NTAccount)administratorsSid.Translate(typeof(NTAccount));
        var separator = translated.Value.LastIndexOf('\\');
        var groupName = separator >= 0 ? translated.Value[(separator + 1)..] : translated.Value;

        var member = new LocalGroupMembersInfo3
        {
            DomainAndName = $"{Environment.MachineName}\\{userName}"
        };

        var result = NetLocalGroupAddMembers(null, groupName, 3, ref member, 1);
        if (result != NerrSuccess && result != ErrorMemberInAlias)
        {
            throw CreateNetApiException(result, $"Не удалось добавить {userName} в локальную группу {groupName}");
        }
    }

    private static bool IsMemberOfLocalGroup(string userName, WellKnownSidType groupSid)
    {
        var translated = (NTAccount)new SecurityIdentifier(groupSid, null).Translate(typeof(NTAccount));
        var separator = translated.Value.LastIndexOf('\\');
        var groupName = separator >= 0 ? translated.Value[(separator + 1)..] : translated.Value;
        var result = NetUserGetLocalGroups(
            null,
            userName,
            0,
            LgIncludeIndirect,
            out var buffer,
            MaxPreferredLength,
            out var entriesRead,
            out _);
        try
        {
            if (result != NerrSuccess)
            {
                throw CreateNetApiException(result, $"Не удалось проверить локальные группы пользователя {userName}");
            }

            var itemSize = Marshal.SizeOf<LocalGroupUsersInfo0>();
            for (var index = 0; index < entriesRead; index++)
            {
                var item = Marshal.PtrToStructure<LocalGroupUsersInfo0>(
                    IntPtr.Add(buffer, checked((int)(index * itemSize))));
                if (string.Equals(item.Name, groupName, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                NetApiBufferFree(buffer);
            }
        }
    }

    private static void ValidateUserName(string userName)
    {
        if (string.IsNullOrWhiteSpace(userName) || userName.Length > 20)
        {
            throw new InvalidOperationException("Имя локального пользователя должно содержать от 1 до 20 символов.");
        }

        const string invalidCharacters = "\\/[]:;|=,+*?<>@\"";
        if (userName.Any(character => char.IsControl(character) || invalidCharacters.Contains(character)) ||
            userName.EndsWith('.') ||
            userName.EndsWith(' '))
        {
            throw new InvalidOperationException("Имя локального пользователя содержит недопустимые символы.");
        }
    }

    private static Exception CreateNetApiException(uint errorCode, string message)
    {
        return new Win32Exception((int)errorCode, $"{message} (код Windows {errorCode}).");
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct UserInfo1
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string Name;
        [MarshalAs(UnmanagedType.LPWStr)] public string Password;
        public uint PasswordAge;
        public uint Privilege;
        [MarshalAs(UnmanagedType.LPWStr)] public string? HomeDirectory;
        [MarshalAs(UnmanagedType.LPWStr)] public string? Comment;
        public uint Flags;
        [MarshalAs(UnmanagedType.LPWStr)] public string? ScriptPath;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct LocalGroupMembersInfo3
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string DomainAndName;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct LocalGroupUsersInfo0
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string Name;
    }


    [DllImport("Netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserAdd(
        string? serverName,
        uint level,
        ref UserInfo1 buffer,
        out uint parameterError);

    [DllImport("Netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserGetInfo(
        string? serverName,
        string userName,
        uint level,
        out IntPtr buffer);

    [DllImport("Netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserDel(string? serverName, string userName);

    [DllImport("Netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetLocalGroupAddMembers(
        string? serverName,
        string groupName,
        uint level,
        ref LocalGroupMembersInfo3 buffer,
        uint totalEntries);

    [DllImport("Netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserGetLocalGroups(
        string? serverName,
        string userName,
        uint level,
        uint flags,
        out IntPtr buffer,
        uint preferredMaximumLength,
        out uint entriesRead,
        out uint totalEntries);

    [DllImport("Netapi32.dll")]
    private static extern uint NetApiBufferFree(IntPtr buffer);

}
