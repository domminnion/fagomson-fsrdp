using Fagomson.SshServer.Deploy.Core.Localization;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record WindowsUserLifecycleStatus(
    bool Exists,
    bool ManagerCreated,
    bool Administrator,
    int UnregisteredSharedKeyCount,
    int TransferPackageCount,
    string ProfileDirectory,
    bool TransferPackageStateKnown = true,
    int AdministratorPackageCount = 0,
    bool AdministratorPackageStateKnown = true,
    bool Adopted = false,
    int? MissingReserveCount = null)
{
    public bool Managed => ManagerCreated || Adopted;
}

internal sealed record WindowsUserLifecycleResult(
    int RemovedKeyCount,
    bool AccountDeleted,
    bool ProfileDeleted,
    IReadOnlyList<string> Warnings,
    bool FilesPreserved = false,
    string PreservedPath = "");

internal static class WindowsUserLifecycleService
{
    private const string TransferDirectoryName = "FSRDP-Profile-Transfer";

    public static WindowsUserLifecycleStatus Inspect(string userName)
    {
        if (string.IsNullOrWhiteSpace(userName) || !WindowsAccountService.UserExists(userName))
        {
            return new WindowsUserLifecycleStatus(false, false, false, 0, 0, string.Empty);
        }

        var administrator = WindowsAccountService.IsAdministrator(userName);
        var profileDirectory = WindowsAccountService.GetProfileDirectory(userName);
        var sid = WindowsAccountService.GetAccountSid(userName);
        var status = new WindowsUserLifecycleStatus(
            true,
            WindowsAccountService.IsManagerCreatedAccount(userName),
            administrator,
            administrator ? WindowsManagedKeyRegistry.CountUnregisteredSharedKeys() : 0,
            0,
            profileDirectory,
            Adopted: WindowsManagerOwnership.IsAdoptedAccount(sid));
        return ReadPackageState(status, sid, profileDirectory);
    }

    public static WindowsUserLifecycleStatus RefreshPackageState(WindowsUserLifecycleStatus status, string sid)
    {
        try
        {
            var profileDirectory = WindowsFsrdpProfileService.ReadProfileDirectory(sid);
            return ReadPackageState(status, sid, profileDirectory);
        }
        catch { return status with { TransferPackageStateKnown = false, AdministratorPackageStateKnown = false, MissingReserveCount = null }; }
    }

    private static WindowsUserLifecycleStatus ReadPackageState(WindowsUserLifecycleStatus status, string sid, string profileDirectory)
    {
        var transfer = ReadTransferPackages(profileDirectory, sid);
        IReadOnlyList<string>? archived;
        try { archived = WindowsPackageStorage.AvailableIn(WindowsPackageStorage.AdministratorDirectory(sid), sid); }
        catch { archived = null; }
        return status with
        {
            ProfileDirectory = profileDirectory,
            TransferPackageCount = transfer?.Count ?? status.TransferPackageCount,
            TransferPackageStateKnown = transfer is not null,
            AdministratorPackageCount = archived?.Count ?? status.AdministratorPackageCount,
            AdministratorPackageStateKnown = archived is not null,
            MissingReserveCount = transfer is not null && archived is not null
                ? WindowsPackageStorage.MissingReserves(transfer, archived).Count : null
        };
    }

    internal static int? ReadTransferPackageCount(string sid)
    {
        try { return ReadTransferPackages(WindowsFsrdpProfileService.ReadProfileDirectory(sid), sid)?.Count; }
        catch { return null; }
    }

    private static IReadOnlyList<string>? ReadTransferPackages(string profileDirectory, string sid)
    {
        if (string.IsNullOrWhiteSpace(profileDirectory)) return [];
        try
        {
            var path = Path.Combine(profileDirectory, TransferDirectoryName);
            return WindowsPackageStorage.AvailableIn(path, sid);
        }
        catch (DirectoryNotFoundException) { return []; }
        catch { return null; }
    }

    public static WindowsUserLifecycleResult RevokeAccess(string userName, bool removeLegacySharedKeys, string? expectedSid = null)
    {
        WindowsManagerOwnership.RequireAccountAccess(WindowsAccountService.GetAccountSid(userName));
        if (expectedSid is not null) WindowsUserAccountActions.RequireTarget(userName, expectedSid);
        var profileDirectory = WindowsAccountService.GetProfileDirectory(userName);
        var removed = WindowsManagedKeyRegistry.RevokeUserKeys(
            userName,
            profileDirectory,
            removeLegacySharedKeys);
        RemoveTransferDirectory(profileDirectory);
        return new WindowsUserLifecycleResult(removed, false, false, Array.Empty<string>());
    }

    public static WindowsUserLifecycleResult DeleteManagedUser(string userName, bool removeLegacySharedKeys,
        string? expectedSid = null, bool deleteProfileData = true, IProgress<string>? cleanupProgress = null)
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new InvalidOperationException(DeployLanguage.Text(
                "Запустите менеджер с правами администратора.", "Run the manager as administrator."));
        var status = Inspect(userName);
        if (!status.Exists || !status.Managed)
            throw new InvalidOperationException(DeployLanguage.Text(
                "Удаление доступно для учётных записей, созданных менеджером или принятых под управление владельцем.",
                "Deletion is available for manager-created accounts and accounts accepted by the panel owner."));
        var sid = WindowsAccountService.GetAccountSid(userName);
        WindowsManagerOwnership.RequireAccountDeletion(sid);
        if (expectedSid is not null && !sid.Equals(expectedSid, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Учётная запись изменилась после выбора. Обновите список.");
        var account = WindowsAccountService.GetLocalAccounts().SingleOrDefault(a => a.Sid == sid);
        if (account is null || account.BuiltIn || account.ServiceAccount ||
            WindowsUserSessionService.IsProtected(userName, sid))
            throw new InvalidOperationException(DeployLanguage.Text(
                "Текущую, встроенную или служебную учётную запись удалить нельзя.",
                "The current, built-in or service account cannot be deleted."));
        // The current elevated administrator already remains available. The target's administrator
        // role and another account's profile readiness must not veto an explicit deletion.
        var profileDirectory = status.ProfileDirectory;
        if (string.IsNullOrWhiteSpace(profileDirectory))
            throw new InvalidOperationException("Не удалось определить зарегистрированный профиль; удаление остановлено.");
        WindowsProfileCleanupService.ValidateDeletion(userName, sid, profileDirectory);
        var cleanup = deleteProfileData ? WindowsProfileCleanupService.Prepare(userName, sid, profileDirectory) : null;
        var warnings = new List<string>();
        int removedKeys;
        try
        {
            warnings.AddRange(WindowsUserSessionService.TerminateForDeletionAsync(userName, sid).GetAwaiter().GetResult());
            if (WindowsAccountService.GetAccountSid(userName) != sid)
                throw new InvalidOperationException("SID пользователя изменился; удаление остановлено.");
            WindowsProfileCleanupService.ValidateDeletion(userName, sid, profileDirectory);
            removedKeys = RevokeAccess(userName, removeLegacySharedKeys).RemovedKeyCount;
            if (WindowsAccountService.GetAccountSid(userName) != sid)
                throw new InvalidOperationException("SID пользователя изменился; удаление остановлено.");
            if (!deleteProfileData) WindowsProfileCleanupService.KeepFiles(profileDirectory);
            WindowsAccountService.DeleteCreatedAccount(userName);
        }
        catch
        {
            if (cleanup is not null) WindowsProfileCleanupService.Forget(cleanup);
            throw;
        }

        if (!deleteProfileData)
            return new WindowsUserLifecycleResult(removedKeys, true, false, warnings, true, profileDirectory);
        var cleanupWarning = WindowsProfileCleanupService.TryFinish(cleanup!, cleanupProgress);
        if (cleanupWarning is not null) warnings.Add(cleanupWarning);
        return new WindowsUserLifecycleResult(removedKeys, true, cleanupWarning is null, warnings);
    }


    internal static IReadOnlyList<string> RollbackCreatedUser(string userName, string expectedSid)
    {
        // This is only for an account created by the current provisioning operation.
        // Never infer ownership from its name or apply an old SID to a replacement account.
        if (string.IsNullOrWhiteSpace(expectedSid))
            throw new InvalidOperationException(DeployLanguage.Text(
                "SID созданной учётной записи не подтверждён; автоматический откат остановлен.",
                "The created account SID is unconfirmed; automatic rollback stopped."));
        WindowsUserAccountActions.RequireTarget(userName, expectedSid);
        if (!WindowsAccountService.IsManagerCreatedAccount(userName) ||
            WindowsUserSessionService.IsProtected(userName, expectedSid))
            throw new InvalidOperationException(DeployLanguage.Text(
                "Принадлежность созданной учётной записи не подтверждена; откат остановлен.",
                "Ownership of the created account is unconfirmed; rollback stopped."));

        var profileDirectory = WindowsFsrdpProfileService.ReadProfileDirectory(expectedSid);
        if (!string.IsNullOrWhiteSpace(profileDirectory))
        {
            // Use the same validated, durable cleanup queue as explicit GUI/CLI deletion.
            // Prepare persists the SID/path BEFORE the account disappears.
            return DeleteManagedUser(userName, false, expectedSid, deleteProfileData: true).Warnings;
        }

        WindowsUserAccountActions.RequireTarget(userName, expectedSid);
        WindowsAccountService.DeleteCreatedAccount(userName);
        return Array.Empty<string>();
    }

    public static string DescribeDeletion(WindowsUserLifecycleResult result)
    {
        var message = result.FilesPreserved
            ? DeployLanguage.Text("Учётная запись удалена. Пользовательские файлы сохранены: ",
                "The account was deleted. User files were kept: ") + result.PreservedPath
            : result.ProfileDeleted
                ? DeployLanguage.Text("Пользователь и его профиль удалены.", "The user and profile were deleted.")
                : DeployLanguage.Text("Учётная запись удалена. Очистка профиля не завершена.",
                    "The account was deleted. Profile cleanup is incomplete.");
        if (result.Warnings.Count > 0)
            message += Environment.NewLine + string.Join(Environment.NewLine, result.Warnings.Distinct());
        return message;
    }

    private static void RemoveTransferDirectory(string profileDirectory)
    {
        if (string.IsNullOrWhiteSpace(profileDirectory))
            throw new InvalidOperationException("Каталог профиля не определён.");
        var path = Path.Combine(profileDirectory, TransferDirectoryName);
        if (!Directory.Exists(path))
        {
            return;
        }

        var info = new DirectoryInfo(path);
        if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new InvalidOperationException("Каталог передачи является ссылкой; автоматическое удаление остановлено.");
        }

        Directory.Delete(path, recursive: true);
    }

    [DllImport("userenv.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeleteProfile(string sidString, string? profilePath, string? computerName);
}
