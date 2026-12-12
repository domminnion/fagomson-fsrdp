using Fagomson.SshServer.Deploy.Core.Localization;
using System.IO;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record WindowsVaultPackage(string Source, string ProfileDirectory);
internal sealed record WindowsPackageDeliveryResult(string Path, IReadOnlyList<string> Warnings,
    bool ExistingCopyRetained = false, bool SourceCopyRemoved = false, int RemovedObsoleteCopies = 0);

internal sealed class WindowsPackageConflictException(string message) : InvalidOperationException(message)
{
}

internal static class WindowsPackageDeliveryService
{
    private const string TransferName = "FSRDP-Profile-Transfer";
    private static bool SamePath(string a, string b) =>
        Path.GetFullPath(a).Equals(Path.GetFullPath(b), StringComparison.OrdinalIgnoreCase);

    public static WindowsVaultPackage Describe(string userName, string sid)
    {
        WindowsUserAccountActions.RequireTarget(userName, sid);
        var profile = WindowsFsrdpProfileService.ReadProfileDirectory(sid);
        if (string.IsNullOrWhiteSpace(profile) || !Directory.Exists(profile))
            throw new InvalidOperationException(DeployLanguage.Text(
                "Зарегистрированный профиль пользователя недоступен.", "The registered user profile is unavailable."));
        WindowsPackageStorage.RequirePlainPath(profile);
        var packages = WindowsPackageStorage.AvailableIn(WindowsPackageStorage.AdministratorDirectory(sid), sid);
        if (packages.Count != 1)
            throw new InvalidOperationException(DeployLanguage.Text(
                "Нужен один действующий комплект в хранилище администратора. Если копия отсутствует, выпустите новый комплект.",
                "Exactly one active package is required in the administrator vault. Issue a new package if no copy remains."));
        return new WindowsVaultPackage(packages[0], profile);
    }

    public static WindowsVaultPackage DescribeTransfer(string userName, string sid)
    {
        var (profile, packages) = ReadTransfer(userName, sid);
        if (packages.Count != 1) throw new InvalidOperationException(DeployLanguage.Text(
            "Нужен один действующий комплект в папке выдачи.", "Exactly one active package is required in the transfer folder."));
        return new WindowsVaultPackage(packages[0], profile);
    }

    private static (string Profile, IReadOnlyList<string> Packages) ReadTransfer(string userName, string sid)
    {
        WindowsUserAccountActions.RequireTarget(userName, sid);
        var profile = WindowsFsrdpProfileService.ReadProfileDirectory(sid);
        if (string.IsNullOrWhiteSpace(profile) || !Directory.Exists(profile))
            throw new InvalidOperationException(DeployLanguage.Text(
                "Профиль пользователя недоступен.", "The user profile is unavailable."));
        WindowsPackageStorage.RequirePlainPath(profile);
        return (profile, WindowsPackageStorage.AvailableIn(Path.Combine(profile, TransferName), sid));
    }

    public static IReadOnlyList<string> DescribeMissingReserves(string userName, string sid)
    {
        var (_, transfer) = ReadTransfer(userName, sid);
        var archived = WindowsPackageStorage.AvailableIn(WindowsPackageStorage.AdministratorDirectory(sid), sid);
        return WindowsPackageStorage.MissingReserves(transfer, archived);
    }

    public static int SaveReserves(string userName, string sid, IReadOnlyList<string> expected)
    {
        using var gate = WindowsPackageStorage.AcquireMutationLock();
        var (_, transfer) = ReadTransfer(userName, sid);
        var active = transfer.ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (expected.Count == 0 || expected.Any(path => !active.Contains(path)))
            throw new InvalidOperationException(DeployLanguage.Text(
                "Список комплектов изменился. Откройте действие заново.", "The package list changed. Reopen the action."));
        var directory = WindowsPackageStorage.AdministratorDirectory(sid);
        WindowsPackageStorage.CreateProtectedDirectory(directory);
        var saved = 0;
        foreach (var source in expected)
            if (!CopyVerifiedToVault(source, directory).ExistingCopyRetained) saved++;
        return saved;
    }

    public static WindowsPackageDeliveryResult Archive(string userName, string sid, WindowsVaultPackage expected)
    {
        using var gate = WindowsPackageStorage.AcquireMutationLock();
        var current = DescribeTransfer(userName, sid);
        if (!SamePath(current.Source, expected.Source) || !SamePath(current.ProfileDirectory, expected.ProfileDirectory))
            throw new InvalidOperationException(DeployLanguage.Text(
                "Комплект или профиль изменился. Откройте действие заново.", "The package or profile changed. Reopen the action."));
        var directory = WindowsPackageStorage.AdministratorDirectory(sid);
        WindowsPackageStorage.CreateProtectedDirectory(directory);
        var (destination, digest, existingCopyRetained) = CopyVerifiedToVault(current.Source, directory);
        var warnings = new List<string>();
        var sourceCopyRemoved = false;
        try
        {
            var latest = DescribeTransfer(userName, sid);
            if (!SamePath(latest.Source, current.Source) || !SamePath(latest.ProfileDirectory, current.ProfileDirectory) ||
                WindowsPackagePortService.Digest(WindowsPackagePortService.ReadBytes(current.Source)) != digest)
                throw new IOException(DeployLanguage.Text("Исходный комплект изменился.", "The source package changed."));
            WindowsPackageStorage.RequirePlainPath(current.Source);
            File.Delete(current.Source);
            sourceCopyRemoved = true;
        }
        catch (Exception error)
        {
            warnings.Add(DeployLanguage.Text("Удаление копии из папки выдачи не подтверждено: ",
                "Deletion of the transfer copy was not confirmed: ") + error.Message);
        }
        return new WindowsPackageDeliveryResult(destination, warnings, existingCopyRetained, sourceCopyRemoved);
    }

    internal static (string Path, string Digest, bool ExistingCopyRetained) CopyVerifiedToVault(string source, string directory)
    {
        var destination = Path.Combine(directory, Path.GetFileName(source));
        RequireChild(destination, directory);
        WindowsPackageStorage.RequirePlainPath(destination);
        var digest = WindowsPackagePortService.Digest(WindowsPackagePortService.ReadBytes(source));
        if (File.Exists(destination))
        {
            if (WindowsPackagePortService.Digest(WindowsPackagePortService.ReadBytes(destination)) != digest)
                throw new WindowsPackageConflictException(DeployLanguage.Text(
                    "В хранилище уже есть ZIP с тем же именем и другим содержимым. Сохранены обе копии.",
                    "The vault already contains a ZIP with the same name and different contents. Both copies were preserved."));
            return (destination, digest, true);
        }

        var staging = Path.Combine(directory, ".reserve-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            WindowsPackageStorage.PublishPrivatePackage(source, staging);
            if (WindowsPackagePortService.Digest(WindowsPackagePortService.ReadBytes(staging)) != digest)
                throw new IOException(DeployLanguage.Text(
                    "Не удалось подтвердить совпадение копии с исходным ZIP.", "The reserve copy did not match the source ZIP."));
            File.Move(staging, destination, overwrite: false);
            return (destination, digest, false);
        }
        finally { RemoveStaging(staging, directory); }
    }
    private static WindowsVaultPackage RequireUnchanged(string userName, string sid, WindowsVaultPackage expected)
    {
        var current = Describe(userName, sid);
        if (!SamePath(current.Source, expected.Source) || !SamePath(current.ProfileDirectory, expected.ProfileDirectory))
            throw new InvalidOperationException(DeployLanguage.Text(
                "Комплект или профиль изменился. Закройте окно и выберите действие заново.",
                "The package or profile changed. Close this window and select the action again."));
        return current;
    }

    public static async Task<WindowsPackageDeliveryResult> PlaceForRetrievalAsync(
        string userName, string sid, WindowsVaultPackage expected)
    {
        using var gate = WindowsPackageStorage.AcquireMutationLock();
        var current = RequireUnchanged(userName, sid, expected);
        var directory = Path.GetFullPath(Path.Combine(current.ProfileDirectory, TransferName));
        RequireChild(directory, current.ProfileDirectory);
        WindowsPackageStorage.RequirePlainPath(directory);
        var destination = Path.Combine(directory, Path.GetFileName(current.Source));
        RequireChild(destination, directory);
        var digest = WindowsPackagePortService.Digest(WindowsPackagePortService.ReadBytes(current.Source));

        // Re-delivery reuses the current package; a differing copy is never silently overwritten.
        bool IdenticalCopyExists()
        {
            WindowsPackageStorage.RequirePlainPath(destination);
            if (!File.Exists(destination)) return false;
            if (WindowsPackagePortService.Digest(WindowsPackagePortService.ReadBytes(destination)) != digest)
                throw new WindowsPackageConflictException(DeployLanguage.Text(
                    "В папке выдачи уже есть ZIP с тем же именем, но другим содержимым. Обе копии оставлены без изменений. Разберите различие между копиями; для замены действующего ключа используйте перевыпуск комплекта.",
                    "The transfer folder already contains a ZIP with the same name but different contents. Both copies were left unchanged. Resolve the difference between the copies; use package reissue to replace the active key."));
            return true;
        }

        if (IdenticalCopyExists())
            return new WindowsPackageDeliveryResult(destination, Array.Empty<string>(), ExistingCopyRetained: true);

        Directory.CreateDirectory(directory);
        WindowsPackageStorage.RequirePlainPath(directory);
        await WindowsFsrdpProfileService.ApplyAclAsync(directory, sid, true, CancellationToken.None);
        var staging = Path.Combine(directory, ".delivery-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            WindowsPackageStorage.PublishPrivatePackage(current.Source, staging);
            await WindowsFsrdpProfileService.ApplyAclAsync(staging, sid, false, CancellationToken.None);
            RequireUnchanged(userName, sid, expected);
            RequireChild(staging, directory);
            WindowsPackageStorage.RequirePlainPath(staging);
            if (WindowsPackagePortService.Digest(WindowsPackagePortService.ReadBytes(staging)) != digest ||
                WindowsPackagePortService.Digest(WindowsPackagePortService.ReadBytes(current.Source)) != digest)
                throw new IOException(DeployLanguage.Text(
                    "Содержимое комплекта изменилось во время копирования. Размещение остановлено; резерв не изменялся.",
                    "The package contents changed while copying. Delivery was stopped; the reserve was not modified."));
            // The user or another program may have placed a copy while staging was prepared.
            if (IdenticalCopyExists())
                return new WindowsPackageDeliveryResult(destination, Array.Empty<string>(), ExistingCopyRetained: true);
            File.Move(staging, destination, overwrite: false);
            var warnings = new List<string>();
            var removed = 0;
            try
            {
                // Only generated ZIPs in this exact transfer directory are eligible; never recurse.
                foreach (var old in Directory.EnumerateFiles(directory, "*", SearchOption.TopDirectoryOnly)
                    .Where(WindowsPackageStorage.IsPackageName).Where(file => !SamePath(file, destination)).ToArray())
                {
                    try
                    {
                        RequireChild(old, directory);
                        WindowsPackageStorage.RequirePlainPath(old);
                        File.Delete(old);
                        removed++;
                    }
                    catch (Exception error)
                    {
                        warnings.Add(DeployLanguage.Text("Не удалось удалить прежний ZIP: ", "Could not remove an older ZIP: ") +
                            old + ". " + error.Message);
                    }
                }
            }
            catch (Exception error)
            {
                warnings.Add(DeployLanguage.Text("Комплект размещён, но очистка прежних ZIP не завершена: ",
                    "The package was placed, but cleanup of older ZIPs is incomplete: ") + error.Message);
            }
            return new WindowsPackageDeliveryResult(destination, warnings, RemovedObsoleteCopies: removed);
        }
        finally { RemoveStaging(staging, directory); }
    }

    public static WindowsPackageDeliveryResult Export(string userName, string sid,
        WindowsVaultPackage expected, string destination)
    {
        using var gate = WindowsPackageStorage.AcquireMutationLock();
        var current = RequireUnchanged(userName, sid, expected);
        destination = Path.GetFullPath(destination);
        WindowsPackageStorage.RequirePlainPath(destination);
        var transfer = Path.Combine(current.ProfileDirectory, TransferName);
        if (!destination.EndsWith(".zip", StringComparison.OrdinalIgnoreCase) ||
            IsWithin(destination, WindowsPackageStorage.Root) || IsWithin(destination, transfer))
            throw new InvalidOperationException(DeployLanguage.Text(
                "Выберите ZIP вне служебных папок хранения и выдачи.", "Choose a ZIP outside the managed vault and transfer folders."));
        var directory = Path.GetDirectoryName(destination)!;
        if (!Directory.Exists(directory)) throw new DirectoryNotFoundException(directory);
        var staging = Path.Combine(directory, ".fsrdp-export-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            WindowsPackageStorage.PublishPrivatePackage(current.Source, staging);
            RequireUnchanged(userName, sid, expected);
            RequireChild(staging, directory);
            RequireChild(destination, directory);
            WindowsPackageStorage.RequirePlainPath(staging);
            WindowsPackageStorage.RequirePlainPath(destination);
            File.Move(staging, destination, overwrite: true);
            return new WindowsPackageDeliveryResult(destination, Array.Empty<string>());
        }
        finally { RemoveStaging(staging, directory); }
    }

    private static bool IsWithin(string path, string parent)
    {
        var root = Path.GetFullPath(parent).TrimEnd(Path.DirectorySeparatorChar);
        return SamePath(path, root) || Path.GetFullPath(path).StartsWith(
            root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    private static void RequireChild(string path, string directory)
    {
        if (!SamePath(Path.GetDirectoryName(Path.GetFullPath(path))!, directory))
            throw new IOException("The package path is outside its destination directory.");
    }

    private static void RemoveStaging(string path, string directory)
    {
        try
        {
            RequireChild(path, directory);
            WindowsPackageStorage.RequirePlainPath(path);
            if (File.Exists(path)) File.Delete(path);
        }
        catch { /* Never hide the original delivery error. The staging file is not a retrievable ZIP. */ }
    }
}
