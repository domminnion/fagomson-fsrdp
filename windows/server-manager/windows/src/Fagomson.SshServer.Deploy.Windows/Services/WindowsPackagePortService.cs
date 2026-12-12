using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record WindowsPackagePortItem(string UserName, string Sid, string Path,
    string ProfileDirectory, string Host, int Port, string Digest, bool InVault)
{
    public string Label => UserName + " | " + Host + ":" + Port + " | " +
        (InVault ? DeployLanguage.Text("Хранилище администратора", "Administrator vault")
                 : DeployLanguage.Text("Папка выдачи", "Transfer folder"));
}

internal sealed record WindowsPackagePortScan(IReadOnlyList<WindowsPackagePortItem> Items,
    IReadOnlyList<string> Warnings);

internal static class WindowsPackagePortService
{
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);
    internal static byte[] ReadBytes(string path)
    {
        WindowsPackageStorage.RequirePlainPath(path);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 64L * 1024 * 1024)
            throw new InvalidDataException(T("Недопустимый размер комплекта.", "Invalid package size."));
        var bytes = new byte[checked((int)input.Length)];
        input.ReadExactly(bytes);
        return bytes;
    }

    internal static string Digest(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));

    private static JsonArray ReadProfile(ZipArchive zip)
    {
        if (zip.Entries.Count > 128 || zip.Entries.Sum(entry => entry.Length) > 128L * 1024 * 1024 ||
            zip.Entries.GroupBy(entry => entry.FullName, StringComparer.OrdinalIgnoreCase).Any(group => group.Count() > 1))
            throw new InvalidDataException(T("Структура комплекта не поддерживается.", "Unsupported package structure."));
        var entry = zip.GetEntry("profile.json");
        if (entry is null || entry.Length > 1024 * 1024)
            throw new InvalidDataException(T("В комплекте отсутствует допустимый profile.json.", "No valid profile.json in package."));
        using var reader = new StreamReader(entry.Open(), Encoding.UTF8);
        var profiles = JsonNode.Parse(reader.ReadToEnd()) as JsonArray;
        if (profiles?.Count != 1 || profiles[0] is not JsonObject)
            throw new InvalidDataException(T("Ожидается ровно один профиль.", "Exactly one profile is required."));
        return profiles;
    }

    private static WindowsPackagePortItem Describe(string userName, string sid, string path, byte[] bytes)
    {
        WindowsUserAccountActions.RequireTarget(userName, sid);
        var directory = WindowsFsrdpProfileService.ReadProfileDirectory(sid);
        if (string.IsNullOrWhiteSpace(directory) ||
            !WindowsPackageEmailService.FindPackages(userName, sid).Any(item =>
                item.Path.Equals(path, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException(T("Комплект больше не относится к текущему профилю.",
                "The package no longer belongs to the current profile."));
        using var stream = new MemoryStream(bytes, writable: false);
        using var zip = new ZipArchive(stream, ZipArchiveMode.Read);
        var profile = ReadProfile(zip)[0]!.AsObject();
        var id = Path.GetFileNameWithoutExtension(path)["FSRDP-Profile-".Length..];
        if (!Guid.TryParse(profile["Id"]?.GetValue<string>(), out var packageId) ||
            !packageId.ToString("N").Equals(id, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(profile["Username"]?.GetValue<string>(), userName, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(profile["ManagedSshAccess"]?["KeyTag"]?.GetValue<string>(),
                "fsrdp:" + id, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException(T("Пользователь или идентификатор комплекта не совпадает.",
                "The package account or identity does not match."));
        var port = profile["SshPort"]!.GetValue<int>();
        if (port is < 1 or > 65535) throw new InvalidDataException(T("Некорректный порт комплекта.", "Invalid package port."));
        return new WindowsPackagePortItem(userName, sid, path, directory,
            profile["SshHost"]?.GetValue<string>() ?? "", port, Digest(bytes),
            path.StartsWith(WindowsPackageStorage.Root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase));
    }

    public static WindowsPackagePortScan Find(int? oldPort = null)
    {
        var role = WindowsManagerOwnership.RequirePanelAccess().Role;
        var items = new List<WindowsPackagePortItem>();
        var warnings = new List<string>();
        foreach (var account in WindowsAccountService.GetLocalAccounts().Where(account => !account.ServiceAccount))
        {
            if (role != WindowsPanelRole.Owner && !WindowsManagerOwnership.CanManageAccount(account.Sid)) continue;
            try
            {
                var directory = WindowsFsrdpProfileService.ReadProfileDirectory(account.Sid);
                if (string.IsNullOrWhiteSpace(directory) || !Directory.Exists(directory)) continue;
                foreach (var package in WindowsPackageEmailService.FindPackages(account.Name, account.Sid))
                {
                    try
                    {
                        var item = Describe(account.Name, account.Sid, package.Path, ReadBytes(package.Path));
                        if (!oldPort.HasValue || item.Port == oldPort.Value) items.Add(item);
                    }
                    catch (Exception error) { warnings.Add(account.Name + ": " + error.Message); }
                }
            }
            catch (Exception error) { warnings.Add(account.Name + ": " + error.Message); }
        }
        return new WindowsPackagePortScan(items, warnings);
    }

    private static byte[] WithPort(byte[] bytes, string host, int port)
    {
        using var buffer = new MemoryStream();
        buffer.Write(bytes);
        buffer.Position = 0;
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Update, leaveOpen: true))
        {
            var profiles = ReadProfile(zip);
            profiles[0]!["SshPort"] = port;
            zip.GetEntry("profile.json")!.Delete();
            using (var writer = new StreamWriter(zip.CreateEntry("profile.json").Open(), new UTF8Encoding(false)))
                writer.Write(profiles.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
            var info = zip.GetEntry("SERVER-INFO.txt");
            if (info is not null)
            {
                if (info.Length > 1024 * 1024) throw new InvalidDataException("SERVER-INFO.txt is too large.");
                string text;
                using (var reader = new StreamReader(info.Open(), Encoding.UTF8)) text = reader.ReadToEnd();
                text = Regex.Replace(text, @"^SSH endpoint: [^\r\n]*", _ => "SSH endpoint: " + host + ":" + port,
                    RegexOptions.Multiline);
                info.Delete();
                using var writer = new StreamWriter(zip.CreateEntry("SERVER-INFO.txt").Open(), new UTF8Encoding(false));
                writer.Write(text);
            }
        }
        return buffer.ToArray();
    }

    private sealed record Prepared(WindowsPackagePortItem Item, string Stage, string Backup);

    // Explicitly selected packages only. Stage everything first; roll back published files on failure.
    public static string Apply(IReadOnlyList<WindowsPackagePortItem> selected, int newPort)
    {
        WindowsManagerOwnership.RequirePanelAccess();
        if (newPort is < 1 or > 65535 || selected.Count == 0)
            throw new ArgumentException(T("Выберите комплекты и допустимый порт.", "Select packages and a valid port."));
        if (selected.Select(item => item.Path).Distinct(StringComparer.OrdinalIgnoreCase).Count() != selected.Count)
            throw new ArgumentException("Duplicate package selection.");
        using var gate = WindowsPackageStorage.AcquireMutationLock();
        var work = Path.Combine(WindowsPackageStorage.Root, ".port-update-" + Guid.NewGuid().ToString("N"));
        WindowsPackageStorage.CreateProtectedDirectory(work);
        var prepared = new List<Prepared>();
        var published = new List<Prepared>();
        var rollbackFailed = false;
        try
        {
            foreach (var item in selected)
            {
                WindowsManagerOwnership.RequireAccountAccess(item.Sid);
                var bytes = ReadBytes(item.Path);
                var current = Describe(item.UserName, item.Sid, item.Path, bytes);
                if (current.Digest != item.Digest || current.ProfileDirectory != item.ProfileDirectory)
                    throw new InvalidOperationException(T("Комплект изменился. Обновите список.", "The package changed. Refresh the list."));
                var backup = Path.Combine(work, prepared.Count + ".original");
                File.WriteAllBytes(backup, bytes);
                var updated = Path.Combine(work, prepared.Count + ".updated");
                File.WriteAllBytes(updated, WithPort(bytes, current.Host, newPort));
                var stage = Path.Combine(Path.GetDirectoryName(item.Path)!, ".fsrdp-port-" + Guid.NewGuid().ToString("N") + ".tmp");
                prepared.Add(new Prepared(item, stage, backup));
                WindowsPackageStorage.PublishPrivatePackage(updated, stage);
            }
            foreach (var entry in prepared)
            {
                var current = Describe(entry.Item.UserName, entry.Item.Sid, entry.Item.Path, ReadBytes(entry.Item.Path));
                if (current.Digest != entry.Item.Digest || current.ProfileDirectory != entry.Item.ProfileDirectory)
                    throw new InvalidOperationException(T("Комплект изменился во время операции.", "The package changed during the operation."));
                WindowsPackageStorage.RequirePlainPath(entry.Stage);
                WindowsPackageStorage.RequirePlainPath(entry.Item.Path);
                File.Replace(entry.Stage, entry.Item.Path, null);
                published.Add(entry);
            }
            WindowsManagerAudit.Write("package.port-update", "success");
            return T("Обновлено копий: ", "Updated copies: ") + published.Count +
                T(". Ключи не изменены. Ранее скачанные или отправленные архивы не обновлялись.",
                  ". Keys are unchanged. Previously downloaded or emailed archives were not updated.");
        }
        catch (Exception error)
        {
            var failures = new List<string>();
            foreach (var entry in published.AsEnumerable().Reverse())
            {
                try
                {
                    // Do not overwrite a package that was replaced by another actor during rollback.
                    var bytes = ReadBytes(entry.Item.Path);
                    var updated = File.ReadAllBytes(Path.Combine(work, prepared.IndexOf(entry) + ".updated"));
                    if (Digest(bytes) != Digest(updated)) throw new IOException("Package changed after publication.");
                    WindowsUserAccountActions.RequireTarget(entry.Item.UserName, entry.Item.Sid);
                    if (WindowsFsrdpProfileService.ReadProfileDirectory(entry.Item.Sid) != entry.Item.ProfileDirectory)
                        throw new IOException("Registered profile changed.");
                    WindowsPackageStorage.PublishPrivatePackage(entry.Backup, entry.Stage);
                    WindowsPackageStorage.RequirePlainPath(entry.Item.Path);
                    File.Replace(entry.Stage, entry.Item.Path, null);
                }
                catch (Exception rollbackError) { failures.Add(entry.Item.UserName + ": " + rollbackError.Message); }
            }
            rollbackFailed = failures.Count > 0;
            WindowsManagerAudit.Write("package.port-update", rollbackFailed ? "rollback-incomplete" : "failed");
            throw new InvalidOperationException(error.Message + Environment.NewLine +
                (rollbackFailed
                    ? T("Откат завершён не полностью. Защищённые исходные копии: ", "Rollback is incomplete. Protected original copies: ") +
                        work + Environment.NewLine + string.Join(Environment.NewLine, failures)
                    : T("Опубликованные изменения отменены; исходные комплекты сохранены.",
                        "Published changes were rolled back; original packages were preserved.")), error);
        }
        finally
        {
            foreach (var entry in prepared)
            {
                try { WindowsPackageStorage.RequirePlainPath(entry.Stage); if (File.Exists(entry.Stage)) File.Delete(entry.Stage); }
                catch { }
            }
            if (!rollbackFailed)
            {
                try
                {
                    WindowsPackageStorage.RequirePlainPath(work);
                    foreach (var file in Directory.EnumerateFiles(work, "*", SearchOption.TopDirectoryOnly))
                    {
                        WindowsPackageStorage.RequirePlainPath(file);
                        File.Delete(file);
                    }
                    Directory.Delete(work, recursive: false);
                }
                catch { /* Protected recovery files may remain; never hide the operation result. */ }
            }
        }
    }
}
