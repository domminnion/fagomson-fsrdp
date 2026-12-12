using Fagomson.SshServer.Deploy.Core.Localization;
using System.IO;
using System.Security.Principal;
using System.Text.Json;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record WindowsPackageEmailRecord(
    string UserSid, Guid PackageId, int AcceptedCount, DateTimeOffset LastAcceptedUtc);

internal static class WindowsPackageEmailHistory
{
    private const int MaxHistoryBytes = 16 * 1024 * 1024;
    private static string HistoryPath => Path.Combine(Environment.GetFolderPath(
        Environment.SpecialFolder.CommonApplicationData), "Fagomson", "SSHServerManager", "EmailDelivery", "history-v1.json");

    internal static WindowsPackageEmailRecord[] Read() => Read(HistoryPath);

    internal static WindowsPackageEmailRecord[] Read(string path)
    {
        try
        {
            using var input = WindowsProtectedStorage.OpenRead(path, allowAtomicReplacement: true);
            if (input.Length is <= 0 or > MaxHistoryBytes)
                throw new InvalidDataException("Invalid email history size.");
            var records = JsonSerializer.Deserialize<WindowsPackageEmailRecord[]>(input)
                ?? throw new InvalidDataException("Invalid email history.");
            if (records.Any(record => record is null || record.PackageId == Guid.Empty ||
                    record.AcceptedCount <= 0 || record.LastAcceptedUtc == default || !ValidSid(record.UserSid)) ||
                records.Select(record => (record.UserSid, record.PackageId)).Distinct().Count() != records.Length)
                throw new InvalidDataException("Invalid email history entry.");
            return records;
        }
        catch (FileNotFoundException) { return []; }
        catch (DirectoryNotFoundException) { return []; }
    }

    // The send holds the package mutation lock from validation through SMTP acceptance.
    internal static bool TryRecordAccepted(string sid, string packagePath)
    {
        try
        {
            RecordAccepted(HistoryPath, sid, PackageId(packagePath), DateTimeOffset.UtcNow);
            return true;
        }
        catch (Exception error)
        {
            WindowsManagerAudit.Write("package.email-history", "failed", sid: sid, errorType: error.GetType().Name);
            return false;
        }
    }

    internal static void RecordAccepted(string path, string sid, Guid packageId, DateTimeOffset acceptedUtc)
    {
        if (!ValidSid(sid) || packageId == Guid.Empty || acceptedUtc == default)
            throw new ArgumentException("Invalid package history identity.");
        var records = Read(path).ToList();
        var index = records.FindIndex(record => record.UserSid == sid && record.PackageId == packageId);
        if (index < 0) records.Add(new WindowsPackageEmailRecord(sid, packageId, 1, acceptedUtc));
        else
        {
            var previous = records[index];
            records[index] = previous with
            {
                AcceptedCount = checked(previous.AcceptedCount + 1),
                LastAcceptedUtc = acceptedUtc > previous.LastAcceptedUtc ? acceptedUtc : previous.LastAcceptedUtc
            };
        }

        var staging = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var output = WindowsProtectedStorage.CreateFile(staging))
            {
                JsonSerializer.Serialize(output, records);
                if (output.Length > MaxHistoryBytes)
                    throw new IOException("Email history capacity exceeded.");
                output.Flush(true);
            }
            if (File.Exists(path))
            {
                WindowsProtectedStorage.RequireFile(path);
                File.Replace(staging, path, null);
            }
            else File.Move(staging, path);
        }
        finally
        {
            if (File.Exists(staging)) File.Delete(staging);
        }
    }

    internal static string DescribeSelectedPackage(string sid, string packagePath)
    {
        try
        {
            var packageId = PackageId(packagePath);
            var history = Read().Where(record => record.UserSid == sid).ToArray();
            var selected = history.SingleOrDefault(record => record.PackageId == packageId);
            var elsewhere = history.Where(record => record.PackageId != packageId).ToArray();
            var otherCount = elsewhere.Sum(record => (long)record.AcceptedCount);
            return Describe(selected) + (elsewhere.Length == 0 ? "" : Environment.NewLine + DeployLanguage.Text(
                $"Другие выпуски — {elsewhere.Length}, отправок — {otherCount}.",
                $"Other issued packages — {elsewhere.Length}, sends — {otherCount}."));
        }
        catch
        {
            return DeployLanguage.Text("История почтовых отправок недоступна.", "Email history is unavailable.");
        }
    }

    internal static string Describe(WindowsPackageEmailRecord? record) => record is null
        ? DeployLanguage.Text("Отправки этого комплекта не зафиксированы.", "No sends recorded for this package.")
        : DeployLanguage.Text(
            $"Принято SMTP — {record.AcceptedCount}. Последняя отправка — {record.LastAcceptedUtc.ToLocalTime():g}.",
            $"Accepted by SMTP — {record.AcceptedCount}. Last sent — {record.LastAcceptedUtc.ToLocalTime():g}.");

    private static Guid PackageId(string path)
    {
        if (!WindowsPackageStorage.IsPackageName(path)) throw new InvalidDataException("Invalid package name.");
        return Guid.ParseExact(Path.GetFileNameWithoutExtension(path)["FSRDP-Profile-".Length..], "N");
    }

    private static bool ValidSid(string sid) => sid is not null && sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) &&
        new SecurityIdentifier(sid).Value == sid;
}
