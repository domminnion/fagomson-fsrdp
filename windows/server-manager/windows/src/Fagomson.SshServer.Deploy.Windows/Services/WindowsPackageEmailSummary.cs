using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record WindowsPackageEmailUser(string Sid, string Name, WindowsPackageEmailRecord? Record);

internal sealed record WindowsPackageEmailSummary(bool Known, IReadOnlyList<WindowsPackageEmailUser> Users)
{
    internal static readonly WindowsPackageEmailSummary Unavailable = new(false, []);

    internal int SentUsers => Users.Count(user => user.Record is not null);

    internal static WindowsPackageEmailSummary Read(IEnumerable<WindowsLocalAccount> accounts)
    {
        try
        {
            return From(accounts, WindowsManagedKeyRegistry.GetMonitoringKeys(), WindowsPackageEmailHistory.Read());
        }
        catch { return Unavailable; }
    }

    internal static WindowsPackageEmailSummary From(IEnumerable<WindowsLocalAccount> accounts,
        IEnumerable<WindowsMonitoredKey> keys, IEnumerable<WindowsPackageEmailRecord> records)
    {
        var history = records.ToDictionary(record => (record.UserSid, record.PackageId));
        var current = keys.Where(key => !key.RetirementPending)
            .GroupBy(key => key.UserSid, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.OrderByDescending(key => key.IssuedUtc).First().KeyTag,
                StringComparer.OrdinalIgnoreCase);
        var users = new List<WindowsPackageEmailUser>();
        foreach (var account in accounts.Where(account => !account.ServiceAccount).OrderBy(account => account.Name,
                     StringComparer.CurrentCultureIgnoreCase))
        {
            if (!current.TryGetValue(account.Sid, out var tag) || !tag.StartsWith("fsrdp:", StringComparison.OrdinalIgnoreCase) ||
                !Guid.TryParseExact(tag[6..], "N", out var packageId)) continue;
            history.TryGetValue((account.Sid, packageId), out var record);
            users.Add(new WindowsPackageEmailUser(account.Sid, account.Name, record));
        }
        return new(true, users);
    }

    internal string Heading() => Known
        ? DeployLanguage.Text($"Текущий комплект отправлен по почте — {SentUsers} из {Users.Count} пользователей.",
            $"Current package emailed — {SentUsers} of {Users.Count} users.")
        : DeployLanguage.Text("Сводка почтовых отправок недоступна.", "Package email summary is unavailable.");
}
