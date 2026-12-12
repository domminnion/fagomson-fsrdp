using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record WindowsPackagePickupSummary(
    IReadOnlyList<(string UserName, int Count)> Waiting, IReadOnlyList<string> Unknown)
{
    internal bool NeedsAttention => Waiting.Count > 0 || Unknown.Count > 0;
    internal int PackageCount => Waiting.Sum(user => user.Count);

    internal static WindowsPackagePickupSummary From(IEnumerable<(string UserName, int? Count)> accounts)
    {
        var waiting = new List<(string, int)>();
        var unknown = new List<string>();
        foreach (var (userName, count) in accounts.OrderBy(account => account.UserName, StringComparer.CurrentCultureIgnoreCase))
        {
            if (count is > 0) waiting.Add((userName, count.Value));
            else if (count is null) unknown.Add(userName);
        }
        return new(waiting, unknown);
    }

    internal static string? ReadServerWarning()
    {
        var role = WindowsManagerOwnership.RequirePanelAccess().Role;
        var summary = From(WindowsAccountService.GetLocalAccounts().Select(account =>
            (account.Name, WindowsUserLifecycleService.ReadTransferPackageCount(account.Sid))));
        return summary.WarningFor(role);
    }

    internal string? WarningFor(WindowsPanelRole role)
    {
        if (!NeedsAttention) return null;
        if (role == WindowsPanelRole.Owner) return Heading() + Environment.NewLine + Details(8);
        // Server-wide lockout risk includes accounts outside the administrator's delegated scope.
        // Report totals without disclosing their names or package paths.
        return Waiting.Count > 0 && Unknown.Count > 0
            ? Heading() + Environment.NewLine + DeployLanguage.Text("Часть папок выдачи проверить не удалось.",
                "Some pickup folders could not be checked.")
            : Heading();
    }

    internal string Heading()
    {
        if (Waiting.Count > 0)
            return DeployLanguage.Text(
                $"Ожидают получения. Пользователей — {Waiting.Count}, комплектов — {PackageCount}.",
                $"Awaiting pickup: {PackageCount} packages for {Waiting.Count} users.");
        return Unknown.Count > 0
            ? DeployLanguage.Text("Состояние папок выдачи проверено частично.", "Pickup folders were only partially checked.")
            : DeployLanguage.Text("В папках выдачи нет ожидающих комплектов.", "No packages are awaiting pickup.");
    }

    internal string Details(int limit = int.MaxValue)
    {
        var names = Waiting.Take(limit).Select(user => $"{user.UserName} — {user.Count}").ToList();
        if (Waiting.Count > limit)
            names.Add(DeployLanguage.Text($"И ещё {Waiting.Count - limit} пользователей.", $"And {Waiting.Count - limit} more users."));
        if (Unknown.Count > 0)
        {
            var text = string.Join(", ", Unknown.Take(limit));
            if (Unknown.Count > limit)
                text += DeployLanguage.Text($" и ещё {Unknown.Count - limit}", $" and {Unknown.Count - limit} more");
            names.Add(DeployLanguage.Text($"Не удалось проверить папки выдачи у {text}.", $"Could not check pickup folders for {text}."));
        }
        return string.Join(Environment.NewLine, names);
    }
}
