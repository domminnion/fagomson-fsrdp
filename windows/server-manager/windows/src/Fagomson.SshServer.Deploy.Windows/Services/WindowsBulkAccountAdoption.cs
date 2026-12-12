using Microsoft.Win32;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record WindowsBulkAdoptionPlan(long Revision, IReadOnlyList<WindowsAccountAdoptionPlan> Candidates);

internal static class WindowsBulkAccountAdoption
{
    private static readonly HashSet<string> KnownServiceAccounts = new(StringComparer.OrdinalIgnoreCase)
    {
        "ASPNET", "ASP.NET Machine Account", ".NET Framework", "HomeUser", "HomeUsers",
        "HomeGroupUser$", "sshd", "sshd_server", "DefaultAccount", "defaultuser0", "WDAGUtilityAccount"
    };

    internal static bool CanConsider(WindowsLocalAccount account, string interactiveUser,
        IReadOnlySet<string> panelIdentities, IReadOnlySet<string> managedSids, IReadOnlySet<string> serviceUsers) =>
        CanIssueDuringMigration(account, serviceUsers) &&
        !account.Name.Equals(interactiveUser, StringComparison.OrdinalIgnoreCase) &&
        !panelIdentities.Contains(account.Sid) && !managedSids.Contains(account.Sid);

    internal static bool CanIssueDuringMigration(WindowsLocalAccount account, IReadOnlySet<string> serviceUsers) =>
        !account.Disabled && !account.LockedOut && !account.BuiltIn && !account.ServiceAccount &&
        !account.Name.EndsWith('$') && !KnownServiceAccounts.Contains(account.Name) &&
        !serviceUsers.Contains(account.Name);

    // Service identity names are either local, machine-qualified, or external.
    internal static string? LocalServiceUser(string? value, string machine)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var name = value.Trim();
        var separator = name.IndexOf('\\');
        if (separator >= 0)
        {
            var domain = name[..separator];
            if (domain != "." && !domain.Equals(machine, StringComparison.OrdinalIgnoreCase)) return null;
            name = name[(separator + 1)..];
        }
        return name.Length == 0 || name.Contains('\\') || name.Contains('@') ? null : name;
    }

    internal static HashSet<string> ReadLocalServiceUsers()
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var services = machine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services") ??
            throw new InvalidOperationException(DeployLanguage.Text(
                "Не удалось прочитать список служебных учётных записей.",
                "Could not read the list of service accounts."));
        foreach (var service in services.GetSubKeyNames())
        {
            using var key = services.OpenSubKey(service);
            var user = LocalServiceUser(key?.GetValue("ObjectName") as string, Environment.MachineName);
            if (user is not null) result.Add(user);
        }
        return result;
    }

    internal static WindowsAccountAdoptionPlan[] ResolveSelection(WindowsBulkAdoptionPlan reviewed,
        IReadOnlyCollection<string> selectedSids, WindowsBulkAdoptionPlan current)
    {
        if (selectedSids.Count == 0)
            throw new InvalidOperationException(DeployLanguage.Text(
                "Выберите хотя бы одну учётную запись.", "Select at least one account."));
        if (reviewed.Revision != current.Revision ||
            selectedSids.Distinct(StringComparer.OrdinalIgnoreCase).Count() != selectedSids.Count)
            throw StalePlan();
        var confirmed = reviewed.Candidates.ToDictionary(entry => entry.Sid, StringComparer.OrdinalIgnoreCase);
        var available = current.Candidates.ToDictionary(entry => entry.Sid, StringComparer.OrdinalIgnoreCase);
        var targets = new List<WindowsAccountAdoptionPlan>(selectedSids.Count);
        foreach (var sid in selectedSids)
        {
            if (!confirmed.TryGetValue(sid, out var previous) || !available.TryGetValue(sid, out var target) ||
                !target.UserName.Equals(previous.UserName, StringComparison.OrdinalIgnoreCase) ||
                !target.ProfileDirectory.Equals(previous.ProfileDirectory, StringComparison.OrdinalIgnoreCase))
                throw StalePlan();
            targets.Add(target);
        }
        return targets.ToArray();
    }

    private static InvalidOperationException StalePlan() => new(DeployLanguage.Text(
        "Список или полномочия изменились. Закройте окно, заново откройте список и подтвердите его.",
        "The list or permissions changed. Close this window, reopen the list and review it again."));
}
