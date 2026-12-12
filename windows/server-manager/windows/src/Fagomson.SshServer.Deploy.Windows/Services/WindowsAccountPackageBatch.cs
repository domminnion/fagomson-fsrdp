using System.IO;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Models;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record WindowsAccountPackageBatch(int? Port, string UnavailableReason,
    IReadOnlyDictionary<string, WindowsKeyIssuanceMode> ExistingKeys)
{
    internal static WindowsAccountPackageBatch Inspect()
    {
        WindowsManagerOwnership.RequireOwner();
        try
        {
            var ssh = WindowsOpenSshInstallationProbe.Inspect();
            if (!ssh.CanManage || ssh.ConfiguredPort is not (>= 1 and <= 65535))
                return new(null, DeployLanguage.Text("Для выпуска нужен установленный SSH с известным портом.",
                    "Issuance requires an installed SSH server with a known port."), EmptyKeys());
            WindowsPersonalSshAccess.RequirePersonalPolicy(ConfigPath);
            var existingKeys = WindowsManagedKeyRegistry.GetMonitoringKeys()
                .GroupBy(key => key.UserSid, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(group => group.Key, group => group.Any(key => key.RetirementPending)
                    ? WindowsKeyIssuanceMode.Replace : WindowsKeyIssuanceMode.StageReplacement,
                    StringComparer.OrdinalIgnoreCase);
            return new(ssh.ConfiguredPort, "", existingKeys);
        }
        catch (Exception error)
        {
            return new(null, DeployLanguage.Text("Выпуск пока недоступен. Проверьте персональный SSH-доступ в разделе прав панели.",
                "Issuance is unavailable. Review personal SSH access in panel permissions.") + Environment.NewLine + error.Message, EmptyKeys());
        }
    }

    internal WindowsKeyIssuanceMode ModeFor(string sid) =>
        ExistingKeys.TryGetValue(sid, out var mode) ? mode : WindowsKeyIssuanceMode.FirstIssue;

    internal async Task<WindowsDeploymentResult> IssueAsync(WindowsAccountAdoptionPlan account, WindowsKeyIssuanceMode mode,
        bool vaultOnly = false)
    {
        WindowsManagerOwnership.RequireOwner();
        if (mode == WindowsKeyIssuanceMode.Replace)
            throw new InvalidOperationException("Direct key replacement is not a batch issuance action.");
        var current = WindowsAccountService.GetLocalAccounts().SingleOrDefault(user =>
            user.Sid.Equals(account.Sid, StringComparison.OrdinalIgnoreCase) &&
            user.Name.Equals(account.UserName, StringComparison.OrdinalIgnoreCase));
        if (current is null || current.Disabled || current.LockedOut || current.ServiceAccount)
            throw new InvalidOperationException(DeployLanguage.Text(
                "Учётная запись стала недоступна для выпуска.", "The account is no longer eligible for issuance."));
        var ssh = WindowsOpenSshInstallationProbe.Inspect();
        if (Port is not int port || !ssh.CanManage || ssh.ConfiguredPort != port)
            throw new InvalidOperationException(DeployLanguage.Text(
                "Состояние SSH изменилось. Откройте окно выпуска заново.", "SSH state changed. Reopen the issuance window."));
        return await new WindowsOpenSshDeploymentService(new Progress<DeploymentProgress>())
            .DeployAsync(new WindowsDeploymentRequest
            {
                UserProvisioningOnly = true,
                UserName = account.UserName,
                ExpectedUserSid = account.Sid,
                SshPort = port,
                StoreInAdministratorVault = vaultOnly,
                CopyToAdministratorVault = !vaultOnly,
                KeyIssuanceMode = mode
            }).ConfigureAwait(false);
    }

    private static string ConfigPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "ssh", "sshd_config");

    private static Dictionary<string, WindowsKeyIssuanceMode> EmptyKeys() => new(StringComparer.OrdinalIgnoreCase);
}
