namespace Fagomson.SshServer.Deploy.Windows.Models;

public sealed record WindowsExistingOpenSshInfo(
    bool IsDetected,
    bool IsManagedByDeploy,
    bool HasGitHubMsi,
    bool HasWindowsCapability,
    string Source,
    string ServicePath,
    int? ConfiguredPort);

public enum DeploymentMessageLevel
{
    Information,
    Success,
    Warning,
    Error
}

public sealed record DeploymentProgress(
    int Percent,
    string Step,
    string Message,
    DeploymentMessageLevel Level = DeploymentMessageLevel.Information);

internal enum WindowsKeyIssuanceMode { Replace, FirstIssue, StageReplacement }

public sealed class WindowsDeploymentRequest
{
    internal WindowsKeyIssuanceMode KeyIssuanceMode { get; init; }

    public bool CopyToAdministratorVault { get; init; }

    public bool StoreInAdministratorVault { get; init; }
    public string ExpectedUserSid { get; init; } = string.Empty;
    public bool UserProvisioningOnly { get; init; }
    public bool MigrateLegacySharedKeys { get; init; }
    public string DisplayName { get; init; } = Environment.MachineName;
    public string UserName { get; init; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    [System.Text.Json.Serialization.JsonIgnore]
    public string KeyPassphrase { get; set; } = string.Empty;
    public bool CreateAccount { get; init; }
    public bool CreateAsAdministrator { get; init; }
    public int SshPort { get; init; } = 22;
    public bool OriginalOpenSshExisted { get; init; }
    public bool OriginalOpenSshHadWindowsCapability { get; init; }
    public string OriginalOpenSshSource { get; init; } = string.Empty;
    public string OriginalOpenSshServicePath { get; init; } = string.Empty;
    public int? OriginalOpenSshPort { get; init; }
    public string OriginalOpenSshBackupDirectory { get; init; } = string.Empty;
}

public sealed class WindowsDeploymentResult
{
    public bool PreviousKeysRetained { get; init; }

    public IReadOnlyList<string> PackageCleanupWarnings { get; init; } = Array.Empty<string>();
    public string AdministratorCopyPath { get; init; } = "";

    public bool StoredInAdministratorVault { get; init; }
    public string DisplayName { get; init; } = string.Empty;
    public string UserName { get; init; } = string.Empty;
    public int SshPort { get; init; }
    public IReadOnlyList<string> LocalAddresses { get; init; } = Array.Empty<string>();
    public string HostKeyFingerprint { get; init; } = "Не определён";
    public string ProfileKeyFingerprint { get; init; } = "Не определён";
    public string ProfileTransferPath { get; init; } = string.Empty;
    public string BackupDirectory { get; init; } = string.Empty;
    public bool AccountCreated { get; init; }
}

public enum WindowsUninstallMode
{
    Full,
    PreserveSshProfile,
    RemoveOpenSshServer
}

public sealed class WindowsRemovalRequest
{
    public WindowsUninstallMode Mode { get; init; } = WindowsUninstallMode.Full;
    public string UserName { get; init; } = "fsrdp-admin";
    public bool DeleteCreatedAccount { get; init; } = true;
    public bool DeleteCreatedAccountProfile { get; init; }
    public bool RemoveProfileTransferPackage { get; init; }
    public bool RemoveKnownOpenSshFirewallRules { get; init; }
}

public sealed class WindowsRemovalResult
{
    public string Summary { get; init; } = string.Empty;
    public string BackupDirectory { get; init; } = string.Empty;
    public bool SshProfilePreserved { get; init; }
    public bool OpenSshRemoved { get; init; }
    public bool AccountRemoved { get; init; }
    public bool AccountProfileRemoved { get; init; }
    public bool ServerDataRemoved { get; init; }
    public bool ManagedProfileRemoved { get; init; }
    public bool ManagedKeyRemoved { get; init; }
    public bool RebootRequired { get; init; }
    public IReadOnlyList<string> Warnings { get; init; } = Array.Empty<string>();
}

public sealed class WindowsPendingOpenSshReset
{
    public bool Existed { get; init; }
    public bool HadWindowsCapability { get; init; }
    public string Source { get; init; } = string.Empty;
    public string ServicePath { get; init; } = string.Empty;
    public int? Port { get; init; }
    public string BackupDirectory { get; init; } = string.Empty;
}
