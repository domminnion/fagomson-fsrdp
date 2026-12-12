namespace Fagomson.SshServer.Deploy.Core;

public enum DeploymentTargetLocation
{
    LocalComputer,
    RemoteServer
}

public enum DeploymentTargetOs
{
    Windows,
    Linux,
    AutoDetect
}

public enum BootstrapAuthenticationMode
{
    PasswordFirst,
    PublicKey
}

public sealed class DeploymentDraft
{
    public DeploymentTargetLocation TargetLocation { get; set; } = DeploymentTargetLocation.LocalComputer;
    public DeploymentTargetOs TargetOs { get; set; } = DeploymentTargetOs.Windows;
    public BootstrapAuthenticationMode AuthenticationMode { get; set; } = BootstrapAuthenticationMode.PasswordFirst;
    public string DisplayName { get; set; } = "Atlas";
    public string Host { get; set; } = "localhost";
    public int SshPort { get; set; } = 22;
    public string AdminUser { get; set; } = "fsrdp-admin";
    public bool CreateDedicatedAccount { get; set; } = true;
    public bool BootstrapPasswordEntered { get; set; }
    public string PublicKeyPath { get; set; } = string.Empty;
    public bool KeepPasswordAuthentication { get; set; } = true;
}