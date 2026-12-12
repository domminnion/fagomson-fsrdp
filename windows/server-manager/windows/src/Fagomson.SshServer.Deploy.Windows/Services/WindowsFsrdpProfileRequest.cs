namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed class WindowsFsrdpProfileRequest
{
    public Models.WindowsKeyIssuanceMode KeyIssuanceMode { get; init; }
    public string ExpectedUserSid { get; init; } = "";

	public required string DisplayName { get; init; }

	public required string UserName { get; init; }

	public required string Password { get; init; }

    [System.Text.Json.Serialization.JsonIgnore]
    public string KeyPassphrase { get; set; } = string.Empty;

    [System.Text.Json.Serialization.JsonIgnore]
    public Action<string>? KeyGenerationProgress { get; init; }

	public required string SshHost { get; init; }

	public required int SshPort { get; init; }

	public required string HostKeyFingerprint { get; init; }

	public required string SshKeygenPath { get; init; }

	public required string SshConfigPath { get; init; }

	public required string SshConfigBackupPath { get; init; }

	public required string BackupDirectory { get; init; }

	public bool PasswordAuthenticationEnabled { get; init; } = true;

	public bool MigrateLegacySharedKeys { get; init; }

	public bool StoreInAdministratorVault { get; init; }

    public bool CopyToAdministratorVault { get; init; }

	public bool RdpEnabled { get; init; } = true;
}

