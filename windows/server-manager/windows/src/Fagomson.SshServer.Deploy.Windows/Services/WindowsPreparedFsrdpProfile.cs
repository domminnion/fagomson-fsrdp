namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed class WindowsPreparedFsrdpProfile
{
    public WindowsManagedKeyRegistry.Replacement? KeyReplacement { get; init; }
    public bool StoredInAdministratorVault { get; init; }
    public string AdministratorCopyPath { get; init; } = "";
    public string UserSid { get; init; } = "";
	public required string ProfileId { get; init; }

	public required string KeyTag { get; init; }

	public required string KeyFingerprint { get; init; }

	public required string AuthorizedKeysPath { get; init; }

	public required string AuthorizedKeysBackupPath { get; init; }

	public required bool AuthorizedKeysFileCreated { get; init; }

	public required string ProfileTransferPath { get; init; }

	public required string UserProfileDirectory { get; init; }
}

