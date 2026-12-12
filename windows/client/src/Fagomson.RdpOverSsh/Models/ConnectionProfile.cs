namespace Fagomson.RdpOverSsh.Models;

using Newtonsoft.Json;

public sealed class ConnectionProfile
{
    public const int CurrentFormatVersion = 5;

    public int FormatVersion { get; set; }
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "Новый профиль";
    public ConnectionTransportMode TransportMode { get; set; } = ConnectionTransportMode.SshTunnel;
    public string SshHost { get; set; } = "";
    public int SshPort { get; set; }
    public string Username { get; set; } = "";
    public AuthenticationMode Authentication { get; set; } = AuthenticationMode.PrivateKeyFile;
    public string PrivateKeyPath { get; set; } = "";
    public string SshKeyId { get; set; } = "";
    [JsonProperty(NullValueHandling = NullValueHandling.Ignore)]
    public PendingBitviseKey? PendingBitviseKey { get; set; }
    [JsonIgnore]
    public string PrivateKeyPassphrase { get; set; } = "";
    public string ProtectedSshPassword { get; set; } = "";
    public string PortableProtectedSshPassword { get; set; } = "";
    public bool RememberSshPassword { get; set; }
    [JsonIgnore]
    public string SshPassword { get; set; } = "";
    // A UI hint only: the authenticated server is identified again on reconnect.
    public string DetectedServerType { get; set; } = "";
    // Stable loopback endpoint for this profile; zero chooses a free port once.
    public int WinboxLocalPort { get; set; }
    public bool RdpEnabled { get; set; } = true;
    public string DestinationHost { get; set; } = "127.0.0.1";
    public int DestinationPort { get; set; } = 3389;
    public string RdpUsername { get; set; } = "";
    public GnomeRemoteLoginInfo? GnomeRemoteLogin { get; set; }
    public string ProtectedRdpPassword { get; set; } = "";
    public string PortableCredentialKeyId { get; set; } = "";
    // Legacy v1 packages stored their random credential key next to the
    // ciphertext. Keep the field only so old profiles can be migrated once.
    public string PortableCredentialKey { get; set; } = "";
    public string PortableProtectedRdpPassword { get; set; } = "";
    public bool RememberRdpPassword { get; set; }
    [JsonIgnore]
    public string RdpPassword { get; set; } = "";
    public bool UseSshCredentialsForRdp { get; set; }
    [JsonIgnore]
    public string EffectiveRdpUsername => TransportMode==ConnectionTransportMode.SshTunnel&&UseSshCredentialsForRdp ? Username : RdpUsername;
    [JsonIgnore]
    public string EffectiveRdpPassword => TransportMode==ConnectionTransportMode.SshTunnel&&UseSshCredentialsForRdp ? SshPassword : RdpPassword;
    public int LocalPort { get; set; }
    public int ProbeTimeoutSeconds { get; set; } = 1;
    public int SshTimeoutSeconds { get; set; } = 2;
    [JsonProperty(NullValueHandling = NullValueHandling.Ignore)]
    public int? SshAccessResponseTimeoutSeconds { get; set; }
    public bool FullScreen { get; set; } = true;
    public bool RedirectClipboard { get; set; } = true;
    public bool RedirectMicrophone { get; set; }
    public bool RedirectPrinters { get; set; }
    public bool RedirectSmartCards { get; set; }
    public int RdpAudioMode { get; set; }
    public bool AutoReconnectRdp { get; set; } = true;
    public string LastSuccessfulIp { get; set; } = "";
    public string BitviseSourceProfilePath { get; set; } = "";
    public ManagedSshAccessState ManagedSshAccess { get; set; } = new ManagedSshAccessState();
    [JsonIgnore]
    public bool IsActive { get; set; }

    public override string ToString() => Name;
}

public sealed class ManagedSshAccessState
{
    public string ServerPlatform { get; set; } = "";
    public string KeyTag { get; set; } = "";
    public string KeyFingerprint { get; set; } = "";
    public string AuthorizedKeysPath { get; set; } = "";
    public string AuthorizedKeysBackupPath { get; set; } = "";
    public bool AuthorizedKeysFileCreated { get; set; }
    public AuthenticationMode PreviousAuthentication { get; set; } = AuthenticationMode.Password;
    public string PreviousPrivateKeyPath { get; set; } = "";
    public string SshConfigPath { get; set; } = "";
    public string SshConfigBackupPath { get; set; } = "";
    public bool? PreviousPasswordAuthenticationEnabled { get; set; }
    public bool? PasswordAuthenticationEnabled { get; set; }
    public DateTime? LastChangedUtc { get; set; }

    [JsonIgnore]
    public bool HasManagedKey => !string.IsNullOrWhiteSpace(KeyTag) && !string.IsNullOrWhiteSpace(KeyFingerprint);

    [JsonIgnore]
    public bool CanRollbackPolicy => !string.IsNullOrWhiteSpace(SshConfigPath) && !string.IsNullOrWhiteSpace(SshConfigBackupPath);

    [JsonIgnore]
    public bool CanRollbackKey => !string.IsNullOrWhiteSpace(AuthorizedKeysPath) && !string.IsNullOrWhiteSpace(KeyTag);
}

public sealed class PendingBitviseKey
{
    public string ProfileId { get; set; } = "";
    public string Host { get; set; } = "";
    public int Port { get; set; }
    public string Username { get; set; } = "";
    public string Path { get; set; } = "";
    public string Fingerprint { get; set; } = "";

    internal bool Matches(ConnectionProfile profile) =>
        ProfileId == profile.Id && Port == profile.SshPort && Username == profile.Username &&
        string.Equals(Host, profile.SshHost, StringComparison.OrdinalIgnoreCase);
}

public enum AuthenticationMode
{
    PrivateKeyFile = 0,
    Password = 1
}

public enum ConnectionTransportMode
{
    SshTunnel = 0,
    DirectRdp = 1
}
