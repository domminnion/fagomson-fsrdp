namespace Fagomson.RdpOverSsh.Models;

public sealed class SshKeyCatalogDocument
{
    public int FormatVersion { get; set; } = 1;
    public List<SshKeyRecord> Keys { get; set; } = new List<SshKeyRecord>();
    public List<SshKeyDeploymentRecord> Deployments { get; set; } = new List<SshKeyDeploymentRecord>();
}

public sealed class SshKeyRecord
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "Новый SSH-ключ";
    public string Algorithm { get; set; } = "";
    public string Fingerprint { get; set; } = "";
    public string PrivateKeyPath { get; set; } = "";
    public string PublicKeyPath { get; set; } = "";
    public string PublicKey { get; set; } = "";
    public string Origin { get; set; } = "";
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
    public bool PassphraseProtected { get; set; }

    public override string ToString()=>Name;
}

public enum SshKeyDeploymentStatus
{
    Installed = 0,
    Revoked = 1,
    Unknown = 2
}

public sealed class SshKeyDeploymentRecord
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string KeyId { get; set; } = "";
    public string KeyTag { get; set; } = "";
    public string ProfileId { get; set; } = "";
    public string ProfileName { get; set; } = "";
    public string Host { get; set; } = "";
    public int Port { get; set; }
    public string Username { get; set; } = "";
    public string Platform { get; set; } = "";
    public string AuthorizedKeysPath { get; set; } = "";
    public DateTime InstalledUtc { get; set; } = DateTime.UtcNow;
    public DateTime? LastVerifiedUtc { get; set; }
    public DateTime? RevokedUtc { get; set; }
    public SshKeyDeploymentStatus Status { get; set; } = SshKeyDeploymentStatus.Unknown;

    public string TargetText=>Username+"@"+Host+":"+Port;
    public string StatusText=>Services.LocalizationService.IsEnglish
        ?(Status==SshKeyDeploymentStatus.Installed?"Recorded installation":Status==SshKeyDeploymentStatus.Revoked?"Revoked":"Not verified")
        :(Status==SshKeyDeploymentStatus.Installed?"Установка сохранена":Status==SshKeyDeploymentStatus.Revoked?"Отозван":"Не проверено");
}
