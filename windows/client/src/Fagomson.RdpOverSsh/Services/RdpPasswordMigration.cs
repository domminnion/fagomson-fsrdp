using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

public static class RdpPasswordMigration
{
    public static void SaveInIpLine(IEnumerable<ConnectionProfile> profiles, string password)
    {
        if (string.IsNullOrEmpty(password)) throw new ArgumentException("Введите пароль RDP.", nameof(password));
        foreach (var profile in profiles)
        {
            try { profile.ProtectedRdpPassword = CredentialProtector.Protect(password); }
            catch { profile.ProtectedRdpPassword = ""; }
            profile.PortableCredentialKeyId = CredentialProtector.CurrentPortableKeyId;
            profile.PortableCredentialKey = "";
            profile.PortableProtectedRdpPassword = CredentialProtector.ProtectPortableRdpPasswordCurrent(password);
            profile.RememberRdpPassword = true;
            profile.RdpPassword = password;
            profile.FormatVersion = ConnectionProfile.CurrentFormatVersion;
        }
    }
}
