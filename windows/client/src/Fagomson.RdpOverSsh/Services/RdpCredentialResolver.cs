using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

internal static class RdpCredentialResolver
{
    public static string ResolveSshPassword(ConnectionProfile profile)
    {
        var password=profile.SshPassword;
        if(string.IsNullOrEmpty(password))
        {
            try{password=CredentialProtector.UnprotectSshPassword(profile.ProtectedSshPassword);}catch{password="";}
        }
        if(string.IsNullOrEmpty(password))
        {
            try{password=CredentialProtector.UnprotectPortableSshPasswordCurrent(profile.PortableProtectedSshPassword,profile.PortableCredentialKeyId);}catch{password="";}
        }
        if(!string.IsNullOrEmpty(password))profile.SshPassword=password;
        return password;
    }

    public static bool TryPrepare(ConnectionProfile profile,out string error)
    {
        error="";
        if(profile.TransportMode!=ConnectionTransportMode.SshTunnel||!profile.UseSshCredentialsForRdp)return true;
        if(string.IsNullOrWhiteSpace(profile.Username))
        {
            error="В профиле не указано имя пользователя SSH. Снимите флажок «Данные SSH для RDP» или заполните данные SSH.";
            return false;
        }

        var password=ResolveSshPassword(profile);
        if(string.IsNullOrEmpty(password))
        {
            error="В профиле нет доступного пароля SSH. Снимите флажок «Данные SSH для RDP» и укажите отдельный пароль RDP либо сохраните пароль SSH в профиле.";
            return false;
        }

        return true;
    }
}
