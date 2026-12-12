using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

internal static class GnomeProfileCredentials
{
    internal static bool SameEndpoint(ConnectionProfile source,ConnectionProfile target)
        => GnomeRemoteLoginInfo.Capture(source,"Linux").MatchesEndpoint(target);

    internal static GnomeRemoteLoginCredentials? Read(ConnectionProfile source,bool allowSshCredentials=false)
    {
        if(source.UseSshCredentialsForRdp)
        {
            if(!allowSshCredentials)return null;
            var ssh=RdpCredentialResolver.ResolveSshPassword(source);
            return string.IsNullOrWhiteSpace(source.Username)||string.IsNullOrEmpty(ssh)?null:new GnomeRemoteLoginCredentials(source.Username,ssh);
        }
        var password=source.RdpPassword;
        if(string.IsNullOrEmpty(password))try{password=CredentialProtector.Unprotect(source.ProtectedRdpPassword);}catch{}
        if(string.IsNullOrEmpty(password))try{password=CredentialProtector.UnprotectPortableRdpPasswordCurrent(source.PortableProtectedRdpPassword,source.PortableCredentialKeyId);}catch{}
        return string.IsNullOrWhiteSpace(source.RdpUsername)||string.IsNullOrEmpty(password)?null:new GnomeRemoteLoginCredentials(source.RdpUsername,password);
    }

    internal static GnomeRemoteLoginCredentials? FindCached(ConnectionProfile target,IEnumerable<ConnectionProfile> profiles)
    {
        // Endpoint metadata is a cache hint, not Windows/Linux administrative authority.
        // Never transfer credentials to a changed host, SSH port or RDP destination.
        foreach(var candidate in new[]{target}.Concat(profiles.Where(p=>p.Id!=target.Id)))
            if(candidate.GnomeRemoteLogin?.MatchesEndpoint(target)==true&&SameEndpoint(candidate,target))
            {var credentials=Read(candidate);if(credentials!=null)return credentials;}
        return null;
    }
}
