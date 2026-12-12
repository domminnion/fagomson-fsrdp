using Fagomson.RdpOverSsh.Models;
using Newtonsoft.Json;

namespace Fagomson.RdpOverSsh.Services;

internal static class ConnectionProfileCopy
{
    internal static ConnectionProfile Create(ConnectionProfile source)
    {
        // Deep-copy persisted settings, including GNOME endpoint metadata. Never
        // inherit rollback authority or a listener already owned by another profile.
        var copy=JsonConvert.DeserializeObject<ConnectionProfile>(JsonConvert.SerializeObject(source))
            ??throw new InvalidDataException("Profile copy could not be created.");
        copy.Id=Guid.NewGuid().ToString("N");copy.Name=source.Name+(LocalizationService.IsEnglish?" — copy":" — копия");
        copy.FormatVersion=ConnectionProfile.CurrentFormatVersion;copy.ManagedSshAccess=new ManagedSshAccessState();
        copy.WinboxLocalPort=0;copy.IsActive=false;
        copy.SshPassword=source.SshPassword;copy.RdpPassword=source.RdpPassword;
        return copy;
    }
}
