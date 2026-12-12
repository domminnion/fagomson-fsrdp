namespace Fagomson.RdpOverSsh.Models;

// Describes the endpoint last synchronized by the client; never grants access.
public sealed class GnomeRemoteLoginInfo
{
    public string SshHost { get; set; } = "";
    public int SshPort { get; set; }
    public string DestinationHost { get; set; } = "";
    public int DestinationPort { get; set; }
    public string SystemName { get; set; } = "Linux";

    internal static GnomeRemoteLoginInfo Capture(ConnectionProfile profile, string? systemName)
    {
        return new GnomeRemoteLoginInfo
        {
            SshHost = profile.SshHost,
            SshPort = profile.SshPort,
            DestinationHost = profile.DestinationHost,
            DestinationPort = profile.DestinationPort,
            SystemName = string.IsNullOrWhiteSpace(systemName) ? "Linux" : systemName!
        };
    }

    internal bool MatchesEndpoint(ConnectionProfile profile)
    {
        return profile.TransportMode == ConnectionTransportMode.SshTunnel &&
            !string.IsNullOrWhiteSpace(SshHost) &&
            string.Equals(SshHost, profile.SshHost, StringComparison.OrdinalIgnoreCase) &&
            SshPort == profile.SshPort &&
            string.Equals(DestinationHost, profile.DestinationHost, StringComparison.OrdinalIgnoreCase) &&
            DestinationPort == profile.DestinationPort;
    }
}
