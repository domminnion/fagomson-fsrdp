using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

internal sealed class BitviseAccountKey
{
    internal string PrivateKeyPath { get; }
    public string Label { get; }

    private BitviseAccountKey(string path, string label)
    {
        PrivateKeyPath = path;
        Label = label;
    }

    internal static List<BitviseAccountKey> Find(ConnectionProfile target, string connectedIp,
        IEnumerable<ConnectionProfile> profiles, SshKeyCatalogDocument catalog)
    {
        var matches = new List<BitviseAccountKey>();
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var targetHost = HostIdentity(target.SshHost);
        bool Matches(string host, string user)
        {
            var sourceHost = HostIdentity(host);
            return target.Username == user && sourceHost.Length > 0 &&
                   (sourceHost == targetHost || sourceHost == connectedIp);
        }
        var history = catalog.Deployments
            .Where(d => Matches(d.Host, d.Username) && d.Status != SshKeyDeploymentStatus.Unknown)
            .GroupBy(d => (d.KeyId, HostIdentity(d.Host), d.Port))
            .Select(group => group.OrderByDescending(d => d.RevokedUtc ?? d.LastVerifiedUtc ?? d.InstalledUtc).First())
            .ToList();
        void Add(string path, string keyId, string name, string host, int port)
        {
            if (string.IsNullOrWhiteSpace(path)) return;
            // An explicit revocation on the source or destination takes precedence over old profile references.
            if (history.Any(d => d.KeyId == keyId && d.Status == SshKeyDeploymentStatus.Revoked &&
                ((d.Port == port && HostIdentity(d.Host) == HostIdentity(host)) || d.Port == target.SshPort))) return;
            string fullPath;
            try { fullPath = Path.GetFullPath(PortableStorage.ResolvePath(path)); }
            catch (Exception e) when (e is ArgumentException || e is IOException || e is NotSupportedException) { return; }
            if (paths.Contains(fullPath) || !SshLocalKeyService.IsDirectPrivateKey(fullPath)) return;
            paths.Add(fullPath);
            matches.Add(new BitviseAccountKey(path, $"{name} · {target.Username}@{host}:{port} · {Path.GetFileName(fullPath)}"));
        }

        var store = new SshKeyCatalogStore();
        foreach (var profile in new[] { target }.Concat(profiles.Where(p => p.Id != target.Id)))
        {
            if (profile.TransportMode != ConnectionTransportMode.SshTunnel || !Matches(profile.SshHost, profile.Username) ||
                string.IsNullOrWhiteSpace(profile.PrivateKeyPath)) continue;
            var key = store.FindKey(catalog, profile.SshKeyId, profile.PrivateKeyPath);
            Add(profile.PrivateKeyPath, key?.Id ?? profile.SshKeyId, profile.Name, profile.SshHost, profile.SshPort);
        }
        foreach (var entry in history.Where(d => d.Status == SshKeyDeploymentStatus.Installed))
        {
            var key = catalog.Keys.FirstOrDefault(k => k.Id == entry.KeyId);
            if (key != null) Add(key.PrivateKeyPath, key.Id, key.Name, entry.Host, entry.Port);
        }
        return matches;
    }

    private static string HostIdentity(string host)
    {
        try { return EndpointAddressList.GetComparisonKey(host); }
        catch (ArgumentException) { return ""; }
    }
}
