using System.Text;
using Fagomson.RdpOverSsh.Models;
using Newtonsoft.Json;

namespace Fagomson.RdpOverSsh.Services;

// Local evidence of a completed public-key authentication. A profile or an
// installation record alone does not prove that a server accepted a key.
internal sealed class VerifiedSshKey
{
    public string Host { get; set; } = "";
    public int Port { get; set; }
    public string Username { get; set; } = "";
    public string ServerFingerprint { get; set; } = "";
    public string Fingerprint { get; set; } = "";
    public string Path { get; set; } = "";
    public DateTime VerifiedUtc { get; set; }

    internal static VerifiedSshKey From(ConnectionProfile profile, HostKeyCheckResult host, string fingerprint) => new()
    {
        Host = host.Host, Port = host.Port, Username = profile.Username,
        ServerFingerprint = host.PresentedFingerprint, Fingerprint = fingerprint,
        Path = profile.PrivateKeyPath, VerifiedUtc = DateTime.UtcNow
    };

    internal bool SameServer(VerifiedSshKey other) =>
        string.Equals(Host, other.Host, StringComparison.OrdinalIgnoreCase) && Port == other.Port &&
        Username == other.Username && ServerFingerprint == other.ServerFingerprint;

    private static string HistoryPath => System.IO.Path.Combine(PortableStorage.DataDirectory, "verified-ssh-keys.json");
    private static readonly Mutex Writer = new(false, @"Local\FSRDP.VerifiedSshKeys");

    private static List<VerifiedSshKey> Read()
    {
        if (!File.Exists(HistoryPath)) return new();
        using var file = new FileStream(HistoryPath, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        using var reader = new StreamReader(file);
        return JsonConvert.DeserializeObject<List<VerifiedSshKey>>(reader.ReadToEnd())
            ?? throw new InvalidDataException("Invalid SSH key history.");
    }

    internal void Remember()
    {
        try
        {
            try { if (!Writer.WaitOne(TimeSpan.FromSeconds(2))) throw new IOException("SSH key history is busy."); }
            catch (AbandonedMutexException) { }
            try
            {
                var records = Read();
                records.RemoveAll(key => SameServer(key) && key.Fingerprint == Fingerprint);
                records.Add(this);
                Directory.CreateDirectory(PortableStorage.DataDirectory);
                var temp = HistoryPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
                try
                {
                    File.WriteAllText(temp, JsonConvert.SerializeObject(records, Formatting.Indented), new UTF8Encoding(false));
                    if (File.Exists(HistoryPath)) File.Replace(temp, HistoryPath, null);
                    else File.Move(temp, HistoryPath);
                }
                finally { if (File.Exists(temp)) File.Delete(temp); }
            }
            finally { Writer.ReleaseMutex(); }
        }
        catch (Exception ex) { ClientDiagnostics.Failure("ssh.key-history.write", ex); }
    }

    internal VerifiedSshKey? FindAlternative()
    {
        try
        {
            return Read().Where(key => SameServer(key) && key.Fingerprint != Fingerprint)
                .OrderByDescending(key => key.VerifiedUtc)
                .FirstOrDefault(key => File.Exists(PortableStorage.ResolvePath(key.Path)));
        }
        catch (Exception ex) { ClientDiagnostics.Failure("ssh.key-history.read", ex); return null; }
    }
}
