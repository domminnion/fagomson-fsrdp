using System.Security.Cryptography;
using Newtonsoft.Json;

namespace Fagomson.RdpOverSsh.Services;

public sealed class KnownHostStore
{
    private readonly object _gate = new object();
    private readonly string _path = PortableStorage.KnownHostsPath;

    public HostKeyCheckResult Check(string host, int port, string algorithm, byte[] key)
    {
        using var trace = ClientDiagnostics.Begin("known-host.check", "host", host, "port", port, "algorithm", algorithm);
        string fingerprint;
        using (var sha = SHA256.Create()) fingerprint = Convert.ToBase64String(sha.ComputeHash(key));
        var id = host.ToLowerInvariant() + ":" + port;
        lock (_gate)
        {
            var entries = Load();
            KnownHostEntry? existing;
            if (entries.TryGetValue(id, out existing))
            {
                trace.Note("result", "decision", existing.Fingerprint == fingerprint ? "trusted" : "changed",
                    "previous_fingerprint", existing.Fingerprint, "presented_fingerprint", fingerprint);
                return new HostKeyCheckResult(
                    existing.Fingerprint == fingerprint ? HostKeyDecision.Trusted : HostKeyDecision.Changed,
                    host,port,existing.Algorithm,algorithm,existing.Fingerprint,fingerprint);
            }
            trace.Note("result", "decision", "new", "presented_fingerprint", fingerprint);
            return new HostKeyCheckResult(HostKeyDecision.Added,host,port,"",algorithm,"",fingerprint);
        }
    }

    public HostKeyCheckResult CheckAndRemember(string host, int port, string algorithm, byte[] key)
    {
        var result=Check(host,port,algorithm,key);
        if(result.Decision==HostKeyDecision.Added)Remember(result);
        return result;
    }

    public void Remember(HostKeyCheckResult result)
    {
        using var trace = ClientDiagnostics.Begin("known-host.remember", "host", result.Host, "port", result.Port, "decision", result.Decision);
        if(result.Decision!=HostKeyDecision.Added)throw new InvalidOperationException("Сохранять можно только новый ключ SSH-сервера.");
        var id=result.Host.ToLowerInvariant()+":"+result.Port;
        lock(_gate)
        {
            var entries=Load();
            entries[id]=new KnownHostEntry{Algorithm=result.PresentedAlgorithm,Fingerprint=result.PresentedFingerprintValue};
            Save(entries);
            trace.Note("completed");
        }
    }

    public void TrustChanged(HostKeyCheckResult result)
    {
        using var trace = ClientDiagnostics.Begin("known-host.trust-changed", "host", result.Host, "port", result.Port, "decision", result.Decision);
        if(result.Decision!=HostKeyDecision.Changed)throw new InvalidOperationException("Подтверждать можно только изменившийся ключ SSH-сервера.");
        var id=result.Host.ToLowerInvariant()+":"+result.Port;
        lock(_gate)
        {
            var entries=Load();
            entries[id]=new KnownHostEntry{Algorithm=result.PresentedAlgorithm,Fingerprint=result.PresentedFingerprintValue};
            Save(entries);
            trace.Note("completed");
        }
    }

    private void Save(Dictionary<string,KnownHostEntry> entries)
    {
        using var trace = ClientDiagnostics.Begin("known-host.save", "path", _path, "count", entries.Count);
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        File.WriteAllText(_path,JsonConvert.SerializeObject(entries,Formatting.Indented));
        trace.Note("completed");
    }

    private Dictionary<string, KnownHostEntry> Load()
    {
        try { return File.Exists(_path) ? JsonConvert.DeserializeObject<Dictionary<string, KnownHostEntry>>(File.ReadAllText(_path)) ?? new Dictionary<string, KnownHostEntry>() : new Dictionary<string, KnownHostEntry>(); }
        catch (Exception ex) { ClientDiagnostics.Failure("known-host.load", ex); ClientDiagnostics.Event("known-host.load.fallback", "path", _path, "result", "empty"); return new Dictionary<string, KnownHostEntry>(); }
    }

    private sealed class KnownHostEntry
    {
        public string Algorithm { get; set; } = "";
        public string Fingerprint { get; set; } = "";
    }
}

public enum HostKeyDecision { Trusted, Added, Changed }

public sealed class HostKeyCheckResult
{
    public HostKeyCheckResult(HostKeyDecision decision,string host,int port,string previousAlgorithm,string presentedAlgorithm,string previousFingerprint,string presentedFingerprint)
    {
        Decision=decision;Host=host;Port=port;PreviousAlgorithm=previousAlgorithm??"";PresentedAlgorithm=presentedAlgorithm??"";
        PreviousFingerprintValue=previousFingerprint??"";PresentedFingerprintValue=presentedFingerprint??"";
    }

    public HostKeyDecision Decision { get; }
    public string Host { get; }
    public int Port { get; }
    public string PreviousAlgorithm { get; }
    public string PresentedAlgorithm { get; }
    internal string PreviousFingerprintValue { get; }
    internal string PresentedFingerprintValue { get; }
    public string PreviousFingerprint => DisplayFingerprint(PreviousFingerprintValue);
    public string PresentedFingerprint => DisplayFingerprint(PresentedFingerprintValue);

    private static string DisplayFingerprint(string value)
    {
        if(string.IsNullOrWhiteSpace(value))return "неизвестен";
        return value.StartsWith("SHA256:",StringComparison.OrdinalIgnoreCase)?value:"SHA256:"+value.TrimEnd('=');
    }
}

public sealed class HostKeyChangedException : Exception
{
    public HostKeyChangedException(HostKeyCheckResult change,Exception innerException)
        : base("Ключ SSH-сервера "+change.Host+":"+change.Port+" изменился.",innerException)
    {
        Change=change;
    }

    public HostKeyCheckResult Change { get; }
}
