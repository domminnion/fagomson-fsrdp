using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace Fagomson.SshServer.Deploy.Core;

public sealed class SshMaintenanceRequest
{
    public bool Confirmed { get; init; }
}

public sealed class SshMaintenanceResult
{
    public string Version { get; init; } = string.Empty;
    public string BackupDirectory { get; init; } = string.Empty;
    public bool ServiceWasRunning { get; init; }
    public bool RebootRequired { get; init; }
}

public sealed class SshPortChangeRequest
{
    public int CurrentPort { get; init; }
    public int NewPort { get; init; }
    public bool Confirmed { get; init; }
}

public sealed class SshPortChangeResult
{
    public bool Changed { get; init; }
    public int[] PreviousPorts { get; init; } = [];
    public int NewPort { get; init; }
    public string BackupDirectory { get; init; } = string.Empty;
    public string FirewallSummary { get; init; } = string.Empty;
}

public static class SshMaintenancePolicy
{
    // Compare access policy, not version-dependent algorithm defaults.
    private static readonly HashSet<string> PreservedOptions = new(StringComparer.Ordinal)
    {
        "port", "listenaddress", "passwordauthentication", "pubkeyauthentication",
        "kbdinteractiveauthentication", "authenticationmethods", "permitrootlogin",
        "authorizedkeysfile", "authorizedkeyscommand", "authorizedkeyscommanduser",
        "allowusers", "denyusers", "allowgroups", "denygroups",
        "allowtcpforwarding", "allowagentforwarding", "gatewayports",
        "permitopen", "permitlisten", "disableforwarding", "forcecommand",
        "chrootdirectory", "hostkey", "subsystem"
    };

    public static void RequireUnchanged(string before, string after)
    {
        var previous = AccessPolicy(before);
        var current = AccessPolicy(after);
        if (!previous.SequenceEqual(current, StringComparer.Ordinal))
        {
            var changed = PreservedOptions.Order(StringComparer.Ordinal).Where(option =>
                !Directives(previous, option).SequenceEqual(Directives(current, option), StringComparer.Ordinal));
            throw new InvalidOperationException("SSH access policy changed; the service will not be started. Changed directives: " +
                string.Join(", ", changed) + ".");
        }

        static IEnumerable<string> Directives(IEnumerable<string> lines, string option) =>
            lines.Where(line => line.StartsWith(option + " ", StringComparison.Ordinal) || line == option);
    }

    public static void RequireOnlyPortChanged(string before, string after, int newPort)
    {
        var previous = AccessPolicy(before)
            .Where(line => !line.StartsWith("port ", StringComparison.Ordinal) &&
                           !line.StartsWith("listenaddress ", StringComparison.Ordinal))
            .ToArray();
        var current = AccessPolicy(after)
            .Where(line => !line.StartsWith("port ", StringComparison.Ordinal) &&
                           !line.StartsWith("listenaddress ", StringComparison.Ordinal))
            .ToArray();
        if (!previous.SequenceEqual(current, StringComparer.Ordinal))
            throw new InvalidOperationException("SSH access policy changed together with the port; the service will not be restarted.");

        var ports = SshPortChangePolicy.ReadEffectivePorts(after);
        if (ports.Length != 1 || ports[0] != newPort)
            throw new InvalidOperationException("SSH did not confirm the requested server port.");
    }

    private static string[] AccessPolicy(string configuration) =>
        configuration.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(line => PreservedOptions.Contains(line.Split(' ', 2)[0]))
            .OrderBy(line => line, StringComparer.Ordinal).ToArray();

    // Windows keeps the strict no-links policy. Linux explicitly opts in to
    // recording links themselves; neither hashing nor recursion follows a link.
    public static Dictionary<string, string> SnapshotFiles(string directory, bool preserveSymbolicLinks = false)
    {
        var files = new Dictionary<string, string>(StringComparer.Ordinal);
        Visit(Path.TrimEndingDirectorySeparator(directory));
        return files;

        void Visit(string path)
        {
            var folder = new DirectoryInfo(path);
            // This also protects the configuration root before backup/restoration.
            if (folder.LinkTarget is not null || (folder.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("SSH maintenance does not follow symbolic links: " + path);
            foreach (var entry in folder.EnumerateFileSystemInfos())
            {
                var relativePath = Path.GetRelativePath(directory, entry.FullName);
                var target = entry.LinkTarget;
                if (target is not null)
                {
                    if (!preserveSymbolicLinks || !OperatingSystem.IsLinux())
                        throw new InvalidOperationException("SSH maintenance does not follow symbolic links: " + entry.FullName);
                    // A distinct prefix prevents confusing a link with a regular
                    // file hash. Keep the raw relative/absolute target unchanged,
                    // including dangling links and links to directories.
                    files[relativePath] = "symlink:" + target;
                    continue;
                }

                var attributes = entry.Attributes;
                if ((attributes & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidOperationException("Unsupported SSH configuration link: " + entry.FullName);
                if ((attributes & FileAttributes.Directory) != 0)
                {
                    Visit(entry.FullName);
                    continue;
                }

                using var stream = File.OpenRead(entry.FullName);
                files[relativePath] = Convert.ToHexString(SHA256.HashData(stream));
            }
        }
    }

    public static void RequireFilesUnchanged(string directory, IReadOnlyDictionary<string, string> expected,
        bool preserveSymbolicLinks = false)
    {
        var actual = SnapshotFiles(directory, preserveSymbolicLinks);
        foreach (var pair in expected)
            if (!actual.TryGetValue(pair.Key, out var hash) || hash != pair.Value)
                throw new InvalidOperationException("SSH configuration or key changed: " + pair.Key);
        if (actual.Count != expected.Count)
            throw new InvalidOperationException("Unexpected files appeared in the SSH configuration directory.");
    }

    public static async Task VerifyListenersAsync(string configuration, CancellationToken cancellationToken)
    {
        var listeners = configuration.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(line => line.StartsWith("listenaddress ", StringComparison.Ordinal))
            .Select(line => line["listenaddress ".Length..])
            .Select(value => IPEndPoint.TryParse(value, out var endpoint) ? endpoint : null)
            .Where(endpoint => endpoint != null).Cast<IPEndPoint>().Distinct().ToArray();
        if (listeners.Length == 0)
            throw new InvalidOperationException("sshd did not report a verifiable listening address.");

        foreach (var endpoint in listeners)
        {
            var address = endpoint.Address.Equals(IPAddress.Any) ? IPAddress.Loopback
                : endpoint.Address.Equals(IPAddress.IPv6Any) ? IPAddress.IPv6Loopback : endpoint.Address;
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(TimeSpan.FromSeconds(20));
            while (true)
            {
                try
                {
                    using var client = new TcpClient(address.AddressFamily);
                    await client.ConnectAsync(address, endpoint.Port, deadline.Token);
                    using var reader = new StreamReader(client.GetStream());
                    // Read a bounded identification line; no passwords or private keys are used.
                    var buffer = new char[1];
                    var banner = new System.Text.StringBuilder();
                    while (banner.Length < 255 &&
                           await reader.ReadAsync(buffer.AsMemory(), deadline.Token) == 1)
                    {
                        if (buffer[0] == '\n') break;
                        banner.Append(buffer[0]);
                    }
                    if (!banner.ToString().StartsWith("SSH-2.0-", StringComparison.Ordinal))
                        throw new InvalidOperationException("The listening endpoint did not return an SSH banner.");
                    break;
                }
                catch (SocketException) when (!deadline.IsCancellationRequested)
                {
                    await Task.Delay(250, deadline.Token);
                }
            }
        }
    }
}

public static class SshPortChangePolicy
{
    public static void Validate(SshPortChangeRequest request)
    {
        if (!request.Confirmed)
            throw new InvalidOperationException("Смена порта SSH не подтверждена.");
        if (request.CurrentPort is < 1 or > 65535 || request.NewPort is < 1 or > 65535)
            throw new InvalidOperationException("Порт SSH должен находиться в диапазоне от 1 до 65535.");
    }

    public static int[] ReadEffectivePorts(string effective) =>
        effective.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(line => line.StartsWith("port ", StringComparison.Ordinal))
            .Select(line => int.TryParse(line[5..].Trim(), out var port) ? port : 0)
            .Where(port => port is > 0 and <= 65535)
            .Distinct()
            .Order()
            .ToArray();

    public static string RewritePrimaryConfig(string source, int newPort)
    {
        var body = DisableGlobalPortDirectives(source, out _);
        var newline = source.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        return "Port " + newPort + newline +
               "# Port managed by Fagomson SSH Server Manager." + newline + body;
    }

    public static string DisableGlobalPortDirectives(string source, out int changed)
    {
        var newline = source.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        var lines = source.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        var result = new List<string>(lines.Length);
        var inMatch = false;
        changed = 0;
        foreach (var line in lines)
        {
            var trimmed = line.TrimStart();
            if (Regex.IsMatch(trimmed, @"^Match(?:\s+|=)", RegexOptions.IgnoreCase))
                inMatch = true;
            if (!inMatch && Regex.IsMatch(trimmed, @"^Port(?:\s+|=)", RegexOptions.IgnoreCase))
            {
                var indent = line[..(line.Length - trimmed.Length)];
                result.Add(indent + "# Replaced by Fagomson SSH Server Manager: " + trimmed);
                changed++;
            }
            else
            {
                result.Add(line);
            }
        }
        return string.Join(newline, result);
    }
}

public static class OpenSshConfigTextProbe
{
    public static bool? PasswordAuthenticationEnabled(string mainConfigPath)
    {
        var value = ReadFirstGlobalValue(mainConfigPath, "PasswordAuthentication", out var complete);
        if (!complete) return null;
        if (value is null) return true;
        return value.Equals("yes", StringComparison.OrdinalIgnoreCase) ? true
            : value.Equals("no", StringComparison.OrdinalIgnoreCase) ? false : null;
    }

    public static int? PrimaryPort(string mainConfigPath)
    {
        var value = ReadFirstGlobalValue(mainConfigPath, "Port", out var complete);
        if (!complete) return null;
        if (value is null) return 22;
        return int.TryParse(value, out var port) && port is > 0 and <= 65535 ? port : null;
    }

    private static string? ReadFirstGlobalValue(string mainConfigPath, string option, out bool complete)
    {
        complete = false;
        try
        {
            var visited = new HashSet<string>(OperatingSystem.IsWindows()
                ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
            var inMatch = false;
            var value = ReadFile(Path.GetFullPath(mainConfigPath), option, visited, ref inMatch);
            complete = true;
            return value;
        }
        catch
        {
            return null;
        }
    }

    private static string? ReadFile(string path, string option, HashSet<string> visited, ref bool inMatch)
    {
        if (!visited.Add(path)) return null;
        if (visited.Count > 64 || !File.Exists(path))
            throw new InvalidOperationException("SSH include graph cannot be inspected safely.");
        foreach (var rawLine in File.ReadLines(path))
        {
            var line = StripComment(rawLine).Trim();
            if (line.Length == 0) continue;
            var match = Regex.Match(line, @"^(?<key>[^\s=]+)(?:\s+|=)(?<value>.*)$");
            if (!match.Success) continue;
            var key = match.Groups["key"].Value;
            var value = match.Groups["value"].Value.Trim();
            if (key.Equals("Match", StringComparison.OrdinalIgnoreCase))
            {
                inMatch = true;
                continue;
            }
            if (inMatch) continue;
            if (key.Equals(option, StringComparison.OrdinalIgnoreCase))
                return value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            if (!key.Equals("Include", StringComparison.OrdinalIgnoreCase)) continue;
            foreach (Match token in Regex.Matches(value, "\\\"(?<v>[^\\\"]+)\\\"|'(?<v>[^']+)'|(?<v>\\S+)"))
            {
                foreach (var include in ExpandInclude(token.Groups["v"].Value, Path.GetDirectoryName(path)!))
                {
                    var includedValue = ReadFile(include, option, visited, ref inMatch);
                    if (includedValue is not null) return includedValue;
                    if (inMatch) return null;
                }
            }
        }
        return null;
    }

    private static IEnumerable<string> ExpandInclude(string pattern, string baseDirectory)
    {
        pattern = pattern.Replace("__PROGRAMDATA__",
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            StringComparison.OrdinalIgnoreCase);
        pattern = Environment.ExpandEnvironmentVariables(pattern);
        if (!Path.IsPathRooted(pattern)) pattern = Path.Combine(baseDirectory, pattern);
        var directory = Path.GetDirectoryName(pattern);
        var filePattern = Path.GetFileName(pattern);
        if (string.IsNullOrWhiteSpace(directory) || string.IsNullOrWhiteSpace(filePattern) ||
            directory.IndexOfAny(['*', '?']) >= 0 || !Directory.Exists(directory))
            return [];
        return Directory.GetFiles(directory, filePattern, SearchOption.TopDirectoryOnly)
            .Order(StringComparer.Ordinal);
    }

    private static string StripComment(string value)
    {
        var quoted = false;
        for (var index = 0; index < value.Length; index++)
        {
            if (value[index] == '"') quoted = !quoted;
            if (value[index] == '#' && !quoted) return value[..index];
        }
        return value;
    }
}
