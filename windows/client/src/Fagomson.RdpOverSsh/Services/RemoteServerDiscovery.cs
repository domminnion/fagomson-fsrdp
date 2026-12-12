using System.Text;
using System.Text.RegularExpressions;

namespace Fagomson.RdpOverSsh.Services;

public sealed class RemoteServerInformation
{
    public string ShortName { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string Description { get; set; } = "";
    public DateTime CheckedUtc { get; set; } = DateTime.UtcNow;
    // Advisory configuration evidence only; this does not inspect user sessions.
    public int[] XrdpLoopbackPorts { get; set; } = Array.Empty<int>();
}

internal static class RemoteServerDiscovery
{
    // Read only the listener setting, never session passwords or user credentials.
    // The optional xrdp query must not turn OS discovery into a sudo prompt.
    private const string LinuxDiscoveryCommand = @"cat /etc/os-release 2>/dev/null
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet xrdp.service 2>/dev/null && [ -r /etc/xrdp/xrdp.ini ]; then
  awk '
    {
      line=$0
      sub(/[[:space:]]*[;#].*$/, """", line)
      if (line ~ /^[[:space:]]*\[/) {
        globals=(tolower(line) ~ /^[[:space:]]*\[globals\][[:space:]]*$/)
        next
      }
      if (globals && tolower(line) ~ /^[[:space:]]*port[[:space:]]*=/) {
        sub(/^[^=]*=[[:space:]]*/, """", line)
        port=line
      }
    }
    END { if (port != """") print ""__FSRDP_XRDP_PORT__="" port }
  ' /etc/xrdp/xrdp.ini 2>/dev/null
fi
exit 0";

    private static string PowerShell(string script) =>
        "powershell.exe -NoProfile -NonInteractive -EncodedCommand " +
        Convert.ToBase64String(Encoding.Unicode.GetBytes(script));

    internal static async Task<RemoteServerInformation?> InspectAsync(SshTunnelService tunnel, CancellationToken token,
        TimeSpan? windowsTimeout = null)
    {
        if (tunnel.IsRouterOs) return tunnel.RouterOsInformation;
        using var trace = ClientDiagnostics.Begin("os.inspect", "transport", tunnel.GetHashCode(),
            "windows_timeout_ms", (windowsTimeout ?? TimeSpan.FromSeconds(8)).TotalMilliseconds);
        var unix = await tunnel.ExecuteCommandAsync("uname -s", TimeSpan.FromSeconds(6), token);
        trace.Note("uname", "exit", unix.ExitStatus, "linux", unix.Success && unix.Output.Trim().Equals("Linux", StringComparison.OrdinalIgnoreCase));
        if (unix.Success && unix.Output.Trim().Equals("Linux", StringComparison.OrdinalIgnoreCase))
        {
            var release = await tunnel.ExecuteCommandAsync(LinuxDiscoveryCommand, TimeSpan.FromSeconds(6), token);
            var info = release.Success ? ParseLinux(release.Output) : new RemoteServerInformation { ShortName = "Linux", Description = "Linux" };
            if (release.Success) info.XrdpLoopbackPorts = ParseXrdpLoopbackPorts(release.Output);
            trace.Note("linux", "exit", release.ExitStatus, "os", info.Description);
            return info;
        }
        var windows = await tunnel.ExecuteCommandAsync(WindowsRegistryDiscovery.Command,
            windowsTimeout ?? TimeSpan.FromSeconds(8), token);
        var windowsInfo = windows.Success ? ParseWindows(WindowsRegistryDiscovery.Normalize(windows.Output)) : null;
        trace.Note("windows", "exit", windows.ExitStatus, "os", windowsInfo?.Description);
        return windowsInfo;
    }

    internal static int[] ParseXrdpLoopbackPorts(string text)
    {
        const string marker = "__FSRDP_XRDP_PORT__=";
        var ports = new HashSet<int>();
        foreach (var line in text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            if (!line.StartsWith(marker, StringComparison.Ordinal)) continue;
            foreach (var endpoint in Regex.Split(line.Substring(marker.Length).Trim(), @"[\s,]+"))
            {
                // Bare ports listen on all interfaces. Do not infer loopback access
                // from listeners explicitly bound to another host or a UNIX socket.
                var match = Regex.Match(endpoint,
                    @"\A(?:tcp(?:4)?://(?:\.|0\.0\.0\.0|127\.0\.0\.1|localhost):)?(?<port>[0-9]{1,5})\z",
                    RegexOptions.IgnoreCase);
                if (match.Success && int.TryParse(match.Groups["port"].Value, out var port) &&
                    port > 0 && port <= 65535) ports.Add(port);
            }
        }
        return ports.OrderBy(port => port).ToArray();
    }

    internal static RemoteServerInformation ParseLinux(string text)
    {
        var values = ParseValues(text);
        var id = Value(values, "ID").ToLowerInvariant();
        var shortName = id == "ubuntu" ? "Ubuntu" : id == "debian" ? "Debian" :
            id == "altlinux" || id == "alt" ? "ALT" : "Linux";
        var description = Value(values, "PRETTY_NAME");
        if (description.Length == 0) description = Value(values, "NAME") + " " + Value(values, "VERSION_ID");
        var version = Value(values, "VERSION_ID");
        var displayName = shortName + (version.Length == 0 ? "" : " " + version);
        return new RemoteServerInformation { ShortName = shortName, DisplayName = Clean(displayName), Description = Clean(description.Length == 0 ? "Linux" : description) };
    }

    internal static RemoteServerInformation? ParseWindows(string text)
    {
        var values = ParseValues(text);
        var product = Value(values, "ProductName");
        if (product.IndexOf("Windows", StringComparison.OrdinalIgnoreCase) < 0) return null;
        int.TryParse(Value(values, "Build"), out var build);
        var server = product.IndexOf("Server", StringComparison.OrdinalIgnoreCase) >= 0;
        var shortName = server ? "Win Server" : build >= 22000 ? "Win 11" :
            product.IndexOf("Windows 10", StringComparison.OrdinalIgnoreCase) >= 0 ? "Win 10" :
            product.IndexOf("Windows 7", StringComparison.OrdinalIgnoreCase) >= 0 ? "Win 7" : "Windows";
        var buildText = build > 0 ? build.ToString(System.Globalization.CultureInfo.InvariantCulture) : "";
        if (build > 0 && int.TryParse(Value(values, "Revision"), out var revision) && revision >= 0)
            buildText += "." + revision.ToString(System.Globalization.CultureInfo.InvariantCulture);
        var displayName = shortName.StartsWith("Win ", StringComparison.Ordinal) ? shortName.Substring(4) : shortName;
        if (server)
        {
            var year = Regex.Match(product, @"\b(?:19|20)\d{2}\b").Value;
            displayName = "Server" + (year.Length == 0 ? "" : " " + year);
        }
        if (buildText.Length > 0) displayName += " (" + buildText + ")";
        // Use the same detected Windows generation in the label and tooltip.
        // ProductName can retain Windows 10 even when the build identifies Windows 11.
        var descriptionProduct = !server && shortName == "Win 11"
            ? Regex.Replace(product, @"\bWindows\s+10\b", "Windows 11", RegexOptions.IgnoreCase)
            : product;
        var description = descriptionProduct + " | build " + buildText + " " +
            Value(values, "Release") + " " + Value(values, "ServicePack");
        return new RemoteServerInformation { ShortName = shortName, DisplayName = displayName, Description = Clean(description) };
    }

    private static Dictionary<string, string> ParseValues(string text)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = line.IndexOf('=');
            if (separator <= 0) continue;
            values[line.Substring(0, separator).Trim()] = Clean(line.Substring(separator + 1).Trim().Trim('"', '\''));
        }
        return values;
    }

    private static string Value(Dictionary<string, string> values, string key) => values.TryGetValue(key, out var value) ? value : "";
    private static string Clean(string value) => new string(value.Where(c => !char.IsControl(c)).Take(180).ToArray()).Trim();

    internal static ServerProfilePresence ParsePresence(int exitStatus, string output)
    {
        if (exitStatus != 0) return ServerProfilePresence.Unknown;
        var markers = output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
            .Where(line => line.StartsWith("__FSRDP_TRANSFER__=", StringComparison.Ordinal)).ToArray();
        if (markers.Length != 1) return ServerProfilePresence.Unknown;
        return markers[0] == "__FSRDP_TRANSFER__=present" ? ServerProfilePresence.Present :
            markers[0] == "__FSRDP_TRANSFER__=absent" ? ServerProfilePresence.Missing : ServerProfilePresence.Unknown;
    }

    internal static async Task<ServerProfilePresence> InspectProfilePresenceAsync(
        SshTunnelService tunnel, SshServerPlatform platform, CancellationToken token)
    {
        if (tunnel.IsRouterOs) return ServerProfilePresence.Unknown;
        // This only enumerates names through the existing authenticated SSH session.
        // It never downloads, applies or consumes the one-time package.
        string command;
        if (platform == SshServerPlatform.Windows)
        {
            command = PowerShell(@"$ErrorActionPreference='Stop'
try {
  $entry=@(Get-ChildItem -LiteralPath $HOME -Force -ErrorAction Stop | Where-Object {$_.Name -eq 'FSRDP-Profile-Transfer'})
  if($entry.Count -eq 0){Write-Output '__FSRDP_TRANSFER__=absent';exit 0}
  if($entry.Count -ne 1 -or -not $entry[0].PSIsContainer){throw 'Invalid directory'}
  $packages=@(Get-ChildItem -LiteralPath $entry[0].FullName -Force -ErrorAction Stop | Where-Object {-not $_.PSIsContainer -and $_.Name -like '*.zip'})
  if($packages.Count -gt 0){Write-Output '__FSRDP_TRANSFER__=present'}else{Write-Output '__FSRDP_TRANSFER__=absent'}
}catch{Write-Output '__FSRDP_TRANSFER__=unknown';exit 1}");
        }
        else
        {
            command = "sh -c " + ShellQuote(@"set -eu
cd ""$HOME""
[ -r . ] && [ -x . ] || exit 1
d=FSRDP-Profile-Transfer
if [ ! -e ""$d"" ] && [ ! -L ""$d"" ]; then printf '__FSRDP_TRANSFER__=absent\n'; exit 0; fi
[ -d ""$d"" ] && [ -r ""$d"" ] && [ -x ""$d"" ] || exit 1
for f in ""$d""/*.[zZ][iI][pP]; do
  if [ -f ""$f"" ]; then printf '__FSRDP_TRANSFER__=present\n'; exit 0; fi
done
printf '__FSRDP_TRANSFER__=absent\n'");
        }
        var result = await tunnel.ExecuteCommandAsync(command, TimeSpan.FromSeconds(8), token);
        return ParsePresence(result.ExitStatus, result.Output);
    }

    private static string ShellQuote(string value) => "'" + value.Replace("'", "'\"'\"'") + "'";
}
