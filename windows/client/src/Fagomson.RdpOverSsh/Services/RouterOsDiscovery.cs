using System.Text.RegularExpressions;

namespace Fagomson.RdpOverSsh.Services;

public enum WinboxProbeState { Unknown, Reachable, Disabled, ForwardingDenied, TcpRejected }

public sealed class WinboxProbeResult
{
    public WinboxProbeResult(bool available, int port, string message,WinboxProbeState state=WinboxProbeState.Unknown)
    {
        Available = available;
        Port = port;
        Message = message;
        State=available?WinboxProbeState.Reachable:state;
    }

    public bool Available { get; }
    public int Port { get; }
    public string Message { get; }
    public WinboxProbeState State {get;}
    public DateTimeOffset CompletedAtUtc {get;}=DateTimeOffset.UtcNow;
    internal static WinboxProbeResult Reachable(int port)=>new WinboxProbeResult(true,port,RouterOsDiscovery.Text(
        "Проверка доступности пройдена: TCP-порт Winbox "+port+" отвечает через SSH.",
        "Availability check passed: Winbox TCP port "+port+" responds through SSH."));
}

internal static class RouterOsDiscovery
{
    // Single-line RouterOS commands. No configuration, keys or files are changed.
    internal const string IdentityCommand =
        ":put (\"__FSRDP_ROUTEROS_VERSION__=\" . [/system resource get version]); " +
        ":put (\"__FSRDP_ROUTEROS_BOARD__=\" . [/system resource get board-name]); " +
        ":put (\"__FSRDP_ROUTEROS_ARCH__=\" . [/system resource get architecture-name])";

    internal const string WinboxSettingsCommand =
        ":put (\"__FSRDP_WINBOX_PORT__=\" . [/ip service get [find where name=\"winbox\"] port]); " +
        ":put (\"__FSRDP_WINBOX_DISABLED__=\" . [/ip service get [find where name=\"winbox\"] disabled]); " +
        ":put (\"__FSRDP_SSH_FORWARDING__=\" . [/ip ssh get forwarding-enabled])";

    internal static bool HasRouterOsBanner(string banner) =>
        banner.IndexOf("ROSSSH", StringComparison.OrdinalIgnoreCase) >= 0 ||
        banner.IndexOf("ROSSH", StringComparison.OrdinalIgnoreCase) >= 0 ||
        banner.IndexOf("RouterOS", StringComparison.OrdinalIgnoreCase) >= 0 ||
        banner.IndexOf("MikroTik", StringComparison.OrdinalIgnoreCase) >= 0;

    internal static RemoteServerInformation? Parse(string output)
    {
        var version = Marker(output, "__FSRDP_ROUTEROS_VERSION__");
        if (!Regex.IsMatch(version, @"^\d+\.\d+[a-zA-Z0-9. +()_-]*$")) return null;
        var board = Marker(output, "__FSRDP_ROUTEROS_BOARD__");
        var architecture = Marker(output, "__FSRDP_ROUTEROS_ARCH__");
        return new RemoteServerInformation
        {
            ShortName = "RouterOS",
            DisplayName = "RouterOS " + version,
            Description = "MikroTik RouterOS " + version +
                (board.Length == 0 ? "" : " | " + board) +
                (architecture.Length == 0 ? "" : " | " + architecture)
        };
    }

    internal static string Marker(string output, string key)
    {
        var clean = Regex.Replace(output ?? "", @"\x1b\[[0-?]*[ -/]*[@-~]", "");
        var prefix = key + "=";
        foreach (var raw in clean.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            if (!line.StartsWith(prefix, StringComparison.Ordinal)) continue;
            return new string(line.Substring(prefix.Length).Where(c => !char.IsControl(c)).Take(180).ToArray()).Trim();
        }
        return "";
    }

    internal static string Text(string ru, string en) => LocalizationService.IsEnglish ? en : ru;
}
