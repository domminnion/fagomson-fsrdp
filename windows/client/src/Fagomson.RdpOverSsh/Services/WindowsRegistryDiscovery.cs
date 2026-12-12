using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Fagomson.RdpOverSsh.Services;

internal static class WindowsRegistryDiscovery
{
    // Native registry access also works on Windows 7 without a PowerShell runspace.
    internal const string Command = @"reg.exe query ""HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion""";

    internal static string Normalize(string output)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match match in Regex.Matches(output,
            @"^[ \t]*(?<name>[A-Za-z][A-Za-z0-9]*)[ \t]+REG_(?:SZ|EXPAND_SZ|DWORD)[ \t]+(?<value>[^\r\n]*)",
            RegexOptions.Multiline | RegexOptions.IgnoreCase))
        {
            values[match.Groups["name"].Value] = match.Groups["value"].Value.Trim();
        }

        string Read(string name) => values.TryGetValue(name, out var value) ? value : "";
        var revision = Read("UBR");
        if (revision.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
            uint.TryParse(revision.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var number))
            revision = number.ToString(CultureInfo.InvariantCulture);

        var build = Read("CurrentBuildNumber");
        if (build.Length == 0) build = Read("CurrentBuild");
        var release = Read("DisplayVersion");
        if (release.Length == 0) release = Read("ReleaseId");

        return new StringBuilder()
            .AppendLine("ProductName=" + Read("ProductName"))
            .AppendLine("Build=" + build)
            .AppendLine("Revision=" + revision)
            .AppendLine("Release=" + release)
            .AppendLine("ServicePack=" + Read("CSDVersion"))
            .ToString();
    }
}
