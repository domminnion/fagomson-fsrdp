using System.IO;
using System.Text;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static class SshdConfigEditor
{
    public static string ApplyPasswordBootstrapConfiguration(string configPath, int port, string backupDirectory)
    {
        Directory.CreateDirectory(backupDirectory);
        var backupPath = Path.Combine(backupDirectory, "sshd_config");

        if (File.Exists(configPath))
        {
            File.Copy(configPath, backupPath, false);
        }

        var lines = File.Exists(configPath)
            ? File.ReadAllLines(configPath).ToList()
            : new List<string>();

        SetGlobalDirective(lines, "Port", port.ToString());
        SetGlobalDirective(lines, "PubkeyAuthentication", "yes");
        SetGlobalDirective(lines, "PasswordAuthentication", "yes");
        SetGlobalDirective(lines, "AllowTcpForwarding", "yes");
        SetGlobalDirective(lines, "GatewayPorts", "no");

        File.WriteAllText(configPath, WindowsPersonalSshAccess.BuildPersonalConfiguration(string.Join(Environment.NewLine, lines)), new UTF8Encoding(false));
        return File.Exists(backupPath) ? backupPath : string.Empty;
    }

    public static void Restore(string configPath, string backupPath)
    {
        if (backupPath.Length > 0 && File.Exists(backupPath))
        {
            File.Copy(backupPath, configPath, true);
        }
    }

    private static void SetGlobalDirective(List<string> lines, string name, string value)
    {
        var matchIndex = FindFirstMatchBlock(lines);
        var found = false;

        for (var index = 0; index < matchIndex; index++)
        {
            if (!IsDirective(lines[index], name))
            {
                continue;
            }

            if (!found)
            {
                lines[index] = $"{name} {value}";
                found = true;
            }
            else
            {
                lines.RemoveAt(index);
                index--;
                matchIndex--;
            }
        }

        if (!found)
        {
            lines.Insert(matchIndex, $"{name} {value}");
        }
    }

    private static int FindFirstMatchBlock(IReadOnlyList<string> lines)
    {
        for (var index = 0; index < lines.Count; index++)
        {
            var text = lines[index].TrimStart();
            if (!text.StartsWith('#') &&
                (text.Equals("Match", StringComparison.OrdinalIgnoreCase) ||
                 text.StartsWith("Match ", StringComparison.OrdinalIgnoreCase)))
            {
                return index;
            }
        }

        return lines.Count;
    }

    private static bool IsDirective(string line, string name)
    {
        var text = line.TrimStart();
        if (text.StartsWith('#'))
        {
            text = text[1..].TrimStart();
        }

        return text.Equals(name, StringComparison.OrdinalIgnoreCase) ||
               text.StartsWith(name + " ", StringComparison.OrdinalIgnoreCase) ||
               text.StartsWith(name + "\t", StringComparison.OrdinalIgnoreCase);
    }
}
