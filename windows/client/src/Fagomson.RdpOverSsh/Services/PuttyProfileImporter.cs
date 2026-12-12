using System.Globalization;
using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

public sealed class PuttyProfileImportResult
{
    public PuttyProfileImportResult(List<ConnectionProfile> profiles, string notice, bool sshPasswordInputRequired)
    {
        Profiles = profiles;
        Notice = notice;
        SshPasswordInputRequired = sshPasswordInputRequired;
    }

    public List<ConnectionProfile> Profiles { get; }
    public string Notice { get; }
    public bool SshPasswordInputRequired { get; }
}

public static class PuttyProfileImporter
{
    private const string SessionMarker = @"\Software\SimonTatham\PuTTY\Sessions\";

    public static PuttyProfileImportResult Import(string path)
    {
        if (!File.Exists(path)) throw new FileNotFoundException("Экспорт PuTTY не найден.", path);
        var sections = ReadSessionSections(File.ReadAllLines(path));
        var profiles = new List<ConnectionProfile>();
        var notices = new List<string>();
        var passwordRequired = false;

        foreach (var section in sections)
        {
            var protocol = Get(section.Values, "Protocol");
            if (!string.IsNullOrWhiteSpace(protocol) && !protocol.Equals("ssh", StringComparison.OrdinalIgnoreCase))
                continue;
            var host = Get(section.Values, "HostName").Trim();
            if (string.IsNullOrWhiteSpace(host)) continue;

            var keyPath = Get(section.Values, "PublicKeyFile").Trim();
            if (!string.IsNullOrWhiteSpace(keyPath))
            {
                keyPath = Environment.ExpandEnvironmentVariables(keyPath);
                if (!Path.IsPathRooted(keyPath)) keyPath = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(path))!, keyPath);
            }
            var importedKey = File.Exists(keyPath) ? PortableStorage.ImportKey(keyPath) : "";
            var authentication = string.IsNullOrWhiteSpace(importedKey)
                ? AuthenticationMode.Password
                : AuthenticationMode.PrivateKeyFile;
            if (authentication == AuthenticationMode.Password) passwordRequired = true;
            if (!string.IsNullOrWhiteSpace(keyPath) && string.IsNullOrWhiteSpace(importedKey))
                notices.Add("Для сеанса «" + section.Name + "» не найден указанный PPK-ключ; выбран вход по паролю.");

            profiles.Add(new ConnectionProfile
            {
                FormatVersion = ConnectionProfile.CurrentFormatVersion,
                Name = string.IsNullOrWhiteSpace(section.Name) ? host : section.Name,
                SshHost = host,
                SshPort = ReadPort(Get(section.Values, "PortNumber"), 22),
                Username = Get(section.Values, "UserName").Trim(),
                Authentication = authentication,
                PrivateKeyPath = importedKey,
                RememberSshPassword = false,
                RdpEnabled = false,
                DestinationHost = "",
                DestinationPort = 3389,
                FullScreen = true,
                RedirectClipboard = true
            });
        }

        if (profiles.Count == 0)
            throw new InvalidDataException("В REG-файле не найдено ни одного SSH-сеанса PuTTY.");
        var notice = "Импортировано сеансов PuTTY: " + profiles.Count + ". Они преобразованы в автономные профили FSRDP.";
        if (passwordRequired) notice += " PuTTY не переносит пароли: для профилей без доступного ключа потребуется один раз ввести пароль SSH.";
        if (notices.Count > 0) notice += " " + string.Join(" ", notices);
        return new PuttyProfileImportResult(profiles, notice, passwordRequired);
    }

    private static List<PuttySection> ReadSessionSections(IEnumerable<string> lines)
    {
        var result = new List<PuttySection>();
        PuttySection? current = null;
        foreach (var sourceLine in lines)
        {
            var line = sourceLine.Trim();
            if (line.StartsWith("[", StringComparison.Ordinal) && line.EndsWith("]", StringComparison.Ordinal))
            {
                var header = line.Substring(1, line.Length - 2);
                var marker = header.IndexOf(SessionMarker, StringComparison.OrdinalIgnoreCase);
                if (marker < 0)
                {
                    current = null;
                    continue;
                }
                var encodedName = header.Substring(marker + SessionMarker.Length);
                current = new PuttySection(Uri.UnescapeDataString(encodedName.Replace("%20", " ")));
                result.Add(current);
                continue;
            }
            if (current == null || !line.StartsWith("\"", StringComparison.Ordinal)) continue;
            var closingQuote = line.IndexOf('"', 1);
            if (closingQuote <= 1) continue;
            var equals = line.IndexOf('=', closingQuote + 1);
            if (equals < 0) continue;
            var name = line.Substring(1, closingQuote - 1);
            var raw = line.Substring(equals + 1).Trim();
            current.Values[name] = DecodeRegistryValue(raw);
        }
        return result;
    }

    private static string DecodeRegistryValue(string raw)
    {
        if (raw.StartsWith("\"", StringComparison.Ordinal) && raw.EndsWith("\"", StringComparison.Ordinal) && raw.Length >= 2)
        {
            var value = raw.Substring(1, raw.Length - 2);
            return value.Replace("\\\"", "\"").Replace("\\\\", "\\");
        }
        if (raw.StartsWith("dword:", StringComparison.OrdinalIgnoreCase))
        {
            int value;
            return int.TryParse(raw.Substring(6), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value)
                ? value.ToString(CultureInfo.InvariantCulture)
                : "";
        }
        return "";
    }

    private static int ReadPort(string value, int fallback)
    {
        int port;
        return int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out port) && port > 0 && port <= 65535
            ? port
            : fallback;
    }

    private static string Get(IReadOnlyDictionary<string, string> values, string name)
    {
        string value;
        return values.TryGetValue(name, out value) ? value : "";
    }

    private sealed class PuttySection
    {
        public PuttySection(string name)
        {
            Name = name;
            Values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }

        public string Name { get; }
        public Dictionary<string, string> Values { get; }
    }
}
