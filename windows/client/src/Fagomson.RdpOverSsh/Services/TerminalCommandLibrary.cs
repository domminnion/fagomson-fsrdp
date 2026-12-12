using System.Text;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace Fagomson.RdpOverSsh.Services;

internal sealed class TerminalCommand
{
    [JsonProperty("command")] public string Command { get; set; } = "";
    [JsonProperty("hint")] public string Hint { get; set; } = "";
    [JsonProperty("platform")] public string Platform { get; set; } = "any";
    [JsonIgnore] public bool Preset { get; set; }
    [JsonIgnore] public string PlatformCaption => TerminalCommandLibrary.PlatformName(Platform);
    internal bool SameKey(TerminalCommand other) => Platform == other.Platform && Command == other.Command;
}

internal sealed class TerminalCommandLibrary
{
    internal static readonly string[] Platforms = { "any", "windows", "linux", "routeros" };
    private readonly string _path;
    internal TerminalCommandLibrary(string? path = null) =>
        _path = path ?? Path.Combine(PortableStorage.DataDirectory, "terminal-commands.json");

    internal static string Ui(string ru, string en) => LocalizationService.IsEnglish ? en : ru;
    internal static string PlatformName(string code) => code == "windows" ? "Windows" : code == "linux" ? "Linux" :
        code == "routeros" ? "RouterOS" : Ui("Любая ОС", "Any OS");

    internal static string Family(string? shortName)
    {
        switch ((shortName ?? "").Trim().ToLowerInvariant())
        {
            case "routeros": return "routeros";
            case "linux": case "ubuntu": case "debian": case "alt": return "linux";
            case "windows": case "win server": case "win 11": case "win 10": case "win 7": return "windows";
            default: return "any";
        }
    }

    private static readonly Lazy<IReadOnlyList<TerminalCommand>> RussianPresets =
        new Lazy<IReadOnlyList<TerminalCommand>>(() => ReadPresets(false));
    private static readonly Lazy<IReadOnlyList<TerminalCommand>> EnglishPresets =
        new Lazy<IReadOnlyList<TerminalCommand>>(() => ReadPresets(true));

    internal static IReadOnlyList<TerminalCommand> Presets() =>
        LocalizationService.IsEnglish ? EnglishPresets.Value : RussianPresets.Value;

    private static IReadOnlyList<TerminalCommand> ReadPresets(bool english)
    {
        using var stream = typeof(TerminalCommandLibrary).Assembly.GetManifestResourceStream("FSRDP.TerminalCommands.json")
            ?? throw InvalidLibrary();
        using var reader = new StreamReader(stream, new UTF8Encoding(false, true));
        var doc = JObject.Parse(reader.ReadToEnd());
        if ((int?)doc["version"] != 1 || !(doc["commands"] is JArray rows) || rows.Count == 0) throw InvalidLibrary();
        var result = new List<TerminalCommand>(rows.Count);
        var keys = new HashSet<(string, string)>();
        foreach (var row in rows)
        {
            var command = new TerminalCommand
            {
                Command = (string?)row["command"] ?? "",
                Platform = (string?)row["platform"] ?? "",
                Hint = (string?)row[english ? "hint_en" : "hint"] ?? "",
                Preset = true
            };
            Validate(command);
            if (string.IsNullOrWhiteSpace(command.Hint) || !keys.Add((command.Platform, command.Command))) throw InvalidLibrary();
            result.Add(command);
        }
        return result.AsReadOnly();
    }

    internal List<TerminalCommand> Read()
    {
        if (!File.Exists(_path)) return new List<TerminalCommand>();
        using var stream = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        if (stream.Length > 8 * 1024 * 1024) throw InvalidLibrary();
        using var reader = new StreamReader(stream, new UTF8Encoding(false, true));
        var doc = JObject.Parse(reader.ReadToEnd(), new JsonLoadSettings { DuplicatePropertyNameHandling = DuplicatePropertyNameHandling.Error });
        if (doc["version"]?.Type != JTokenType.Integer || (long)doc["version"]! != 1 ||
            !(doc["commands"] is JArray rows) || rows.Count > 1000) throw InvalidLibrary();
        var entries = new List<TerminalCommand>();
        var keys = new HashSet<(string, string)>();
        foreach (var row in rows)
        {
            if (!(row is JObject item) || item["command"]?.Type != JTokenType.String ||
                (item["hint"] != null && item["hint"]!.Type != JTokenType.String) ||
                (item["platform"] != null && item["platform"]!.Type != JTokenType.String)) throw InvalidLibrary();
            var value = new TerminalCommand { Command = (string)item["command"]!, Hint = (string?)item["hint"] ?? "",
                                              Platform = (string?)item["platform"] ?? "any" };
            Validate(value);
            if (!keys.Add((value.Platform, value.Command))) throw InvalidLibrary();
            entries.Add(value);
        }
        return entries;
    }

    internal static bool ValidCommand(string text) => !string.IsNullOrWhiteSpace(text) && ValidText(text, 1024);
    internal static bool ValidComment(string text) => !string.IsNullOrWhiteSpace(text) && ValidText(text, 500);

    private static bool ValidText(string text, int limit)
    {
        int length = 0;
        for (int i = 0; i < text.Length; ++i)
        {
            char c = text[i];
            if (++length > limit || char.IsControl(c) || c == '\u2028' || c == '\u2029') return false;
            if (char.IsSurrogate(c) && (!char.IsHighSurrogate(c) || ++i >= text.Length || !char.IsLowSurrogate(text[i])))
                return false;
        }
        return true;
    }

    private static void Validate(TerminalCommand value)
    {
        if (!ValidCommand(value.Command) || !ValidText(value.Hint, 500) || !Platforms.Contains(value.Platform))
            throw new InvalidDataException(Ui("Введите однострочную команду до 1024 символов, комментарий до 500 символов и выберите ОС.",
                "Enter a single-line command of up to 1024 characters, a comment of up to 500 characters and an OS."));
    }
    private static InvalidDataException InvalidLibrary() => new InvalidDataException(
        Ui("Неверный формат файла сохранённых команд.", "Invalid saved commands file format."));

    internal static IReadOnlyList<TerminalCommand> Catalog(IEnumerable<TerminalCommand> saved, string? platform)
    {
        var keys = new HashSet<(string Platform, string Command)>();
        var items = saved.OrderByDescending(row => row.Platform == platform).Concat(Presets());
        return items.Where(row => (platform == null || row.Platform == "any" || row.Platform == platform) &&
                keys.Add((platform == null ? row.Platform : "", row.Command)))
            .OrderBy(row => row.Command, StringComparer.OrdinalIgnoreCase)
            .ThenBy(row => row.Command, StringComparer.Ordinal).ToList();
    }

    internal static IEnumerable<TerminalCommand> Suggestions(IEnumerable<TerminalCommand> saved, string platform, string prefix)
    {
        string MatchText(string value)
        {
            string text = value.TrimStart();
            return platform == "routeros" ? text.TrimStart('/') : text;
        }
        string needle = MatchText(prefix);
        return Catalog(saved, platform).Where(row => MatchText(row.Command).StartsWith(needle, StringComparison.OrdinalIgnoreCase));
    }

    internal void Change(TerminalCommand? original, TerminalCommand? next)
    {
        if (next != null)
        {
            Validate(next);
            if (string.IsNullOrWhiteSpace(next.Hint))
                throw new InvalidDataException(Ui("Добавьте комментарий к команде.", "Add a comment to the command."));
        }
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        using var gate = new FileStream(_path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        var entries = Read();
        if (original != null)
        {
            int index = entries.FindIndex(row => row.SameKey(original) && row.Hint == original.Hint);
            if (index < 0 || original.Preset) throw new InvalidDataException(Ui("Запись изменилась. Выберите её заново.", "The entry has changed. Select it again."));
            entries.RemoveAt(index);
        }
        if (next != null)
        {
            if (entries.Any(row => row.SameKey(next))) throw new InvalidDataException(Ui("Такая команда уже сохранена для выбранной ОС.", "This command is already saved for this OS."));
            if (entries.Count >= 1000) throw new InvalidDataException(Ui("Можно сохранить до 1000 команд.", "You can save up to 1000 commands."));
            entries.Add(next);
        }
        string tmp = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(tmp, JsonConvert.SerializeObject(new { version = 1, commands = entries }, Formatting.Indented), new UTF8Encoding(false));
            if (File.Exists(_path)) File.Replace(tmp, _path, null);
            else File.Move(tmp, _path);
        }
        finally { if (File.Exists(tmp)) File.Delete(tmp); }
    }
}
