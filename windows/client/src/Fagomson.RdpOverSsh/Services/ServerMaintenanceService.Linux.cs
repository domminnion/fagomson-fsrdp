using System.IO;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace Fagomson.RdpOverSsh.Services;

internal sealed class LinuxDesktopChoice
{
    internal string Id = "";
    internal bool Available;
    internal bool Installed;
    internal string Version = "";
    internal string Packages = "";
    internal string Reason = "";
    internal string Caption => Id switch
    {
        "existing" => ServerMaintenanceService.Text("Существующий рабочий стол X11", "Existing X11 desktop"),
        "xfce" => "XFCE",
        "mate" => "MATE",
        "plasma" => "KDE Plasma",
        _ => Id
    };
    internal string Status => !Available ? Reason switch
    {
        "no-x11-session" => ServerMaintenanceService.Text("Не найден установленный сеанс X11.", "No installed X11 session was found."),
        "wayland-only" => ServerMaintenanceService.Text("Версия только для Wayland, не подходит для xorgxrdp.", "This Wayland-only version is not suitable for xorgxrdp."),
        "missing-x11-session" => ServerMaintenanceService.Text("В репозиториях отсутствует сеанс Plasma X11.", "The repositories do not provide a Plasma X11 session."),
        _ => ServerMaintenanceService.Text("Не все необходимые пакеты доступны в репозиториях.", "Some required packages are unavailable in the repositories.")
    } : ServerMaintenanceService.Text("Пакеты доступны. ", "Packages available. ") +
        (Installed ? ServerMaintenanceService.Text("Окружение уже обнаружено. ", "An existing desktop was detected. ") : "") +
        ServerMaintenanceService.Text("Вход через RDP предстоит проверить.", "RDP sign-in remains to be tested.");
}

internal sealed class PackageIndexUpdateException : InvalidOperationException
{
    internal PackageIndexUpdateException(string directory, string code, string repository, string message) : base(message)
    { Directory = directory; Code = code; Repository = repository; }
    internal string Directory { get; }
    internal string Code { get; }
    internal string Repository { get; }
}

internal sealed class PackageDownloadException : InvalidOperationException
{
    internal PackageDownloadException(string message) : base(message) { }
}

internal sealed class LinuxRepositorySource
{
    internal string Uri = "";
    internal string Suites = "";
    internal string Files = "";
    public override string ToString() => Uri + " [" + Suites + "]";
}

internal sealed class LinuxRepositoryInventory
{
    internal string Distribution = "";
    internal string Version = "";
    internal string Codename = "";
    internal string Architecture = "";
    internal readonly List<LinuxRepositorySource> Sources = new();
    internal readonly List<LinuxRepositorySource> ObsoleteSources = new();
    internal readonly List<LinuxRepositorySource> ArchivedSecuritySources = new();
    internal string Identity => Distribution + " " + Version + " / " + Codename + " / " + Architecture;
}

internal sealed class LinuxRepositoryPlan
{
    internal string Id = "";
    internal string Token = "";
    internal string Description = "";
    internal string Kind = "mirror";
}

internal sealed partial class ServerMaintenanceService
{
    internal Func<string, IReadOnlyList<LinuxDesktopChoice>, LinuxDesktopChoice?>? SelectLinuxDesktop { get; set; }

    private static IReadOnlyList<LinuxDesktopChoice> ParseDesktopCatalog(string catalog)
    {
        var choices = new List<LinuxDesktopChoice>();
        foreach (var line in catalog.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var fields = line.Split('|');
            if (fields.Length != 6 || !new[] { "existing", "xfce", "mate", "plasma" }.Contains(fields[0]) ||
                choices.Any(item => item.Id == fields[0]) || !Regex.IsMatch(fields[4], @"^[a-zA-Z0-9+.:_ -]+$"))
                throw new InvalidOperationException(Text("Некорректный список окружений с сервера.", "The server returned an invalid desktop catalog."));
            choices.Add(new LinuxDesktopChoice
            {
                Id = fields[0], Available = fields[1] == "yes", Installed = fields[2] == "yes",
                Version = fields[3], Packages = fields[4], Reason = fields[5]
            });
        }
        if (choices.Count == 0)
            throw new InvalidOperationException(Text("Сервер не передал список окружений.", "The server did not return a desktop catalog."));
        return choices;
    }

    private async Task<JObject> RepositoryCommandAsync(string action, JObject request, CancellationToken token)
    {
        byte[] script;
        using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("FSRDP.Maintenance.linux-repository.py")
            ?? throw new InvalidOperationException("Missing repository repair commands."))
        using (var memory = new MemoryStream()) { stream.CopyTo(memory); script = memory.ToArray(); }
        var missing = Convert.ToBase64String(Encoding.UTF8.GetBytes(
            "{\"ok\":false,\"error\":\"Python 3 is required only for mirror repair. Install it manually or repair APT sources manually. No sources were changed.\"}"));
        var payload = Convert.ToBase64String(Encoding.UTF8.GetBytes(request.ToString(Formatting.None)));
        var command = "if ! command -v python3 >/dev/null 2>&1; then printf '__FSRDP_REPOSITORY64__=%s\\n' " + Sh(missing) +
            "; else python3 -c \"$(printf '%s' " + Sh(Convert.ToBase64String(script)) + " | base64 -d)\" " +
            Sh(action) + " " + Sh(payload) + "; fi";
        ClientDiagnostics.Event("maintenance.repository-command", "operation", _diagnosticId, "action", action);
        var values = await _access.MaintenanceRootAsync(command, token, TimeSpan.FromSeconds(90));
        var data = Value(values, "REPOSITORY64");
        if (data.Length == 0)
            throw new InvalidOperationException(Text("Не получен ответ проверки репозиториев.", "No repository check response was received."));
        var response = JObject.Parse(Decode(data));
        if ((bool?)response["ok"] != true)
        {
            var error = Text("Операция с репозиториями не выполнена. ", "Repository operation failed. ") + ((string?)response["error"] ?? "");
            _log(error);
            ClientDiagnostics.Event("maintenance.repository-error", "operation", _diagnosticId, "action", action, "message", error);
            throw new InvalidOperationException(error);
        }
        return response;
    }

    internal async Task<LinuxRepositoryInventory> InspectRepositoriesAsync(CancellationToken token)
    {
        SetStage("проверка конфигурации репозиториев", "inspecting repository configuration");
        var result = await RepositoryCommandAsync("inspect", new JObject(), token);
        var os = result["os"] as JObject ?? throw new InvalidOperationException("Missing repository OS identity.");
        var inventory = new LinuxRepositoryInventory
        {
            Distribution = (string?)os["distribution"] ?? "", Version = (string?)os["version"] ?? "",
            Codename = (string?)os["codename"] ?? "", Architecture = (string?)os["architecture"] ?? ""
        };
        foreach (var item in (result["sources"] as JArray ?? new JArray()).OfType<JObject>())
            inventory.Sources.Add(new LinuxRepositorySource
            {
                Uri = (string?)item["uri"] ?? "",
                Suites = string.Join(", ", (item["suites"] as JArray ?? new JArray()).Values<string>()),
                Files = string.Join("\n", (item["files"] as JArray ?? new JArray()).Values<string>())
            });
        foreach (var item in (result["obsolete"] as JArray ?? new JArray()).OfType<JObject>())
            inventory.ObsoleteSources.Add(new LinuxRepositorySource
            {
                Uri = (string?)item["uri"] ?? "",
                Suites = string.Join(", ", (item["suites"] as JArray ?? new JArray()).Values<string>()),
                Files = string.Join("\n", (item["files"] as JArray ?? new JArray()).Values<string>())
            });
        foreach (var item in (result["archived_security"] as JArray ?? new JArray()).OfType<JObject>())
            inventory.ArchivedSecuritySources.Add(new LinuxRepositorySource
            {
                Uri = (string?)item["uri"] ?? "",
                Suites = string.Join(", ", (item["suites"] as JArray ?? new JArray()).Values<string>()),
                Files = string.Join("\n", (item["files"] as JArray ?? new JArray()).Values<string>())
            });
        return inventory;
    }

    internal async Task<LinuxRepositoryPlan> PrepareRepositoryMirrorAsync(string source, string target, CancellationToken token)
    {
        SetStage("проверка нового зеркала и подписанных индексов", "checking the replacement mirror and signed indexes");
        var id = Guid.NewGuid().ToString("N");
        var result = await RepositoryCommandAsync("plan", new JObject { ["id"] = id, ["source"] = source, ["target"] = target }, token);
        var returned = (string?)result["id"] ?? "";
        var confirmation = (string?)result["token"] ?? "";
        if (returned != id || !Regex.IsMatch(confirmation, "^[a-f0-9]{64}$"))
            throw new InvalidOperationException(Text("Некорректное подтверждение плана зеркала.", "Invalid mirror plan confirmation."));
        var plan = new LinuxRepositoryPlan { Id = id, Token = confirmation, Description = (string?)result["description"] ?? "" };
        _log(plan.Description);
        return plan;
    }

    internal async Task<LinuxRepositoryPlan> PrepareDisableObsoleteRepositoryAsync(CancellationToken token)
    {
        SetStage("проверка индексов без устаревшего bullseye-backports", "checking indexes without obsolete bullseye-backports");
        var id = Guid.NewGuid().ToString("N");
        var result = await RepositoryCommandAsync("plan", new JObject
        {
            ["id"] = id, ["kind"] = "disable-obsolete", ["suite"] = "bullseye-backports"
        }, token);
        var confirmation = (string?)result["token"] ?? "";
        if ((string?)result["id"] != id || !Regex.IsMatch(confirmation, "^[a-f0-9]{64}$"))
            throw new InvalidOperationException("Invalid repository disable confirmation.");
        var plan = new LinuxRepositoryPlan { Id = id, Token = confirmation, Kind = "disable-obsolete", Description = (string?)result["description"] ?? "" };
        _log(plan.Description);
        return plan;
    }

    internal async Task<LinuxRepositoryPlan> PrepareSecurityArchiveAsync(CancellationToken token)
    {
        SetStage("проверка официального архива bullseye-security и подписанных индексов",
            "checking the official bullseye-security archive and signed indexes");
        var id = Guid.NewGuid().ToString("N");
        var result = await RepositoryCommandAsync("plan",
            new JObject { ["id"] = id, ["kind"] = "archive-security" }, token);
        var confirmation = (string?)result["token"] ?? "";
        if ((string?)result["id"] != id || !Regex.IsMatch(confirmation, "^[a-f0-9]{64}$"))
            throw new InvalidOperationException("Invalid security archive confirmation.");
        var plan = new LinuxRepositoryPlan
        {
            Id = id, Token = confirmation, Kind = "archive-security",
            Description = (string?)result["description"] ?? ""
        };
        _log(plan.Description);
        return plan;
    }

    internal async Task ApplyRepositoryMirrorAsync(LinuxRepositoryPlan plan, CancellationToken token)
    {
        SetStage(plan.Kind switch
            {
                "disable-obsolete" => "отключение устаревшего источника с резервной копией",
                "archive-security" => "перенос bullseye-security в официальный архив с резервной копией",
                _ => "замена зеркала с резервной копией"
            },
            plan.Kind switch
            {
                "disable-obsolete" => "disabling the obsolete source with a backup",
                "archive-security" => "moving bullseye-security to its official archive with a backup",
                _ => "replacing the mirror with a backup"
            });
        ApplyMayBeRunning = true;
        var result = await RepositoryCommandAsync("apply", new JObject { ["id"] = plan.Id, ["token"] = plan.Token }, token);
        ApplyMayBeRunning = false;
        _log((string?)result["description"] ?? Text("Зеркало заменено.", "Mirror replaced."));
    }
}
