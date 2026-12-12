using System.IO;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace Fagomson.RdpOverSsh.Services;

internal sealed class LinuxRemovalInventory
{
    internal string Identity = "";
    internal bool HasRdp;
    internal bool CanRemoveDesktop;
    internal string Desktops = "";
    internal string Reason = "";
}

internal sealed class LinuxRemovalPlan
{
    internal string Id = "";
    internal string Token = "";
    internal string Description = "";
    internal string Directory => "/var/lib/fsrdp-client-maintenance/removal-" + Id;
}

internal sealed partial class ServerMaintenanceService
{
    private static byte[] LinuxRemovalWorker()
    {
        using var source = Assembly.GetExecutingAssembly().GetManifestResourceStream("FSRDP.Maintenance.linux-removal.py")
            ?? throw new InvalidOperationException("Missing Linux component removal commands.");
        using var buffer = new MemoryStream();
        source.CopyTo(buffer);
        return buffer.ToArray();
    }

    private async Task<JObject> RemovalCommandAsync(string action, JObject request, CancellationToken token)
    {
        var worker = Convert.ToBase64String(LinuxRemovalWorker());
        if (action == "plan") request["worker64"] = worker;
        var missing = Convert.ToBase64String(Encoding.UTF8.GetBytes(
            "{\"ok\":false,\"error\":\"Python 3 is required for safe Linux component removal. No components were changed.\"}"));
        var payload = Convert.ToBase64String(Encoding.UTF8.GetBytes(request.ToString(Formatting.None)));
        var command = "if ! command -v python3 >/dev/null 2>&1; then printf '__FSRDP_REMOVAL64__=%s\\n' " + Sh(missing) +
            "; else python3 -I -c \"$(printf '%s' " + Sh(worker) + " | base64 -d)\" " + Sh(action) + " " + Sh(payload) + "; fi";
        ClientDiagnostics.Event("maintenance.removal-command", "operation", _diagnosticId, "action", action,
            "plan", (string?)request["id"] ?? "");
        var values = await _access.MaintenanceRootAsync(command, token, TimeSpan.FromSeconds(90));
        var encoded = Value(values, "REMOVAL64");
        if (encoded.Length == 0)
            throw new InvalidOperationException(Text("Сервер не передал результат подготовки удаления.", "The server returned no removal preparation result."));
        var result = JObject.Parse(Decode(encoded));
        if ((bool?)result["ok"] != true)
        {
            var error = Text("Удаление компонентов Linux: ", "Linux component removal: ") + ((string?)result["error"] ?? "");
            _log(error);
            ClientDiagnostics.Event("maintenance.removal-error", "operation", _diagnosticId, "action", action, "message", error);
            throw new InvalidOperationException(error);
        }
        return result;
    }

    internal async Task<LinuxRemovalInventory> InspectLinuxRemovalAsync(CancellationToken token)
    {
        if (!_session.CanOpenSshTools || _session.IsRouterOs)
            throw new InvalidOperationException(Text("Сначала подключитесь к Linux по SSH.", "Connect to Linux through SSH first."));
        var destination = _session.Profile.DestinationHost.Trim();
        if (destination != "127.0.0.1" && !destination.Equals("localhost", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException(Text("Удаление относится только к самому SSH-серверу. Адрес внутри туннеля должен быть 127.0.0.1 или localhost.",
                "Removal targets the SSH server itself. The tunnel destination must be 127.0.0.1 or localhost."));
        SetStage("определение ОС и происхождения компонентов Linux", "identifying the OS and Linux component ownership");
        var os = await RemoteServerDiscovery.InspectAsync(_session.Tunnel, token, windowsTimeout: TimeSpan.FromSeconds(30));
        if (os == null || os.ShortName.StartsWith("Win", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException(Text("Компоненты Windows не удаляются. Нужен поддерживаемый сервер Linux.",
                "Windows components are never removed. A supported Linux server is required."));
        _session.OperatingSystem = os;
        var result = await RemovalCommandAsync("inspect", new JObject(), token);
        return new LinuxRemovalInventory
        {
            Identity = (string?)result["os"] ?? "", HasRdp = (bool?)result["rdp"] == true,
            CanRemoveDesktop = (bool?)result["desktop"] == true,
            Desktops = string.Join(", ", (result["desktops"] as JArray ?? new JArray()).Values<string>()),
            Reason = (string?)result["reason"] ?? ""
        };
    }

    internal async Task<LinuxRemovalPlan> PrepareLinuxRemovalAsync(bool desktop, CancellationToken token)
    {
        SetStage("проверка точного плана удаления и зависимостей", "checking the exact removal plan and dependencies");
        var id = Guid.NewGuid().ToString("N");
        var result = await RemovalCommandAsync("plan", new JObject { ["id"] = id, ["mode"] = desktop ? "desktop" : "rdp" }, token);
        var confirmation = (string?)result["token"] ?? "";
        if ((string?)result["id"] != id || !Regex.IsMatch(confirmation, "^[a-f0-9]{64}$"))
            throw new InvalidOperationException("Invalid Linux removal plan confirmation.");
        var plan = new LinuxRemovalPlan { Id = id, Token = confirmation, Description = (string?)result["description"] ?? "" };
        _log(plan.Description);
        return plan;
    }

    internal async Task ApplyLinuxRemovalAsync(LinuxRemovalPlan plan, CancellationToken token)
    {
        if (!Regex.IsMatch(plan.Id, "^[a-f0-9]{32}$") || !Regex.IsMatch(plan.Token, "^[a-f0-9]{64}$"))
            throw new InvalidOperationException("Invalid Linux removal plan.");
        SetStage("удаление подтверждённых пакетов Linux", "removing the confirmed Linux packages");
        ApplyMayBeRunning = true;
        await RemovalCommandAsync("start", new JObject { ["id"] = plan.Id, ["token"] = plan.Token }, token);
        using var trace = ClientDiagnostics.Begin("maintenance.removal-monitor", "operation", _diagnosticId, "plan", plan.Id);
        var started = DateTime.UtcNow;
        var lastLog = "";
        var failures = 0;
        var unit = "fsrdp-remove-" + plan.Id + ".service";
        var body = "d=" + Sh(plan.Directory) + ";state=$(cat \"$d/status.txt\") || exit 1;" +
            "if [ \"$state\" = running ] && [ \"$(systemctl show -p ActiveState --value " + Sh(unit) +
            " 2>/dev/null)\" = failed ]; then state=failed;fi;" +
            "printf '__FSRDP_STATE__=%s\\n' \"$state\";" +
            "printf '__FSRDP_LOG64__=';tail -c 65536 \"$d/log.txt\" | base64 | tr -d '\\n';printf '\\n';";
        while (DateTime.UtcNow - started < TimeSpan.FromMinutes(20))
        {
            token.ThrowIfCancellationRequested();
            Dictionary<string, string>? values = null;
            try
            {
                var result = await _session.Tunnel.ExecuteCommandAsync("sh -c " + Sh(body), TimeSpan.FromSeconds(15), token);
                if (!result.Success) throw new InvalidOperationException("Removal status read failed.");
                values = Markers(result.Output);
                if (Value(values, "STATE").Length == 0) throw new InvalidOperationException("Removal status is missing.");
                failures = 0;
            }
            catch (Exception error) when (error is not OperationCanceledException)
            {
                trace.Failure(error);
                if (++failures >= 3)
                    throw new TimeoutException(Text("Не удалось получить состояние удаления. Задание может продолжать работу; не запускайте удаление повторно. Журнал: ",
                        "The removal status could not be read. The job may still be running; do not repeat removal. Log: ") + plan.Directory + "/log.txt", error);
            }
            if (values != null)
            {
                var encodedLog = Value(values, "LOG64");
                var log = encodedLog.Length == 0 ? "" : Decode(encodedLog);
                if (!string.Equals(log, lastLog, StringComparison.Ordinal))
                {
                    var delta = log.StartsWith(lastLog, StringComparison.Ordinal) ? log.Substring(lastLog.Length) : log;
                    if (!string.IsNullOrWhiteSpace(delta))
                    {
                        _log(delta.TrimEnd());
                        ClientDiagnostics.DetailOutput(trace, "worker", delta.TrimEnd());
                    }
                    lastLog = log;
                }
                var state = Value(values, "STATE");
                trace.Note("poll", "state", state);
                if (state == "complete") { ApplyMayBeRunning = false; return; }
                if (state == "failed")
                {
                    ApplyMayBeRunning = false;
                    throw new InvalidOperationException(Text("Серверное удаление завершилось ошибкой. Часть пакетов могла быть удалена. Журнал: ",
                        "Server removal failed. Some packages may already have been removed. Log: ") + plan.Directory + "/log.txt");
                }
            }
            await Task.Delay(2000, token);
        }
        throw new TimeoutException(Text("Истёк срок ожидания результата удаления. Независимое задание не остановлено. Журнал: ",
            "Removal monitoring timed out. The independent job was not stopped. Log: ") + plan.Directory + "/log.txt");
    }
}
