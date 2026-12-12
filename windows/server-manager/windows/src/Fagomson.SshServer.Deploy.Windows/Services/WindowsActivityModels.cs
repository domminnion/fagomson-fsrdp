using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record WindowsLocalAccount(string Name, string Sid, bool Disabled, bool LockedOut,
    bool BuiltIn, bool ServiceAccount)
{
    public string StateText => Disabled ? DeployLanguage.Text("Отключена", "Disabled")
        : LockedOut ? DeployLanguage.Text("Заблокирована", "Locked out")
        : DeployLanguage.Text("Включена", "Enabled");
    public string TypeText => ServiceAccount ? DeployLanguage.Text("Служебная", "Service account")
        : BuiltIn ? DeployLanguage.Text("Встроенная", "Built-in") : DeployLanguage.Text("Локальная", "Local");
}

internal sealed record WindowsProcessEntry(int Id, string Sid, string Name, int SessionId, int ParentId)
{
    public long Created { get; init; }
    public string ImagePath { get; init; } = "";
    public bool CanTerminate { get; init; }
    public string BlockReason { get; init; } = "";
    public string TerminateLabel => DeployLanguage.Text("Завершить процесс...", "End process...");
    public string DisplayLine => $"PID {Id} | {Name} | " + DeployLanguage.Text("сеанс Windows: ", "Windows session: ") + SessionId;
    public string DetailsHint => ImagePath + (CanTerminate ? "" : Environment.NewLine + BlockReason);
}

internal sealed record WindowsSessionEntry
{
    public string Id { get; init; } = "";
    public string Sid { get; init; } = "";
    public string Kind { get; init; } = "";
    public string State { get; init; } = "";
    public string Source { get; init; } = "";
    public string Evidence { get; init; } = "";
    public bool Current { get; init; }
    public bool Disconnected { get; init; }
    public bool CanEnd { get; init; }
    public string BlockReason { get; init; } = "";
    public int? WtsId { get; init; }
    public long LogonTime { get; init; }
    public WindowsSshConnection? Ssh { get; init; }
    public string DisplayLine => Kind + " | " + State +
        (Current ? DeployLanguage.Text(" | СЕАНС МЕНЕДЖЕРА", " | MANAGER SESSION") : "") +
        Environment.NewLine + Source + Environment.NewLine + Evidence +
        (!CanEnd && BlockReason.Length > 0 ? Environment.NewLine + BlockReason : "");
}

internal sealed class WindowsUserActivity
{
    public bool Known { get; init; }
    public string Error { get; init; } = "";
    public int ProcessCount => Processes.Count;
    public int SftpChannelCount { get; init; }
    public IReadOnlyList<WindowsProcessEntry> Processes { get; init; } = Array.Empty<WindowsProcessEntry>();
    public IReadOnlyList<WindowsSessionEntry> Sessions { get; init; } = Array.Empty<WindowsSessionEntry>();
    public DateTimeOffset CheckedAt { get; init; } = DateTimeOffset.Now;
    public bool HasActivity => Sessions.Count > 0 || ProcessCount > 0;
    public string StatusText => !Known
        ? DeployLanguage.Text($"Данные неполные; сеансов найдено: {Sessions.Count}",
            $"Incomplete data; sessions found: {Sessions.Count}")
        : Sessions.Count > 0 ? DeployLanguage.Text($"Сеансов: {Sessions.Count}", $"Sessions: {Sessions.Count}")
        : ProcessCount > 0 ? DeployLanguage.Text("Есть фоновые процессы", "Background processes")
        : DeployLanguage.Text("Сеансов и процессов нет", "No sessions or processes");
    public string Color => !Known ? "#986C16" : HasActivity ? "#0D7F5B" : "#577687";
    public string Details => StatusText + Environment.NewLine +
        DeployLanguage.Text($"Процессов: {ProcessCount}. Проверено: ", $"Processes: {ProcessCount}. Checked: ") +
        CheckedAt.ToString("HH:mm:ss") + (Error.Length > 0 ? Environment.NewLine + Error : "");
}

internal sealed record WindowsActivitySnapshot(
    IReadOnlyDictionary<string, WindowsUserActivity> Users,
    IReadOnlyList<WindowsSessionEntry> Unassigned,
    bool Complete, string Warning);

internal sealed record WindowsSshConnection(int Family, uint LocalAddress, uint LocalPort, uint RemoteAddress,
    uint RemotePort, string LocalEndpoint, string RemoteEndpoint, string RemoteIp, int Pid,
    long Created, long ProcessCreated, string ProcessPath, uint State)
{
    public int AuthenticationPid { get; init; }
    public long AuthenticationCreated { get; init; }
    public bool InternalSftpActive { get; init; }
    public string Id => $"ssh:{Family}:{LocalEndpoint}:{RemoteEndpoint}:{Pid}:{ProcessCreated}:{Created}";
}

