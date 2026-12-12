using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Core;

public sealed record UserSessionEntry(string Id, string Kind, string State, bool Disconnected = false)
{
    public string DisplayLine => $"{Kind} · {Id} · {State}";
}

public sealed class UserSessionActivity
{
    public bool Known { get; init; }
    public int ProcessCount { get; init; }
    public IReadOnlyList<UserSessionEntry> Sessions { get; init; } = Array.Empty<UserSessionEntry>();
    public string Error { get; init; } = string.Empty;
    public DateTimeOffset CheckedAt { get; init; } = DateTimeOffset.Now;
    public bool HasActivity => Sessions.Count > 0 || ProcessCount > 0;
    public string StatusText => !Known
        ? DeployLanguage.Text("Состояние неизвестно", "Activity unknown")
        : Sessions.Count > 0
            ? Sessions.All(s => s.Disconnected)
                ? DeployLanguage.Text("Есть отключённые сеансы", "Disconnected sessions")
                : DeployLanguage.Text($"Сеансов: {Sessions.Count}", $"Sessions: {Sessions.Count}")
            : ProcessCount > 0
                ? DeployLanguage.Text("Есть фоновые процессы", "Background processes")
                : DeployLanguage.Text("Сеансов и процессов нет", "No sessions or processes");
    public string Color => !Known ? "#826A36" : HasActivity ? "#0D7F5B" : "#577687";
    public string Details => StatusText + Environment.NewLine +
        (Known ? DeployLanguage.Text($"Процессов: {ProcessCount}. ", $"Processes: {ProcessCount}. ") : Error + " ") +
        DeployLanguage.Text("Проверено: ", "Checked: ") + CheckedAt.ToString("HH:mm:ss");
}
