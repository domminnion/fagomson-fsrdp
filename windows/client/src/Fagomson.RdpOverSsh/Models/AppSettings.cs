using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh.Models;

public enum ConnectionSessionMode
{
    SingleSession = 0,
    ParallelSessions = 1
}

public sealed class AppSettings
{
    public int FormatVersion { get; set; } = 4;
    public ToolbarBehaviorSettings ToolbarBehavior { get; set; } = new ToolbarBehaviorSettings();
    public ConnectionSessionMode SessionMode { get; set; } = ConnectionSessionMode.SingleSession;
    public bool AutoReconnectAfterNetworkChange { get; set; } = true;
    public bool DiagnosticLoggingEnabled { get; set; } = false;
    public string UiLanguage { get; set; } = LocalizationService.Russian;
}
