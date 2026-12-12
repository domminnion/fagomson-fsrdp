using System.IO;
using System.Text;
using System.Text.Json;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record WindowsManagerSettings
{
    public bool ShadowUseDispatcher { get; init; } = true;
    public bool ShadowParallelSessions { get; init; }
    public bool LoggingEnabled { get; init; }
    public bool EmailEnabled { get; init; } = true;
    public bool ProtectEmailArchive { get; init; } = true;
    public bool AlertsEnabled { get; init; }
    public string AlertRecipient { get; init; } = "";
    public bool AlertLogins { get; init; } = true;
    public bool AlertBruteForce { get; init; } = true;
    public bool AlertPasswordChanges { get; init; }
    public bool AlertKeyChanges { get; init; }
    public bool AlertPackageKeyUse { get; init; }
    public bool WatchAllUsers { get; init; } = true;
    public string[] WatchedSids { get; init; } = [];
    public int FailureThreshold { get; init; } = 5;
    public int FailureWindowMinutes { get; init; } = 2;
}

internal static class WindowsManagerSettingsStore
{
    public static string DirectoryPath { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Fagomson", "SSHServerManager");
    public static string LoadWarning { get; private set; } = "";
    private static WindowsManagerSettings _current = Load();
    private static int _revision;
    public static WindowsManagerSettings Current => Volatile.Read(ref _current);
    public static int Revision => Volatile.Read(ref _revision);
    public static event Action? Changed;

    private static WindowsManagerSettings Load()
    {
        try
        {
            var path = Path.Combine(DirectoryPath, "settings.json");
            if (!File.Exists(path)) return new();
            var settings = JsonSerializer.Deserialize<WindowsManagerSettings>(File.ReadAllText(path)) ?? new();
            return settings with
            {
                WatchedSids = settings.WatchedSids ?? [],
                AlertRecipient = settings.AlertRecipient ?? "",
                FailureThreshold = Math.Clamp(settings.FailureThreshold, 2, 1000),
                FailureWindowMinutes = Math.Clamp(settings.FailureWindowMinutes, 1, 60)
            };
        }
        catch
        {
            LoadWarning = "settings.json";
            return new(); // Monitoring never becomes enabled because settings could not be read.
        }
    }

    public static void Save(WindowsManagerSettings settings)
    {
        Directory.CreateDirectory(DirectoryPath);
        var temporary = Path.Combine(DirectoryPath, "settings-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            File.WriteAllText(temporary, JsonSerializer.Serialize(settings,
                new JsonSerializerOptions { WriteIndented = true }), new UTF8Encoding(false));
            File.Move(temporary, Path.Combine(DirectoryPath, "settings.json"), true);
        }
        finally { try { if (File.Exists(temporary)) File.Delete(temporary); } catch { } }
        Volatile.Write(ref _current, settings);
        LoadWarning = "";
        Interlocked.Increment(ref _revision);
        Changed?.Invoke();
        WindowsManagerAudit.Write("settings.saved", "success");
    }
}
