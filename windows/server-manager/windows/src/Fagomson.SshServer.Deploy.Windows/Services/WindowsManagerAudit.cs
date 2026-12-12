using System.IO;
using System.Text;
using System.Text.Json;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// Structured events only. Rotation never discards the current active file.
internal static class WindowsManagerAudit
{
    private const long MaximumBytes = 8L * 1024 * 1024;
    private static readonly object Sync = new();
    private static DateTime _cleanupAt;
    public static string DirectoryPath => Path.Combine(WindowsManagerSettingsStore.DirectoryPath, "Logs");
    public static string LastError { get; private set; } = "";
    public static void Write(string action, string outcome, string? user = null, string? sid = null,
        int? pid = null, string? errorType = null)
    {
        if (!WindowsManagerSettingsStore.Current.LoggingEnabled) return;
        lock (Sync)
        {
            try
            {
                Directory.CreateDirectory(DirectoryPath);
                var now = DateTime.UtcNow;
                var path = Path.Combine(DirectoryPath, $"manager-{now:yyyyMMdd}.jsonl");
                var entry = new { utc = DateTimeOffset.UtcNow, version = DeployBuildInfo.DisplayVersion,
                    action = Limit(action), outcome = Limit(outcome), user = Limit(user),
                    sid = Limit(sid), pid, errorType = Limit(errorType) };
                var text = JsonSerializer.Serialize(entry) + Environment.NewLine;
                var bytes = Encoding.UTF8.GetByteCount(text);
                if (File.Exists(path) && new FileInfo(path).Length + bytes > MaximumBytes)
                    File.Move(path, path + ".archive-" + now.ToString("yyyyMMdd-HHmmss-fff") + "-" + Guid.NewGuid().ToString("N") + ".bak");
                File.AppendAllText(path, text, new UTF8Encoding(false));
                if (now >= _cleanupAt)
                {
                    _cleanupAt = now.AddHours(1);
                    foreach (var candidate in Directory.EnumerateFiles(DirectoryPath, "manager-*.jsonl*"))
                    {
                        if (candidate.Equals(path, StringComparison.OrdinalIgnoreCase)) continue;
                        var file = new FileInfo(candidate);
                        if ((file.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        // Old daily logs are archives too. Leave unknown names and active files alone.
                        if (!(file.Name.EndsWith(".jsonl", StringComparison.OrdinalIgnoreCase) ||
                            file.Name.Contains(".jsonl.archive-", StringComparison.Ordinal) && file.Name.EndsWith(".bak", StringComparison.Ordinal))) continue;
                        if (file.LastWriteTimeUtc < now.AddDays(-7)) file.Delete();
                    }
                }
                LastError = "";
            }
            catch (Exception error) { LastError = error.GetType().Name; }
        }
    }
    private static string? Limit(string? value) => value is null ? null : value[..Math.Min(value.Length, 200)];
}
