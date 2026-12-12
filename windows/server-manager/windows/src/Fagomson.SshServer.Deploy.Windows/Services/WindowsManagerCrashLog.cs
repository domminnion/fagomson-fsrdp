using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Windows.Markup;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// Fatal and handled-operation diagnostics are independent of the optional action audit.
// Never serialize Exception.ToString(), Message, Data, command lines or local variables:
// those can contain SMTP credentials, passphrases, key material or server responses.
internal static class WindowsManagerCrashLog
{
    private static int _recorded;
    private static string _lastPath = "";
    public static bool HasFatalException => Volatile.Read(ref _recorded) != 0;
    public static string DirectoryPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Fagomson", "SSHServerManager", "Logs");

    private sealed record Failure(string Type, int HResult, int Depth, string StackTrace,
        int? XamlLine, int? XamlColumn, int? NativeErrorCode);

    public static string Write(string source, Exception? error)
    {
        if (Interlocked.Exchange(ref _recorded, 1) != 0) return _lastPath;
        _lastPath = WriteReport("crash", source, error);
        return _lastPath;
    }

    // Handled failures must not mark the application as crashed or consume its fatal report.
    public static string WriteOperationFailure(string source, Exception error) =>
        WriteReport("operation-error", source, error);

    private static string WriteReport(string prefix, string source, Exception? error)
    {
        try
        {
            var now = DateTimeOffset.UtcNow;
            var failures = new List<Failure>();
            var pending = new Queue<(Exception Error, int Depth)>();
            var visited = new HashSet<Exception>(ReferenceEqualityComparer.Instance);
            if (error is not null) pending.Enqueue((error, 0));
            while (pending.Count > 0 && failures.Count < 12)
            {
                var entry = pending.Dequeue();
                if (!visited.Add(entry.Error)) continue;
                var xaml = entry.Error as XamlParseException;
                failures.Add(new Failure(
                    entry.Error.GetType().FullName ?? "Exception", entry.Error.HResult, entry.Depth,
                    Limit(entry.Error.StackTrace, 16000), xaml?.LineNumber, xaml?.LinePosition,
                    (entry.Error as Win32Exception)?.NativeErrorCode));
                if (entry.Depth >= 7) continue;
                if (entry.Error is AggregateException aggregate)
                {
                    foreach (var inner in aggregate.InnerExceptions.Take(8))
                        pending.Enqueue((inner, entry.Depth + 1));
                }
                else if (entry.Error.InnerException is Exception inner)
                    pending.Enqueue((inner, entry.Depth + 1));
            }

            var json = JsonSerializer.Serialize(new
            {
                utc = now, local = DateTimeOffset.Now, version = DeployBuildInfo.DisplayVersion,
                processId = Environment.ProcessId, source, kind = prefix,
                runtime = RuntimeInformation.FrameworkDescription,
                operatingSystem = RuntimeInformation.OSDescription,
                architecture = RuntimeInformation.ProcessArchitecture.ToString(),
                exceptions = failures,
                note = "Exception messages, Data, arguments, credentials and key contents are intentionally omitted."
            }, new JsonSerializerOptions { WriteIndented = true });
            var fileName = prefix + "-" + now.ToString("yyyyMMdd-HHmmss-fff", CultureInfo.InvariantCulture) +
                "Z-" + Environment.ProcessId + "-" + Guid.NewGuid().ToString("N")[..8] + ".json";
            foreach (var directory in new[]
            {
                DirectoryPath,
                Path.Combine(Path.GetTempPath(), "Fagomson", "SSHServerManager",
                    prefix == "crash" ? "CrashLogs" : "OperationLogs")
            })
            {
                try
                {
                    Directory.CreateDirectory(directory);
                    var path = Path.Combine(directory, fileName);
                    using (var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read))
                    using (var writer = new StreamWriter(file, new UTF8Encoding(false)))
                        writer.Write(json);
                    return path;
                }
                catch { /* A logging failure must never obscure the original exception. */ }
            }
        }
        catch { }
        return "";
    }

    private static string Limit(string? value, int maximum) =>
        string.IsNullOrEmpty(value) ? "" : value[..Math.Min(value.Length, maximum)];
}
