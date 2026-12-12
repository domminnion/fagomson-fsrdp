using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace Fagomson.RdpOverSsh.Services;

// Runtime opt-in in every build. Never pass credentials, command bodies or user session content here.
internal static partial class ClientDiagnostics
{
    private static volatile bool _enabled;
    internal static bool Enabled => _enabled;

    private static readonly object Gate = new object();
    private static StreamWriter? _writer;
    private static string _path = "";
    private static bool _initialized;
    private static bool _lifetimeHooksAttached;
    private static long _sequence;
    private static long _eventSequence;
    private static int _part;
    private static readonly Stopwatch Uptime = Stopwatch.StartNew();
    private static readonly string RunId = Guid.NewGuid().ToString("N");
    [ThreadStatic] private static bool _emitting;
    private const long PartLimit = 32 * 1024 * 1024;
    private const int RetainedParts = 8;
    private const int OutputLimit = 1024 * 1024;

    internal static bool Configure(bool enabled)
    {
        lock (Gate)
        {
            if (!enabled)
            {
                if (_enabled) Event("diagnostics.disabled", "reason", "setting");
                Close();
                return true;
            }
            if (_enabled && _writer != null) return true;
            _enabled = true;
            _initialized = false;
            Initialize();
            if (!_enabled || _writer == null) return false;
            Event("diagnostics.enabled", "reason", "setting");
            return true;
        }
    }

    internal static string Initialize()
    {
        if (!Enabled) return "";
        lock (Gate)
        {
            if (!Enabled) return "";
            if (_initialized) return _path;
            _initialized = true;
            _path = "";
            _part = 0;
            var name = "FSRDP-Debug-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) +
                "-" + Guid.NewGuid().ToString("N").Substring(0, 8) + ".log";
            var folders = new[] {
                Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Data", "Logs"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FSRDP", "Logs")
            };
            foreach (var folder in folders)
            {
                try
                {
                    Directory.CreateDirectory(folder);
                    var path = Path.Combine(folder, name);
                    _writer = new StreamWriter(new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read), new UTF8Encoding(false)) { AutoFlush = true };
                    _path = path;
                    break;
                }
                catch { }
            }
            if (_writer == null)
            {
                _enabled = false;
                _initialized = false;
                return "";
            }
            if (!_lifetimeHooksAttached)
            {
                _lifetimeHooksAttached = true;
                AppDomain.CurrentDomain.ProcessExit += delegate { Close(); };
                AppDomain.CurrentDomain.UnhandledException += delegate(object sender, UnhandledExceptionEventArgs e)
                {
                    if (e.ExceptionObject is Exception ex) Failure("app.unhandled", ex);
                };
                TaskScheduler.UnobservedTaskException += delegate(object? sender, UnobservedTaskExceptionEventArgs e)
                {
                    Failure("app.unobserved-task", e.Exception);
                };
            }
            Event("app.start", "version", Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion,
                "reported_os", Environment.OSVersion.VersionString, "clr", Environment.Version,
                "process_x64", Environment.Is64BitProcess, "os_x64", Environment.Is64BitOperatingSystem,
                "timezone", TimeZoneInfo.Local.Id, "log", _path,
                "part_limit_bytes", PartLimit, "retained_parts", RetainedParts);
            AttachRuntimeObservers();
            return Enabled && _writer != null ? _path : "";
        }
    }

    internal static void Event(string area, params object?[] fields)
    {
        if (!Enabled || _emitting) return;
        _emitting = true;
        try
        {
            lock (Gate)
            {
                if (!Enabled) return;
                Initialize();
                if (_writer == null) return;
                if (_writer.BaseStream.Length >= PartLimit) Rotate();
                var item = new JObject {
                    ["utc"] = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture),
                    ["thread"] = Thread.CurrentThread.ManagedThreadId,
                    ["sequence"] = Interlocked.Increment(ref _eventSequence),
                    ["run"] = RunId,
                    ["uptime_ms"] = Uptime.ElapsedMilliseconds,
                    ["part"] = _part,
                    ["event"] = area
                };
                for (var i = 0; i + 1 < fields.Length; i += 2)
                {
                    var field = Convert.ToString(fields[i], CultureInfo.InvariantCulture) ?? "field";
                    item[field] = IsSensitiveField(field) ? "[omitted]" :
                        Scrub(Convert.ToString(fields[i + 1], CultureInfo.InvariantCulture) ?? "");
                }
                _writer!.WriteLine(item.ToString(Formatting.None));
            }
        }
        catch { Close(); }
        finally { _emitting = false; }
    }

    private static bool IsSensitiveField(string field)
    {
        return Regex.IsMatch(field, @"\A(?:password|passwd|pwd|passphrase|secret|token|access_token|refresh_token|authorization|private_key|private_key_material|stdin|command|script|clipboard|terminal_text|file_content)\z",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    private static string Scrub(string value, int limit = 24000)
    {
        var truncated = value.Length > limit;
        if (truncated) value = value.Substring(0, limit);
        value = Regex.Replace(value, @"(?is)-----BEGIN [^-\r\n]*PRIVATE KEY-----.*?(?:-----END [^-\r\n]*PRIVATE KEY-----|$)", "[private key omitted]");
        value = Regex.Replace(value, @"(?is)PuTTY-User-Key-File-.*", "[private key omitted]");
        value = Regex.Replace(value, @"(?i)Command '[^\r\n]*'", "Command [omitted]");
        value = Regex.Replace(value, @"(?i)(-EncodedCommand\s+)[A-Za-z0-9+/=]+", "$1[omitted]");
        value = Regex.Replace(value, @"(?i)([a-z][a-z0-9+.-]*://)[^\s/@]+@", "$1[credentials omitted]@");
        value = Regex.Replace(value, @"(?i)(\b(?:password|passwd|pwd|passphrase|access_token|token|secret|authorization)\s*[:=]\s*)(?:""[^""]*""|'[^']*'|[^\s;,&]+)", "$1[omitted]");
        value = Regex.Replace(value, @"(?i)((?:""|')(?:password|passwd|pwd|passphrase|access_token|refresh_token|token|secret|authorization|protectedSshPassword|protectedRdpPassword|portableProtectedSshPassword|portableProtectedRdpPassword|portableCredentialKey)(?:""|')\s*:\s*)(?:""(?:\\.|[^""\\])*""|'(?:\\.|[^'\\])*'|[^\s,}]+)", "$1[omitted]");
        value = Regex.Replace(value, @"(?im)^\s*\+.*$", "[PowerShell source line omitted]");
        value = Regex.Replace(value, @"[A-Za-z0-9+/=]{128,}", "[encoded data omitted]");
        return value + (truncated ? " [truncated; original length exceeded " + limit + " characters]" : "");
    }

    internal static void Failure(string area, Exception exception, string scope = "", bool includeMessage = true)
    {
        if (!Enabled) return;
        try
        {
            var pending = new Stack<Tuple<Exception, int>>();
            var seen = new HashSet<Exception>();
            pending.Push(Tuple.Create(exception, 0));
            while (pending.Count > 0 && seen.Count < 64)
            {
                var entry = pending.Pop();
                var current = entry.Item1;
                if (!seen.Add(current)) continue;
                Event(area + ".exception", "scope", scope, "depth", entry.Item2, "type", current.GetType().FullName,
                    "hresult", current.HResult, "message", includeMessage ? current.Message : "[message omitted at first-chance boundary]",
                    "stack", current.StackTrace, "throw_type", current.TargetSite?.DeclaringType?.FullName,
                    "throw_method", current.TargetSite?.Name);
                if (current is AggregateException aggregate)
                {
                    for (var index = aggregate.InnerExceptions.Count - 1; index >= 0; index--)
                        pending.Push(Tuple.Create(aggregate.InnerExceptions[index], entry.Item2 + 1));
                }
                else if (current.InnerException != null)
                    pending.Push(Tuple.Create(current.InnerException, entry.Item2 + 1));
            }
            if (pending.Count > 0) Event(area + ".exception.limit", "scope", scope, "recorded", seen.Count, "pending", pending.Count);
        }
        catch { }
    }

    internal static Scope Begin(string area, params object?[] fields) => Enabled ? new Scope(area, fields) : Scope.Empty;

    internal sealed class Scope : IDisposable
    {
        internal static readonly Scope Empty = new Scope();
        private readonly string _area = "";
        private readonly Stopwatch? _watch;
        internal readonly string Id = "";
        private Scope() { }
        internal Scope(string area, object?[] fields)
        {
            _area = area;
            Id = Interlocked.Increment(ref _sequence).ToString(CultureInfo.InvariantCulture);
            _watch = Stopwatch.StartNew();
            Note("begin", fields);
        }
        internal void Note(string action, params object?[] fields)
        {
            if (!Enabled) return;
            var values = new object?[fields.Length + 4];
            values[0] = "scope"; values[1] = Id;
            values[2] = "elapsed_ms"; values[3] = _watch?.ElapsedMilliseconds ?? 0;
            Array.Copy(fields, 0, values, 4, fields.Length);
            Event(_area + "." + action, values);
        }
        internal void Failure(Exception exception) => ClientDiagnostics.Failure(_area, exception, Id);
        public void Dispose() { if (_watch != null) Note("end"); }
    }

    internal static async Task<SshCommandExecutionResult> CommandAsync(string command, TimeSpan timeout,
        bool hasInput, string endpoint, int transport, bool independent, Func<Task<SshCommandExecutionResult>> execute)
    {
        if (!Enabled) return await execute();
        var kind = command.StartsWith("powershell", StringComparison.OrdinalIgnoreCase) ? "powershell" :
            command == "uname -s" ? "uname" : command == "cat /etc/os-release" ? "os-release" : "shell";
        using var trace = Begin("ssh.command", "kind", kind, "command_chars", command.Length,
            "timeout_ms", timeout.TotalMilliseconds, "stdin_present", hasInput, "endpoint", endpoint,
            "transport", transport, "independent", independent);
        try
        {
            var result = await execute();
            if (!Enabled) return result;
            trace.Note("result", "exit", result.ExitStatus, "success", result.Success,
                "stdout_chars", result.Output?.Length ?? 0, "stderr_chars", result.Error?.Length ?? 0);
            // Never dump successful arbitrary commands: they can read keys or user files.
            // Commands with stdin can carry credentials and deliberately remain metadata-only.
            if (!hasInput)
            {
                if (!result.Success || command == "uname -s" || command == "cat /etc/os-release")
                    DetailOutput(trace, "stdout", result.Output);
                else if (!string.IsNullOrEmpty(result.Output))
                    trace.Note("output.omitted", "stream", "stdout", "reason", "successful command payload");
                DetailOutput(trace, "stderr", result.Error);
            }
            else trace.Note("output.omitted", "reason", "command accepts protected input");
            return result;
        }
        catch (Exception ex) { trace.Failure(ex); throw; }
    }

    internal static void DetailOutput(Scope trace, string stream, string? value)
    {
        if (!Enabled || string.IsNullOrEmpty(value)) return;
        // Scrub the complete bounded value BEFORE splitting, including multiline keys.
        var safe = Scrub(value, OutputLimit);
        const int chunkSize = 6000;
        var chunks = (safe.Length + chunkSize - 1) / chunkSize;
        for (var index = 0; index < chunks; index++)
            trace.Note("output", "stream", stream, "chunk", index + 1, "chunks", chunks,
                "original_chars", value.Length, "truncated", value.Length > OutputLimit,
                "text", safe.Substring(index * chunkSize, Math.Min(chunkSize, safe.Length - index * chunkSize)));
    }

    private static void Rotate()
    {
        _writer!.Dispose(); _writer = null;
        if (File.Exists(_path + "." + (RetainedParts - 1))) File.Delete(_path + "." + (RetainedParts - 1));
        for (var part = RetainedParts - 2; part >= 1; part--)
            if (File.Exists(_path + "." + part)) File.Move(_path + "." + part, _path + "." + (part + 1));
        File.Move(_path, _path + ".1");
        _writer = new StreamWriter(new FileStream(_path, FileMode.CreateNew, FileAccess.Write, FileShare.Read), new UTF8Encoding(false)) { AutoFlush = true };
        _part++;
    }

    private static void Close()
    {
        lock (Gate)
        {
            _enabled = false;
            _initialized = false;
            DetachRuntimeObservers();
            try { _writer?.Dispose(); } catch { }
            _writer = null;
        }
    }
}
