using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace Fagomson.SshServer.Deploy.Core;

// Opt-in timings only. Never receives event arguments, key codes, control text or credentials.
public sealed class UiResponsivenessDiagnostics : IDisposable
{
    private readonly Action<Action> _postRender;
    private readonly Action<Action> _postIdle;
    private readonly string _version;
    private readonly string _path;
    private readonly object _samplesLock = new();
    private readonly object _writeLock = new();
    private readonly List<double> _queue = [];
    private readonly List<double> _input = [];
    private readonly Timer _timer;
    private long _lastFlush = Environment.TickCount64;
    private int _queuePending;
    private int _inputPending;
    private int _disposed;

    public static UiResponsivenessDiagnostics? Start(
        string version, Action<Action> postRender, Action<Action> postIdle) =>
        Environment.GetCommandLineArgs().Contains("--ui-diagnostics", StringComparer.Ordinal)
            ? new UiResponsivenessDiagnostics(version, postRender, postIdle) : null;

    private UiResponsivenessDiagnostics(
        string version, Action<Action> postRender, Action<Action> postIdle)
    {
        _version = version;
        _postRender = postRender;
        _postIdle = postIdle;
        var root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrEmpty(root)) root = Path.GetTempPath();
        _path = Path.Combine(root, "Fagomson", "SSHServerManager", "Logs",
            $"ui-{DateTime.UtcNow:yyyyMMdd-HHmmss}-{Environment.ProcessId}-{Guid.NewGuid():N}.log");
        _timer = new Timer(Tick, null, 500, 500);
    }

    public void MarkInput()
    {
        if (Volatile.Read(ref _disposed) != 0 || Interlocked.Exchange(ref _inputPending, 1) != 0) return;
        var start = Stopwatch.GetTimestamp();
        try
        {
            _postRender(() =>
            {
                Record(_input, start);
                Interlocked.Exchange(ref _inputPending, 0);
            });
        }
        catch { Interlocked.Exchange(ref _inputPending, 0); }
    }

    private void Tick(object? state)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        if (Interlocked.Exchange(ref _queuePending, 1) == 0)
        {
            var start = Stopwatch.GetTimestamp();
            try
            {
                _postIdle(() =>
                {
                    Record(_queue, start);
                    Interlocked.Exchange(ref _queuePending, 0);
                });
            }
            catch { Interlocked.Exchange(ref _queuePending, 0); }
        }
        var now = Environment.TickCount64;
        if (now - Interlocked.Read(ref _lastFlush) >= 10000)
        {
            Interlocked.Exchange(ref _lastFlush, now);
            Flush();
        }
    }

    private void Record(List<double> samples, long start)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        var elapsed = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        lock (_samplesLock)
        {
            if (samples.Count < 512) samples.Add(elapsed);
        }
    }

    private void Flush()
    {
        double[] queue;
        double[] input;
        lock (_samplesLock)
        {
            queue = _queue.ToArray();
            input = _input.ToArray();
            _queue.Clear();
            _input.Clear();
        }
        if (queue.Length == 0 && input.Length == 0) return;
        lock (_writeLock)
        {
            try
            {
                var directory = Path.GetDirectoryName(_path)!;
                if (OperatingSystem.IsWindows()) Directory.CreateDirectory(directory);
                else Directory.CreateDirectory(directory,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                var options = new FileStreamOptions
                {
                    Mode = FileMode.Append, Access = FileAccess.Write, Share = FileShare.Read
                };
                if (!OperatingSystem.IsWindows())
                    options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                using var stream = new FileStream(_path, options);
                var newFile = stream.Length == 0;
                using var writer = new StreamWriter(stream, new UTF8Encoding(false));
                if (newFile)
                {
                    writer.WriteLine($"Manager { _version }; UI timing diagnostics; UTC");
                    writer.WriteLine("No input content, keys, passwords, profile data or control names are recorded.");
                    writer.WriteLine("render_queue measures a dispatcher callback, NOT physical screen presentation.");
                }
                writer.WriteLine($"{DateTime.UtcNow:O} ui_queue {Summarize(queue)}; render_queue {Summarize(input)}");
            }
            catch
            {
                // Diagnostics must never interrupt server management.
            }
        }
    }

    private static string Summarize(double[] values)
    {
        if (values.Length == 0) return "samples=0";
        Array.Sort(values);
        var p95 = values[(int)Math.Ceiling(values.Length * 0.95) - 1];
        return string.Format(CultureInfo.InvariantCulture,
            "samples={0} p95_ms={1:F2} max_ms={2:F2}", values.Length, p95, values[^1]);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _timer.Dispose();
        ThreadPool.QueueUserWorkItem(_ => Flush());
    }
}
