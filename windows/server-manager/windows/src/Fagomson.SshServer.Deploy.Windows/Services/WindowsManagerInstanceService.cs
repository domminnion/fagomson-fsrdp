using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using System.Windows;
using System.Windows.Interop;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// Stable identity across portable locations, executable names and release versions.
// Scope is the current Windows account in the current interactive session.
internal sealed class WindowsManagerInstanceService : IDisposable
{
    private const string Protocol = "Fagomson.Manager.Instance.1";
    private const int MaximumMessageBytes = 4096;
    private readonly Mutex _gate;
    private readonly string _pipeName;
    private readonly string _userSid;
    private readonly int _sessionId;
    private readonly CancellationTokenSource _stop = new();
    private Task? _listener;
    private bool _disposed;
    public bool IsPrimary { get; }

    internal sealed record ExistingInstance(string Version, int ProcessId, IntPtr Window);
    private sealed record Message(string Protocol, string Version, int ProcessId, string Command);

    public WindowsManagerInstanceService()
    {
        using var identity = WindowsIdentity.GetCurrent();
        _userSid = identity.User?.Value ?? throw new InvalidOperationException("Windows account SID is unavailable.");
        using var process = Process.GetCurrentProcess();
        _sessionId = process.SessionId;
        var identityKey = "Fagomson.SSHServerManager." + _userSid + "." + _sessionId;
        _pipeName = identityKey + ".Commands";
        _gate = new Mutex(false, @"Local\" + identityKey);
        try { IsPrimary = _gate.WaitOne(0); }
        catch (AbandonedMutexException) { IsPrimary = true; }
    }

    public void StartListening(Action<bool, bool> activate)
    {
        if (!IsPrimary || _listener is not null) throw new InvalidOperationException("Invalid instance listener state.");
        // Create the first pipe synchronously: failure must stop startup, not leave an unresponsive primary.
        var firstPipe = CreatePipe();
        _listener = ListenAsync(firstPipe, activate);
    }

    private NamedPipeServerStream CreatePipe() => new(_pipeName, PipeDirection.InOut, 1,
        PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);

    private async Task ListenAsync(NamedPipeServerStream firstPipe, Action<bool, bool> activate)
    {
        NamedPipeServerStream? nextPipe = firstPipe;
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                try
                {
                    using var pipe = nextPipe ?? CreatePipe();
                    nextPipe = null;
                    await pipe.WaitForConnectionAsync(_stop.Token).ConfigureAwait(false);
                    using var requestTimeout = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
                    requestTimeout.CancelAfter(TimeSpan.FromSeconds(5));
                    var token = requestTimeout.Token;
                    await WriteAsync(pipe, "hello", token).ConfigureAwait(false);
                    var request = await ReadAsync(pipe, token).ConfigureAwait(false);
                    if (request.Command is not ("activate" or "resume-cleanup" or "admin-panel"))
                        throw new InvalidDataException("Unknown instance command.");
                    var resume = request.Command == "resume-cleanup" &&
                        string.Equals(request.Version, DeployBuildInfo.DisplayVersion, StringComparison.Ordinal);
                    var panel = request.Command == "admin-panel" &&
                        string.Equals(request.Version, DeployBuildInfo.DisplayVersion, StringComparison.Ordinal);
                    activate(resume, panel);
                    await WriteAsync(pipe, "accepted", token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (_stop.IsCancellationRequested) { return; }
                catch (Exception) when (!_stop.IsCancellationRequested)
                {
                    // A disconnected or invalid client must not stop the manager or open another copy.
                    await Task.Delay(150, _stop.Token).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
        finally { nextPipe?.Dispose(); }
    }

    public async Task<ExistingInstance> NotifyExistingAsync(bool resumeCleanup, bool adminPanel = false)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var pipe = new NamedPipeClientStream(".", _pipeName, PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        await pipe.ConnectAsync(8000, timeout.Token);
        var hello = await ReadAsync(pipe, timeout.Token);
        if (hello.Command != "hello" || hello.ProcessId == Environment.ProcessId)
            throw new InvalidDataException("Invalid instance greeting.");
        // The second process was launched by the user and can allow the first to take foreground focus.
        AllowSetForegroundWindow((uint)hello.ProcessId);
        var sameVersion = string.Equals(hello.Version, DeployBuildInfo.DisplayVersion, StringComparison.Ordinal);
        await WriteAsync(pipe, resumeCleanup && sameVersion ? "resume-cleanup" : adminPanel && sameVersion ? "admin-panel" : "activate", timeout.Token);
        var accepted = await ReadAsync(pipe, timeout.Token);
        if (accepted.Command != "accepted" || accepted.ProcessId != hello.ProcessId ||
            !string.Equals(accepted.Version, hello.Version, StringComparison.Ordinal))
            throw new InvalidDataException("Invalid instance acknowledgement.");
        return new ExistingInstance(hello.Version, hello.ProcessId, IntPtr.Zero);
    }

    private static async Task WriteAsync(Stream stream, string command, CancellationToken token)
    {
        var data = JsonSerializer.SerializeToUtf8Bytes(new Message(
            Protocol, DeployBuildInfo.DisplayVersion, Environment.ProcessId, command));
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, data.Length);
        await stream.WriteAsync(header.AsMemory(), token).ConfigureAwait(false);
        await stream.WriteAsync(data.AsMemory(), token).ConfigureAwait(false);
        await stream.FlushAsync(token).ConfigureAwait(false);
    }

    private static async Task<Message> ReadAsync(Stream stream, CancellationToken token)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header.AsMemory(), token).ConfigureAwait(false);
        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > MaximumMessageBytes) throw new InvalidDataException("Invalid instance message size.");
        var data = new byte[length];
        await stream.ReadExactlyAsync(data.AsMemory(), token).ConfigureAwait(false);
        var message = JsonSerializer.Deserialize<Message>(data);
        if (message is null || message.Protocol != Protocol || message.ProcessId <= 0 ||
            string.IsNullOrWhiteSpace(message.Version))
            throw new InvalidDataException("Invalid instance message.");
        return message;
    }

    public ExistingInstance? FindLegacyInstance()
    {
        var seen = new HashSet<uint>();
        ExistingInstance? found = null;
        EnumWindows((window, _) =>
        {
            if (!IsWindowVisible(window)) return true;
            GetWindowThreadProcessId(window, out var pid);
            if (pid == 0 || pid == Environment.ProcessId || !seen.Add(pid)) return true;
            try
            {
                using var process = Process.GetProcessById(checked((int)pid));
                if (process.SessionId != _sessionId || !BelongsToCurrentAccount(process)) return true;
                var path = process.MainModule?.FileName;
                if (string.IsNullOrEmpty(path)) return true;
                var info = FileVersionInfo.GetVersionInfo(path);
                if (!string.Equals(info.ProductName, "Fagomson SSH Server Manager", StringComparison.Ordinal))
                    return true;
                found = new ExistingInstance(info.ProductVersion ?? info.FileVersion ?? "unknown",
                    process.Id, window);
                return false;
            }
            catch
            {
                // Unrelated/protected processes and windows that closed during enumeration are ignored.
                return true;
            }
        }, IntPtr.Zero);
        return found;
    }

    private bool BelongsToCurrentAccount(Process process)
    {
        if (!OpenProcessToken(process.Handle, 0x0008, out var token)) return false;
        try
        {
            using var identity = new WindowsIdentity(token);
            return string.Equals(identity.User?.Value, _userSid, StringComparison.Ordinal);
        }
        finally { CloseHandle(token); }
    }

    public static void ActivateCurrentWindow()
    {
        var windows = Application.Current.Windows.Cast<Window>().Where(window => window.IsVisible).ToArray();
        var target = windows.FirstOrDefault(window => window.IsActive) ??
            windows.LastOrDefault(window => window.IsEnabled) ?? windows.LastOrDefault();
        if (target is null) return; // Startup has not created its first window yet.
        ActivateWindow(new WindowInteropHelper(target).Handle);
    }

    public static void ActivateWindow(IntPtr window)
    {
        if (window == IntPtr.Zero) return;
        var popup = GetLastActivePopup(window);
        if (popup != IntPtr.Zero && IsWindowVisible(popup)) window = popup;
        if (IsIconic(window)) ShowWindow(window, 9); // SW_RESTORE; never unhide the manager behind a modal window.
        SetForegroundWindow(window);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _stop.Cancel();
        // Mutex ownership stays on the startup/UI thread, including release during Application.OnExit.
        if (IsPrimary) _gate.ReleaseMutex();
        _gate.Dispose();
        if (_listener is null) _stop.Dispose();
        else _ = _listener.ContinueWith(_ => _stop.Dispose(), TaskScheduler.Default);
    }

    private delegate bool EnumWindowsCallback(IntPtr window, IntPtr parameter);
    [DllImport("user32.dll")] private static extern bool EnumWindows(EnumWindowsCallback callback, IntPtr parameter);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);
    [DllImport("user32.dll")] private static extern IntPtr GetLastActivePopup(IntPtr window);
    [DllImport("user32.dll")] private static extern bool IsIconic(IntPtr window);
    [DllImport("user32.dll")] private static extern bool ShowWindow(IntPtr window, int command);
    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr window);
    [DllImport("user32.dll")] private static extern bool AllowSetForegroundWindow(uint processId);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
}
