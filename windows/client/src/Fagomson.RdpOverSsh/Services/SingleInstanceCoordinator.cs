using System.Diagnostics;
using System.IO.Pipes;
using System.Text;
using Newtonsoft.Json;

namespace Fagomson.RdpOverSsh.Services;

internal sealed class SingleInstanceCoordinator : IDisposable
{
    private readonly string _mutexName;
    private readonly string _pipeName;
    private readonly object _sync = new object();
    private Mutex? _mutex;
    private NamedPipeServerStream? _activeServer;
    private bool _ownsMutex;
    private bool _disposed;

    public SingleInstanceCoordinator(string? testIdentity = null)
    {
        var identity = string.IsNullOrWhiteSpace(testIdentity)
            ? ProductIdentity.SingleInstancePrefix + "Closed_" + Process.GetCurrentProcess().SessionId
            : ProductIdentity.SingleInstancePrefix + "Test_" + Sanitize(testIdentity!);
        _mutexName = @"Local\" + identity;
        _pipeName = identity;
    }

    public bool TryBecomePrimary()
    {
        if (_mutex != null) return _ownsMutex;
        bool createdNew;
        _mutex = new Mutex(true, _mutexName, out createdNew);
        _ownsMutex = createdNew;
        return createdNew;
    }

    public void StartListening(Action<string[]> onArgumentsReceived)
    {
        if (!_ownsMutex) throw new InvalidOperationException("Только основной экземпляр может принимать команды ярлыков.");
        if (onArgumentsReceived == null) throw new ArgumentNullException(nameof(onArgumentsReceived));
        Task.Run(() => ListenLoop(onArgumentsReceived));
    }

    public bool SendToPrimary(IEnumerable<string> arguments, int totalTimeoutMilliseconds = 2200)
    {
        var payload = JsonConvert.SerializeObject(arguments.ToArray());
        var deadline = Environment.TickCount + Math.Max(300, totalTimeoutMilliseconds);
        do
        {
            try
            {
                using var client = new NamedPipeClientStream(".", _pipeName, PipeDirection.Out);
                client.Connect(350);
                using var writer = new StreamWriter(client, new UTF8Encoding(false), 1024, true) { AutoFlush = true };
                writer.Write(payload);
                return true;
            }
            catch (TimeoutException) { Thread.Sleep(80); }
            catch (IOException) { Thread.Sleep(80); }
        }
        while (Environment.TickCount < deadline);
        return false;
    }

    internal Task<bool> RequestMainWindowAsync(int primaryProcessId)
    {
        WindowActivation.AllowForegroundActivation(primaryProcessId);
        // An empty launch request already restores the primary FSRDP window.
        return Task.Run(() => SendToPrimary(Array.Empty<string>()));
    }

    public bool WaitForPrimaryExit(int timeoutMilliseconds)
    {
        if (_ownsMutex) return true;
        if (_mutex == null) return true;
        try
        {
            if (!_mutex.WaitOne(Math.Max(0, timeoutMilliseconds))) return false;
            _mutex.ReleaseMutex();
            return true;
        }
        catch (AbandonedMutexException)
        {
            try { _mutex.ReleaseMutex(); } catch { }
            return true;
        }
        catch (ObjectDisposedException) { return true; }
    }

    private void ListenLoop(Action<string[]> onArgumentsReceived)
    {
        while (!_disposed)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = new NamedPipeServerStream(_pipeName, PipeDirection.In, 1, PipeTransmissionMode.Byte, PipeOptions.None);
                lock (_sync)
                {
                    if (_disposed) { server.Dispose(); return; }
                    _activeServer = server;
                }
                server.WaitForConnection();
                using var reader = new StreamReader(server, Encoding.UTF8, true, 1024, true);
                var payload = reader.ReadToEnd();
                var arguments = JsonConvert.DeserializeObject<string[]>(payload) ?? Array.Empty<string>();
                onArgumentsReceived(arguments);
            }
            catch (ObjectDisposedException) { }
            catch (IOException) { }
            catch (JsonException) { }
            finally
            {
                lock (_sync) { if (ReferenceEquals(_activeServer, server)) _activeServer = null; }
                server?.Dispose();
            }
        }
    }

    private static string Sanitize(string value)
    {
        var builder = new StringBuilder(value.Length);
        foreach (var character in value) builder.Append(char.IsLetterOrDigit(character) ? character : '_');
        return builder.ToString();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        lock (_sync)
        {
            try { _activeServer?.Dispose(); } catch { }
            _activeServer = null;
        }
        if (_ownsMutex)
        {
            try { _mutex?.ReleaseMutex(); } catch { }
        }
        _mutex?.Dispose();
        _mutex = null;
        _ownsMutex = false;
    }
}
