namespace Fagomson.SshServer.Deploy.Windows.Services;

// GUI and CLI hold this machine-wide lease for their lifetime. Callers must
// acquire and dispose on the same thread; never carry ownership across await.
internal sealed class WindowsManagerOperationGate : IDisposable
{
    private readonly Mutex _mutex;
    private bool _disposed;
    public bool IsAcquired { get; }

    public WindowsManagerOperationGate()
    {
        _mutex = new Mutex(false, @"Global\Fagomson.SSHServerManager.GuiCliOperation");
        try
        {
            try { IsAcquired = _mutex.WaitOne(0); }
            catch (AbandonedMutexException) { IsAcquired = true; }
        }
        catch { _mutex.Dispose(); throw; }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try { if (IsAcquired) _mutex.ReleaseMutex(); }
        finally { _mutex.Dispose(); }
    }
}
