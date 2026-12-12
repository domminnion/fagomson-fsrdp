namespace Fagomson.RdpOverSsh.Services;

// Owned by one profile and called on the UI dispatcher. A cancelled transport
// token is evidence of loss, never the cancellation token of its replacement.
internal sealed class SessionConnectionRecovery
{
    private Task<bool>? _pending;

    internal Task<bool> EnsureAsync(LiveConnectionSession session,
        Func<CancellationToken,Task<bool>> probe,
        Func<CancellationToken,Task<bool>> recover,CancellationToken token)
    {
        if(_pending!=null)return _pending;
        return _pending=EnsureCoreAsync(session,probe,recover,token);
    }

    private async Task<bool> EnsureCoreAsync(LiveConnectionSession session,
        Func<CancellationToken,Task<bool>> probe,
        Func<CancellationToken,Task<bool>> recover,CancellationToken token)
    {
        await Task.Yield(); // Install the shared task before invoking callbacks.
        try
        {
            token.ThrowIfCancellationRequested();
            if(session.State==LiveSessionState.Connecting||session.State==LiveSessionState.Disconnecting)return false;
            var connection=session.ConnectionCts;
            var oldToken=connection?.Token??CancellationToken.None;
            if(session.IsConnected&&!oldToken.IsCancellationRequested&&await probe(oldToken)&&
                !oldToken.IsCancellationRequested&&ReferenceEquals(connection,session.ConnectionCts)&&session.IsConnected)
                return true;
            token.ThrowIfCancellationRequested();
            if(session.State==LiveSessionState.Disconnecting||
                !ReferenceEquals(connection,session.ConnectionCts))return false;
            return await recover(token);
        }
        finally{_pending=null;}
    }
}
