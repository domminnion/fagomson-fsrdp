using System;
using System.Threading;
using System.Threading.Tasks;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private Action? GetTrayRdpDisconnectAction()
    {
        var session = GetTraySession();
        if (session==null || session.State==LiveSessionState.Disconnecting) return null;
        var view = session.EmbeddedRdp;
        if (view!=null)
            return view.CanDisconnectDesktop ? async () =>
            {
                if (ReferenceEquals(_sessionManager.Find(session.ProfileId)?.EmbeddedRdp,view))
                    await view.DisconnectDesktopAsync();
            } : null;
        var process = session.RdpProcess;
        if (process==null || !RdpLauncher.IsRunningOrStarting(process)) return null;
        return async () =>
        {
            if (!ReferenceEquals(_sessionManager.Find(session.ProfileId)?.RdpProcess,process)) return;
            try
            {
                if (!await RdpLauncher.StopOwnedProcessAsync(process))
                {
                    AppendLog(LocalizationService.Translate("Не удалось отключить RDP."));
                    return;
                }
                if (ReferenceEquals(session.RdpProcess,process)) session.RdpProcess=null;
                process.Dispose();
            }
            catch(Exception error)
            {
                ClientDiagnostics.Failure("rdp.tray.disconnect",error);
                if(ReferenceEquals(session.RdpProcess,process)) AppendLog(LocalizationService.Translate("Не удалось отключить RDP."));
            }
            RefreshSessionsUi();
            UpdateProfileContextUi();
        };
    }

    private async Task OpenValidatedRdpAsync(LiveConnectionSession session,ConnectionProfile profile,bool quietTray)
    {
        if(_shutdownInProgress||session.State==LiveSessionState.Connecting||session.State==LiveSessionState.Disconnecting||
            _connectionManagerWindow?.IsRdpCleanupInProgress==true)return;
        if(session.RdpLaunchTask!=null&&!session.RdpLaunchTask.IsCompleted)
        {
            ClientDiagnostics.Event("rdp.launch.already-pending","profile_id",session.ProfileId);
            return;
        }
        var task=OpenValidatedRdpCoreAsync(session,profile,quietTray);
        session.RdpLaunchTask=task;
        try{await task;}
        finally{if(ReferenceEquals(session.RdpLaunchTask,task))session.RdpLaunchTask=null;}
    }

    private async Task OpenValidatedRdpCoreAsync(LiveConnectionSession session,ConnectionProfile profile,bool quietTray)
    {
        var originalView = session.EmbeddedRdp;
        var disconnectRevision = originalView?.DesktopDisconnectRevision;
        await Task.Yield();
        using var trace=ClientDiagnostics.Begin("rdp.launch.validate","profile_id",session.ProfileId,
            "previous_port",session.LocalPort,"state",session.State);
        try
        {
            if(session.IsRouterOs||(!session.IsDirectRdp&&!profile.RdpEnabled))return;
            var token=CancellationToken.None;
            if(!session.IsDirectRdp)
            {
                // Never probe using a token cancelled by transport loss. The
                // per-profile coordinator creates a fresh connection first.
                if(!await RecoverSessionAsync(session,CancellationToken.None,false))
                {
                    trace.Note("transport-not-restored");
                    return;
                }
                token=session.ConnectionCts?.Token??CancellationToken.None;
                token.ThrowIfCancellationRequested();
                var port=await session.Tunnel.EnsureRdpTunnelAsync(AppendLog,token);
                session.LocalPort=port;
                // Cached Available is only a UI hint, never permission to reuse a port.
                if(!await CheckRdpAvailabilityAsync(session,token))
                {
                    trace.Note("rdp-unavailable","local_port",port);
                    if(quietTray)RestoreAndActivate();
                    return;
                }
            }
            token.ThrowIfCancellationRequested();
            if(_shutdownInProgress||session.State!=LiveSessionState.Connected||
                !ReferenceEquals(_sessionManager.Find(session.ProfileId),session))return;
            if(!session.IsDirectRdp&&!session.Tunnel.IsRdpTunnelActive(session.LocalPort))
            {
                session.MarkRdpUnavailable();RefreshSessionsUi();UpdateProfileContextUi();return;
            }
            var view=session.EmbeddedRdp;
            if(view!=null&&(view.IsClosing||!view.UsesEndpoint(session.RdpHost,session.RdpPort)))
            {
                if(!await session.CloseEmbeddedRdpAsync())return;
            }
            if(!session.IsDirectRdp&&!await PrepareGnomeRemoteLoginForLaunchAsync(session,token))return;
            token.ThrowIfCancellationRequested();
            if(originalView?.DesktopDisconnectRevision != disconnectRevision)return;
            profile=session.Profile;
            session.EmbeddedRdp?.UpdateRdpCredentials(profile);
            _activeSession=session;
            LaunchRdpCore(session.RdpHost,session.RdpPort,profile,quietTray);
            trace.Note("launched","local_port",session.RdpPort);
        }
        catch(OperationCanceledException){trace.Note("cancelled");}
        catch(Exception ex)
        {
            trace.Failure(ex);
            session.MarkRdpUnavailable();RefreshSessionsUi();UpdateProfileContextUi();
            AppendLog("RDP не открыт: "+FriendlyError(ex));
            RestoreAndActivate();
        }
    }
}
