using System.Windows;
using System.Windows.Threading;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private readonly DispatcherTimer _connectionStatusTimer=new DispatcherTimer(DispatcherPriority.Background)
        { Interval=TimeSpan.FromSeconds(2) };
    private bool _connectionStatusUpdating;

    private void StartConnectionStatusMonitor()
    {
        _connectionStatusTimer.Tick+=ConnectionStatusTimer_Tick;
        _connectionStatusTimer.Start();
    }

    private void StopConnectionStatusMonitor()
    {
        _connectionStatusTimer.Stop();
        _connectionStatusTimer.Tick-=ConnectionStatusTimer_Tick;
    }

    private async void ConnectionStatusTimer_Tick(object? sender,EventArgs e)
    {
        if(_shutdownInProgress||_connectionStatusUpdating)return;
        _connectionStatusUpdating=true;
        try
        {
            await Task.WhenAll(_sessionManager.Sessions.ToArray().Select(CheckSessionTransportAsync));
        }
        catch(Exception ex){ClientDiagnostics.Failure("session.transport-lost.cleanup",ex);}
        finally{_connectionStatusUpdating=false;}
    }

    private async Task CheckSessionTransportAsync(LiveConnectionSession session)
    {
        // SSH policy changes can restart the service and recover the management transport.
        bool CanCheck() => !_shutdownInProgress && !session.IsDirectRdp &&
            session.State == LiveSessionState.Connected && ReferenceEquals(_sessionManager.Find(session.ProfileId), session) &&
            !(ReferenceEquals(_sshAccessManagedSession, session) && _sshAccessManagementWindow?.IsOperationRunning == true);
        if (!CanCheck()) return;
        var connection = session.ConnectionCts;
        var reason = await session.Tunnel.DetectTransportLossAsync();
        if (reason == null || !CanCheck() || !ReferenceEquals(connection, session.ConnectionCts)) return;

        ClientDiagnostics.ObserveDisconnectStep("session.transport-lost", () =>
        {
            ClientDiagnostics.ObserveDisconnectStep("session.transport-lost.mark-disconnected",
                () => session.MarkDisconnected(transportLost: true), "profile_id", session.ProfileId);
            ClientDiagnostics.ObserveDisconnectStep("session.transport-lost.cancel",
                () => session.ConnectionCts?.Cancel(), "profile_id", session.ProfileId);
            ClientDiagnostics.ObserveDisconnectStep("session.transport-lost.terminal-notify", () =>
            {
                foreach (var terminal in session.ToolWindows.OfType<TerminalWindow>()) terminal.NotifyConnectionLost();
            }, "profile_id", session.ProfileId);
            ClientDiagnostics.ObserveDisconnectStep("session.transport-lost.rdp-notify",
                () => session.EmbeddedRdp?.NotifyTransportDisconnected(), "profile_id", session.ProfileId);
            // SFTP owns a separate connection and monitors its own state.
            _ = StopLostTransportAsync(session);
            ClientDiagnostics.ObserveDisconnectStep("session.transport-lost.refresh", () =>
            {
                foreach (var profile in _profiles.Where(item => item.Id == session.ProfileId)) profile.IsActive = false;
                AppendLog(LocalizationService.IsEnglish
                    ? "Connection lost: " + session.ProfileName + ". Reconnect the tab or profile."
                    : "Связь потеряна: " + session.ProfileName + ". Переподключите вкладку или профиль.");
                ProfilesList.Items.Refresh();
                RefreshSessionsUi();
                UpdateProfileContextUi();
            }, "profile_id", session.ProfileId);
        }, "profile_id", session.ProfileId, "state", session.State, "reason", reason);
    }

    private static async Task StopLostTransportAsync(LiveConnectionSession session)
    {
        try { await session.Tunnel.StopAsync(); }
        catch (Exception ex) { ClientDiagnostics.Failure("session.transport-lost.tunnel-stop", ex); }
    }

    private async Task ReopenManagedToolAsync(LiveConnectionSession session,LiveToolKind kind)
    {
        if(_isBusy||!session.CanRequestSshTools||
            !ReferenceEquals(_sessionManager.Find(session.ProfileId),session))return;
        try
        {
            if(TryActivateSshManagementWindow())return;
            if(!await RecoverSessionAsync(session,CancellationToken.None,false))return;
            if(kind==LiveToolKind.Terminal)await OpenManagedTerminalAsync(session);
            else await OpenManagedSftpAsync(session);
        }
        catch(OperationCanceledException){AppendLog("Открытие инструмента отменено: "+session.ProfileName);}
        catch(Exception ex){ClientDiagnostics.Failure("session.tool.reopen",ex);AppendLog("Не удалось открыть инструмент: "+FriendlyError(ex));}
    }
}
