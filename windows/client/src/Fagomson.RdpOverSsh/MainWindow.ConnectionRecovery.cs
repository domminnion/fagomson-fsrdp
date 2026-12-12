using System.Net;
using System.Net.NetworkInformation;
using System.Windows;
using Microsoft.Win32;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private CancellationTokenSource? _connectionRecoveryCts;

    protected override void OnInitialized(EventArgs e)
    {
        base.OnInitialized(e);RdpLauncher.CleanupStaleFiles();StartConnectionStatusMonitor();
        SystemEvents.PowerModeChanged+=SystemEvents_PowerModeChanged;
        NetworkChange.NetworkAvailabilityChanged+=NetworkChange_NetworkAvailabilityChanged;
    }

    protected override void OnClosed(EventArgs e)
    {
        StopConnectionStatusMonitor();
        SystemEvents.PowerModeChanged-=SystemEvents_PowerModeChanged;
        NetworkChange.NetworkAvailabilityChanged-=NetworkChange_NetworkAvailabilityChanged;
        try{_connectionRecoveryCts?.Cancel();_connectionRecoveryCts?.Dispose();}catch{}
        base.OnClosed(e);
    }

    private void SystemEvents_PowerModeChanged(object sender,PowerModeChangedEventArgs e)
    {
        ClientDiagnostics.Event("recovery.power", "mode", e.Mode);
        if(e.Mode!=PowerModes.Resume)return;
        Dispatcher.BeginInvoke(new Action(()=>ScheduleConnectionRecovery("Компьютер вышел из сна.")));
    }

    private void NetworkChange_NetworkAvailabilityChanged(object? sender,NetworkAvailabilityEventArgs e)
    {
        ClientDiagnostics.Event("recovery.network", "available", e.IsAvailable);
        Dispatcher.BeginInvoke(new Action(()=>
        {
            if(!e.IsAvailable){AppendLog("Сеть недоступна. Активные SSH-туннели будут проверены после её возврата.");return;}
            ScheduleConnectionRecovery("Сетевое подключение восстановлено.");
        }));
    }

    private void ScheduleConnectionRecovery(string reason)
    {
        if(_shutdownInProgress||!_appSettings.AutoReconnectAfterNetworkChange)
        {
            ClientDiagnostics.Event("recovery.schedule.skipped", "shutdown", _shutdownInProgress, "enabled", _appSettings.AutoReconnectAfterNetworkChange);
            return;
        }
        ClientDiagnostics.Event("recovery.scheduled", "delay_ms", 3000);
        try{_connectionRecoveryCts?.Cancel();_connectionRecoveryCts?.Dispose();}catch{}
        _connectionRecoveryCts=new CancellationTokenSource();var token=_connectionRecoveryCts.Token;
        AppendLog(reason+" Проверка соединений начнётся через несколько секунд.");
        _=Task.Run(async()=>
        {
            try{await Task.Delay(3000,token);var recovery=await Dispatcher.InvokeAsync(()=>RecoverLostConnectionsAsync(token));await recovery;}catch(OperationCanceledException){}catch(Exception ex){Dispatcher.BeginInvoke(new Action(()=>AppendLog("Проверка соединений после изменения сети завершилась ошибкой: "+FriendlyError(ex))));}
        },token);
    }

    private async Task RecoverLostConnectionsAsync(CancellationToken token)
    {
        using var trace = ClientDiagnostics.Begin("recovery.scan");
        if(_isBusy||_shutdownInProgress){trace.Note("skipped", "busy", _isBusy, "shutdown", _shutdownInProgress);return;}
        foreach(var session in _sessionManager.Sessions.Where(item=>!item.IsDirectRdp&&(item.State==LiveSessionState.Connected||item.State==LiveSessionState.Disconnected)).ToArray())
        {
            trace.Note("checking", "profile_id", session.ProfileId);
            token.ThrowIfCancellationRequested();
            await RecoverSessionAsync(session,token);
        }
    }

    private Task<bool> RecoverSessionAsync(LiveConnectionSession session,CancellationToken token,bool reopenRdp=true)
    {
        if(_shutdownInProgress||!ReferenceEquals(_sessionManager.Find(session.ProfileId),session))
            return Task.FromResult(false);
        return session.ConnectionRecovery.EnsureAsync(session,
            probeToken=>session.Tunnel.CheckAliveAsync(probeToken),
            recoveryToken=>RecoverSessionCoreAsync(session,recoveryToken,reopenRdp),token);
    }

    private async Task<bool> RecoverSessionCoreAsync(LiveConnectionSession session,CancellationToken token,bool reopenRdp)
    {
        using var trace = ClientDiagnostics.Begin("recovery.session", "profile_id", session.ProfileId);
        if(_shutdownInProgress||session.State==LiveSessionState.Disconnecting||
            !ReferenceEquals(_sessionManager.Find(session.ProfileId),session))return false;
        var profile=session.Profile;var reopen=reopenRdp&&session.HasRdpClient;
        var oldConnection=session.ConnectionCts;
        var connection=new CancellationTokenSource();
        session.ConnectionCts=connection;
        session.MarkConnecting();
        AppendLog("SSH-сессия «"+profile.Name+"» потеряна. Выполняем аккуратное переподключение.");
        using(var linked=CancellationTokenSource.CreateLinkedTokenSource(token,connection.Token))
        {
            try
            {
                oldConnection?.Cancel();
                // Retain the failed tab until a replacement endpoint is ready. Its
                // reconnect event remains usable even if this attempt fails.
                session.EmbeddedRdp?.NotifyTransportDisconnected();
                foreach(var tool in session.Tools.ToArray())
                    if(tool.Kind!=LiveToolKind.Sftp||!(tool.Window is SftpWindow files)||!files.IsChannelConnected)tool.Close();
                var process=session.RdpProcess;session.RdpProcess=null;
                await RdpLauncher.StopAsync(process);
                linked.Token.ThrowIfCancellationRequested();
                await session.Tunnel.StopAsync();
                linked.Token.ThrowIfCancellationRequested();
                var addresses=await _resolver.ResolveAsync(profile.SshHost,linked.Token);
                var reachable=await _resolver.ProbeAsync(addresses,profile.SshPort,TimeSpan.FromSeconds(profile.ProbeTimeoutSeconds),AppendLog,linked.Token);
                if(reachable.Count==0&&!IPAddress.TryParse(profile.SshHost,out _))
                {
                    var fresh=await _resolver.ResolveFreshAsync(profile.SshHost,linked.Token);
                    reachable=await _resolver.ProbeAsync(fresh.Except(addresses),profile.SshPort,TimeSpan.FromSeconds(profile.ProbeTimeoutSeconds),AppendLog,linked.Token);
                }
                var candidates=reachable.OrderBy(item=>item.Address.ToString()==profile.LastSuccessfulIp?0:1).ThenBy(item=>item.LatencyMs).ToArray();
                var result=await ConnectSshCandidatesAsync(profile,candidates,session.Tunnel,linked.Token);
                linked.Token.ThrowIfCancellationRequested();
                if(!ReferenceEquals(_sessionManager.Find(session.ProfileId),session)||_shutdownInProgress)return false;
                session.MarkConnected(result.Address,result.LocalPort);profile.LastSuccessfulIp=result.Address.ToString();
                var stored=_profiles.FirstOrDefault(item=>item.Id==profile.Id);
                if(stored!=null){stored.LastSuccessfulIp=profile.LastSuccessfulIp;stored.IsActive=true;}
                var rdpAvailable=!profile.RdpEnabled||await CheckRdpAvailabilityAsync(session,linked.Token);
                linked.Token.ThrowIfCancellationRequested();
                await SaveProfilesAsync();RefreshSessionsUi();UpdateProfileContextUi();
                AppendLog("SSH-сессия «"+profile.Name+"» восстановлена.");
                trace.Note("completed", "rdp_available", rdpAvailable, "reopen_rdp", reopen);
                if(reopen&&rdpAvailable&&session.CanOpenRdp)LaunchRdp(session.RdpHost,session.RdpPort,profile,true);
                return true;
            }
            catch(Exception ex)
            {
                if(ex is OperationCanceledException)trace.Note("cancelled");else trace.Failure(ex);
                if(ReferenceEquals(session.ConnectionCts,connection))
                {
                    await session.Tunnel.StopAsync();
                    if(ReferenceEquals(_sessionManager.Find(session.ProfileId),session)&&session.State!=LiveSessionState.Disconnecting)
                    {
                        session.MarkDisconnected();profile.IsActive=false;
                        var stored=_profiles.FirstOrDefault(item=>item.Id==profile.Id);if(stored!=null)stored.IsActive=false;
                        ProfilesList.Items.Refresh();RefreshSessionsUi();UpdateProfileContextUi();
                    }
                }
                AppendLog(ex is OperationCanceledException
                    ?"Переподключение профиля «"+profile.Name+"» отменено."
                    :"Сессию «"+profile.Name+"» восстановить не удалось: "+FriendlyError(ex)+". Повторите подключение вкладки или профиля.");
                return false;
            }
        }
    }
}
