using System.Diagnostics;
using System.Net;
using System.Windows;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private readonly ConnectionSessionManager _sessionManager = new ConnectionSessionManager();
    private AppSettings _appSettings = AppSettingsStore.Load();
    private readonly SshTunnelService _idleTunnel = new SshTunnelService();
    private readonly List<Window> _idleToolWindows = new List<Window>();
    private CancellationTokenSource? _idleConnectionCts;
    private Process? _idleRdpProcess;
    private IPAddress? _idleActiveAddress;
    private int _idleLocalPort;
    private LiveConnectionSession? _activeSession;
    private ConnectionManagerWindow? _connectionManagerWindow;
    private bool ParallelSessionsEnabled => _appSettings.SessionMode==ConnectionSessionMode.ParallelSessions;

    private SshTunnelService _tunnel => _activeSession?.Tunnel??_idleTunnel;
    private CancellationTokenSource? _connectionCts
    {
        get => _activeSession?.ConnectionCts??_idleConnectionCts;
        set { if(_activeSession!=null)_activeSession.ConnectionCts=value;else _idleConnectionCts=value;RefreshSessionsUi(); }
    }
    private Process? _rdpProcess
    {
        get => _activeSession?.RdpProcess??_idleRdpProcess;
        set { if(_activeSession!=null)_activeSession.RdpProcess=value;else _idleRdpProcess=value;RefreshSessionsUi(); }
    }
    private ConnectionProfile? _activeProfile
    {
        get => _activeSession?.Profile;
        set
        {
            if(value==null){_activeSession=null;RefreshSessionsUi();return;}
            _activeSession=_sessionManager.GetOrCreate(value);_activeSession.UpdateProfile(value);RefreshSessionsUi();
        }
    }
    private IPAddress? _activeAddress
    {
        get => _activeSession?.ActiveAddress??_idleActiveAddress;
        set { if(_activeSession!=null)_activeSession.ActiveAddress=value;else _idleActiveAddress=value;RefreshSessionsUi(); }
    }
    private int _activeLocalPort
    {
        get => _activeSession?.LocalPort??_idleLocalPort;
        set { if(_activeSession!=null)_activeSession.LocalPort=value;else _idleLocalPort=value;RefreshSessionsUi(); }
    }
    private List<Window> _toolWindows => _activeSession?.ToolWindows??_idleToolWindows;

    private void ActivateSession(ConnectionProfile profile)
    {
        _activeProfile=profile;
        if(_activeSession!.State==LiveSessionState.Disconnected)_activeSession.CloseEmbeddedRdp();
        _activeSession.MarkConnecting();
        RefreshSessionsUi();
    }

    private void SelectSessionContext(ConnectionProfile profile)
    {
        if(!ParallelSessionsEnabled)return;
        _activeSession=_sessionManager.Find(profile.Id);
        RefreshSessionsUi();
    }

    private LiveConnectionSession? GetTraySession()
    {
        if(_activeSession!=null&&_activeSession.IsConnected)return _activeSession;
        return _sessionManager.Sessions.FirstOrDefault(session=>session.IsConnected);
    }

    private void ApplySessionModeUi()
    {
        if(SessionsButton!=null)SessionsButton.Visibility=ParallelSessionsEnabled?Visibility.Visible:Visibility.Collapsed;
        _trayIcon?.SetConnectionManagerAvailable(ParallelSessionsEnabled);
        if(!ParallelSessionsEnabled&&_connectionManagerWindow!=null)_connectionManagerWindow.Close();
        _connectionManagerWindow?.UpdateMode(ParallelSessionsEnabled);
        RefreshSessionsUi();
    }

    private void SessionsButton_Click(object sender,RoutedEventArgs e)
        => ShowConnectionManager();

    private void ShowConnectionManager()
    {
        if (!ParallelSessionsEnabled || TryActivateSshManagementWindow()) return;
        if(_connectionManagerWindow!=null)
        {
            WindowActivation.RestoreAndActivate(_connectionManagerWindow);
            return;
        }
        var window=new ConnectionManagerWindow(_sessionManager,OpenManagedRdp,
            session=>ReopenManagedToolAsync(session,LiveToolKind.Terminal),
            session=>ReopenManagedToolAsync(session,LiveToolKind.Sftp),
            RetryRdpAvailabilityAsync,DisconnectManagedSessionAsync,ParallelSessionsEnabled,_profiles,
            ConnectManagedProfileAsync,profile=>!_draftProfileIds.Contains(profile.Id),EditManagedProfileAsync,
            OpenManagedProfileActionAsync);
        window.MainWindowRequested += RestoreAndActivate;
        // Independent taskbar entries must have independent activation. An owned
        // dispatcher causes Windows to redirect clicks on the main thumbnail.
        // Retain explicit shutdown instead of native owner activation coupling.
        EventHandler mainClosed=delegate{window.Close();};Closed+=mainClosed;
        _connectionManagerWindow=window;window.Closed+=delegate{Closed-=mainClosed;_connectionManagerWindow=null;};window.Show();
    }

    private bool _managedProfileConnectPending;

    private Task ConnectManagedProfileAsync(ConnectionProfile requestedProfile)
        =>OpenManagedProfileActionAsync(requestedProfile,ProfileConnectionAction.Default);

    private async Task OpenManagedProfileActionAsync(ConnectionProfile requestedProfile,ProfileConnectionAction action)
    {
        if(_isBusy||_managedProfileConnectPending)
            throw new InvalidOperationException(LocalizationService.IsEnglish?"Another connection is already starting.":"Другое подключение уже запускается.");
        _managedProfileConnectPending=true;
        try
        {
            if(!await ResolveUnsavedProfileAsync())return;
            var profile=_profiles.FirstOrDefault(item=>item.Id==requestedProfile.Id&&!_draftProfileIds.Contains(item.Id));
            if(profile==null)throw new InvalidOperationException(LocalizationService.IsEnglish?"This saved profile is no longer available.":"Этот сохранённый профиль больше недоступен.");
            _suppressProfileSelectionChanged=true;
            try{ProfilesList.SelectedItem=profile;LoadProfile(profile);}finally{_suppressProfileSelectionChanged=false;}
            ProfilesList.ScrollIntoView(profile);SelectSessionContext(profile);UpdateEmptyState();UpdateProfileContextUi();
            if(action==ProfileConnectionAction.Default)
                action=profile.TransportMode==ConnectionTransportMode.DirectRdp||profile.RdpEnabled||profile.DetectedServerType=="RouterOS"
                    ?ProfileConnectionAction.Rdp:ProfileConnectionAction.Terminal;
            ClientDiagnostics.Event("profile.action","profile_id",profile.Id,"action",action,"transport",profile.TransportMode);
            if(action==ProfileConnectionAction.Terminal||action==ProfileConnectionAction.Sftp)
            {
                if(profile.TransportMode==ConnectionTransportMode.DirectRdp)
                    throw new InvalidOperationException("Терминал и SFTP доступны только в SSH-профилях.");
                var kind=action==ProfileConnectionAction.Terminal?LiveToolKind.Terminal:LiveToolKind.Sftp;
                var session=_sessionManager.Find(profile.Id);
                if(session!=null)await ReopenManagedToolAsync(session,kind);
                else if(await EnsureToolSessionAsync(kind==LiveToolKind.Terminal?"открыть терминал":"открыть SFTP"))
                {
                    session=_sessionManager.Find(profile.Id);
                    if(session?.CanOpenSshTools==true)
                    {
                        if(kind==LiveToolKind.Terminal)await OpenManagedTerminalAsync(session);
                        else await OpenManagedSftpAsync(session);
                    }
                }
            }
            else
            {
                var session=_sessionManager.Find(profile.Id);
                if(session!=null)await OpenManagedRdpAsync(session);
                else await ConnectProfileAsync(profile);
            }
        }
        finally
        {
            _managedProfileConnectPending=false;
            if(_connectionManagerWindow?.IsVisible==true)_connectionManagerWindow.Activate();
        }
    }

    private async void OpenManagedRdp(LiveConnectionSession session)
        =>await OpenManagedRdpAsync(session);

    private async Task OpenManagedRdpAsync(LiveConnectionSession session)
    {
        if(_isBusy||!session.CanRequestRemoteTool)return;
        _activeSession=session;
        var profile=_profiles.FirstOrDefault(item=>item.Id==session.ProfileId)??session.Profile;
        ProfilesList.SelectedItem=profile;
        if(session.IsRouterOs)
        {
            if(await RecoverSessionAsync(session,CancellationToken.None,false))await OpenManagedWinboxAsync(session);
            return;
        }
        await OpenValidatedRdpAsync(session,profile,true);
        UpdateProfileContextUi();
    }

    private async Task DisconnectManagedSessionAsync(LiveConnectionSession session)
    {
        var selected=ProfilesList.SelectedItem as ConnectionProfile;
        _activeSession=session;
        await DisconnectAsync("Соединение профиля «"+session.ProfileName+"» завершено из менеджера сессий.");
        if(selected!=null)SelectSessionContext(selected);
        UpdateProfileContextUi();
    }

    private void RefreshSessionsUi()
    {
        if(SessionsButton!=null)SessionsButton.Content="▤  Сессии "+_sessionManager.Sessions.Count;
        _activeSession?.RefreshRdpState();
    }

    private async Task DisconnectAllSessionsAsync(string message)
    {
        foreach(var session in _sessionManager.Sessions.ToArray())
        {
            _activeSession=session;
            await DisconnectAsync(message);
        }
    }
}
