using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Runtime.CompilerServices;
using System.Windows;
using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

public enum LiveSessionState
{
    Connecting,
    Connected,
    Disconnecting,
    Disconnected
}

public enum LiveRdpAvailabilityState
{
    Disabled,
    NotChecked,
    Checking,
    Available,
    Unavailable
}

public enum LiveToolKind
{
    Terminal,
    Sftp,
    Winbox
}

public sealed class LiveToolSession
{
    public LiveToolSession(LiveToolKind kind,string displayName,Window window)
    {
        Kind=kind;DisplayName=displayName;Window=window;OpenedAt=DateTime.Now;
    }

    public LiveToolKind Kind { get; }
    public string DisplayName { get; }
    public Window Window { get; }
    public DateTime OpenedAt { get; }
    public string KindText => Kind==LiveToolKind.Terminal?"SSH-терминал":Kind==LiveToolKind.Winbox?"Winbox over SSH":"Файлы SFTP";
    public string ShortCode => Kind==LiveToolKind.Terminal?">_":Kind==LiveToolKind.Winbox?"WB":"SFTP";
    public string OpenedText => "Открыто "+OpenedAt.ToString("HH:mm:ss");

    public void BringToFront()
    {
        try
        {
            if(Window is WinboxWindow winbox){winbox.ActivateWinbox();return;}
            if(Window.WindowState==WindowState.Minimized)Window.WindowState=WindowState.Normal;
            Window.Activate();Window.Topmost=true;Window.Topmost=false;Window.Focus();
        }
        catch{}
    }

    public void Close()
    {
        try{Window.Close();}catch{}
    }
}

public sealed class LiveConnectionSession : INotifyPropertyChanged
{
    private ConnectionProfile _profile;
    private CancellationTokenSource? _connectionCts;
    private Process? _rdpProcess;
    private Fagomson.RdpOverSsh.Controls.EmbeddedRdpView? _embeddedRdp;
    private IPAddress? _activeAddress;
    private int _localPort;
    private LiveSessionState _state = LiveSessionState.Connecting;
    private bool _transportLost;
    private LiveRdpAvailabilityState _rdpAvailability;
    private DateTime _startedAt = DateTime.Now;
    private int _terminalSequence;
    private int _sftpSequence;

    public LiveConnectionSession(ConnectionProfile profile)
    {
        _profile = profile;
        _rdpAvailability=GetInitialRdpAvailability(profile);
    }

    public ConnectionProfile Profile => _profile;
    public string ProfileId => _profile.Id;
    public string ProfileName => _profile.Name;
    public SshTunnelService Tunnel { get; } = new SshTunnelService();
    private RemoteServerInformation? _operatingSystem;
    public RemoteServerInformation? OperatingSystem
    {
        get => _operatingSystem;
        internal set
        {
            if (ReferenceEquals(_operatingSystem, value)) return;
            ClientDiagnostics.Event("session.os", "profile", ProfileId, "endpoint", ActiveAddress,
                "previous", _operatingSystem?.Description, "next", value?.Description);
            _operatingSystem = value;
            OnPropertyChanged();
        }
    }
    public List<Window> ToolWindows { get; } = new List<Window>();
    public ObservableCollection<LiveToolSession> Tools { get; } = new ObservableCollection<LiveToolSession>();

    public CancellationTokenSource? ConnectionCts
    {
        get => _connectionCts;
        set { _connectionCts = value; OnPropertyChanged(); }
    }

    public Process? RdpProcess
    {
        get => _rdpProcess;
        set
        {
            _rdpProcess = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(IsRdpOpen));
            OnPropertyChanged(nameof(CanOpenRdp));
            OnPropertyChanged(nameof(RdpStateText));
            OnPropertyChanged(nameof(RdpActionText));
            OnPropertyChanged(nameof(ToolCountText));
        }
    }

    public Fagomson.RdpOverSsh.Controls.EmbeddedRdpView? EmbeddedRdp
    {
        get => _embeddedRdp;
        set
        {
            if(ReferenceEquals(_embeddedRdp,value))return;
            if(_embeddedRdp!=null){_embeddedRdp.StateChanged-=EmbeddedRdp_StateChanged;_embeddedRdp.CloseRequested-=EmbeddedRdp_CloseRequested;}
            _embeddedRdp=value;
            if(_embeddedRdp!=null){_embeddedRdp.StateChanged+=EmbeddedRdp_StateChanged;_embeddedRdp.CloseRequested+=EmbeddedRdp_CloseRequested;}
            OnPropertyChanged();RefreshRdpState();
        }
    }

    public IPAddress? ActiveAddress
    {
        get => _activeAddress;
        set { _activeAddress = value; OnPropertyChanged(); OnPropertyChanged(nameof(ConnectionDetails)); }
    }

    public int LocalPort
    {
        get => _localPort;
        set { _localPort = value; OnPropertyChanged(); OnPropertyChanged(nameof(ConnectionDetails)); OnPropertyChanged(nameof(RdpPort)); OnPropertyChanged(nameof(CanOpenRdp)); }
    }

    public LiveSessionState State
    {
        get => _state;
        private set
        {
            if(_state==value)return;
            ClientDiagnostics.Event("session.state","profile",ProfileId,"endpoint",ActiveAddress,"previous",_state,"next",value);
            _state=value;OnPropertyChanged();OnPropertyChanged(nameof(StateText));OnPropertyChanged(nameof(CanOpenRemoteTool));OnPropertyChanged(nameof(RdpStateText));OnPropertyChanged(nameof(DisconnectActionText));OnPropertyChanged(nameof(IsConnected));OnPropertyChanged(nameof(CanDisconnect));OnPropertyChanged(nameof(CanOpenRdp));OnPropertyChanged(nameof(CanRetryRdp));OnPropertyChanged(nameof(CanOpenSshTools));OnPropertyChanged(nameof(RdpToolTip));
        }
    }

    public LiveRdpAvailabilityState RdpAvailability
    {
        get => _rdpAvailability;
        private set
        {
            if(_rdpAvailability==value)return;
            _rdpAvailability=value;OnPropertyChanged();OnPropertyChanged(nameof(CanOpenRdp));OnPropertyChanged(nameof(CanRetryRdp));OnPropertyChanged(nameof(RdpStateText));OnPropertyChanged(nameof(RdpToolTip));
        }
    }

    public DateTime StartedAt
    {
        get => _startedAt;
        private set { _startedAt=value;OnPropertyChanged();OnPropertyChanged(nameof(StartedText)); }
    }

    public bool IsRouterOs => !IsDirectRdp && (Tunnel.IsRouterOs || OperatingSystem?.ShortName == "RouterOS");
    public WinboxProbeResult? WinboxProbe { get; internal set; }
    internal Task<bool>? WinboxCheckTask { get; set; }
    internal Task? WinboxLaunchTask { get; set; }
    internal Task? RdpLaunchTask { get; set; }
    internal SessionConnectionRecovery ConnectionRecovery { get; } = new SessionConnectionRecovery();
    public bool IsWinboxLaunching => WinboxLaunchTask!=null&&!WinboxLaunchTask.IsCompleted;
    public bool HasWinbox => Tools.Any(tool=>tool.Kind==LiveToolKind.Winbox);
    public string RemoteToolTitle => IsRouterOs?"Winbox over SSH":"RDP";
    public bool CanOpenRemoteTool => IsRouterOs?CanOpenSshTools&&!IsWinboxLaunching:CanOpenRdp;
    public bool IsWinboxChecking { get; internal set; }
    public int WinboxCheckNumber {get;private set;}
    internal void BeginWinboxCheck(){WinboxCheckNumber++;IsWinboxChecking=true;}
    public bool ShowWinboxForwardingHelp => State==LiveSessionState.Connected&&!IsWinboxChecking&&WinboxProbe?.State==WinboxProbeState.ForwardingDenied;
    public string WinboxCheckDetailsText => WinboxCheckNumber==0?"":IsWinboxChecking
        ?(LocalizationService.IsEnglish?"Check #":"Проверка №")+WinboxCheckNumber+(LocalizationService.IsEnglish?" is running…":" выполняется…")
        :WinboxProbe==null?"":(LocalizationService.IsEnglish?"Last check #":"Последняя проверка №")+WinboxCheckNumber+": "+WinboxProbe.CompletedAtUtc.ToLocalTime().ToString("HH:mm:ss");
    public string WinboxStatusText => IsWinboxChecking
        ? (LocalizationService.IsEnglish ? "Checking Winbox over SSH..." : "Проверяем Winbox через SSH...")
        : WinboxProbe?.Message ?? (LocalizationService.IsEnglish ? "Winbox awaits a check." : "Winbox ожидает проверки.");
    public bool IsDirectRdp => Profile.TransportMode==ConnectionTransportMode.DirectRdp;
    public string RdpHost => IsDirectRdp?Profile.DestinationHost:"127.0.0.1";
    public int RdpPort => IsDirectRdp?Profile.DestinationPort:LocalPort;
    public bool IsConnected => State==LiveSessionState.Connected&&(IsDirectRdp||Tunnel.IsConnected);
    public bool CanDisconnect => State!=LiveSessionState.Disconnecting;
    public string DisconnectActionText => LocalizationService.Translate(State==LiveSessionState.Disconnected?"Закрыть подключение":"Завершить сессию");
    public bool IsSshOnly => !IsDirectRdp&&!Profile.RdpEnabled;
    public bool HasTerminal => Tools.Any(tool=>tool.Kind==LiveToolKind.Terminal);
    internal bool HasRdpClient => RdpLaunchTask is { IsCompleted:false } || (IsRdpOpen && EmbeddedRdp?.DesktopStoppedByUser!=true);
    public bool HasSftp => Tools.Any(tool=>tool.Kind==LiveToolKind.Sftp);
    public bool IsSshActive => !IsDirectRdp&&IsConnected;
    public bool IsRdpActive => IsConnected&&IsRdpOpen&&
        (EmbeddedRdp==null||EmbeddedRdp.State==Fagomson.RdpOverSsh.Controls.EmbeddedRdpState.Connected);
    public bool IsSftpActive => CanOpenSshTools&&HasSftp;
    public bool IsRdpOpen
    {
        get
        {
            if(EmbeddedRdp!=null&&!EmbeddedRdp.IsClosed)return true;
            try { return RdpProcess!=null&&!RdpProcess.HasExited; } catch { return false; }
        }
    }
    public bool CanOpenRdp => !IsRouterOs&&IsConnected&&(IsDirectRdp||(Profile.RdpEnabled&&RdpAvailability==LiveRdpAvailabilityState.Available))&&RdpPort>0&&!string.IsNullOrWhiteSpace(RdpHost);
    public bool CanRetryRdp => !IsRouterOs&&IsConnected&&!IsDirectRdp&&Profile.RdpEnabled&&RdpPort>0&&RdpAvailability!=LiveRdpAvailabilityState.Checking;
    internal OpenSshCapabilities OpenSsh => CanOpenSshTools ? Tunnel.Capabilities : OpenSshCapabilities.Disconnected;
    internal void NotifyOpenSshUpdateChanged() => OnPropertyChanged(nameof(OpenSsh));
    public bool CanOpenSshTools => IsConnected&&!IsDirectRdp;
    public bool CanRequestSshTools => !IsDirectRdp&&State!=LiveSessionState.Connecting&&State!=LiveSessionState.Disconnecting;
    public bool CanRequestRdp => !IsRouterOs&&(IsDirectRdp||Profile.RdpEnabled)&&
        State!=LiveSessionState.Connecting&&State!=LiveSessionState.Disconnecting;
    public bool CanRequestRemoteTool => IsRouterOs?CanRequestSshTools&&!IsWinboxLaunching:CanRequestRdp;
    public string StateText => LocalizationService.Translate(State==LiveSessionState.Connecting?"Подключение…":State==LiveSessionState.Connected?"Подключено":State==LiveSessionState.Disconnecting?"Отключение…":_transportLost?"Связь потеряна":"Отключено");
    public string RdpStateText
    {
        get
        {
            if(State==LiveSessionState.Disconnected)return LocalizationService.Translate(_transportLost?"Связь потеряна":"Соединение закрыто");
            if(IsRouterOs)return WinboxStatusText;
            if(EmbeddedRdp!=null&&!EmbeddedRdp.IsClosed)return EmbeddedRdp.StatusText;
            if(IsRdpOpen)return LocalizationService.Translate("RDP открыт");
            if(IsDirectRdp)return LocalizationService.Translate("RDP готов");
            if(!Profile.RdpEnabled)return LocalizationService.Translate("Только SSH");
            return LocalizationService.Translate(RdpAvailability==LiveRdpAvailabilityState.Checking?"Проверяем RDP…":RdpAvailability==LiveRdpAvailabilityState.Available?"RDP готов":RdpAvailability==LiveRdpAvailabilityState.Unavailable?"RDP недоступен":"RDP ожидает проверки");
        }
    }
    public string RdpToolTip
    {
        get
        {
            if(IsRouterOs)return WinboxStatusText;
            if(IsDirectRdp||RdpAvailability==LiveRdpAvailabilityState.Available)return LocalizationService.Translate("Открыть RDP или перейти на существующую RDP-вкладку");
            if(!Profile.RdpEnabled)return LocalizationService.Translate("RDP отключён в настройках профиля.");
            if(RdpAvailability==LiveRdpAvailabilityState.Checking)return LocalizationService.Translate("Проверяем доступность RDP через SSH-туннель…");
            if(RdpAvailability==LiveRdpAvailabilityState.Unavailable)return LocalizationService.Translate("RDP-сервис на удалённом компьютере не отвечает. SSH, терминал и SFTP продолжают работать.");
            return LocalizationService.Translate("RDP ожидает проверки");
        }
    }
    public string RdpActionText => LocalizationService.Translate(IsRdpOpen?"Показать":"Открыть");
    public string StartedText => LocalizationService.Translate("Запущено ")+StartedAt.ToString("HH:mm:ss");
    public string ToolCountText
    {
        get
        {
            var count=Tools.Count+(IsRdpOpen?1:0);
            return count==0?LocalizationService.Translate("Нет открытых инструментов"):(LocalizationService.IsEnglish?"Tools: ":"Инструментов: ")+count;
        }
    }
    public string ConnectionDetails
    {
        get
        {
            if(IsDirectRdp)return LocalizationService.Translate("Прямой RDP")+" • "+Profile.DestinationHost+":"+Profile.DestinationPort;
            var endpoint=ActiveAddress==null?Profile.SshHost:ActiveAddress.ToString();
            var tunnel=LocalPort>0?"  •  RDP 127.0.0.1:"+LocalPort:"";
            return Profile.Username+"@"+endpoint+":"+Profile.SshPort+tunnel;
        }
    }

    public void UpdateProfile(ConnectionProfile profile)
    {
        var rdpSettingsChanged=_profile.TransportMode!=profile.TransportMode||_profile.RdpEnabled!=profile.RdpEnabled||!string.Equals(_profile.DestinationHost,profile.DestinationHost,StringComparison.OrdinalIgnoreCase)||_profile.DestinationPort!=profile.DestinationPort||_profile.LocalPort!=profile.LocalPort;
        _profile=profile;if(rdpSettingsChanged)RdpAvailability=GetInitialRdpAvailability(profile);OnPropertyChanged(nameof(Profile));OnPropertyChanged(nameof(ProfileId));OnPropertyChanged(nameof(ProfileName));OnPropertyChanged(nameof(IsDirectRdp));OnPropertyChanged(nameof(IsSshOnly));OnPropertyChanged(nameof(RdpHost));OnPropertyChanged(nameof(RdpPort));OnPropertyChanged(nameof(IsConnected));OnPropertyChanged(nameof(ConnectionDetails));OnPropertyChanged(nameof(CanOpenRdp));OnPropertyChanged(nameof(CanRetryRdp));OnPropertyChanged(nameof(CanOpenSshTools));OnPropertyChanged(nameof(RdpStateText));OnPropertyChanged(nameof(RdpActionText));OnPropertyChanged(nameof(RdpToolTip));
    }

    public void MarkConnecting()
    {
        InitialPanelKeyPolicyProbe=null;
        WinboxProbe=null;IsWinboxChecking=false;WinboxCheckNumber=0;OperatingSystem=null;StartedAt=DateTime.Now;RdpAvailability=GetInitialRdpAvailability(Profile);State=LiveSessionState.Connecting;
    }

    internal Task<PanelKeyPolicy>? InitialPanelKeyPolicyProbe { get; private set; }

    public void MarkConnected(IPAddress address,int localPort)
    {
        _transportLost=false;
        ActiveAddress=address;LocalPort=localPort;OperatingSystem=Tunnel.RouterOsInformation;
        RdpAvailability=IsRouterOs?LiveRdpAvailabilityState.Disabled:GetInitialRdpAvailability(Profile);State=LiveSessionState.Connected;
        InitialPanelKeyPolicyProbe=OpenSsh.CanManage ? ProbeInitialPanelKeyPolicyAsync() : null;
        if (OpenSsh.CanManage) _ = ProbeOpenSshUpdateAsync();
    }

    private async Task<PanelKeyPolicy> ProbeInitialPanelKeyPolicyAsync()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        try
        {
            var service = new SshAccessManagerService(this, Profile, _ => { });
            return await service.InspectPanelKeyPolicyAsync(deadline.Token);
        }
        catch (Exception error)
        {
            ClientDiagnostics.Failure("ssh.panel-key-policy.on-connect", error);
            return PanelKeyPolicy.Unknown;
        }
    }

    private async Task ProbeOpenSshUpdateAsync()
    {
        try
        {
            var access = new SshAccessManagerService(this, Profile, _ => { });
            await access.ProbeUpdateAsync(ConnectionCts?.Token ?? CancellationToken.None);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { ClientDiagnostics.Failure("openssh.update.on-connect", ex); }
    }

    public void MarkDirectConnected()
    {
        _transportLost=false;
        ActiveAddress=null;LocalPort=0;RdpAvailability=LiveRdpAvailabilityState.Available;State=LiveSessionState.Connected;
        OnPropertyChanged(nameof(IsDirectRdp));OnPropertyChanged(nameof(RdpHost));OnPropertyChanged(nameof(RdpPort));OnPropertyChanged(nameof(IsConnected));OnPropertyChanged(nameof(CanOpenRdp));OnPropertyChanged(nameof(CanOpenSshTools));OnPropertyChanged(nameof(ConnectionDetails));OnPropertyChanged(nameof(RdpStateText));
    }

    public void MarkDisconnecting(){State=LiveSessionState.Disconnecting;}
    public void MarkDisconnected(bool transportLost=false){InitialPanelKeyPolicyProbe=null;_transportLost=transportLost;LocalPort=0;RdpAvailability=GetInitialRdpAvailability(Profile);State=LiveSessionState.Disconnected;}
    public void CancelDisconnect(){State=IsDirectRdp||Tunnel.IsConnected?LiveSessionState.Connected:LiveSessionState.Disconnected;}
    public void MarkRdpChecking(){if(Profile.RdpEnabled&&!IsDirectRdp&&!IsRouterOs)RdpAvailability=LiveRdpAvailabilityState.Checking;}
    public void MarkRdpAvailable(){RdpAvailability=LiveRdpAvailabilityState.Available;}
    public void MarkRdpUnavailable(){if(Profile.RdpEnabled&&!IsDirectRdp&&!IsRouterOs)RdpAvailability=LiveRdpAvailabilityState.Unavailable;}
    public LiveToolSession RegisterTool(Window window,LiveToolKind kind)
    {
        var number=kind==LiveToolKind.Terminal?++_terminalSequence:kind==LiveToolKind.Sftp?++_sftpSequence:1;
        var name=kind==LiveToolKind.Winbox?"Winbox over SSH":(kind==LiveToolKind.Terminal?LocalizationService.Translate("Терминал")+" ":"SFTP ")+number;
        var tool=new LiveToolSession(kind,name,window);
        ToolWindows.Add(window);Tools.Add(tool);
        Fagomson.RdpOverSsh.Controls.WorkspaceLaunchCoordinator.RouteTool(tool);
        OnPropertyChanged(nameof(ToolCountText));OnPropertyChanged(nameof(HasTerminal));OnPropertyChanged(nameof(HasSftp));RefreshRdpState();return tool;
    }

    public void UnregisterTool(LiveToolSession tool)
    {
        ToolWindows.Remove(tool.Window);Tools.Remove(tool);OnPropertyChanged(nameof(ToolCountText));OnPropertyChanged(nameof(HasTerminal));OnPropertyChanged(nameof(HasSftp));RefreshRdpState();
    }

    public void CloseEmbeddedRdp()
    {
        _=CloseEmbeddedRdpAsync();
    }

    public async Task<bool> CloseEmbeddedRdpAsync()
    {
        var embedded=EmbeddedRdp;
        if(embedded==null)return true;
        if(!await embedded.CloseRdpAsync())return false;
        // Only remove the view after its ActiveX child has finished closing.
        if(ReferenceEquals(EmbeddedRdp,embedded))EmbeddedRdp=null;
        return true;
    }

    public void RefreshRdpState(){OnPropertyChanged(nameof(RemoteToolTitle));OnPropertyChanged(nameof(CanOpenRemoteTool));OnPropertyChanged(nameof(CanRequestSshTools));OnPropertyChanged(nameof(CanRequestRdp));OnPropertyChanged(nameof(CanRequestRemoteTool));OnPropertyChanged(nameof(HasWinbox));OnPropertyChanged(nameof(IsWinboxLaunching));OnPropertyChanged(nameof(IsRdpOpen));OnPropertyChanged(nameof(CanOpenRdp));OnPropertyChanged(nameof(CanRetryRdp));OnPropertyChanged(nameof(RdpStateText));OnPropertyChanged(nameof(RdpActionText));OnPropertyChanged(nameof(RdpToolTip));OnPropertyChanged(nameof(ToolCountText));}

    private static LiveRdpAvailabilityState GetInitialRdpAvailability(ConnectionProfile profile)
    {
        if(profile.TransportMode==ConnectionTransportMode.DirectRdp)return LiveRdpAvailabilityState.Available;
        return profile.RdpEnabled && profile.DetectedServerType!="RouterOS"?LiveRdpAvailabilityState.NotChecked:LiveRdpAvailabilityState.Disabled;
    }

    private void EmbeddedRdp_CloseRequested(object? sender,EventArgs e){if(ReferenceEquals(sender,EmbeddedRdp))CloseEmbeddedRdp();}
    private void EmbeddedRdp_StateChanged(object? sender,EventArgs e)=>RefreshRdpState();

    public event PropertyChangedEventHandler? PropertyChanged;
    private void OnPropertyChanged([CallerMemberName] string? name=null)
    {
        PropertyChanged?.Invoke(this,new PropertyChangedEventArgs(name));
        if(name==nameof(IsConnected)||name==nameof(IsDirectRdp))OnPropertyChanged(nameof(IsSshActive));
        if(name==nameof(IsConnected)||name==nameof(IsRdpOpen))OnPropertyChanged(nameof(IsRdpActive));
        if(name==nameof(IsConnected)||name==nameof(HasSftp))OnPropertyChanged(nameof(IsSftpActive));
    }
}
