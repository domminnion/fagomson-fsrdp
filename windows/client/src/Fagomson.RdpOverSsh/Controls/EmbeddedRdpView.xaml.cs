using System;
using System.ComponentModel;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh.Controls;

public enum EmbeddedRdpState
{
    Ready,
    Connecting,
    Connected,
    Reconnecting,
    Disconnected,
    Error,
    Closed
}

public partial class EmbeddedRdpView : UserControl,IDisposable
{
    private static readonly string RdpControlClsid=RdpClientClsidSelector.Current;
    private static readonly TimeSpan ConnectionTimeout=TimeSpan.FromSeconds(60);
    private readonly ConnectionProfile _profile;
    private readonly string _server;
    private readonly int _rdpPort;
    private readonly DispatcherTimer _pollTimer;
    private readonly DispatcherTimer _connectionStartTimer;
    private RdpAxHost? _activeXHost;
    private object? _client;
    private DateTime _connectionStarted;
    private bool _connectRequested;
    private bool _pendingReconnect;
    private bool _disposed;

    public EmbeddedRdpView(int localPort,ConnectionProfile profile):this("127.0.0.1",localPort,profile)
    {
    }

    public EmbeddedRdpView(string server,int port,ConnectionProfile profile,Func<RemoteServerInformation?>? serverInformation=null)
    {
        // XAML selection callbacks may run inside InitializeComponent.
        _server=server;_rdpPort=port;
        _profile=profile??throw new ArgumentNullException(nameof(profile));
        _remoteServerInformation=serverInformation;
        InitializeComponent();
        if(Content is Grid commandGrid&&commandGrid.Children.OfType<Border>().FirstOrDefault() is Border commandBorder&&commandBorder.Child is Grid toolbarGrid)
        {
            toolbarGrid.ColumnDefinitions.Add(new ColumnDefinition{Width=GridLength.Auto});
            var command=CreateSystemCommandButton();Grid.SetColumn(command,5);toolbarGrid.Children.Add(command);
        }
        _pollTimer=new DispatcherTimer(DispatcherPriority.Background){Interval=TimeSpan.FromMilliseconds(350)};
        _pollTimer.Tick+=PollTimer_Tick;
        _connectionStartTimer=new DispatcherTimer(DispatcherPriority.ContextIdle){Interval=TimeSpan.FromMilliseconds(180)};
        _connectionStartTimer.Tick+=ConnectionStartTimer_Tick;
        Loaded+=EmbeddedRdpView_Loaded;
        TargetTextBlock.Text=BuildTargetText();
        InitializeDisplayPresentation();
        SetState(EmbeddedRdpState.Ready,"RDP готов к запуску");
    }

    public event EventHandler? StateChanged;
    public event EventHandler? CloseRequested;
    public event EventHandler? ReconnectRequested;
    private bool _transportDisconnected;
    public EmbeddedRdpState State { get; private set; }
    public string StatusText { get; private set; }="RDP готов";
    public bool IsClosed=>State==EmbeddedRdpState.Closed||_disposed;
    public bool IsClosing=>_closeRequested;
    public bool UsesEndpoint(string server,int port)=>!_transportDisconnected&&
        string.Equals(_server,server,StringComparison.OrdinalIgnoreCase)&&_rdpPort==port;

    public void Connect()
    {
        if(IsClosed||IsClosing||_disconnectingDesktop||_transportDisconnected||State==EmbeddedRdpState.Connecting||State==EmbeddedRdpState.Reconnecting||State==EmbeddedRdpState.Connected)return;
        _automaticEarlyRetryUsed=false;
        DesktopStoppedByUser=false;
        _connectRequested=true;
        if(IsLoaded)ScheduleConnection(false);
    }

    public void Reconnect(){if(!_transportDisconnected)RestartConnection(false);}

    private async void RestartConnection(bool automatic)
    {
        if(IsClosed||IsClosing||_disconnectingDesktop||_restartPending)return;
        _restartPending=true;
        try
        {
        ++_connectionGeneration; // Invalidate a delayed retry before scheduling another connection.
        if(!automatic)_automaticEarlyRetryUsed=false;
        DesktopStoppedByUser=false;
        _connectRequested=true;
        _pollTimer.Stop();
        _connectionStartTimer.Stop();
        await DisposeActiveXAsync(true);
        if(IsLoaded&&!IsClosed&&!IsClosing&&!_transportDisconnected)ScheduleConnection(true);
        }
        catch(Exception ex){ShowReleaseFailure(ex);}
        finally{_restartPending=false;}
    }

    public void CloseRdp()
    {
        _=CloseRdpAsync();
    }

    public void NotifyTransportDisconnected()
    {
        if(IsClosed)return;
        _transportDisconnected=true;_connectRequested=false;
        _connectionStartTimer.Stop();++_connectionGeneration;
        ShowFailure(LocalizationService.IsEnglish
            ?"Connection lost. Reconnect this tab to restore SSH and RDP."
            :"Связь потеряна. Нажмите «Переподключиться», чтобы восстановить SSH и RDP.");
        ReconnectButton.IsEnabled=ReconnectRequested!=null;ErrorReconnectButton.IsEnabled=ReconnectRequested!=null;
        SetState(EmbeddedRdpState.Disconnected,"Связь потеряна");
    }

    private void CloseTab_Click(object sender,RoutedEventArgs e)=>CloseRequested?.Invoke(this,EventArgs.Empty);

    public void Dispose()=>CloseRdp();

    private void EmbeddedRdpView_Loaded(object sender,RoutedEventArgs e)
    {
        if(_connectRequested&&State!=EmbeddedRdpState.Connecting&&State!=EmbeddedRdpState.Connected&&State!=EmbeddedRdpState.Reconnecting)
            ScheduleConnection(State==EmbeddedRdpState.Error||State==EmbeddedRdpState.Disconnected);
    }

    private int _connectionGeneration;
    private bool _automaticEarlyRetryUsed;

    private void ScheduleConnection(bool reconnect)
    {
        if(IsClosed)return;
        if(!RdpProcessWorker.IsWorkerProcess)
        {
            _=StartIsolatedRdpAsync(reconnect);
            return;
        }
        _pendingReconnect=reconnect;
        ResetConnectionDisplayLayout();
        SetState(reconnect?EmbeddedRdpState.Reconnecting:EmbeddedRdpState.Connecting,reconnect?"Подготовка повторного подключения RDP…":"Подготовка RDP…");
        _connectionStartTimer.Stop();
        _connectionStartTimer.Start();
    }

    private void ConnectionStartTimer_Tick(object? sender,EventArgs e)
    {
        _connectionStartTimer.Stop();
        if(IsClosed||IsClosing||!_connectRequested)return;
        if(_releaseTask!=null&&!_releaseTask.IsCompleted){_connectionStartTimer.Start();return;}
        if(!IsLoaded||!IsVisible||ActualWidth<200||ActualHeight<200)
        {
            ResetConnectionDisplayLayout();
            _connectionStartTimer.Start();
            return;
        }
        var reconnect=_pendingReconnect;
        _pendingReconnect=false;
        BeginConnection(reconnect);
    }

    private void BeginConnection(bool reconnect)
    {
        if(IsClosed)return;
        try
        {
            // Do not connect using provisional WPF dimensions or the 800x600 fallback.
            FormsHost.Visibility=Visibility.Visible;ErrorPanel.Visibility=Visibility.Collapsed;ReconnectButton.Visibility=Visibility.Collapsed;
            EnsureActiveX();
            FormsHost.UpdateLayout();
            if(!TryGetStableConnectionViewport(out var viewport))
            {
                if(DateTime.UtcNow-_connectionLayoutStartedUtc>ConnectionTimeout)
                    throw new InvalidOperationException(LocalizationService.IsEnglish
                        ?"The RDP tab could not prepare its display area. Resize the window and try again."
                        :"Не удалось подготовить область отображения RDP. Измените размер окна и повторите подключение.");
                _pendingReconnect=reconnect;
                _connectionStartTimer.Start();
                return;
            }
            ++_connectionGeneration;
            ConfigureClient();
            PrepareRemoteDisplayForConnection(viewport);
            _connectionStarted=DateTime.UtcNow;
            SetState(reconnect?EmbeddedRdpState.Reconnecting:EmbeddedRdpState.Connecting,reconnect?"Повторное подключение RDP…":"Подключение RDP…");
            InvokeComMethod(_client!,"Connect");
            _pollTimer.Start();
        }
        catch(Exception ex)
        {
            ShowFailure("Не удалось запустить системный компонент RDP. "+FriendlyMessage(ex));
        }
    }

    private void EnsureActiveX()
    {
        if(!RdpProcessWorker.IsWorkerProcess)
            throw new InvalidOperationException("ActiveX is restricted to the isolated RDP worker.");
        if(_client!=null&&_activeXHost!=null)return;
        _activeXHost=new RdpAxHost(RdpControlClsid)
        {
            Dock=System.Windows.Forms.DockStyle.Fill,
            BackColor=System.Drawing.Color.FromArgb(23,36,44)
        };
        ((ISupportInitialize)_activeXHost).BeginInit();
        FormsHost.Child=_activeXHost;
        ((ISupportInitialize)_activeXHost).EndInit();
        _activeXHost.CreateControl();
        var ignored=_activeXHost.Handle;
        _client=_activeXHost.ActiveXObject;
        if(_client==null)throw new InvalidOperationException("Компонент Microsoft RDP не создал управляющий объект.");
    }

    private void ConfigureClient()
    {
        var client=_client??throw new InvalidOperationException("Компонент RDP не инициализирован.");
        RdpRedirectionCompatibility.TryEnableServerRedirection(client);
        ConfigurePointerFeedback(client);
        SetComProperty(client,"Server",_server);
        SetComProperty(client,"ColorDepth",32);
        SetComProperty(client,"ConnectingText",LocalizationService.Translate("FSRDP подключается к удалённому рабочему столу…"));
        SetComProperty(client,"DisconnectedText",LocalizationService.Translate("RDP-соединение закрыто"));

        var identity=Fagomson.RdpOverSsh.Services.RdpCredentialIdentity.Parse(_profile.EffectiveRdpUsername);
        if(identity.HasValue)
        {
            TrySetComProperty(client,"Domain",identity.Domain);
            SetComProperty(client,"UserName",identity.UserName);
        }

        ClientDiagnostics.Event("rdp.microphone.redirect","profile_id",_profile.Id,"mode","embedded","requested",_profile.RedirectMicrophone);
        var advancedNames=new[]{"AdvancedSettings9","AdvancedSettings8","AdvancedSettings7","AdvancedSettings6","AdvancedSettings5","AdvancedSettings4","AdvancedSettings3","AdvancedSettings2","AdvancedSettings"};
        foreach(var name in advancedNames)
        {
            var advanced=TryGetComProperty(client,name);
            if(advanced==null)continue;
            TrySetComProperty(advanced,"RDPPort",_rdpPort);
            TrySetComProperty(advanced,"SmartSizing",true);
            TrySetComProperty(advanced,"DisplayConnectionBar",false);
            TrySetComProperty(advanced,"EnableCredSspSupport",true);
            TrySetComProperty(advanced,"AuthenticationLevel",0);
            TrySetComProperty(advanced,"RedirectClipboard",_profile.RedirectClipboard);
            TrySetComProperty(advanced,"AudioCaptureRedirectionMode",_profile.RedirectMicrophone);
            TrySetComProperty(advanced,"GrabFocusOnConnect",true);
            TrySetComProperty(advanced,"allowBackgroundInput",1);
            TrySetComProperty(advanced,"PromptForCredentials",string.IsNullOrEmpty(_profile.EffectiveRdpPassword));
            TrySetComProperty(advanced,"PromptForCredsOnClient",string.IsNullOrEmpty(_profile.EffectiveRdpPassword));
            TrySetComProperty(advanced,"AllowPromptingForCredentials",true);
            if(!string.IsNullOrEmpty(_profile.EffectiveRdpPassword))TrySetComProperty(advanced,"ClearTextPassword",_profile.EffectiveRdpPassword);
        }

        var secured=TryGetComProperty(client,"SecuredSettings2")??TryGetComProperty(client,"SecuredSettings");
        if(secured!=null)TrySetComProperty(secured,"KeyboardHookMode",1);
        if(!string.IsNullOrEmpty(_profile.EffectiveRdpPassword))TrySetComProperty(client,"ClearTextPassword",_profile.EffectiveRdpPassword);
        ConfigureStandaloneClient(client);
    }

    private void PollTimer_Tick(object? sender,EventArgs e)
    {
        if(_client==null||IsClosed){_pollTimer.Stop();return;}
        try
        {
            var connected=Convert.ToInt32(TryGetComProperty(_client,"Connected")??0,CultureInfo.InvariantCulture);
            ObserveRdpConnectionState(connected);
            if(connected==1)
            {
                if(State!=EmbeddedRdpState.Connected)SetState(EmbeddedRdpState.Connected,"RDP подключён");
                return;
            }

            if(connected==2)
            {
                if(State==EmbeddedRdpState.Connected)
                {
                    _connectionStarted=DateTime.UtcNow;
                    SetState(EmbeddedRdpState.Reconnecting,"Повторное подключение RDP…");
                }
                if(DateTime.UtcNow-_connectionStarted>ConnectionTimeout)
                    ShowFailure("Сервер RDP не завершил подключение за 60 секунд.");
                return;
            }
            var reason=ReadDisconnectReason();
            if(State==EmbeddedRdpState.Connected)
            {
                ShowFailure(reason==0?"Удалённый рабочий стол отключён.":"Удалённый рабочий стол отключён. Код причины: "+reason+".");
                return;
            }
            if(reason!=0&&(State==EmbeddedRdpState.Connecting||State==EmbeddedRdpState.Reconnecting))
            {
                ShowFailure("RDP-соединение не установлено. Код причины: "+reason+".");
                return;
            }
            if(DateTime.UtcNow-_connectionStarted>ConnectionTimeout)
                ShowFailure("Сервер RDP не завершил подключение за 60 секунд. Проверьте доступность, учётные данные и параметры профиля.");
        }
        catch(Exception ex){ShowFailure("Не удалось получить состояние RDP. "+FriendlyMessage(ex));}
    }

    private int ReadDisconnectReason()
    {
        try{return Convert.ToInt32(TryGetComProperty(_client!,"ExtendedDisconnectReason")??0,CultureInfo.InvariantCulture);}catch{return 0;}
    }

    private void ShowFailure(string message)
    {
        _pollTimer.Stop();
        FormsHost.Visibility=Visibility.Collapsed;
        if(_connectRequested&&!_automaticEarlyRetryUsed&&DateTime.UtcNow-_connectionStarted<=TimeSpan.FromSeconds(15))
        {
            _automaticEarlyRetryUsed=true;
            ErrorPanel.Visibility=Visibility.Collapsed;
            ReconnectButton.Visibility=Visibility.Collapsed;
            SetState(EmbeddedRdpState.Reconnecting,"Восстанавливаем подключение RDP…");
            RetryEarlyFailure(_connectionGeneration);
            return;
        }
        _connectRequested=false;
        _=ReleaseFailedClientAsync();
        ErrorTextBlock.Text=LocalizationService.Translate(message);
        ErrorPanel.Visibility=Visibility.Visible;
        ReconnectButton.Visibility=Visibility.Visible;
        SetState(EmbeddedRdpState.Error,"Ошибка RDP");
    }

    private void SetState(EmbeddedRdpState state,string status)
    {
        var localized=LocalizationService.Translate(status);
        var previous=State;
        if(previous!=state)
            ClientDiagnostics.Event("rdp.activex.state","profile_id",_profile.Id,
                "view_id",_displayDiagnosticsId,"connection_generation",_connectionGeneration,
                "previous",previous,"next",state,"last_resize_id",_displayResizeSequence,
                "last_resize_mode",_lastDisplayResizeMode);
        State=state;StatusText=localized;StatusTextBlock.Text=localized;
        if(state==EmbeddedRdpState.Error||state==EmbeddedRdpState.Disconnected)
            ResultHeading.Text=LocalizationService.Translate(_disconnectingDesktop&&!_transportDisconnected&&state==EmbeddedRdpState.Disconnected?"RDP отключён":"RDP-подключение прервано");
        if(state==EmbeddedRdpState.Connected&&previous!=state)
            QueueRemoteDisplayResize(DisplayResizeRetryLimit);
        StatusDot.Background=state==EmbeddedRdpState.Connected?new SolidColorBrush(Color.FromRgb(34,166,106)):
            state==EmbeddedRdpState.Error||state==EmbeddedRdpState.Disconnected?new SolidColorBrush(Color.FromRgb(196,69,69)):
            new SolidColorBrush(Color.FromRgb(215,154,37));
        StateChanged?.Invoke(this,EventArgs.Empty);
    }

    private string BuildTargetText()
    {
        var user=string.IsNullOrWhiteSpace(_profile.EffectiveRdpUsername)?LocalizationService.Translate("учётные данные будут запрошены"):_profile.EffectiveRdpUsername;
        return user+"  •  "+_server+":"+_rdpPort+"  •  "+LocalizationService.Translate(_profile.RedirectClipboard?"буфер обмена включён":"буфер обмена отключён")+"  •  "+LocalizationService.Translate(_profile.RedirectMicrophone?"передача микрофона запрошена":"передача микрофона отключена");
    }

    private void ReconnectButton_Click(object sender,RoutedEventArgs e)
    {
        if(IsClosing)return;
        ClientDiagnostics.Event("rdp.reconnect.requested","profile_id",_profile.Id,
            "transport_disconnected",_transportDisconnected,"state",State);
        if(ReconnectRequested!=null)ReconnectRequested.Invoke(this,EventArgs.Empty);
        else Reconnect();
    }

    private static object? TryGetComProperty(object target,string name)
    {
        try{return target.GetType().InvokeMember(name,BindingFlags.GetProperty|BindingFlags.Instance|BindingFlags.Public|BindingFlags.IgnoreCase,null,target,null,CultureInfo.InvariantCulture);}catch{return null;}
    }

    private static bool TrySetComProperty(object target,string name,object value)
    {
        try{target.GetType().InvokeMember(name,BindingFlags.SetProperty|BindingFlags.Instance|BindingFlags.Public|BindingFlags.IgnoreCase,null,target,new[]{value},CultureInfo.InvariantCulture);return true;}catch{return false;}
    }

    private static void SetComProperty(object target,string name,object value)
    {
        if(!TrySetComProperty(target,name,value))throw new InvalidOperationException("Системный RDP-компонент не поддерживает параметр "+name+".");
    }

    private static void InvokeComMethod(object target,string name)
    {
        target.GetType().InvokeMember(name,BindingFlags.InvokeMethod|BindingFlags.Instance|BindingFlags.Public|BindingFlags.IgnoreCase,null,target,Array.Empty<object>(),CultureInfo.InvariantCulture);
    }

    private static string FriendlyMessage(Exception exception)
    {
        while(exception is TargetInvocationException&&exception.InnerException!=null)exception=exception.InnerException;
        return exception.Message;
    }

    private async void RetryEarlyFailure(int connectionGeneration)
    {
        await System.Threading.Tasks.Task.Delay(2000);
        if(IsClosed||_transportDisconnected||!_connectRequested||connectionGeneration!=_connectionGeneration)return;
        RestartConnection(true);
    }

    private sealed class RdpAxHost:System.Windows.Forms.AxHost
    {
        public RdpAxHost(string classId):base(classId){}
        public object? ActiveXObject
        {
            get{try{return GetOcx();}catch{return null;}}
        }
    }
}

[ComImport]
[Guid("FDD029F9-9574-4DEF-8529-64B521CCCAA4")]
[InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IMsRdpPreferredRedirectionInfo
{
    [PreserveSig]
    int SetUseRedirectionServerName([MarshalAs(UnmanagedType.VariantBool)] bool value);

    [PreserveSig]
    int GetUseRedirectionServerName([MarshalAs(UnmanagedType.VariantBool)] out bool value);
}

internal static class RdpRedirectionCompatibility
{
    internal static void TryEnableServerRedirection(object client)
    {
        try
        {
            var redirectionInfo = client as IMsRdpPreferredRedirectionInfo;
            if (redirectionInfo != null)
            {
                redirectionInfo.SetUseRedirectionServerName(true);
            }
        }
        catch (COMException)
        {
        }
        catch (InvalidCastException)
        {
        }
    }
}
