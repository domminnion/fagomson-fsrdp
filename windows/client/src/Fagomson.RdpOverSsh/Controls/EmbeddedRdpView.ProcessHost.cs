using System;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Fagomson.RdpOverSsh.Services;
using Newtonsoft.Json;
using Forms=System.Windows.Forms;

namespace Fagomson.RdpOverSsh.Controls;

public partial class EmbeddedRdpView
{
    private IsolatedRdpSession? _isolatedRdp;
    private Forms.Panel? _isolatedPanel;
    private DispatcherTimer? _isolatedPresentationTimer;
    private bool _isolatedStarting;
    private string _isolatedPresentationSignature="";
    private string _isolatedFailure="";
    private bool _workerStandaloneConfigured;
    private System.Drawing.Size _managerDesktopReferenceArea;
    private bool _managerReferenceReadFailed;
    // Offline smoke testing creates/configures ActiveX but never calls Connect.
    internal bool CreateOnlyForIsolationTest { get; set; }

    private async Task StartIsolatedRdpAsync(bool reconnect)
    {
        if(_isolatedStarting||IsClosing||IsClosed)return;
        _isolatedStarting=true;
        try
        {
            await CloseIsolatedRdpAsync();
            if(IsClosed||IsClosing||_transportDisconnected||!_connectRequested)return;
            _isolatedFailure="";
            _isolatedPresentationSignature="";
            _isolatedPanel=new Forms.Panel{Dock=Forms.DockStyle.Fill,BackColor=System.Drawing.Color.FromArgb(23,36,44),TabStop=true};
            _isolatedPanel.GotFocus+=IsolatedPanel_GotFocus;
            FormsHost.Child=_isolatedPanel;
            FormsHost.Visibility=Visibility.Visible;
            ErrorPanel.Visibility=Visibility.Collapsed;
            ReconnectButton.Visibility=Visibility.Collapsed;
            FormsHost.UpdateLayout();
            var handle=_isolatedPanel.Handle;
            var session=new IsolatedRdpSession(_profile.Id);
            _isolatedRdp=session;
            session.Message+=message=>PostIsolatedUi(session,()=>HandleIsolatedMessage(message));
            session.Ended+=expected=>PostIsolatedUi(session,()=>IsolatedProcessEnded(session,expected));
            SetState(reconnect?EmbeddedRdpState.Reconnecting:EmbeddedRdpState.Connecting,
                reconnect?"Повторное подключение RDP…":"Подключение RDP…");
            var request=new StandaloneRdpRequest
            {
                ProfileId=_profile.Id,ProfileName=_profile.Name,Host=_server,Port=_rdpPort,
                Username=_profile.EffectiveRdpUsername,Password=_profile.EffectiveRdpPassword,
                RedirectClipboard=_profile.RedirectClipboard,RedirectMicrophone=_profile.RedirectMicrophone,
                RedirectPrinters=_profile.RedirectPrinters,RedirectSmartCards=_profile.RedirectSmartCards,
                AudioMode=_profile.RdpAudioMode,AutoReconnect=_profile.AutoReconnectRdp,OriginalTransport=_profile.TransportMode
            };
            await session.StartAsync(request,ReadIsolatedPresentation());
            if(IsClosed||IsClosing||_transportDisconnected){await CloseIsolatedRdpAsync();return;}
            _isolatedPresentationTimer=new DispatcherTimer(DispatcherPriority.Background){Interval=TimeSpan.FromMilliseconds(100)};
            _isolatedPresentationTimer.Tick+=delegate{PublishIsolatedPresentation();};
            _isolatedPresentationTimer.Start();
            PublishIsolatedPresentation();
        }
        catch(Exception error)
        {
            _isolatedFailure=LocalizationService.IsEnglish
                ?"The isolated RDP process could not start. Reconnect this tab."
                :"Не удалось запустить отдельный процесс RDP. Повторите подключение вкладки.";
            ClientDiagnostics.Event("rdp.worker.start.failed","profile_id",_profile.Id,"type",error.GetType().FullName,"hresult",error.HResult);
            try{await CloseIsolatedRdpAsync();}catch(Exception closeError){ClientDiagnostics.Event("rdp.worker.start.cleanup-failed","type",closeError.GetType().FullName);}
            ShowIsolatedFailure();
        }
        finally
        {
            _isolatedStarting=false;
            if(!IsClosed && !IsClosing)StateChanged?.Invoke(this,EventArgs.Empty);
        }
    }

    private RdpProcessMessage ReadIsolatedPresentation()
    {
        var owner=Window.GetWindow(this);
        var reference=System.Drawing.Size.Empty;
        if(owner is ConnectionManagerWindow&&_isolatedPanel!=null)
        {
            try
            {
                reference=Forms.Screen.FromHandle(_isolatedPanel.Handle).WorkingArea.Size;
                _managerDesktopReferenceArea=reference;
                _managerReferenceReadFailed=false;
            }
            catch(Exception error)
            {
                reference=_managerDesktopReferenceArea;
                if(!_managerReferenceReadFailed)
                    ClientDiagnostics.Event("rdp.display.manager.reference-failed",
                        "profile_id",_profile.Id,"type",error.GetType().FullName,
                        "hresult",error.HResult);
                _managerReferenceReadFailed=true;
            }
        }
        return new RdpProcessMessage
        {
            Kind="presentation",ParentHandle=_isolatedPanel?.Handle.ToInt64()??0,
            Width=Math.Max(1,_isolatedPanel?.ClientSize.Width??1),Height=Math.Max(1,_isolatedPanel?.ClientSize.Height??1),
            ManagerReferenceWidth=reference.Width,ManagerReferenceHeight=reference.Height,
            Visible=IsVisible&&FormsHost.IsVisible,Expanded=_expandedDisplayMode,
            Standalone=_standalonePresentation,FullScreen=_standaloneWindowFullScreen,
            Zoom=(int)_preferredDisplayZoomPercent,RemoteOs=_remoteServerInformation?.Invoke()?.ShortName??"unknown",
            CaptureEscape=owner is ConnectionManagerWindow manager&&manager.IsolatedRdpCaptureEscape,
            CreateOnly=CreateOnlyForIsolationTest
        };
    }

    private void PublishIsolatedPresentation()
    {
        if(RdpProcessWorker.IsWorkerProcess||_isolatedRdp==null||!_isolatedRdp.IsRunning||_isolatedPanel==null)return;
        var message=ReadIsolatedPresentation();
        var signature=JsonConvert.SerializeObject(message);
        if(signature==_isolatedPresentationSignature)return;
        _isolatedPresentationSignature=signature;
        _isolatedRdp.Present(message);
    }

    private void PostIsolatedUi(IsolatedRdpSession session,Action action)
    {
        if(Dispatcher.HasShutdownStarted||Dispatcher.HasShutdownFinished)return;
        try{Dispatcher.BeginInvoke(DispatcherPriority.Normal,new Action(()=>
        {
            if(ReferenceEquals(_isolatedRdp,session))action();
        }));}
        catch(InvalidOperationException){}
    }

    private void HandleIsolatedMessage(RdpProcessMessage message)
    {
        if(IsClosed||IsClosing||_disconnectingDesktop)return;
        if(message.Kind=="state"&&Enum.TryParse(message.State,out EmbeddedRdpState state))
        {
            if(state==EmbeddedRdpState.Closed)return; // Never detach native parents before actual process exit.
            if(state==EmbeddedRdpState.Error||state==EmbeddedRdpState.Disconnected)
                _isolatedFailure=message.Error.Length>0?message.Error:message.Status;
            SetState(state,message.Status);
        }
        else if(message.Kind=="key")
        {
            var key=(Forms.Keys)message.Key;var modifiers=(Forms.Keys)message.Modifiers;
            var owner=Window.GetWindow(this);
            if(owner is ConnectionManagerWindow manager)manager.HandleIsolatedRdpKey(key,modifiers);
            else if(owner is StandaloneRdpWindow standalone)standalone.HandleIsolatedRdpKey(key,modifiers);
        }
    }

    private void IsolatedProcessEnded(IsolatedRdpSession session,bool expected)
    {
        if(session.IsRunning)return;
        DetachIsolatedPanel();
        if(IsClosed||IsClosing||_disconnectingDesktop||expected&&(_restartPending||_isolatedStarting))return;
        if(_isolatedFailure.Length==0)_isolatedFailure=LocalizationService.IsEnglish
            ?"The isolated RDP process stopped or stopped responding. Other sessions are unaffected. Reconnect this tab."
            :"Отдельный процесс RDP завершился или перестал отвечать. Остальные сеансы не затронуты. Подключите эту вкладку снова.";
        ShowIsolatedFailure();
    }

    private void ShowIsolatedFailure()
    {
        if(IsClosed||IsClosing)return;
        _connectRequested=false;
        ErrorTextBlock.Text=_isolatedFailure;
        ErrorPanel.Visibility=Visibility.Visible;
        ReconnectButton.Visibility=Visibility.Visible;
        SetState(_transportDisconnected?EmbeddedRdpState.Disconnected:EmbeddedRdpState.Error,"Ошибка RDP");
    }

    private async Task CloseIsolatedRdpAsync()
    {
        _isolatedPresentationTimer?.Stop();
        _isolatedPresentationTimer=null;
        var session=_isolatedRdp;
        if(session!=null)
        {
            await session.CloseAsync();
            if(session.IsRunning)throw new InvalidOperationException("RDP process has not exited.");
            if(ReferenceEquals(_isolatedRdp,session))_isolatedRdp=null;
        }
        DetachIsolatedPanel();
    }

    private void DetachIsolatedPanel()
    {
        if(_isolatedRdp?.IsRunning==true)return;
        _isolatedPresentationTimer?.Stop();
        _isolatedPresentationTimer=null;
        var panel=_isolatedPanel;
        if(panel==null)return;
        panel.GotFocus-=IsolatedPanel_GotFocus;
        if(ReferenceEquals(FormsHost.Child,panel))FormsHost.Child=null;
        panel.Dispose();
        _isolatedPanel=null;
        FormsHost.Visibility=Visibility.Collapsed;
    }

    private void IsolatedPanel_GotFocus(object? sender,EventArgs e)
    {
        // Focus enters the ordinary local panel; the child activates its own STA.
        _isolatedRdp?.Focus();
    }

    internal string IsolatedWorkerError=>ErrorTextBlock.Text??"";

    internal void UseIsolatedWorkerSurface()
    {
        if(!RdpProcessWorker.IsWorkerProcess)throw new InvalidOperationException("Not an RDP worker.");
        if(Content is Grid grid&&grid.RowDefinitions.Count>0)
        {
            grid.RowDefinitions[0].Height=new GridLength(0);
            foreach(UIElement child in grid.Children)if(Grid.GetRow(child)==0)child.Visibility=Visibility.Collapsed;
        }
    }

    internal void ApplyIsolatedWorkerPresentation(RdpProcessMessage message)
    {
        _managerDesktopReferenceArea=message.ManagerReferenceWidth>=200&&message.ManagerReferenceHeight>=200
            ?RdpDisplaySettings.CreateDesktop(message.ManagerReferenceWidth,message.ManagerReferenceHeight)
            :System.Drawing.Size.Empty;
        if(message.Standalone&&!_workerStandaloneConfigured)
        {
            _workerStandaloneConfigured=true;
            UseStandalonePresentation(message.FullScreen);
        }
        if(_standalonePresentation)SetStandaloneWindowFullScreen(message.FullScreen);
        SetExpandedDisplayMode(message.Expanded);
        foreach(var item in DisplayZoomSelector.Items.OfType<ComboBoxItem>())
            if(Convert.ToString(item.Tag,CultureInfo.InvariantCulture)==message.Zoom.ToString(CultureInfo.InvariantCulture))
            {
                if(!ReferenceEquals(DisplayZoomSelector.SelectedItem,item))DisplayZoomSelector.SelectedItem=item;
                break;
            }
    }

    internal void FocusIsolatedWorkerSurface()
    {
        if(RdpProcessWorker.IsWorkerProcess&&_activeXHost!=null)_activeXHost.Focus();
    }

    internal void PrepareIsolatedWorkerWithoutConnection()
    {
        if(!RdpProcessWorker.IsWorkerProcess)throw new InvalidOperationException("Not an RDP worker.");
        FormsHost.Visibility=Visibility.Visible;
        EnsureActiveX();
        ConfigureClient();
        FormsHost.UpdateLayout();
        ClientDiagnostics.Event("rdp.worker.create-only","profile_id",_profile.Id,"connect_called",false);
    }
}
