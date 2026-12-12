using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using Fagomson.RdpOverSsh.Controls;
using Forms=System.Windows.Forms;

namespace Fagomson.RdpOverSsh.Services;

internal static class RdpProcessWorker
{
    internal const string LaunchArgument="--isolated-rdp-worker";
    internal static bool IsWorkerProcess { get; private set; }
    private static Worker? _worker;

    internal static async void Start(string[] args)
    {
        IsWorkerProcess=true;
        try
        {
            if(args.Length!=4||!args[1].StartsWith("FSRDP.Rdp.",StringComparison.Ordinal)
                ||!Guid.TryParseExact(args[1].Substring(10),"N",out _)
                ||!int.TryParse(args[2],out var pid)||!long.TryParse(args[3],out var ticks))
                throw new ArgumentException("Invalid isolated RDP launch.");
            _worker=new Worker(args[1],pid,ticks);
            await _worker.RunAsync();
        }
        catch(Exception error)
        {
            ClientDiagnostics.Event("rdp.worker.bootstrap.failed","type",error.GetType().FullName,"hresult",error.HResult);
            Process.GetCurrentProcess().Kill();
        }
    }

    private sealed class Worker : Forms.IMessageFilter
    {
        private readonly string _pipeName;
        private readonly Process _parent;
        private readonly long _parentStart;
        private readonly Dispatcher _dispatcher=Application.Current.Dispatcher;
        private readonly RemoteServerInformation _remote=new RemoteServerInformation();
        private RdpProcessChannel? _channel;
        private Timer? _pulse;
        private Window? _window;
        private EmbeddedRdpView? _view;
        private RdpSystemShortcutObserver? _systemShortcuts;
        private IntPtr _handle;
        private RdpProcessMessage? _latest;
        private RdpProcessMessage? _pendingPresentation;
        private int _presentationPosted;
        private int _probePending;
        private int _pulsePending;
        private long _uiSeen=Stopwatch.GetTimestamp();
        private bool _closing;
        private bool _allowClose;

        internal Worker(string pipeName,int parentPid,long parentStart)
        {
            _pipeName=pipeName;_parent=Process.GetProcessById(parentPid);_parentStart=parentStart;
            if(_parent.HasExited||_parent.StartTime.ToUniversalTime().Ticks!=parentStart)
                throw new InvalidOperationException("RDP owner is no longer running.");
        }

        internal async Task RunAsync()
        {
            var pipe=new NamedPipeClientStream(".",_pipeName,PipeDirection.InOut,PipeOptions.Asynchronous);
            await Task.Run(()=>pipe.Connect(15000));
            if(!RdpProcessNative.GetNamedPipeServerProcessId(pipe.SafePipeHandle,out var serverPid)||serverPid!=(uint)_parent.Id)
                throw new UnauthorizedAccessException("Unexpected RDP pipe server.");
            _channel=new RdpProcessChannel(pipe);
            var message=await _channel.ReadAsync();
            if(message==null||message.Kind!="bootstrap")throw new InvalidOperationException("RDP bootstrap missing.");
            var request=RdpProcessChannel.Unprotect(message.Bootstrap,_pipeName);
            message.Bootstrap="";
            if(request.ParentProcessId!=_parent.Id||request.ParentStartUtcTicks!=_parentStart)
                throw new InvalidOperationException("RDP owner identity mismatch.");
            _remote.ShortName=message.RemoteOs;
            var profile=request.CreateDesktopProfile();
            request.Password="";
            _view=new EmbeddedRdpView(request.Host,request.Port,profile,()=>_remote);
            _view.UseIsolatedWorkerSurface();
            _view.StateChanged+=delegate{PublishState();};
            _view.CloseRequested+=delegate{_=CloseAsync();};
            _window=new Window
            {
                Title=ProductVersion.AppendToTitle("FSRDP RDP worker"),WindowStyle=WindowStyle.None,
                ResizeMode=ResizeMode.NoResize,ShowInTaskbar=false,ShowActivated=false,
                Width=Math.Max(200,message.Width),Height=Math.Max(200,message.Height),
                Background=new SolidColorBrush(Color.FromRgb(23,36,44)),Content=_view
            };
            Application.Current.MainWindow=_window;
            _latest=message;
            _window.SourceInitialized+=delegate
            {
                _handle=new WindowInteropHelper(_window).Handle;
                RdpProcessNative.AttachWorkerWindow(_handle,new IntPtr(message.ParentHandle),_parent.Id);
                RdpProcessNative.PresentWorkerWindow(_handle,message);
            };
            _window.Closing+=WindowClosing;
            _window.Show();
            ApplyPresentation(message);
            Forms.Application.AddMessageFilter(this);
            _pulse=new Timer(Pulse,null,0,1000);
            _=ReadCommandsAsync();
            if(message.CreateOnly)_view.PrepareIsolatedWorkerWithoutConnection();
            else _view.Connect();
            Send(new RdpProcessMessage{Kind="ready",WindowHandle=_handle.ToInt64(),Connected=0});
            _systemShortcuts=new RdpSystemShortcutObserver(_handle,command=>
                _dispatcher.BeginInvoke(DispatcherPriority.Input,new Action(()=>{if(!_closing)_view?.SendSystemCommand(command);})))
                {Enabled=_latest?.Visible==true&&_view.State==EmbeddedRdpState.Connected};
            ClientDiagnostics.Event("rdp.worker.ready","profile_id",profile.Id,"parent_pid",_parent.Id,
                "native_ui_process",true,"credentials_on_command_line",false);
        }

        private async Task ReadCommandsAsync()
        {
            try
            {
                while(_channel!=null)
                {
                    var message=await _channel.ReadAsync().ConfigureAwait(false);
                    if(message==null)break;
                    if(message.Kind=="close")
                        _dispatcher.BeginInvoke(DispatcherPriority.Send,new Action(()=>_=CloseAsync()));
                    else if(message.Kind=="presentation")
                    {
                        Interlocked.Exchange(ref _pendingPresentation,message);
                        if(Interlocked.Exchange(ref _presentationPosted,1)==0)
                            _dispatcher.BeginInvoke(DispatcherPriority.Background,new Action(()=>
                            {
                                Interlocked.Exchange(ref _presentationPosted,0);
                                var latest=Interlocked.Exchange(ref _pendingPresentation,null);
                                if(latest!=null&&!_closing)ApplyPresentation(latest);
                            }));
                    }
                    else if(message.Kind=="focus")
                        _dispatcher.BeginInvoke(DispatcherPriority.Input,new Action(()=>_view?.FocusIsolatedWorkerSurface()));
                    else if(message.Kind=="system-command"&&Enum.TryParse(message.State,out RdpSystemCommand command)&&Enum.IsDefined(typeof(RdpSystemCommand),command))
                        _dispatcher.BeginInvoke(DispatcherPriority.Input,new Action(()=>{if(!_closing)_view?.SendSystemCommand(command);}));
                }
            }
            catch(Exception error){ClientDiagnostics.Event("rdp.worker.channel.failed","type",error.GetType().FullName);}
            // The pipe belongs to one validated owner. No orphaned desktop survives it.
            Process.GetCurrentProcess().Kill();
        }

        private void ApplyPresentation(RdpProcessMessage message)
        {
            _latest=message;
            _remote.ShortName=message.RemoteOs;
            _view?.ApplyIsolatedWorkerPresentation(message);
            if(_systemShortcuts!=null)_systemShortcuts.Enabled=message.Visible&&_view?.State==EmbeddedRdpState.Connected&&!_closing;
            RdpProcessNative.PresentWorkerWindow(_handle,message);
            Send(new RdpProcessMessage{Kind="presented",Width=message.Width,Height=message.Height,
                Zoom=message.Zoom,Expanded=message.Expanded,Standalone=message.Standalone,
                FullScreen=message.FullScreen,Visible=message.Visible});
        }

        private void PublishState()
        {
            if(_systemShortcuts!=null)_systemShortcuts.Enabled=_latest?.Visible==true&&_view?.State==EmbeddedRdpState.Connected&&!_closing;
            if(_view==null)return;
            Send(new RdpProcessMessage{Kind="state",State=_view.State.ToString(),Status=_view.StatusText,Error=_view.IsolatedWorkerError});
        }

        private void Send(RdpProcessMessage message)
        {
            _=SendAsync(message);
        }

        private async Task SendAsync(RdpProcessMessage message)
        {
            try{if(_channel!=null)await _channel.SendAsync(message).ConfigureAwait(false);}
            catch{Process.GetCurrentProcess().Kill();}
        }

        private void Pulse(object? state)
        {
            try
            {
                if(_parent.HasExited||_parent.StartTime.ToUniversalTime().Ticks!=_parentStart){Process.GetCurrentProcess().Kill();return;}
                if(Interlocked.Exchange(ref _probePending,1)==0)
                    _dispatcher.BeginInvoke(DispatcherPriority.Send,new Action(()=>
                    {
                        Interlocked.Exchange(ref _uiSeen,Stopwatch.GetTimestamp());
                        Interlocked.Exchange(ref _probePending,0);
                    }));
                if(Interlocked.Exchange(ref _pulsePending,1)==0)_=SendPulseAsync();
            }
            catch{Process.GetCurrentProcess().Kill();}
        }

        private async Task SendPulseAsync()
        {
            try
            {
                await SendAsync(new RdpProcessMessage{Kind="pulse",UiAgeMilliseconds=IsolatedRdpSession.MillisecondsSince(Interlocked.Read(ref _uiSeen)),
                    ModalDialog=RdpProcessNative.HasModalDialog(_handle)}).ConfigureAwait(false);
            }
            finally{Interlocked.Exchange(ref _pulsePending,0);}
        }

        private void WindowClosing(object? sender,CancelEventArgs e)
        {
            if(_allowClose)return;
            e.Cancel=true;_=CloseAsync();
        }

        private async Task CloseAsync()
        {
            if(_closing)return;
            _closing=true;
            _systemShortcuts?.Dispose();_systemShortcuts=null;
            try
            {
                if(_view!=null)await _view.CloseRdpAsync();
                _allowClose=true;
                Forms.Application.RemoveMessageFilter(this);
                _pulse?.Dispose();
                _window?.Close();
                Application.Current.Shutdown();
            }
            catch(Exception error){ClientDiagnostics.Event("rdp.worker.close.failed","type",error.GetType().FullName);Process.GetCurrentProcess().Kill();}
        }

        public bool PreFilterMessage(ref Forms.Message message)
        {
            if(_closing||_latest==null||(message.Msg!=0x0100&&message.Msg!=0x0104))return false;
            var key=(Forms.Keys)message.WParam.ToInt32();var modifiers=Forms.Control.ModifierKeys;
            var controlAlt=Forms.Keys.Control|Forms.Keys.Alt;
            var handled=key==Forms.Keys.F11||key==Forms.Keys.Escape&&_latest.CaptureEscape
                ||!_latest.Standalone&&(modifiers&controlAlt)==controlAlt&&(key==Forms.Keys.PageUp||key==Forms.Keys.PageDown)
                ||_latest.Standalone&&key==Forms.Keys.Cancel&&(modifiers&controlAlt)==controlAlt;
            if(!handled)return false;
            Send(new RdpProcessMessage{Kind="key",Key=(int)key,Modifiers=(int)modifiers});
            return true;
        }
    }
}
