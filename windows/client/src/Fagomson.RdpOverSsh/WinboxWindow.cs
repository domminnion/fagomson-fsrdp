using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Fagomson.RdpOverSsh.Controls;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

// This window supplies WPF tab content. Only the Winbox HWND is reparented.
internal sealed class WinboxWindow : Window
{
    private readonly WinboxProcess _process;
    private readonly WinboxAutoConnect _autoConnect;
    private readonly CancellationToken _connectionToken;
    private readonly ExternalWinboxHost _host;
    private readonly TextBlock _status;
    private readonly TextBlock _placeholder;
    private readonly Button _embedButton;
    private readonly DispatcherTimer _timer;
    private readonly Dictionary<IntPtr,long> _seen = new Dictionary<IntPtr,long>();
    private readonly DateTime _started = DateTime.UtcNow;
    private IntPtr _current;
    private long _sequence;
    private bool _embedded;
    private bool _allowClose;
    private bool _released;
    private bool _pollFailed;

    internal WinboxWindow(WinboxProcess process,string profileName,string address,CancellationToken token)
    {
        _process=process;_connectionToken=token;
        _autoConnect=new WinboxAutoConnect(process,address,token);
        Title="Winbox over SSH - "+profileName+" [Debug MikroTik 6]";
        Width=1000;Height=700;MinWidth=500;MinHeight=300;
        ShowInTaskbar=false;Background=new SolidColorBrush(Color.FromRgb(239,246,249));
        var layout=new DockPanel();
        var toolbar=new StackPanel { Orientation=Orientation.Horizontal,Margin=new Thickness(10) };
        var separate=new Button { Content=T("Отдельно","Separate"),Padding=new Thickness(14,6,14,6),Margin=new Thickness(0,0,8,0) };
        _embedButton=new Button { Content=T("Встроить","Embed"),Padding=new Thickness(14,6,14,6),Margin=new Thickness(0,0,12,0),
            IsEnabled=process.EmbeddingSupported };
        _status=new TextBlock { Text=address,VerticalAlignment=VerticalAlignment.Center,TextWrapping=TextWrapping.Wrap };
        separate.Click+=delegate{ShowExternal();};
        _embedButton.Click+=delegate{SetEmbedded();};
        toolbar.Children.Add(separate);toolbar.Children.Add(_embedButton);toolbar.Children.Add(_status);
        DockPanel.SetDock(toolbar,Dock.Top);layout.Children.Add(toolbar);
        var area=new Grid();
        _placeholder=new TextBlock { Margin=new Thickness(24),TextWrapping=TextWrapping.Wrap,FontSize=15,
            Foreground=new SolidColorBrush(Color.FromRgb(50,87,106)) };
        _host=new ExternalWinboxHost(process.OwnsWindow) { Visibility=Visibility.Collapsed };
        _host.AttachFailed+=ex=>Dispatcher.BeginInvoke(new Action(()=>
        {
            if(_released)return;
            ClientDiagnostics.Failure("winbox.embed.failed",ex);
            if(ShowExternal())
                _status.Text=T("Встраивание недоступно. Winbox открыт отдельно.","Embedding unavailable. Winbox opened separately.");
        }));
        area.Children.Add(_host);area.Children.Add(_placeholder);layout.Children.Add(area);Content=layout;
        _timer=new DispatcherTimer { Interval=TimeSpan.FromMilliseconds(500) };
        _timer.Tick+=Poll;
        Closed+=delegate
        {
            _timer.Stop();_autoConnect.Dispose();_host.Detach(true);
            if(!_host.IsAttached)_process.Dispose();
            _released=true;
        };
        ShowExternal(false);
        _timer.Start();
    }

    private static string T(string ru,string en)=>LocalizationService.IsEnglish?en:ru;

    internal void PrepareForWorkspace()
    {
        if(_released)return;
        if(_process.EmbeddingSupported)SetEmbedded();
        // The presenter has already prepared this wrapper off-screen.
        if(!IsLoaded)Show();
    }

    private void SetEmbedded()
    {
        if(_released||!_process.EmbeddingSupported)return;
        _host.Visibility=Visibility.Visible;
        if(_process.OwnsWindow(_current)&&!_host.Display(_current))
        {
            _embedded=_host.IsAttached;
            _host.Visibility=_embedded?Visibility.Visible:Visibility.Collapsed;
            _placeholder.Visibility=_embedded?Visibility.Collapsed:Visibility.Visible;
            _status.Text=T("Не удалось встроить окно. Подробности в диагностике.","Could not embed the window. See diagnostics.");
            return;
        }
        _embedded=true;_placeholder.Visibility=Visibility.Collapsed;
        _status.Text=T("Winbox 3: экспериментальная вкладка","Winbox 3: experimental tab");
        Dispatcher.BeginInvoke(new Action(()=>_host.FocusInput()),DispatcherPriority.Input);
        ClientDiagnostics.Event("winbox.presentation","mode","embedded","pid",_process.RootPid);
    }

    internal bool ShowExternal(bool activate=true)
    {
        if(_released)return false;
        if(!_host.Detach(true))
        {
            _status.Text=T("Окно не отделено. Сохранён встроенный режим; подробности в логе.",
                "The window was not detached. Embedded mode retained; see the log.");
            ClientDiagnostics.Event("winbox.presentation.blocked","requested","external","pid",_process.RootPid);
            return false;
        }
        _embedded=false;
        _host.Visibility=Visibility.Collapsed;_placeholder.Visibility=Visibility.Visible;
        _placeholder.Text=T("Winbox работает в отдельном окне. Нажмите «Встроить», чтобы вернуть его во вкладку. Закрытие вкладки запросит закрытие этого экземпляра Winbox.",
            "Winbox runs in a separate window. Choose Embed to return it to the tab. Closing the tab requests this Winbox instance to close.");
        _status.Text=_process.EmbeddingSupported?T("Отдельное окно Winbox","Separate Winbox window"):
            T("Эта версия Winbox запускается только отдельно.","This Winbox version runs separately only.");
        if(_process.OwnsWindow(_current))
        {
            WinboxNative.ShowWindow(_current,9);
            if(activate)WinboxNative.SetForegroundWindow(_current);
        }
        // Do not show an empty wrapper after the manager is closed.
        if(Content!=null&&IsVisible)Hide();
        ClientDiagnostics.Event("winbox.presentation","mode","external","pid",_process.RootPid);
        return true;
    }

    internal void ActivateWinbox()
    {
        if(_released)return;
        if(!_embedded){ShowExternal();return;}
        _host.FocusInput();
    }

    private void Poll(object? sender,EventArgs args)
    {
        if(_released)return;
        try
        {
            if(_connectionToken.IsCancellationRequested)
            {
                ReleaseForShutdown();_allowClose=true;Close();return;
            }
            if(!_process.HasProcesses())
            {
                ClientDiagnostics.Event("winbox.process.exit","pid",_process.RootPid);
                _allowClose=true;Close();return;
            }
            var windows=_process.Windows();
            _autoConnect.Poll(windows,_current);
            if(_embedded)_host.RefreshInputState();
            foreach(var stale in _seen.Keys.Where(hwnd=>!_process.OwnsWindow(hwnd)).ToArray())_seen.Remove(stale);
            foreach(var hwnd in windows)
            {
                if(!WinboxNative.IsWindowVisible(hwnd)||WinboxNative.GetWindow(hwnd,4)!=IntPtr.Zero||
                    (WinboxNative.GetStyle(hwnd,-20)&0x80)!=0)continue;
                WinboxNative.GetWindowRect(hwnd,out var bounds);
                if(bounds.Right-bounds.Left<200||bounds.Bottom-bounds.Top<100)continue;
                if(!_seen.ContainsKey(hwnd))_seen.Add(hwnd,++_sequence);
            }
            var next=_seen.OrderByDescending(pair=>pair.Value).Select(pair=>pair.Key).FirstOrDefault();
            if(next!=IntPtr.Zero&&next!=_current)
            {
                if(!_host.Detach(true))return;
                if(_embedded&&!_host.Display(next))return;
                _current=next;
                WinboxNative.GetWindowThreadProcessId(next,out var pid);
                ClientDiagnostics.Event("winbox.window.selected","pid",pid,"hwnd",next.ToInt64());
                if(!_embedded)WinboxNative.ShowWindow(next,9);
            }
            if(_current==IntPtr.Zero&&DateTime.UtcNow-_started>TimeSpan.FromSeconds(15))
                _status.Text=T("Ожидаем окно Winbox. При необходимости используйте отдельное окно.","Waiting for the Winbox window. Use a separate window if needed.");
        }
        catch(Exception ex)
        {
            if(!_pollFailed){ClientDiagnostics.Failure("winbox.window.poll",ex);_pollFailed=true;}
            if(ShowExternal(false))
                _status.Text=T("Не удалось отследить окно. Winbox оставлен отдельно.","Window tracking failed. Winbox is left separate.");
        }
    }

    internal void ReleaseForShutdown()
    {
        if(_released)return;
        _timer.Stop();_autoConnect.Dispose();_host.Detach(true);
        try{_process.RequestClose(_current);}catch(Exception ex){ClientDiagnostics.Failure("winbox.process.close",ex);}
        if(!_host.IsAttached)_process.Dispose();
        _released=true;
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if(!_allowClose&&!_released)
        {
            if(_connectionToken.IsCancellationRequested)ReleaseForShutdown();
            else
            {
                // WM_CLOSE permits Winbox's own confirmation/cancellation dialogs.
                // Leave its tunnel alive until the owned process group exits.
                e.Cancel=true;ShowExternal();
                try{_process.RequestClose(_current);}catch(Exception ex){ClientDiagnostics.Failure("winbox.process.close",ex);}
                _status.Text=T("Закройте окно Winbox или отмените закрытие в его диалоге.","Close Winbox or cancel closing in its dialog.");
            }
        }
        base.OnClosing(e);
    }
}
