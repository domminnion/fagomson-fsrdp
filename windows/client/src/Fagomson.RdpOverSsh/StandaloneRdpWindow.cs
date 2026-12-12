using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Fagomson.RdpOverSsh.Controls;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

internal sealed class StandaloneRdpWindow : Window,System.Windows.Forms.IMessageFilter
{
    private readonly StandaloneRdpRequest _request;
    private readonly SingleInstanceCoordinator _primaryInstance;
    private readonly EmbeddedRdpView _rdp;
    private readonly TextBlock _status;
    private readonly Button _fullScreenButton;
    private CheckBox? _autoHideToolbarCheck;
    private FullScreenToolbarAutoHide? _toolbarAutoHide;
    private readonly DispatcherTimer _parentWatcher;
    private bool _fullScreen;
    private bool _closing;
    private bool _allowClose;
    private WindowState _savedWindowState;
    private WindowStyle _savedWindowStyle;
    private ResizeMode _savedResizeMode;
    private DateTime _lastSizeDiagnosticUtc;

    internal StandaloneRdpWindow(StandaloneRdpRequest request, SingleInstanceCoordinator primaryInstance)
    {
        _request=request??throw new ArgumentNullException(nameof(request));
        _primaryInstance = primaryInstance;
        Title=ProductVersion.AppendToTitle("FSRDP | "+request.ProfileName+" | RDP");
        Width=Math.Max(640,SystemParameters.WorkArea.Width*0.9);
        Height=Math.Max(420,SystemParameters.WorkArea.Height*0.9);
        MinWidth=480;MinHeight=320;
        WindowStartupLocation=WindowStartupLocation.CenterScreen;
        Background=new SolidColorBrush(Color.FromRgb(23,36,44));
        var layout=new Grid();
        layout.RowDefinitions.Add(new RowDefinition{Height=new GridLength(36)});
        layout.RowDefinitions.Add(new RowDefinition{Height=new GridLength(1,GridUnitType.Star)});
        var toolbar=new Grid{Background=new SolidColorBrush(Color.FromRgb(21,80,102))};
        toolbar.ColumnDefinitions.Add(new ColumnDefinition{Width=new GridLength(1,GridUnitType.Star)});
        toolbar.ColumnDefinitions.Add(new ColumnDefinition{Width=GridLength.Auto});
        toolbar.ColumnDefinitions.Add(new ColumnDefinition{Width=GridLength.Auto});
        toolbar.ColumnDefinitions.Add(new ColumnDefinition{Width=GridLength.Auto});
        toolbar.ColumnDefinitions.Add(new ColumnDefinition{Width=GridLength.Auto});
        _status=new TextBlock
        {
            Text=LocalizationService.IsEnglish?"Preparing RDP":"\u041f\u043e\u0434\u0433\u043e\u0442\u043e\u0432\u043a\u0430 RDP",
            Foreground=Brushes.White,
            FontSize=12,
            Margin=new Thickness(12,0,12,0),
            VerticalAlignment=VerticalAlignment.Center,
            TextTrimming=TextTrimming.CharacterEllipsis,
            ToolTip=Title
        };
        toolbar.Children.Add(_status);
        _fullScreenButton=CreateButton("");
        _fullScreenButton.Click+=delegate{SetFullScreen(!_fullScreen);};
        Grid.SetColumn(_fullScreenButton,1);
        toolbar.Children.Add(_fullScreenButton);
        var minimize=CreateButton(LocalizationService.IsEnglish?"Minimize":"\u0421\u0432\u0435\u0440\u043d\u0443\u0442\u044c");
        minimize.Click+=delegate{WindowState=WindowState.Minimized;};
        Grid.SetColumn(minimize,2);toolbar.Children.Add(minimize);
        var close=CreateButton(LocalizationService.Translate("Отключить RDP"));
        close.IsEnabled=false;
        Grid.SetColumn(close,3);toolbar.Children.Add(close);
        _autoHideToolbarCheck=new CheckBox
        {
            Content=LocalizationService.IsEnglish?"Enable toolbar auto-hide":"\u0412\u043a\u043b\u044e\u0447\u0438\u0442\u044c \u0430\u0432\u0442\u043e\u0441\u043a\u0440\u044b\u0442\u0438\u0435 \u043f\u0430\u043d\u0435\u043b\u0438",
            Foreground=Brushes.White,
            VerticalAlignment=VerticalAlignment.Center,
            Margin=new Thickness(8,0,12,0),
            FontSize=12,
            ToolTip=LocalizationService.IsEnglish
                ?"Reveal the toolbar at the top edge by hovering or clicking. Delays and click count: Settings → Top toolbar behavior."
                :"Вызов панели у верхнего края наведением или кликом. Задержки и количество кликов: Настройки → Поведение верхней панели."
        };
        _autoHideToolbarCheck.Checked+=AutoHideToolbar_Changed;
        _autoHideToolbarCheck.Unchecked+=AutoHideToolbar_Changed;
        Grid.SetColumn(_autoHideToolbarCheck,4);toolbar.Children.Add(_autoHideToolbarCheck);
        layout.Children.Add(toolbar);
        _rdp=new EmbeddedRdpView(request.Host,request.Port,request.CreateDesktopProfile());
        close.Click+=async (_,_)=>await _rdp.DisconnectDesktopAsync();
        _rdp.StateChanged+=(_,_)=>close.IsEnabled=_rdp.CanDisconnectDesktop;
        _rdp.UseStandalonePresentation(request.FullScreen);
        toolbar.ColumnDefinitions.Add(new ColumnDefinition{Width=GridLength.Auto});
        var commands=_rdp.CreateSystemCommandButton();Grid.SetColumn(commands,5);toolbar.Children.Add(commands);
        var mainWindowText = LocalizationService.Translate("← Главное окно");
        var mainWindow = CreateButton(mainWindowText);
        mainWindow.ToolTip = LocalizationService.Translate("Вернуться в основное окно FSRDP");
        AutomationProperties.SetName(mainWindow, mainWindowText);
        mainWindow.Click += MainWindow_Click;
        toolbar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        Grid.SetColumn(mainWindow, 6);
        toolbar.Children.Add(mainWindow);
        var toolbarSettings = CreateButton("⚙");
        toolbarSettings.Name = "ToolbarSettingsButton";
        var settingsText = LocalizationService.Translate("Настройки панели");
        toolbarSettings.ToolTip = settingsText;
        AutomationProperties.SetName(toolbarSettings, settingsText);
        toolbarSettings.Click += (_, _) => ToolbarBehaviorWindow.EditSaved(this);
        toolbar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        Grid.SetColumn(toolbarSettings, 7);
        toolbar.Children.Add(toolbarSettings);
        var minimizeText=minimize.Content;var disconnectText=close.Content;var autoHideText=_autoHideToolbarCheck.Content;var commandsText=commands.Content;
        minimize.ToolTip=minimizeText;close.ToolTip=disconnectText;
        toolbar.SizeChanged+=delegate
        {
            // Keep the new menu reachable at the existing minimum window size.
            var compact=toolbar.ActualWidth<800;
            minimize.Content=compact?"—":minimizeText;close.Content=compact?"×":disconnectText;
            if(compact){minimize.MinWidth=28;close.MinWidth=28;}
            else{minimize.ClearValue(MinWidthProperty);close.ClearValue(MinWidthProperty);}
            commands.Content=compact?"⋯":commandsText;commands.MinWidth=compact?32:94;
            mainWindow.Content = compact ? "←" : mainWindowText;
            _autoHideToolbarCheck.Content=compact?(LocalizationService.IsEnglish?"Auto-hide":"Автоскрытие"):autoHideText;
        };
        _rdp.StateChanged+=Rdp_StateChanged;
        _rdp.CloseRequested+=delegate{Close();};
        Grid.SetRow(_rdp,1);layout.Children.Add(_rdp);
        Content=layout;
        _toolbarAutoHide=new FullScreenToolbarAutoHide(this,layout,toolbar,layout.RowDefinitions[0],36);
        _parentWatcher=new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval=TimeSpan.FromSeconds(2)
        };
        _parentWatcher.Tick+=ParentWatcher_Tick;
        Loaded+=delegate{_parentWatcher.Start();_rdp.Connect();};
        Closed+=delegate
        {
            _toolbarAutoHide?.Dispose();
            _parentWatcher.Stop();
            System.Windows.Forms.Application.RemoveMessageFilter(this);
            ClientDiagnostics.Event("rdp.standalone.closed","session_id",request.RequestId,
                "profile_id",request.ProfileId);
        };
        SizeChanged+=Window_SizeChanged;
        System.Windows.Forms.Application.AddMessageFilter(this);
        UpdateFullScreenButton();
        if(request.FullScreen)SetFullScreen(true);
        ClientDiagnostics.Event("rdp.standalone.open","session_id",request.RequestId,
            "profile_id",request.ProfileId,"transport",request.OriginalTransport,
            "backend","activex","full_screen",_fullScreen,
            "presentation","fit-to-viewport","desktop_scale_requested",100);
    }

    private static Button CreateButton(string text)=>new Button
    {
        Content=text,
        Height=28,
        Padding=new Thickness(10,0,10,0),
        Margin=new Thickness(3,0,6,0),
        VerticalAlignment=VerticalAlignment.Center,
        Foreground=new SolidColorBrush(Color.FromRgb(25,76,101)),
        Background=new SolidColorBrush(Color.FromRgb(243,248,250)),
        BorderBrush=new SolidColorBrush(Color.FromRgb(199,216,224)),
        FontSize=12,
        Cursor=Cursors.Hand
    };

    private async void MainWindow_Click(object sender, RoutedEventArgs e)
    {
        var button = (Button)sender;
        if (_closing || !button.IsEnabled) return;
        button.IsEnabled = false;
        var sent = false;
        try
        {
            sent = await _primaryInstance.RequestMainWindowAsync(_request.ParentProcessId);
        }
        catch (Exception error) { ClientDiagnostics.Failure("rdp.standalone.main-window", error); }
        finally { button.IsEnabled = true; }

        if (_closing) return;
        ClientDiagnostics.Event("rdp.standalone.main-window", "session_id", _request.RequestId, "request_sent", sent);
        if (sent)
            WindowState = WindowState.Minimized;
        else
            MessageBox.Show(this, LocalizationService.IsEnglish
                ? "Could not return to the main window. Try again."
                : "Не удалось вернуться в главное окно. Повторите попытку.",
                ProductIdentity.Name, MessageBoxButton.OK, MessageBoxImage.Warning);
    }

    private void Rdp_StateChanged(object? sender,EventArgs e)
    {
        _status.Text=_rdp.StatusText;
        _status.ToolTip=Title+"\n"+_rdp.StatusText;
        ClientDiagnostics.Event("rdp.standalone.state","session_id",_request.RequestId,
            "profile_id",_request.ProfileId,"state",_rdp.State,"full_screen",_fullScreen);
    }

    private void SetFullScreen(bool enabled)
    {
        if(_fullScreen==enabled)return;
        if(enabled)
        {
            _savedWindowState=WindowState;
            _savedWindowStyle=WindowStyle;
            _savedResizeMode=ResizeMode;
            WindowState=WindowState.Normal;
            WindowStyle=WindowStyle.None;
            ResizeMode=ResizeMode.NoResize;
            WindowState=WindowState.Maximized;
        }
        else
        {
            WindowState=WindowState.Normal;
            WindowStyle=_savedWindowStyle;
            ResizeMode=_savedResizeMode;
            WindowState=_savedWindowState;
        }
        _fullScreen=enabled;
        _rdp.SetStandaloneWindowFullScreen(enabled);
        _toolbarAutoHide?.SetState(enabled,_autoHideToolbarCheck?.IsChecked==true);
        UpdateFullScreenButton();
        ClientDiagnostics.Event("rdp.standalone.fullscreen","session_id",_request.RequestId,
            "profile_id",_request.ProfileId,"enabled",enabled);
    }

    private void AutoHideToolbar_Changed(object sender,RoutedEventArgs e)
        =>_toolbarAutoHide?.SetState(_fullScreen,_autoHideToolbarCheck?.IsChecked==true);

    private void UpdateFullScreenButton()
    {
        _fullScreenButton.Content=LocalizationService.IsEnglish
            ?(_fullScreen?"Windowed (F11)":"Full screen (F11)")
            :(_fullScreen?"\u0412 \u043e\u043a\u043d\u043e (F11)":"\u041f\u043e\u043b\u043d\u044b\u0439 \u044d\u043a\u0440\u0430\u043d (F11)");
    }

    private void Window_SizeChanged(object sender,SizeChangedEventArgs e)
    {
        if(DateTime.UtcNow-_lastSizeDiagnosticUtc<TimeSpan.FromMilliseconds(500))return;
        _lastSizeDiagnosticUtc=DateTime.UtcNow;
        var source=PresentationSource.FromVisual(this);
        var transform=source?.CompositionTarget?.TransformToDevice;
        ClientDiagnostics.Event("rdp.standalone.window-size","session_id",_request.RequestId,
            "profile_id",_request.ProfileId,"width_dip",ActualWidth,"height_dip",ActualHeight,
            "client_dpi_x",96*(transform?.M11??1),"client_dpi_y",96*(transform?.M22??1),
            "full_screen",_fullScreen,"state",WindowState);
    }

    private void ParentWatcher_Tick(object? sender,EventArgs e)
    {
        try
        {
            using var parent=Process.GetProcessById(_request.ParentProcessId);
            if(!parent.HasExited&&parent.StartTime.ToUniversalTime().Ticks==_request.ParentStartUtcTicks)return;
        }
        catch(ArgumentException){}
        catch(InvalidOperationException){}
        catch(Exception error)
        {
            ClientDiagnostics.Event("rdp.standalone.parent-check.failed",
                "session_id",_request.RequestId,"type",error.GetType().FullName);
            return;
        }
        _parentWatcher.Stop();
        ClientDiagnostics.Event("rdp.standalone.parent-exited","session_id",_request.RequestId);
        Close();
    }

    protected override async void OnClosing(CancelEventArgs e)
    {
        // WPF can retain a Window whose constructor failed and close it during
        // application shutdown. Its RDP view and watcher may not exist yet.
        if(_allowClose||_rdp==null||_parentWatcher==null||_status==null)
        {
            _parentWatcher?.Stop();
            System.Windows.Forms.Application.RemoveMessageFilter(this);
            _allowClose=true;
            base.OnClosing(e);
            return;
        }
        e.Cancel=true;
        base.OnClosing(e);
        if(_closing)return;
        _closing=true;
        _parentWatcher.Stop();
        _status.Text=LocalizationService.IsEnglish
            ?"Disconnecting RDP...":"\u041e\u0442\u043a\u043b\u044e\u0447\u0435\u043d\u0438\u0435 RDP...";
        try
        {
            if(await _rdp.CloseRdpAsync())
            {
                _allowClose=true;
                Close();
                return;
            }
        }
        catch(Exception error){ClientDiagnostics.Failure("rdp.standalone.close",error);}
        _closing=false;
        _parentWatcher.Start();
        _status.Text=_rdp.StatusText;
    }

    public bool PreFilterMessage(ref System.Windows.Forms.Message message)
    {
        if(message.Msg!=0x0100&&message.Msg!=0x0104)return false;
        var key=(System.Windows.Forms.Keys)message.WParam.ToInt32();
        var modifiers=System.Windows.Forms.Control.ModifierKeys;
        return HandleIsolatedRdpKey(key,modifiers);
    }

    internal bool HandleIsolatedRdpKey(System.Windows.Forms.Keys key,System.Windows.Forms.Keys modifiers)
    {
        if(!RdpProcessNative.IsOwnerActive(this)||_closing)return false;
        var controlAlt=System.Windows.Forms.Keys.Control|System.Windows.Forms.Keys.Alt;
        if(key==System.Windows.Forms.Keys.F11
            ||key==System.Windows.Forms.Keys.Cancel&&(modifiers&controlAlt)==controlAlt)
        {
            SetFullScreen(!_fullScreen);
            return true;
        }
        return false;
    }

    protected override void OnPreviewKeyDown(KeyEventArgs e)
    {
        if(e.Key==Key.F11&&!_closing){SetFullScreen(!_fullScreen);e.Handled=true;}
        base.OnPreviewKeyDown(e);
    }
}
