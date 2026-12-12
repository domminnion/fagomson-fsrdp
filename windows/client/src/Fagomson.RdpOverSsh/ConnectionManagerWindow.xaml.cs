using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Threading;
using Fagomson.RdpOverSsh.Controls;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class ConnectionManagerWindow : Window,System.Windows.Forms.IMessageFilter
{
    private readonly ConnectionSessionManager _manager;
    private readonly Action<LiveConnectionSession> _openRdp;
    private readonly Func<LiveConnectionSession,Task> _openTerminal;
    private readonly Func<LiveConnectionSession,Task> _openSftp;
    private readonly Func<LiveConnectionSession,Task> _retryRdp;
    private readonly Func<LiveConnectionSession,Task> _disconnect;
    private readonly HashSet<LiveConnectionSession> _observed = new HashSet<LiveConnectionSession>();
    private bool _synchronizingProfileSelection;
    private bool _activationUpdatePending;
    private FullScreenToolbarAutoHide? _focusToolbarAutoHide;
    private EmbeddedRdpView? _focusToolbarRdp;
    private bool _focusMode;
    private bool _fullScreen;
    private bool _focusOwnsFullScreen;
    private WindowState _savedWindowState;
    private WindowStyle _savedWindowStyle;
    private ResizeMode _savedResizeMode;

    internal event Action? MainWindowRequested;

    public ConnectionManagerWindow(ConnectionSessionManager manager,Action<LiveConnectionSession> openRdp,Func<LiveConnectionSession,Task> openTerminal,Func<LiveConnectionSession,Task> openSftp,Func<LiveConnectionSession,Task> retryRdp,Func<LiveConnectionSession,Task> disconnect,bool parallelMode,ObservableCollection<ConnectionProfile>? profiles=null,Func<ConnectionProfile,Task>? connectProfile=null,Func<ConnectionProfile,bool>? includeProfile=null,Func<ConnectionProfile,Task>? editProfile=null,Func<ConnectionProfile,ProfileConnectionAction,Task>? connectProfileAction=null)
    {
        InitializeComponent();
        Title=ProductVersion.AppendToTitle(LocalizationService.Translate("FSRDP — диспетчер подключений"));
        _manager=manager;_openRdp=openRdp;_openTerminal=openTerminal;_openSftp=openSftp;_retryRdp=retryRdp;_disconnect=disconnect;
        _profileSource=profiles;_connectProfile=connectProfile;_includeProfile=includeProfile;_editProfile=editProfile;
        _connectProfileAction=connectProfileAction;
        _focusToolbarAutoHide=new FullScreenToolbarAutoHide(this,(Panel)FocusHeader.Parent,
            FocusHeader,HeaderRow,42,()=>FocusTabsMenu.IsOpen||FocusActionsMenu.IsOpen);
        UpdateAutoHidePanelLanguage();
        Workspace.ActiveTabChanged+=Workspace_ActiveTabChanged;
        SessionsList.ItemsSource=manager.Sessions;
        manager.Sessions.CollectionChanged+=Sessions_CollectionChanged;
        foreach(var session in manager.Sessions)Observe(session);
        LocalizationService.LanguageChanged+=LocalizationService_LanguageChanged;
        System.Windows.Forms.Application.AddMessageFilter(this);
        Closed+=delegate{Workspace.ActiveTabChanged-=Workspace_ActiveTabChanged;RestoreFocusRdpToolbar();_focusToolbarAutoHide?.Dispose();_focusToolbarAutoHide=null;LocalizationService.LanguageChanged-=LocalizationService_LanguageChanged;System.Windows.Forms.Application.RemoveMessageFilter(this);manager.Sessions.CollectionChanged-=Sessions_CollectionChanged;foreach(var session in _observed.ToArray())StopObserving(session);DetachAvailableProfiles();};
        InitializeAvailableProfiles();
        UpdateMode(parallelMode);UpdateEmptyState();UpdateFocusNavigation();
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        var source = (HwndSource)PresentationSource.FromVisual(this);
        source?.AddHook(TraceRestoreCommand);
    }

    private IntPtr TraceRestoreCommand(IntPtr hwnd, int message, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        const int WmSysCommand = 0x0112;
        const int ScRestore = 0xF120;
        if (message == WmSysCommand && (wParam.ToInt64() & 0xFFF0) == ScRestore && ClientDiagnostics.Enabled)
            ClientDiagnostics.Event("ui.dispatcher.native-restore", "state", WindowState, "active", IsActive);
        return IntPtr.Zero;
    }

    protected override void OnActivated(EventArgs e)
    {
        base.OnActivated(e);
        if (_activationUpdatePending) return;
        _activationUpdatePending = true;
        Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(() =>
        {
            _activationUpdatePending = false;
            if (!IsActive || !IsVisible) return;
            // Explorer may activate first and send SC_RESTORE next. Refreshing
            // live SSH rows inside WM_ACTIVATE pumps messages in SSH.NET's WaitOne.
            if (WindowState == WindowState.Minimized && WindowActivation.RestoreMinimized(this))
                ClientDiagnostics.Event("ui.dispatcher.restore-on-activation");
            if (WindowState != WindowState.Minimized) RefreshAvailableProfiles();
        }));
    }

    private void Sessions_CollectionChanged(object? sender,NotifyCollectionChangedEventArgs e)
    {
        if(e.OldItems!=null)foreach(LiveConnectionSession session in e.OldItems)StopObserving(session);
        if(e.NewItems!=null)foreach(LiveConnectionSession session in e.NewItems)Observe(session);
        UpdateEmptyState();
    }

    private void Observe(LiveConnectionSession session)
    {
        if(!_observed.Add(session))return;
        session.PropertyChanged+=Session_PropertyChanged;session.Tools.CollectionChanged+=Tools_CollectionChanged;
    }

    private void StopObserving(LiveConnectionSession session)
    {
        if(!_observed.Remove(session))return;
        session.PropertyChanged-=Session_PropertyChanged;session.Tools.CollectionChanged-=Tools_CollectionChanged;
    }

    private void Session_PropertyChanged(object? sender,PropertyChangedEventArgs e)=>UpdateEmptyState();
    private void Tools_CollectionChanged(object? sender,NotifyCollectionChangedEventArgs e)=>UpdateEmptyState();

    private void UpdateEmptyState()
    {
        var count=_manager.Sessions.Count;
        var connected=_manager.Sessions.Count(session=>session.State!=LiveSessionState.Disconnected);
        EmptyState.Visibility=count==0?Visibility.Visible:Visibility.Collapsed;
        SessionsList.Visibility=count==0?Visibility.Collapsed:Visibility.Visible;
        var tools=_manager.Sessions.Sum(session=>session.Tools.Count+(session.IsRdpOpen?1:0));
        SessionCountText.Text=LocalizationService.FormatCount(connected,"подключение","подключения","подключений","connection","connections")+"  •  "+LocalizationService.FormatCount(tools,"окно","окна","окон","window","windows")+(count>connected?(LocalizationService.IsEnglish?"  |  closed: ":"  |  закрыто: ")+(count-connected):"");
        SynchronizeProfileSelection(false);
        RefreshAvailableProfileStates();
    }

    public void UpdateMode(bool parallelMode)
    {
        ModeText.Text=LocalizationService.Translate(parallelMode?"Параллельный режим: сессии работают независимо.":"Одиночный режим: одновременно работает одна сессия.");
    }

    public void SelectTool(LiveToolSession tool)
    {
        Workspace.SelectTool(tool);
    }

    public void SelectRdp(LiveConnectionSession session)
    {
        Workspace.SelectRdp(session);
    }

    private void Profiles_SelectionChanged(object sender,SelectionChangedEventArgs e)
    {
        if(_synchronizingProfileSelection||_manager==null||!(SessionsList.SelectedItem is LiveConnectionSession session))return;
        if(ReferenceEquals(Workspace.ActiveSession,session))return;
        var tab=Workspace.OpenTabs.FirstOrDefault(candidate=>ReferenceEquals(candidate.Session,session));
        if(tab==null)return;
        _synchronizingProfileSelection=true;
        try{Workspace.SelectTab(tab);}finally{_synchronizingProfileSelection=false;}
    }

    private void SynchronizeProfileSelection(bool followActiveTab)
    {
        if(_synchronizingProfileSelection)return;
        var active=followActiveTab?Workspace.ActiveSession:null;
        var selected=SessionsList.SelectedItem as LiveConnectionSession;
        var next=active!=null&&_manager.Sessions.Contains(active)?active:
            selected!=null&&_manager.Sessions.Contains(selected)?selected:_manager.Sessions.FirstOrDefault();
        if(ReferenceEquals(SessionsList.SelectedItem,next))return;
        _synchronizingProfileSelection=true;
        try
        {
            SessionsList.SelectedItem=next;
            if(next!=null)SessionsList.ScrollIntoView(next);
        }
        finally{_synchronizingProfileSelection=false;}
    }

    private LiveConnectionSession? GetProfileActionSession(object sender)
    {
        var session=(sender as FrameworkElement)?.Tag as LiveConnectionSession;
        return session!=null&&_manager.Sessions.Contains(session)?session:null;
    }

    private MenuItem CreateProfileAction(LiveConnectionSession session,string header,bool enabled,RoutedEventHandler handler,bool? open=null)
    {
        var item=new MenuItem
        {
            Header=LocalizationService.Translate(header),
            Tag=session,
            IsEnabled=enabled,
            Style=(Style)FindResource("FocusMenuItem"),
            IsCheckable=open.HasValue,
            IsChecked=open==true
        };
        item.Click+=handler;
        return item;
    }

    private void ProfileActions_Click(object sender,RoutedEventArgs e)
    {
        if(!(sender is Button button))return;
        var session=GetProfileActionSession(sender);
        if(session==null)return;
        SessionsList.SelectedItem=session;
        var menu=BuildProfileActionsMenu(button,session.Profile,session);
        menu.IsOpen=true;
        e.Handled=true;
    }

    private void OpenRdp_Click(object sender,RoutedEventArgs e)
    {
        var session=GetProfileActionSession(sender);
        if(session?.CanRequestRemoteTool==true)_openRdp(session);
    }

    private async void RetryRdp_Click(object sender,RoutedEventArgs e)
    {
        var session=GetProfileActionSession(sender);
        if(session?.CanRetryRdp!=true||!(sender is FrameworkElement action))return;
        action.SetCurrentValue(IsEnabledProperty,false);
        try{await _retryRdp(session);}finally{action.SetCurrentValue(IsEnabledProperty,session.CanRetryRdp);}
    }

    private async void OpenTerminal_Click(object sender,RoutedEventArgs e)
    {
        var session=GetProfileActionSession(sender);
        if(session?.CanRequestSshTools!=true||!(sender is FrameworkElement action))return;
        action.SetCurrentValue(IsEnabledProperty,false);
        try{await _openTerminal(session);}finally{action.SetCurrentValue(IsEnabledProperty,session.CanRequestSshTools);}
    }

    private async void OpenSftp_Click(object sender,RoutedEventArgs e)
    {
        var session=GetProfileActionSession(sender);
        if(session?.CanRequestSshTools!=true||!(sender is FrameworkElement action))return;
        action.SetCurrentValue(IsEnabledProperty,false);
        try{await _openSftp(session);}finally{action.SetCurrentValue(IsEnabledProperty,session.CanRequestSshTools);}
    }

    private void ActivateTool_Click(object sender,RoutedEventArgs e)
    {
        if(sender is Button button&&button.Tag is LiveToolSession tool)tool.BringToFront();
    }

    private void CloseTool_Click(object sender,RoutedEventArgs e)
    {
        if(sender is Button button&&button.Tag is LiveToolSession tool)tool.Close();
    }

    private async void Disconnect_Click(object sender,RoutedEventArgs e)
    {
        var session=GetProfileActionSession(sender);
        if(session?.CanDisconnect!=true||!(sender is FrameworkElement action))return;
        action.SetCurrentValue(IsEnabledProperty,false);
        try{await _disconnect(session);}finally{action.SetCurrentValue(IsEnabledProperty,session.CanDisconnect);UpdateEmptyState();}
    }

    private void MainWindow_Click(object sender,RoutedEventArgs e)
    {
        Hide();
        MainWindowRequested?.Invoke();
    }

    private void ExpandActiveTab_Click(object sender,RoutedEventArgs e)=>EnterFocusMode();
    private void ToolbarSettings_Click(object sender, RoutedEventArgs e) => ToolbarBehaviorWindow.EditSaved(this);
    private void RestoreDispatcher_Click(object sender,RoutedEventArgs e)=>LeaveFocusMode();

    private void EnterFocusMode()
    {
        if(_focusMode||!Workspace.HasActiveTab)return;
        _focusMode=true;_focusOwnsFullScreen=!_fullScreen;
        if(_focusOwnsFullScreen)SetFullScreen(true);
        UpdateFocusNavigation();
        ManagerHeader.Visibility=Visibility.Collapsed;FocusHeader.Visibility=Visibility.Visible;HeaderRow.Height=new GridLength(42);
        ProfilesSidebar.Visibility=Visibility.Collapsed;ProfilesColumn.Width=new GridLength(0);ProfilesGutterColumn.Width=new GridLength(0);
        ManagerBody.Margin=new Thickness(0);WorkspaceFrame.CornerRadius=new CornerRadius(0);WorkspaceFrame.BorderThickness=new Thickness(0);
        Workspace.SetFocusMode(true);
        UpdateFocusToolbarAutoHide();
    }

    private void LeaveFocusMode()
    {
        if(!_focusMode)return;
        _focusToolbarAutoHide?.SetState(false,false);
        RestoreFocusRdpToolbar();
        _focusMode=false;Workspace.SetFocusMode(false);
        ManagerHeader.Visibility=Visibility.Visible;FocusHeader.Visibility=Visibility.Collapsed;HeaderRow.Height=new GridLength(78);
        ProfilesSidebar.Visibility=Visibility.Visible;ProfilesColumn.Width=new GridLength(268);ProfilesGutterColumn.Width=new GridLength(12);
        ManagerBody.Margin=new Thickness(16);WorkspaceFrame.CornerRadius=new CornerRadius(13);WorkspaceFrame.BorderThickness=new Thickness(1);
        if(_focusOwnsFullScreen)SetFullScreen(false);
        _focusOwnsFullScreen=false;
    }

    private void FullScreen_Click(object sender,RoutedEventArgs e)=>ToggleFullScreen();

    private void ToggleFullScreen()
    {
        if(_focusMode){LeaveFocusMode();return;}
        SetFullScreen(!_fullScreen);
    }

    private void SetFullScreen(bool enabled)
    {
        if(enabled==_fullScreen)return;
        if(enabled)
        {
            _savedWindowStyle=WindowStyle;_savedResizeMode=ResizeMode;_savedWindowState=WindowState;
            WindowState=WindowState.Normal;WindowStyle=WindowStyle.None;ResizeMode=ResizeMode.NoResize;
            WindowState=WindowState.Maximized;
        }
        else
        {
            WindowState=WindowState.Normal;WindowStyle=_savedWindowStyle;ResizeMode=_savedResizeMode;
            WindowState=_savedWindowState;
        }
        _fullScreen=enabled;
        if(!enabled)
        {
            _focusToolbarAutoHide?.SetState(false,false);
            RestoreFocusRdpToolbar();
        }
        foreach(var session in _manager.Sessions)
            session.EmbeddedRdp?.SetExpandedDisplayMode(enabled);
        FullScreenButton.Content=LocalizationService.IsEnglish?(enabled?"Exit full screen":"Full screen"):(enabled?"Выйти из полного экрана":"На весь экран");
    }

    private void Workspace_ActiveTabChanged(object? sender,EventArgs e)
    {
        Workspace.ActiveSession?.EmbeddedRdp?.SetExpandedDisplayMode(_fullScreen);
        SynchronizeProfileSelection(true);
        if(_focusMode&&!Workspace.HasActiveTab){LeaveFocusMode();return;}
        UpdateFocusNavigation();
        UpdateFocusToolbarAutoHide();
    }

    private void UpdateFocusNavigation()
    {
        var tabs=Workspace.OpenTabs;
        var active=Workspace.ActiveTab;
        var index=active==null?-1:tabs.IndexOf(active);
        FocusTabTitle.Text=active?.Title??LocalizationService.Translate("Нет открытых вкладок");
        FocusTabPosition.Text=index<0?"0/"+tabs.Count:(index+1)+"/"+tabs.Count;
        PreviousFocusTabButton.IsEnabled=tabs.Count>1;
        NextFocusTabButton.IsEnabled=tabs.Count>1;
        FocusTabSelectorButton.IsEnabled=tabs.Count>0;
        FocusActionsButton.IsEnabled=active!=null;
        FocusCloseTabButton.IsEnabled=active!=null;
    }

    private void FocusAutoHide_Changed(object sender,RoutedEventArgs e)
        =>UpdateFocusToolbarAutoHide();

    private void UpdateFocusToolbarAutoHide()
    {
        if(_focusToolbarAutoHide==null)return;
        var enabled=_focusMode&&_fullScreen&&FocusAutoHideCheck.IsChecked==true;
        if(!enabled)
        {
            _focusToolbarAutoHide.SetState(false,false);
            RestoreFocusRdpToolbar();
            return;
        }

        var view=(Workspace.ActiveTab as RdpWorkspaceTab)?.RdpView;
        if(!ReferenceEquals(view,_focusToolbarRdp))
        {
            RestoreFocusRdpToolbar();
            var toolbar=view?.DetachManagerToolbar();
            if(toolbar!=null)
            {
                _focusToolbarRdp=view;
                _focusToolbarAutoHide.SetCompanionToolbar(toolbar);
            }
        }
        _focusToolbarAutoHide.SetState(true,true);
    }

    private void RestoreFocusRdpToolbar()
    {
        _focusToolbarAutoHide?.SetCompanionToolbar(null);
        _focusToolbarRdp?.RestoreManagerToolbar();
        _focusToolbarRdp=null;
    }

    private void UpdateAutoHidePanelLanguage()
    {
        FocusAutoHideCheck.Content=LocalizationService.IsEnglish
            ?"Auto-hide":"Автоскрытие";
        System.Windows.Automation.AutomationProperties.SetName(FocusToolbarSettingsButton,
            LocalizationService.Translate("Настройки панели"));
        FocusAutoHideCheck.ToolTip=LocalizationService.IsEnglish
            ?"Reveal the toolbar at the top edge by hovering or clicking. Delays and click count: Settings → Top toolbar behavior."
            :"Вызов панели у верхнего края наведением или кликом. Задержки и количество кликов: Настройки → Поведение верхней панели.";
    }

    private void LocalizationService_LanguageChanged(object? sender,EventArgs e)
    {
        UpdateAutoHidePanelLanguage();
        Title=ProductVersion.AppendToTitle(LocalizationService.Translate("FSRDP — диспетчер подключений"));
        UpdateEmptyState();UpdateFocusNavigation();SessionsList.Items.Refresh();UpdateAvailableProfilesLanguage();RefreshAvailableProfiles();
    }

    private void PreviousTab_Click(object sender,RoutedEventArgs e)=>Workspace.SelectPreviousTab();
    private void NextTab_Click(object sender,RoutedEventArgs e)=>Workspace.SelectNextTab();

    private void ShowTabsMenu_Click(object sender,RoutedEventArgs e)
    {
        FocusTabsMenu.Items.Clear();
        var active=Workspace.ActiveTab;
        var tabs=Workspace.OpenTabs;
        for(var index=0;index<tabs.Count;index++)
        {
            var tab=tabs[index];
            var item=new MenuItem
            {
                Header=(index+1)+".  "+tab.Title,
                Tag=tab,
                IsCheckable=true,
                IsChecked=ReferenceEquals(tab,active)
            };
            item.Click+=TabMenuItem_Click;
            FocusTabsMenu.Items.Add(item);
        }
        FocusTabsMenu.PlacementTarget=FocusTabSelectorButton;FocusTabsMenu.IsOpen=true;
    }

    private void TabMenuItem_Click(object sender,RoutedEventArgs e)
    {
        if(sender is MenuItem item&&item.Tag is Fagomson.RdpOverSsh.Controls.WorkspaceTab tab)Workspace.SelectTab(tab);
    }

    private void ShowActionsMenu_Click(object sender,RoutedEventArgs e)
    {
        UpdateActionsMenu();
        FocusActionsMenu.PlacementTarget=FocusActionsButton;FocusActionsMenu.IsOpen=true;
    }

    private void FocusActionsMenu_Opened(object sender,RoutedEventArgs e)=>UpdateActionsMenu();

    private void UpdateActionsMenu()
    {
        var session=Workspace.ActiveSession;
        ActionRdpItem.Header=session?.RemoteToolTitle??"RDP";
        ActionRdpItem.IsEnabled=session?.CanRequestRemoteTool==true;
        ActionDisconnectRdpItem.Tag=session;
        ActionDisconnectRdpItem.IsEnabled=session?.EmbeddedRdp?.CanDisconnectDesktop==true;
        ActionTerminalItem.IsEnabled=session?.CanRequestSshTools==true;
        ActionSftpItem.IsEnabled=session?.CanRequestSshTools==true;
        ActionCloseTabItem.IsEnabled=Workspace.HasActiveTab;
        ActionDisconnectItem.IsEnabled=session?.CanDisconnect==true;
        ActionRdpItem.IsChecked=session?.IsRouterOs==true?session.HasWinbox:session?.IsRdpOpen==true;
        ActionTerminalItem.IsChecked=session?.HasTerminal==true;
        ActionSftpItem.IsChecked=session?.HasSftp==true;
    }

    private void ActionRdp_Click(object sender,RoutedEventArgs e)
    {
        var session=Workspace.ActiveSession;if(session!=null)_openRdp(session);
    }

    private async void DisconnectDesktop_Click(object sender,RoutedEventArgs e)
    {
        var view = GetProfileActionSession(sender)?.EmbeddedRdp;
        if (view != null) await view.DisconnectDesktopAsync();
    }

    private async void ActionTerminal_Click(object sender,RoutedEventArgs e)
    {
        var session=Workspace.ActiveSession;if(session!=null)await _openTerminal(session);
    }

    private async void ActionSftp_Click(object sender,RoutedEventArgs e)
    {
        var session=Workspace.ActiveSession;if(session!=null)await _openSftp(session);
    }

    private void ActionCloseTab_Click(object sender,RoutedEventArgs e)=>Workspace.CloseActiveTab();

    private async void ActionDisconnect_Click(object sender,RoutedEventArgs e)
    {
        var session=Workspace.ActiveSession;if(session!=null)await _disconnect(session);
    }

    public bool PreFilterMessage(ref System.Windows.Forms.Message message)
    {
        if(message.Msg!=0x0100&&message.Msg!=0x0104)return false;
        var key=(System.Windows.Forms.Keys)message.WParam.ToInt32();
        var modifiers=System.Windows.Forms.Control.ModifierKeys;
        return HandleIsolatedRdpKey(key,modifiers);
    }

    internal bool IsolatedRdpCaptureEscape=>_focusMode||_fullScreen;

    internal bool HandleIsolatedRdpKey(System.Windows.Forms.Keys key,System.Windows.Forms.Keys modifiers)
    {
        if(!RdpProcessNative.IsOwnerActive(this))return false;
        var switchModifiers=System.Windows.Forms.Keys.Control|System.Windows.Forms.Keys.Alt;
        if((modifiers&switchModifiers)==switchModifiers&&key==System.Windows.Forms.Keys.PageUp){Workspace.SelectPreviousTab();return true;}
        if((modifiers&switchModifiers)==switchModifiers&&key==System.Windows.Forms.Keys.PageDown){Workspace.SelectNextTab();return true;}
        if(key==System.Windows.Forms.Keys.F11){ToggleFullScreen();return true;}
        if(key==System.Windows.Forms.Keys.Escape&&(_focusMode||_fullScreen)){if(_focusMode)LeaveFocusMode();else SetFullScreen(false);return true;}
        return false;
    }

    protected override void OnPreviewKeyDown(System.Windows.Input.KeyEventArgs e)
    {
        if(e.Key==System.Windows.Input.Key.F11){ToggleFullScreen();e.Handled=true;}
        else if(e.Key==System.Windows.Input.Key.Escape&&(_focusMode||_fullScreen)){if(_focusMode)LeaveFocusMode();else SetFullScreen(false);e.Handled=true;}
        else if(_focusMode&&(System.Windows.Input.Keyboard.Modifiers&(System.Windows.Input.ModifierKeys.Control|System.Windows.Input.ModifierKeys.Alt))==(System.Windows.Input.ModifierKeys.Control|System.Windows.Input.ModifierKeys.Alt)&&e.Key==System.Windows.Input.Key.PageUp){Workspace.SelectPreviousTab();e.Handled=true;}
        else if(_focusMode&&(System.Windows.Input.Keyboard.Modifiers&(System.Windows.Input.ModifierKeys.Control|System.Windows.Input.ModifierKeys.Alt))==(System.Windows.Input.ModifierKeys.Control|System.Windows.Input.ModifierKeys.Alt)&&e.Key==System.Windows.Input.Key.PageDown){Workspace.SelectNextTab();e.Handled=true;}
        base.OnPreviewKeyDown(e);
    }

    private void Close_Click(object sender,RoutedEventArgs e)=>Close();
}
