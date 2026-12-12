using System.Collections.ObjectModel;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Net;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Input;
using System.Windows.Threading;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;
using Microsoft.Win32;
using Newtonsoft.Json;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow : Window
{
    private sealed class EndpointHostKeyMismatch
    {
        public EndpointHostKeyMismatch(IPAddress address,HostKeyCheckResult change){Address=address;Change=change;}
        public IPAddress Address{get;}
        public HostKeyCheckResult Change{get;}
    }

    private readonly ObservableCollection<ConnectionProfile> _profiles = new ObservableCollection<ConnectionProfile>();
    private readonly ProfileStore _profileStore = new ProfileStore();
    private readonly EndpointResolver _resolver = new EndpointResolver();
    private bool _isBusy;
    private bool _profilesLoaded;
    private readonly HashSet<string> _draftProfileIds=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    private string _profileBeforeDraftId="";
    private readonly ConcurrentQueue<string> _pendingLogLines=new ConcurrentQueue<string>();
    private int _logFlushScheduled;
    private ConnectionProfile? _renamingProfile;
    private string _renameOriginalName="";
    private int _uiScalePercent=100;
    private readonly string _requestedProfileId="";
    private readonly bool _connectRequested;
    private readonly ProfileShortcutTool? _requestedShortcutTool;
    private readonly Queue<string[]> _pendingExternalLaunches=new Queue<string[]>();
    private TrayIconController? _trayIcon;
    private bool _allowClose;
    private bool _shutdownInProgress;
    private bool _trayNoticeShown;
    private bool _suppressProfileSelectionChanged;
    private bool _suppressProfileChangeTracking;
    private bool _profileDirty;
    private bool _profileDirtyOutsideAuthentication;
    private bool _dirtyClosePromptInProgress;
    private string _loadedProfileId="";
    private DispatcherOperation? _draftFocusOperation;
    private string _independentRdpUsername="";
    private string _independentRdpPassword="";
    private bool _independentRememberRdpPassword;
    private bool _showingSshCredentialsForRdp;
    private bool _updatingRdpCredentialSourceUi;

    public MainWindow()
    {
        var launchRequest=DesktopShortcutService.ParseLaunchArguments(Environment.GetCommandLineArgs().Skip(1));_requestedProfileId=launchRequest.ProfileId;_requestedShortcutTool=launchRequest.Tool;_connectRequested=launchRequest.HasAction;
        InitializeComponent();
        _sessionManager.OpenSshAvailabilityChanged += session =>
        {
            if (ProfilesList.SelectedItem is ConnectionProfile selected && SameProfile(selected, session.Profile))
                UpdateServerMaintenanceUi(selected, session);
        };
        RegisterProfileChangeTracking();
        UpdateRdpCredentialSourceUi();
        if(_connectRequested&&!string.IsNullOrWhiteSpace(_requestedProfileId)){ShowActivated=false;ShowInTaskbar=false;Opacity=0;}
        Title=ProductVersion.AppendToTitle(LocalizationService.Translate(ProductIdentity.Name+" — удалённый рабочий стол"));
        ProfilesList.ItemsSource = _profiles;
        _trayIcon=TrayIconController.TryCreate();
        if(_trayIcon!=null)
        {
            _trayIcon.OpenRequested+=()=>Dispatcher.BeginInvoke(new Action(RestoreAndActivate));
            _trayIcon.OpenConnectionManagerRequested += () => Dispatcher.BeginInvoke(new Action(ShowConnectionManager));
            _trayIcon.OpenRdpRequested+=()=>Dispatcher.BeginInvoke(new Action(OpenRdpFromTray));
            _trayIcon.DisconnectRequested+=()=>Dispatcher.BeginInvoke(new Action(async ()=>await DisconnectAllSessionsAsync("Отключено из меню FSRDP в трее.")));
            _trayIcon.ExitRequested+=()=>Dispatcher.BeginInvoke(new Action(async ()=>await ExitFromTrayAsync()));
            _trayIcon.GetRdpDisconnectAction=GetTrayRdpDisconnectAction;
        }
        ApplySessionModeUi();
        StateChanged+=MainWindow_StateChanged;
        Loaded += MainWindow_Loaded;
        InitializeServerDiagnostics();
        UpdateEmptyState();
    }

    private void RegisterProfileChangeTracking()
    {
        ProfileNameBox.TextChanged+=ProfileFieldChanged;SshHostBox.TextChanged+=ProfileFieldChanged;SshPortBox.TextChanged+=ProfileFieldChanged;UsernameBox.TextChanged+=ProfileFieldChanged;
        PrivateKeyBox.TextChanged+=ProfileFieldChanged;KeyPassphraseBox.PasswordChanged+=ProfileFieldChanged;SshPasswordBox.PasswordChanged+=ProfileFieldChanged;
        UsernameBox.TextChanged+=SshCredentialDisplayChanged;SshPasswordBox.PasswordChanged+=SshCredentialDisplayChanged;AuthenticationModeBox.SelectionChanged+=SshCredentialDisplayChanged;
        DestinationHostBox.TextChanged+=ProfileFieldChanged;DestinationPortBox.TextChanged+=ProfileFieldChanged;RdpUsernameBox.TextChanged+=ProfileFieldChanged;RdpPasswordBox.PasswordChanged+=ProfileFieldChanged;
        LocalPortBox.TextChanged+=ProfileFieldChanged;ProbeTimeoutBox.TextChanged+=ProfileFieldChanged;SshTimeoutBox.TextChanged+=ProfileFieldChanged;
        ConnectionModeBox.SelectionChanged+=ProfileFieldChanged;ConnectionModeBox.SelectionChanged+=RdpCredentialAvailabilityChanged;
        RememberSshPasswordCheck.Checked+=ProfileFieldChanged;RememberSshPasswordCheck.Unchecked+=ProfileFieldChanged;EnableRdpCheck.Checked+=ProfileFieldChanged;EnableRdpCheck.Unchecked+=ProfileFieldChanged;
        RememberSshPasswordCheck.Checked+=SshCredentialDisplayChanged;RememberSshPasswordCheck.Unchecked+=SshCredentialDisplayChanged;
        EnableRdpCheck.Checked+=RdpCredentialAvailabilityChanged;EnableRdpCheck.Unchecked+=RdpCredentialAvailabilityChanged;
        RememberRdpPasswordCheck.Checked+=ProfileFieldChanged;RememberRdpPasswordCheck.Unchecked+=ProfileFieldChanged;FullScreenCheck.Checked+=ProfileFieldChanged;FullScreenCheck.Unchecked+=ProfileFieldChanged;ClipboardCheck.Checked+=ProfileFieldChanged;ClipboardCheck.Unchecked+=ProfileFieldChanged;
        UseSshCredentialsForRdpCheck.Checked+=RdpCredentialSourceChanged;UseSshCredentialsForRdpCheck.Unchecked+=RdpCredentialSourceChanged;
    }

    private void ProfileFieldChanged(object sender,RoutedEventArgs e)
    {
        if(_updatingRdpCredentialSourceUi||!_profilesLoaded||_suppressProfileChangeTracking||ProfilesList.SelectedItem is not ConnectionProfile)return;
        _profileDirtyOutsideAuthentication=true;
        SetProfileDirty(true);
        if(ProfilesList.SelectedItem is ConnectionProfile selected)
            UpdateRdpAvailabilityUi(selected,_sessionManager.Find(selected.Id));
        UpdateGnomeRemoteLoginNotice();
    }

    private void RdpCredentialSourceChanged(object sender,RoutedEventArgs e)
    {
        if(_updatingRdpCredentialSourceUi)return;
        UpdateRdpCredentialSourceUi();
        ProfileFieldChanged(sender,e);
    }

    private void RdpCredentialAvailabilityChanged(object sender,RoutedEventArgs e)
    {
        if(!_updatingRdpCredentialSourceUi)UpdateRdpCredentialSourceUi();
    }

    private void SshCredentialDisplayChanged(object sender,RoutedEventArgs e)
    {
        if(_showingSshCredentialsForRdp&&!_updatingRdpCredentialSourceUi)ShowSshCredentialsInRdpFields();
    }

    private void UpdateRdpCredentialSourceUi()
    {
        var direct=ReadConnectionMode()==ConnectionTransportMode.DirectRdp;
        if(direct&&UseSshCredentialsForRdpCheck.IsChecked==true)
        {
            var updating=_updatingRdpCredentialSourceUi;
            _updatingRdpCredentialSourceUi=true;
            try{UseSshCredentialsForRdpCheck.IsChecked=false;}
            finally{_updatingRdpCredentialSourceUi=updating;}
        }
        var available=!direct&&EnableRdpCheck.IsChecked==true;
        var reuse=available&&UseSshCredentialsForRdpCheck.IsChecked==true;
        if(reuse)
        {
            if(!_showingSshCredentialsForRdp)CaptureIndependentRdpCredentials();
            ShowSshCredentialsInRdpFields();
            _showingSshCredentialsForRdp=true;
        }
        else if(_showingSshCredentialsForRdp)
        {
            RestoreIndependentRdpCredentials();
            _showingSshCredentialsForRdp=false;
        }
        UseSshCredentialsForRdpCheck.Visibility=direct?Visibility.Collapsed:Visibility.Visible;
        UseSshCredentialsForRdpCheck.IsEnabled=available;
        RdpUsernameBox.IsEnabled=!reuse;
        RdpPasswordBox.IsEnabled=!reuse;
        RememberRdpPasswordCheck.IsEnabled=!reuse;
        var explanation=reuse?"Используются имя пользователя и пароль SSH. Отдельные данные RDP сохранены, но временно не применяются.":null;
        RdpUsernameBox.ToolTip=explanation;
        RdpPasswordBox.ToolTip=explanation;
        RememberRdpPasswordCheck.ToolTip=explanation;
        UpdateGnomeRemoteLoginNotice();
    }

    private void CaptureIndependentRdpCredentials()
    {
        _independentRdpUsername=RdpUsernameBox.Text;
        _independentRdpPassword=RdpPasswordBox.Password;
        _independentRememberRdpPassword=RememberRdpPasswordCheck.IsChecked==true;
    }

    private void RestoreIndependentRdpCredentials()
    {
        _updatingRdpCredentialSourceUi=true;
        try
        {
            RdpUsernameBox.Text=_independentRdpUsername;
            RdpPasswordBox.Password=_independentRdpPassword;
            RememberRdpPasswordCheck.IsChecked=_independentRememberRdpPassword;
        }
        finally{_updatingRdpCredentialSourceUi=false;}
    }

    private void ShowSshCredentialsInRdpFields()
    {
        var password=SshPasswordBox.Password;
        var selected=ProfilesList.SelectedItem as ConnectionProfile;
        if(string.IsNullOrEmpty(password)&&selected!=null)password=RdpCredentialResolver.ResolveSshPassword(selected);
        var remember=ReadAuthenticationMode()==AuthenticationMode.Password
            ?RememberSshPasswordCheck.IsChecked==true
            :selected?.RememberSshPassword==true;
        _updatingRdpCredentialSourceUi=true;
        try
        {
            RdpUsernameBox.Text=UsernameBox.Text;
            RdpPasswordBox.Password=password;
            RememberRdpPasswordCheck.IsChecked=remember;
        }
        finally{_updatingRdpCredentialSourceUi=false;}
    }

    private void LoadRdpCredentialSource(ConnectionProfile profile)
    {
        _independentRdpUsername=profile.RdpUsername;
        _independentRdpPassword=profile.RememberRdpPassword?ReadRdpPassword(profile):"";
        _independentRememberRdpPassword=profile.RememberRdpPassword;
        _updatingRdpCredentialSourceUi=true;
        try
        {
            _showingSshCredentialsForRdp=false;
            RdpUsernameBox.Text=_independentRdpUsername;
            RdpPasswordBox.Password=_independentRdpPassword;
            RememberRdpPasswordCheck.IsChecked=_independentRememberRdpPassword;
            UseSshCredentialsForRdpCheck.IsChecked=profile.UseSshCredentialsForRdp;
        }
        finally{_updatingRdpCredentialSourceUi=false;}
        UpdateRdpCredentialSourceUi();
    }

    private void SetProfileDirty(bool value)
    {
        _profileDirty=value;
        if(!value)_profileDirtyOutsideAuthentication=false;
        if(SaveProfileButton!=null)SaveProfileButton.Content=LocalizationService.IsEnglish?(value?"Save profile  (modified)":"Save profile"):(value?"Сохранить профиль  (изменён)":"Сохранить профиль");
        if(!value&&AuthenticationChangeHint!=null)AuthenticationChangeHint.Visibility=Visibility.Collapsed;
    }

    private void LocalizedBadge_Loaded(object sender,RoutedEventArgs e)
    {
        if(sender is TextBlock text)text.Text=LocalizationService.Translate(text.Text);
    }

    private async Task<bool> ResolveUnsavedProfileAsync(Func<Task<bool>>? saveProfile = null)
    {
        if(!_profileDirty)return true;
        var name=(ProfilesList.SelectedItem as ConnectionProfile)?.Name??"текущий профиль";
        var choice=MessageBox.Choose(ProfileDialogOwner,"В профиле «"+name+"» есть несохранённые изменения.","Профиль изменён","Сохранить профиль","Не сохранять","Продолжить редактирование");
        if(choice==MessageBoxResult.Cancel)return false;
        if(choice==MessageBoxResult.Yes)return await (saveProfile ?? TrySaveCurrentProfileAsync)();
        var stored=_profiles.FirstOrDefault(profile=>profile.Id==_loadedProfileId);
        if(stored!=null)LoadProfile(stored);else SetProfileDirty(false);
        return true;
    }

    private async Task ExitFromTrayAsync()
    {
        if(_profileDirty)RestoreAndActivate();
        if(await ResolveUnsavedProfileAsync())ShutdownApplicationNow();
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        foreach (var p in await _profileStore.LoadAsync()) _profiles.Add(p);
        var settings = UiSettingsStore.Load();
        ApplyUiScale(settings.UiScalePercent,true);
        _profilesLoaded = true;
        var requestedProfile=string.IsNullOrWhiteSpace(_requestedProfileId)?null:_profiles.FirstOrDefault(x=>x.Id==_requestedProfileId);
        ProfilesList.SelectedItem = requestedProfile ?? _profiles.FirstOrDefault(x => x.Id == settings.LastSelectedProfileId) ?? _profiles.FirstOrDefault();
        UpdateEmptyState();
        AppendLog("Готово. Встроенный SSH-клиент готов к подключению.");
        ClientDiagnostics.Event("runtime.summary","message",GetRuntimeDiagnosticSummary());
        if(!_connectRequested&&!settings.DesktopShortcutPromptShown)await OfferApplicationShortcutOnFirstRunAsync();
        if(!string.IsNullOrWhiteSpace(_requestedProfileId)&&requestedProfile==null)
        {
            Opacity=1;RestoreAndActivate();
            MessageBox.Show(ProfileDialogOwner,"Профиль, связанный с этим ярлыком, не найден. Возможно, он был удалён или находится в другой копии FSRDP.","Профиль ярлыка не найден",MessageBoxButton.OK,MessageBoxImage.Warning);
            return;
        }
        if(requestedProfile!=null&&_connectRequested)
        {
            Opacity=1;
            if(_requestedShortcutTool==ProfileShortcutTool.Rdp){if(!HideToTray(false))RestoreAndActivate();}else RestoreAndActivate();
            AppendLog("Запуск инструмента из ярлыка профиля «"+requestedProfile.Name+"».");
            _=Dispatcher.BeginInvoke(new Action(async ()=>await HandleProfileShortcutAsync(requestedProfile,_requestedShortcutTool??ProfileShortcutTool.Rdp)),DispatcherPriority.ContextIdle);
        }
        while(_pendingExternalLaunches.Count>0)HandleExternalLaunch(_pendingExternalLaunches.Dequeue());
    }

    internal void HandleExternalLaunch(IEnumerable<string> arguments)
    {
        if(TryActivateSshManagementWindow())return;
        var copiedArguments=arguments.ToArray();
        if(copiedArguments.Any(argument=>argument.Equals("--prepare-uninstall",StringComparison.OrdinalIgnoreCase))){_=ExitFromTrayAsync();return;}
        if(!_profilesLoaded){_pendingExternalLaunches.Enqueue(copiedArguments);return;}
        if(_profileEditorWindow!=null){_pendingExternalLaunches.Enqueue(copiedArguments);WindowActivation.RestoreAndActivate(ProfileDialogOwner);return;}
        var request=DesktopShortcutService.ParseLaunchArguments(copiedArguments);
        if(string.IsNullOrWhiteSpace(request.ProfileId)){RestoreAndActivate();return;}
        var profile=_profiles.FirstOrDefault(x=>x.Id==request.ProfileId);
        if(profile==null)
        {
            RestoreAndActivate();
            MessageBox.Show(ProfileDialogOwner,"Профиль, связанный с этим ярлыком, не найден. Возможно, он был удалён или находится в другой копии FSRDP.","Профиль ярлыка не найден",MessageBoxButton.OK,MessageBoxImage.Warning);
            return;
        }
        AppendLog("Команда получена из ярлыка профиля «"+profile.Name+"».");
        if(request.HasAction){_=Dispatcher.BeginInvoke(new Action(async ()=>await HandleProfileShortcutAsync(profile,request.Tool??ProfileShortcutTool.Rdp)),DispatcherPriority.ContextIdle);return;}
        ProfilesList.SelectedItem=profile;ProfilesList.ScrollIntoView(profile);UpdateEmptyState();RestoreAndActivate();
    }

    private async Task HandleProfileShortcutAsync(ConnectionProfile profile,ProfileShortcutTool tool)
    {
        if(_isBusy||_profileEditorWindow!=null){AppendLog("Подключение или редактирование уже выполняется. Повторная команда ярлыка пропущена.");return;}
        if(tool!=ProfileShortcutTool.Rdp)
        {
            if(profile.TransportMode==ConnectionTransportMode.DirectRdp)
            {
                ProfilesList.SelectedItem=profile;RestoreAndActivate();
                MessageBox.Show(ProfileDialogOwner,"Для этого профиля доступно только подключение к удалённому компьютеру. Терминал и SFTP требуют SSH-туннель.","Инструмент недоступен",MessageBoxButton.OK,MessageBoxImage.Information);
                return;
            }
            ProfilesList.SelectedItem=profile;ProfilesList.ScrollIntoView(profile);UpdateEmptyState();RestoreAndActivate();
            var button=tool==ProfileShortcutTool.Terminal?TerminalButton:SftpButton;
            button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            return;
        }
        SelectSessionContext(profile);
        if(_tunnel.IsConnected&&_activeProfile!=null&&SameProfile(profile,_activeProfile)&&_tunnel.UsesConnectionSettings(profile))
        {
            ProfilesList.SelectedItem=_activeProfile;
            if(_activeProfile.RdpEnabled&&_activeLocalPort>0)
            {
                var session=_activeSession!;
                if(session.IsRouterOs){await OpenManagedWinboxAsync(session);return;}
                await OpenValidatedRdpAsync(session,_activeProfile,true);return;
            }
        }
        if(!ParallelSessionsEnabled&&_tunnel.IsConnected&&_activeProfile!=null&&!SameProfile(profile,_activeProfile))
        {
            var confirmed=MessageBox.Confirm(ProfileDialogOwner,
                "Сейчас активно подключение «"+_activeProfile.Name+"». Для подключения профиля «"+profile.Name+"» текущее соединение будет завершено.",
                "Переключение профиля","Переключиться","Отмена");
            if(!confirmed)return;
            await DisconnectAsync("Соединение профиля «"+_activeProfile.Name+"» завершено для переключения.");
        }
        ProfilesList.SelectedItem=profile;ProfilesList.ScrollIntoView(profile);UpdateEmptyState();
        if(!HideToTray(false))RestoreAndActivate();
        await ConnectProfileAsync(profile,true);
    }

    private void RestoreAndActivate()
    {
        ShowInTaskbar=true;
        Services.WindowActivation.RestoreAndActivate(this);
        UpdateTrayIcon();
    }

    private void MainWindow_StateChanged(object? sender,EventArgs e)
    {
        if(WindowState!=WindowState.Minimized||_shutdownInProgress)return;
        Dispatcher.BeginInvoke(new Action(()=>
        {
            if(WindowState==WindowState.Minimized)HideToTray(true);
        }),DispatcherPriority.Background);
    }

    private bool HideToTray(bool showNotice)
    {
        if(_trayIcon==null)return false;
        ShowInTaskbar=false;
        Hide();
        UpdateTrayIcon();
        if(showNotice&&!_trayNoticeShown)
        {
            _trayNoticeShown=true;
            _trayIcon.ShowBackgroundNotice(_sessionManager.Sessions.Count>0||_isBusy);
        }
        return true;
    }

    private async void OpenRdpFromTray()
    {
        if(TryActivateSshManagementWindow())return;
        var session=_activeSession??GetTraySession();
        if(session!=null&&(session.IsDirectRdp||session.Profile.RdpEnabled))
        {
            await OpenValidatedRdpAsync(session,session.Profile,true);
            return;
        }
        RestoreAndActivate();
    }

    private async Task OfferApplicationShortcutOnFirstRunAsync()
    {
        await UiSettingsStore.MarkDesktopShortcutPromptShownAsync();
        try
        {
            var path=DesktopShortcutService.GetApplicationShortcutPath();
            var exists=File.Exists(path);
            var message=exists
                ?"На рабочем столе уже есть ярлык FSRDP. Заменить его ярлыком этой версии приложения?"
                :"На рабочем столе будет создан ярлык FSRDP для запуска защищённых RDP-подключений через SSH. Продолжить?";
            var confirmed=MessageBox.Confirm(ProfileDialogOwner,message,"Ярлык FSRDP",exists?"Заменить":"Создать ярлык","Не сейчас");
            if(!confirmed)return;
            DesktopShortcutService.CreateApplicationShortcut();
            MessageBox.Show(ProfileDialogOwner,"Ярлык FSRDP успешно создан на рабочем столе.","Ярлык создан",MessageBoxButton.OK,MessageBoxImage.Information);
        }
        catch(Exception ex){MessageBox.Show(ProfileDialogOwner,ex.Message,"Не удалось создать ярлык",MessageBoxButton.OK,MessageBoxImage.Warning);}
    }

    private async void ConnectButton_Click(object sender, RoutedEventArgs e){await ConnectProfileAsync();}

    private async Task ConnectProfileAsync(ConnectionProfile? requestedProfile=null,bool fromShortcut=false)
    {
        if(TryActivateSshManagementWindow())return;
        ConnectionProfile profile;
        try { profile = requestedProfile??ReadProfileFromForm(); }
        catch (Exception ex) { if(fromShortcut)RestoreAndActivate();MessageBox.Show(ProfileDialogOwner, ex.Message, "Проверьте параметры", MessageBoxButton.OK, MessageBoxImage.Warning); return; }
        SelectSessionContext(profile);
        if(!profile.RdpEnabled && profile.DetectedServerType!="RouterOS")
        {
            if(fromShortcut)RestoreAndActivate();
            MessageBox.Show(ProfileDialogOwner,"В этом профиле RDP отключён. Для обычного SSH используйте кнопки «Терминал» или «Файлы SFTP».","RDP не настроен",MessageBoxButton.OK,MessageBoxImage.Information);
            return;
        }
        if(profile.TransportMode==ConnectionTransportMode.DirectRdp){await ConnectDirectRdpAsync(profile,fromShortcut);return;}
        if(_tunnel.IsConnected&&_activeProfile!=null&&SameProfile(profile,_activeProfile))
        {
            if((_activeLocalPort>0||_tunnel.IsRouterOs)&&_tunnel.UsesConnectionSettings(profile))
            {
                profile.LastSuccessfulIp=_activeProfile.LastSuccessfulIp;
                UpdateSelectedProfile(profile);_draftProfileIds.Remove(profile.Id);await SaveProfilesAsync();
                var session=_activeSession!;
                if(session.IsRouterOs){await OpenManagedWinboxAsync(session);return;}
                await OpenValidatedRdpAsync(session,profile,fromShortcut);
                return;
            }
            AppendLog("Параметры активного профиля изменены. Пересоздаём SSH-туннель с новыми значениями.");
            await DisconnectAsync("Прежний туннель закрыт для применения изменённых параметров.");
        }
        if(!ParallelSessionsEnabled&&_tunnel.IsConnected&&_activeLocalPort>0&&_activeProfile!=null)
        {
            var answer=MessageBox.Show(ProfileDialogOwner,"Сейчас подключён профиль «"+_activeProfile.Name+"». Завершить его соединение и подключить профиль «"+profile.Name+"»?","Переключить активный профиль",MessageBoxButton.YesNo,MessageBoxImage.Question);
            if(answer!=MessageBoxResult.Yes)return;
            await DisconnectAsync("Соединение профиля «"+_activeProfile.Name+"» завершено для переключения.");
        }
        ActivateSession(profile);SetBusy(true); _connectionCts = new CancellationTokenSource();
        try
        {
            AppendLog("Получаем все адреса " + profile.SshHost + "…");
            var addresses = await _resolver.ResolveAsync(profile.SshHost, _connectionCts.Token);
            UpdateReserveIpTabAvailability(addresses.Count);
            if (addresses.Count == 0) throw new InvalidOperationException("Для сервера не найдено ни одного IPv4-адреса.");
            AppendLog("Найдены IP: " + string.Join(", ", addresses.Select(x => x.ToString()).ToArray()));
            var reachable = await _resolver.ProbeAsync(addresses, profile.SshPort, TimeSpan.FromSeconds(profile.ProbeTimeoutSeconds), AppendLog, _connectionCts.Token);
            IPAddress ignored;
            if (reachable.Count == 0 && !IPAddress.TryParse(profile.SshHost, out ignored))
            {
                AppendLog("Проверяем свежие DNS-записи через независимые службы…");
                var fresh = await _resolver.ResolveFreshAsync(profile.SshHost, _connectionCts.Token);
                var added = fresh.Except(addresses).ToArray();
                if (added.Length > 0) { AppendLog("Свежие IP: " + string.Join(", ", added.Select(x => x.ToString()).ToArray())); reachable = await _resolver.ProbeAsync(added, profile.SshPort, TimeSpan.FromSeconds(profile.ProbeTimeoutSeconds), AppendLog, _connectionCts.Token); }
            }
            if (reachable.Count == 0) throw new InvalidOperationException("Ни один SSH-адрес не отвечает.");
            var candidates = PrioritizeLastSuccessful(reachable, profile.LastSuccessfulIp);
            var connection=await ConnectSshCandidatesAsync(profile,candidates,_tunnel,_connectionCts.Token);
            _activeProfile=profile;_activeLocalPort=connection.LocalPort;
            profile.LastSuccessfulIp=connection.Address.ToString();UpdateSelectedProfile(profile);_draftProfileIds.Remove(profile.Id);await SaveProfilesAsync();
            SetConnected(connection.Address);
            AppendLog(_tunnel.IsRouterOs ? "RouterOS: SSH подключён к "+connection.Address+". RDP не используется."
                : "Успешный IP: "+connection.Address+". Туннель 127.0.0.1:"+connection.LocalPort+" → "+profile.DestinationHost+":"+profile.DestinationPort);
            if(_tunnel.IsRouterOs){await OpenManagedWinboxAsync(_activeSession!);return;}
            var rdpAvailable=await CheckRdpAvailabilityAsync(_activeSession!,_connectionCts.Token);
            if(rdpAvailable)LaunchRdp(connection.LocalPort,profile,fromShortcut);else if(fromShortcut)RestoreAndActivate();HeaderDisconnectButton.IsEnabled=true;return;
        }
        catch (OperationCanceledException) { AppendLog("Подключение отменено."); }
        catch (Exception ex) { AppendLog("ОШИБКА: " + FriendlyError(ex));if(fromShortcut)RestoreAndActivate();MessageBox.Show(ProfileDialogOwner, FriendlyError(ex), "Подключение не выполнено", MessageBoxButton.OK, MessageBoxImage.Error); }
        finally { SetBusy(false); }
    }

    private bool ConfirmChangedHostKey(HostKeyCheckResult key)
    {
        return MessageBox.Confirm(ProfileDialogOwner,
            "FSRDP ранее сохранил другой ключ для "+key.Host+":"+key.Port+". Это может означать подмену сервера.\n\n"+
            "Прежний ключ:  "+key.PreviousAlgorithm+"  "+key.PreviousFingerprint+"\n"+
            "Новый ключ:     "+key.PresentedAlgorithm+"  "+key.PresentedFingerprint+"\n\n"+
            "Подтверждайте новый ключ только если сервер действительно был переустановлен или его SSH-ключи были заменены вами.",
            "Ключ SSH-сервера изменился","Доверять новому ключу","Отмена");
    }

    private bool AcceptChangedHostKey(SshTunnelService tunnel,HostKeyCheckResult key)
    {
        if(!ConfirmChangedHostKey(key)){AppendLog("Новый ключ SSH-сервера не подтверждён пользователем.");return false;}
        tunnel.TrustChangedHostKey(key);
        AppendLog("Новый ключ SSH-сервера подтверждён и сохранён. Повторяем подключение.");
        return true;
    }

    internal async Task<(int LocalPort,IPAddress Address)> ConnectSshCandidatesAsync(ConnectionProfile profile,IReadOnlyList<EndpointCandidate> candidates,SshTunnelService tunnel,CancellationToken token)
    {
        var changedHostKeyAccepted=false;
        while(true)
        {
            Exception? lastError=null;
            Exception? credentialError=null;
            var credentialFailures=0;
            (VerifiedSshKey Key, IPAddress Address, SshImplementation Server)? recovery = null;
            var mismatches=new List<EndpointHostKeyMismatch>();
            for(var i=0;i<candidates.Count;i++)
            {
                var candidate=candidates[i];
                try
                {
                    AppendLog(LocalizationService.IsEnglish?"Connection "+(i+1)+" of "+candidates.Count+": "+candidate.Address:"Подключение "+(i+1)+" из "+candidates.Count+": "+candidate.Address);
                    var localPort=await tunnel.ConnectAsync(profile,candidate.Address,AppendLog,token);
                    RemoveMismatchedManualAddresses(profile,mismatches);
                    return (localPort,candidate.Address);
                }
                catch(OperationCanceledException){throw;}
                catch(HostKeyChangedException changed)
                {
                    lastError=changed;RecordEndpointKeyMismatch(mismatches,candidate.Address,changed.Change);
                }
                catch(Exception ex)
                {
                    lastError=ex;
                    var pending=tunnel.TakePendingChangedHostKey();
                    if(pending!=null){RecordEndpointKeyMismatch(mismatches,candidate.Address,pending);continue;}
                    AppendLog(candidate.Address+": "+LocalizationService.Translate("Техническая причина SSH: ")+SshDiagnosticFormatter.FormatTechnical(ex));
                    if(SshTunnelService.IsCredentialFailure(ex))
                    {
                        credentialError??=ex;
                        credentialFailures++;
                        AppendLog(candidate.Address+": "+SshDiagnosticFormatter.FormatConnection(ex,profile.Authentication));
                        if(SshDiagnosticFormatter.IsLocalCredentialFailure(ex))
                            throw new SshConnectionFailureException(profile.Authentication,ex);
                        if (recovery == null && tunnel.RejectedKey?.FindAlternative() is VerifiedSshKey previous)
                            recovery = (previous, candidate.Address, tunnel.RejectingServer);
                        if(i+1<candidates.Count)AppendLog(LocalizationService.IsEnglish
                            ?"Checking the remaining profile addresses.":"Проверяем остальные адреса профиля.");
                        continue;
                    }
                    AppendLog(candidate.Address+": "+SshDiagnosticFormatter.FormatConnection(ex,profile.Authentication));
                    if(i+1<candidates.Count)AppendLog(LocalizationService.IsEnglish?"Trying the next IP.":"Пробуем следующий IP.");
                }
            }

            if(mismatches.Count>0)
            {
                if(changedHostKeyAccepted)throw new InvalidOperationException("Новый ключ SSH-сервера не прошёл повторную проверку на адресах профиля.",lastError);
                var representative=mismatches.GroupBy(item=>item.Change.PresentedFingerprint,StringComparer.Ordinal).OrderByDescending(group=>group.Count()).First().First().Change;
                if(!AcceptChangedHostKey(tunnel,representative))throw new OperationCanceledException();
                changedHostKeyAccepted=true;
                continue;
            }
            if (recovery is { } offer)
                return (await ConnectWithPreviousKeyAsync(profile, tunnel, offer.Key, offer.Address, offer.Server, token), offer.Address);
            if(credentialError!=null)
                throw new SshConnectionFailureException(profile.Authentication,credentialError,credentialFailures<candidates.Count);
            throw new SshConnectionFailureException(profile.Authentication,
                lastError??new InvalidOperationException("Подключиться ни через один IP не удалось."));
        }
    }

    private void RecordEndpointKeyMismatch(ICollection<EndpointHostKeyMismatch> mismatches,IPAddress address,HostKeyCheckResult change)
    {
        if(mismatches.Any(item=>item.Address.Equals(address)))return;
        mismatches.Add(new EndpointHostKeyMismatch(address,change));
        AppendLog(address+": ключ отличается от ключа основного адреса профиля. Проверяем остальные адреса перед изменением настроек.");
    }

    private void RemoveMismatchedManualAddresses(ConnectionProfile profile,IReadOnlyCollection<EndpointHostKeyMismatch> mismatches)
    {
        if(mismatches.Count==0)return;
        IReadOnlyList<string> removed;
        var cleaned=EndpointAddressList.RemoveLiteralAddresses(profile.SshHost,mismatches.Select(item=>item.Address),out removed);
        var unresolved=mismatches.Select(item=>item.Address.ToString()).Where(address=>!removed.Contains(address,StringComparer.OrdinalIgnoreCase)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if(removed.Count>0)
        {
            profile.SshHost=cleaned;
            if(removed.Contains(profile.LastSuccessfulIp,StringComparer.OrdinalIgnoreCase))profile.LastSuccessfulIp="";
            if(SameProfile(ProfilesList.SelectedItem as ConnectionProfile,profile))SshHostBox.Text=cleaned;
            UpdateReserveIpTabAvailability();
            var removedText=string.Join(", ",removed);
            AppendLog("Адресы с другим ключом удалены из профиля: "+removedText+".");
            MessageBox.Show(ProfileDialogOwner,"Адрес "+removedText+" вернул ключ другого SSH-сервера и удалён из профиля. Вероятнее всего, IP был введён с ошибкой.","Исправлен список адресов",MessageBoxButton.OK,MessageBoxImage.Warning);
        }
        if(unresolved.Length>0)
        {
            var unresolvedText=string.Join(", ",unresolved);
            AppendLog("DNS вернул адреса с другим ключом: "+unresolvedText+". Они исключены из этой попытки.");
            MessageBox.Show(ProfileDialogOwner,"DNS вернул адрес "+unresolvedText+" с ключом другого SSH-сервера. Адрес исключён из текущего подключения; проверьте DNS-записи.","Несовпадение ключа DNS-адреса",MessageBoxButton.OK,MessageBoxImage.Warning);
        }
    }

    private static string FriendlyError(Exception ex)
    {
        return LocalizationService.Translate(SshDiagnosticFormatter.Format(ex));
    }

    private static string GetRuntimeDiagnosticSummary()
    {
        object? frameworkRelease = null;
        try { frameworkRelease = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full", "Release", null); }
        catch { }
        var framework = frameworkRelease == null ? ".NET Framework Release не определён" : ".NET Framework Release " + frameworkRelease;
        var process = Environment.Is64BitProcess ? "процесс x64" : "процесс x86";
        var os = Environment.OSVersion.VersionString;
        var sshVersion = typeof(SshClient).Assembly.GetName().Version?.ToString() ?? "неизвестна";
        return "Среда: " + os + "; " + framework + "; " + process + "; SSH.NET " + sshVersion + ".";
    }

    private static IReadOnlyList<EndpointCandidate> PrioritizeLastSuccessful(IReadOnlyList<EndpointCandidate> candidates, string lastIp)
    {
        IPAddress address; if (!IPAddress.TryParse(lastIp, out address)) return candidates;
        return candidates.OrderByDescending(x => x.Address.Equals(address)).ThenBy(x => x.LatencyMs).ToArray();
    }

    private void SetConnected(IPAddress address)
    {
        _activeAddress=address;
        _activeSession?.MarkConnected(address,_activeLocalPort);
        if(_activeSession!=null)_=DiscoverServerAsync(_activeSession);
        foreach(var item in _profiles)item.IsActive=_sessionManager.IsProfileActive(item.Id);
        ProfilesList.Items.Refresh();
        UpdateProfileContextUi();
    }

    private async Task<bool> CheckRdpAvailabilityAsync(LiveConnectionSession session,CancellationToken token)
    {
        // Never return Winbox success to callers that use true to launch mstsc.
        if(session.IsRouterOs){await CheckWinboxAvailabilityAsync(session,token);return false;}
        using var trace=ClientDiagnostics.Begin("rdp.availability","profile",session.ProfileId,"endpoint",session.ActiveAddress,
            "local_port",session.LocalPort,"destination_port",session.Profile.DestinationPort,"state",session.RdpAvailability);
        if(session.IsDirectRdp){session.MarkRdpAvailable();return true;}
        if(!session.Profile.RdpEnabled)return false;
        if(!session.IsConnected||session.LocalPort<=0){session.MarkRdpUnavailable();RefreshSessionsUi();UpdateProfileContextUi();return false;}
        session.MarkRdpChecking();RefreshSessionsUi();UpdateProfileContextUi();AppendLog("Проверяем доступность RDP через SSH-туннель…");
        var timeout=TimeSpan.FromSeconds(Math.Max(3,Math.Min(10,session.Profile.ProbeTimeoutSeconds+2)));
        var available=await session.Tunnel.ProbeRdpAsync(session.LocalPort,timeout,token);
        trace.Note("result","available",available,"timeout_ms",timeout.TotalMilliseconds);
        if(available){session.MarkRdpAvailable();AppendLog("RDP доступен через SSH-туннель.");}
        else{session.MarkRdpUnavailable();AppendLog("RDP через SSH-туннель временно недоступен. Терминал и SFTP продолжают работать.");}
        RefreshSessionsUi();UpdateProfileContextUi();return available;
    }

    private async Task RetryRdpAvailabilityAsync(LiveConnectionSession session)
    {
        if(session.RdpAvailability==LiveRdpAvailabilityState.Checking)return;
        _activeSession=session;
        try
        {
            var token=session.ConnectionCts?.Token??CancellationToken.None;
            var available=await CheckRdpAvailabilityAsync(session,token);
            var systemName=session.OperatingSystem?.ShortName;
            if(!session.IsRouterOs &&
                (systemName=="Debian"||systemName=="Ubuntu"||systemName=="ALT"||systemName=="Linux"))
                _=DiscoverServerAsync(session);
            if(available)await SynchronizeGnomeRemoteLoginCredentialsAsync(session,token);
        }
        catch(OperationCanceledException){}
        catch(SudoPermissionDeniedException ex)
        {
            AppendLog(MaintenanceText("Проверка GNOME Remote Login: ","GNOME Remote Login check: ")+ex.Message);
            AppDialog.ShowSudoPermissionDenied(ProfileDialogOwner,session.Profile.Username,session.OperatingSystem?.ShortName);
        }
        catch(Exception ex)
        {
            AppendLog(MaintenanceText("RDP доступен, но технические данные GNOME Remote Login не синхронизированы: ","RDP is available, but GNOME Remote Login credentials were not synchronized: ")+ex.Message);
            MessageBox.Show(ProfileDialogOwner,MaintenanceText(
                "RDP отвечает, но проверить технические данные GNOME Remote Login не удалось. Подробности указаны в журнале.",
                "RDP responds, but GNOME Remote Login credentials could not be checked. See the log for details."),
                MaintenanceText("Проверка RDP","RDP check"),MessageBoxButton.OK,MessageBoxImage.Warning);
        }
    }

    private async void RetryRdpButton_Click(object sender,RoutedEventArgs e)
    {
        var profile=ProfilesList.SelectedItem as ConnectionProfile;var session=profile==null?null:_sessionManager.Find(profile.Id);if(session==null)return;
        RetryRdpButton.IsEnabled=false;try{await RetryRdpAvailabilityAsync(session);}finally{RetryRdpButton.IsEnabled=session.CanRetryRdp;UpdateProfileContextUi();}
    }

    private bool TryRestoreRdpWindow()
    {
        if(!RdpLauncher.Restore(_rdpProcess))return false;
        AppendLog("Окно удалённого рабочего стола восстановлено.");
        UpdateProfileContextUi();
        return true;
    }

    private bool IsRdpProcessOpen()
    {
        if(_rdpProcess==null)return false;
        return RdpLauncher.IsRunningOrStarting(_rdpProcess);
    }

    private void LaunchRdp(int localPort,ConnectionProfile profile,bool quietTray=false)=>LaunchRdp("127.0.0.1",localPort,profile,quietTray);

    private void LaunchRdp(string rdpHost,int localPort,ConnectionProfile profile,bool quietTray=false)
    {
        var session=_sessionManager.Find(profile.Id)??_sessionManager.GetOrCreate(profile);
        _=OpenValidatedRdpAsync(session,profile,quietTray);
    }

    private void LaunchRdpCore(string rdpHost,int localPort,ConnectionProfile profile,bool quietTray)
    {
        if(profile.TransportMode==ConnectionTransportMode.SshTunnel &&
            (profile.DetectedServerType=="RouterOS" || _sessionManager.Find(profile.Id)?.IsRouterOs==true))return;
        if(!RdpCredentialResolver.TryPrepare(profile,out var credentialError))
        {
            AppendLog("RDP не открыт: "+credentialError);
            RestoreAndActivate();
            MessageBox.Show(ProfileDialogOwner,credentialError,"Не хватает данных для RDP",MessageBoxButton.OK,MessageBoxImage.Warning);
            return;
        }
        var session=_activeSession??_sessionManager.GetOrCreate(profile);_activeSession=session;
        if(ParallelSessionsEnabled)
        {
            if(session.EmbeddedRdp==null||session.EmbeddedRdp.IsClosed)
            {
session.EmbeddedRdp=new Fagomson.RdpOverSsh.Controls.EmbeddedRdpView(rdpHost,localPort,profile,()=>session.OperatingSystem);
                session.EmbeddedRdp.ReconnectRequested+=delegate{_=OpenValidatedRdpAsync(session,session.Profile,true);};
                Fagomson.RdpOverSsh.Controls.WorkspaceLaunchCoordinator.RouteRdp(session);
                session.EmbeddedRdp.Connect();
                AppendLog("RDP профиля «"+profile.Name+"» открыт во вкладке диспетчера подключений.");
            }
            else
            {
                Fagomson.RdpOverSsh.Controls.WorkspaceLaunchCoordinator.RouteRdp(session);
                if(session.EmbeddedRdp.State==Fagomson.RdpOverSsh.Controls.EmbeddedRdpState.Error||session.EmbeddedRdp.State==Fagomson.RdpOverSsh.Controls.EmbeddedRdpState.Disconnected)
                {
                    session.EmbeddedRdp.Reconnect();
                    AppendLog("Повторно подключаем RDP профиля «"+profile.Name+"».");
                }
                else if(session.EmbeddedRdp.State==Fagomson.RdpOverSsh.Controls.EmbeddedRdpState.Ready)
                {
                    session.EmbeddedRdp.Connect();
                    AppendLog("Подключаем RDP профиля «"+profile.Name+"».");
                }
                else AppendLog("Открыта существующая RDP-вкладка профиля «"+profile.Name+"».");
            }
            RefreshSessionsUi();UpdateProfileContextUi();return;
        }
        if(TryRestoreRdpWindow()){HideToTray(false);return;}
        if(IsRdpProcessOpen()){AppendLog("Окно RDP уже запускается. Повторный экземпляр не создан.");HideToTray(false);return;}
        var stale=session.RdpProcess;session.RdpProcess=null;
        if(stale!=null)RdpLauncher.StopImmediately(stale);
        var rdp=RdpLauncher.Start(rdpHost,localPort,profile);
        session.RdpProcess=rdp;RefreshSessionsUi();
        UpdateProfileContextUi();
        AppendLog("Открыт удалённый рабочий стол Windows. FSRDP свёрнут в трей.");
        rdp.EnableRaisingEvents=true;
        rdp.Exited+=delegate{Dispatcher.BeginInvoke(new Action(()=>
        {
            if(!ReferenceEquals(session.RdpProcess,rdp))return;
            session.RdpProcess=null;RefreshSessionsUi();
            if(ReferenceEquals(_activeSession,session))UpdateProfileContextUi();
            AppendLog("Окно RDP закрыто. SSH-сессия остаётся активной в трее.");
        }));};
        HideToTray(!quietTray);
    }

    private async Task<bool> EnsureToolSessionAsync(string requestedAction)
    {
        var managedSessionReady=TryUseSshManagementSession();
        if(managedSessionReady.HasValue)return managedSessionReady.Value;
        var profile=ReadProfileFromForm();
        SelectSessionContext(profile);
        if((_tunnel.IsConnected || _activeSession is { IsDirectRdp: true, IsConnected: true }) && _activeProfile!=null)
        {
            if(SameProfile(profile,_activeProfile))
            {
                if(_tunnel.UsesConnectionSettings(profile))
                {
                    profile.LastSuccessfulIp=_activeProfile.LastSuccessfulIp;
                    if(!_profileDirty){UpdateSelectedProfile(profile);_draftProfileIds.Remove(profile.Id);await SaveProfilesAsync();}
                    return true;
                }
                AppendLog("Параметры активного профиля изменены. Пересоздаём SSH-сессию для инструмента.");
                await DisconnectAsync("Прежняя SSH-сессия закрыта для применения изменённых параметров.");
            }
            else
            {
                var confirmed=MessageBox.Confirm(ProfileDialogOwner,
                    BuildToolSwitchMessage(_activeProfile.Name,profile.Name,requestedAction),
                    "Переключение профиля","Переключиться","Отмена");
                if(!confirmed)return false;
                await DisconnectAsync("Соединение профиля «"+_activeProfile.Name+"» завершено для переключения.");
            }
        }
        ActivateSession(profile);SetBusy(true);TerminalButton.IsEnabled=false;SftpButton.IsEnabled=false;_connectionCts=new CancellationTokenSource();
        try
        {
            AppendLog("Открываем общую SSH-сессию для инструментов…");var addresses=await _resolver.ResolveAsync(profile.SshHost,_connectionCts.Token);UpdateReserveIpTabAvailability(addresses.Count);if(addresses.Count==0)throw new InvalidOperationException("Для сервера не найдено ни одного IPv4-адреса.");AppendLog("Найдены IP: "+string.Join(", ",addresses.Select(x=>x.ToString()).ToArray()));
            var reachable=await _resolver.ProbeAsync(addresses,profile.SshPort,TimeSpan.FromSeconds(profile.ProbeTimeoutSeconds),AppendLog,_connectionCts.Token);if(reachable.Count==0&&!IPAddress.TryParse(profile.SshHost,out _)){var fresh=await _resolver.ResolveFreshAsync(profile.SshHost,_connectionCts.Token);reachable=await _resolver.ProbeAsync(fresh.Except(addresses),profile.SshPort,TimeSpan.FromSeconds(profile.ProbeTimeoutSeconds),AppendLog,_connectionCts.Token);}if(reachable.Count==0)throw new InvalidOperationException("Ни один SSH-адрес не отвечает.");
            var candidates=PrioritizeLastSuccessful(reachable,profile.LastSuccessfulIp);
            var connection=await ConnectSshCandidatesAsync(profile,candidates,_tunnel,_connectionCts.Token);
            _activeProfile=profile;_activeLocalPort=connection.LocalPort;profile.LastSuccessfulIp=connection.Address.ToString();if(!_profileDirty){UpdateSelectedProfile(profile);_draftProfileIds.Remove(profile.Id);await SaveProfilesAsync();}SetConnected(connection.Address);HeaderDisconnectButton.IsEnabled=true;AppendLog("Общая SSH-сессия готова. Успешный IP: "+connection.Address);if(profile.RdpEnabled||_tunnel.IsRouterOs)await CheckRdpAvailabilityAsync(_activeSession!,_connectionCts.Token);return true;
        }
        finally{SetBusy(false);TerminalButton.IsEnabled=true;SftpButton.IsEnabled=true;}
    }

    internal static string BuildToolSwitchMessage(string activeProfileName,string selectedProfileName,string requestedAction)
    {
        return "Сейчас активен профиль «"+activeProfileName+"». Чтобы "+requestedAction+" профиля «"+selectedProfileName+"», будут закрыты все соединения активного профиля: RDP, терминал и SFTP. Переключиться?";
    }

    private async void DisconnectButton_Click(object sender, RoutedEventArgs e) { await DisconnectAsync("Отключено пользователем."); }
    private async Task DisconnectAsync(string message)
    {
        if(!_shutdownInProgress&&TryActivateSshManagementWindow())return;
        var session=_activeSession;
        if(session==null){SetBusy(false);AppendLog(message);return;}
        if(session.State==LiveSessionState.Disconnecting)return;
        session.MarkDisconnecting();
        try
        {
            session.ConnectionCts?.Cancel();
            // Ending the whole connection must not depend on a stalled RDP
            // negotiation. Stop the owned SSH transport off the UI thread
            // while the ActiveX container requests permission to close.
            var transportStop=session.Tunnel.StopAsync();
            if(!await session.CloseEmbeddedRdpAsync())
            {
                await transportStop;
                session.MarkDisconnected();
                AppendLog("Соединение закрыто. RDP-вкладка сохранена до завершения её закрытия; повторите закрытие вкладки.");
                return;
            }
            foreach(var window in session.ToolWindows.ToArray()){try{window.Close();}catch{}}session.ToolWindows.Clear();
            var rdp=session.RdpProcess;session.RdpProcess=null;
            await RdpLauncher.StopAsync(rdp);
            await transportStop;session.ActiveAddress=null;session.LocalPort=0;session.MarkDisconnected();_sessionManager.Remove(session);
            if(ReferenceEquals(_activeSession,session))_activeSession=null;
            AppendLog(message);
        }
        catch(Exception ex){ClientDiagnostics.Failure("session.disconnect",ex);AppendLog("Не удалось полностью завершить соединение: "+ex.Message);}
        finally
        {
            if(session.State==LiveSessionState.Disconnecting)session.CancelDisconnect();
            foreach(var item in _profiles)item.IsActive=_sessionManager.IsProfileActive(item.Id);
            HeaderDisconnectButton.IsEnabled=_activeSession?.CanDisconnect==true;
            ProfilesList.Items.Refresh();RefreshSessionsUi();SetBusy(false);
        }
    }

    private void NewProfile_Click(object sender, RoutedEventArgs e)
    {
        var existingDraft=_profiles.FirstOrDefault(profile=>_draftProfileIds.Contains(profile.Id));
        if(existingDraft!=null){ProfilesList.SelectedItem=existingDraft;ProfilesList.ScrollIntoView(existingDraft);ProfileNameBox.Focus();ProfileNameBox.SelectAll();return;}
        try{_draftFocusOperation?.Abort();}catch{}
        _draftFocusOperation=null;
        _profileBeforeDraftId=(ProfilesList.SelectedItem as ConnectionProfile)?.Id??"";
        var p=new ConnectionProfile{Name="Новый профиль"};
        _draftProfileIds.Add(p.Id);_profiles.Add(p);ProfilesList.SelectedItem=p;ProfilesList.ScrollIntoView(p);
        _draftFocusOperation=Dispatcher.BeginInvoke(new Action(()=>
        {
            _draftFocusOperation=null;
            if(!SameProfile(ProfilesList.SelectedItem as ConnectionProfile,p)||!_draftProfileIds.Contains(p.Id))return;
            ProfileNameBox.Focus();ProfileNameBox.SelectAll();
        }),DispatcherPriority.ContextIdle);
    }

    private void CancelNewProfile_Click(object sender,RoutedEventArgs e)
    {
        var draft=ProfilesList.SelectedItem as ConnectionProfile;
        if(draft==null||!_draftProfileIds.Contains(draft.Id))return;
        try{_draftFocusOperation?.Abort();}catch{}
        _draftFocusOperation=null;
        var previous=_profiles.FirstOrDefault(profile=>profile.Id==_profileBeforeDraftId&&!SameProfile(profile,draft));
        var index=_profiles.IndexOf(draft);_draftProfileIds.Remove(draft.Id);_profileBeforeDraftId="";
        ConnectionProfile? target=null;
        _suppressProfileSelectionChanged=true;
        try
        {
            _profiles.Remove(draft);
            target=previous??(_profiles.Count==0?null:_profiles[Math.Min(index,_profiles.Count-1)]);
            ProfilesList.SelectedItem=target;
        }
        finally{_suppressProfileSelectionChanged=false;}
        if(target!=null){LoadProfile(target);ProfilesList.ScrollIntoView(target);}
        UpdateEmptyState();
        if(target!=null)UpdateProfileContextUi();else UpdateTrayIcon();
        if(target!=null&&_profilesLoaded&&!_draftProfileIds.Contains(target.Id))_=UiSettingsStore.SaveSelectedProfileAsync(target.Id);
    }
    private void RenameProfileMenu_Click(object sender, RoutedEventArgs e)
    {
        var profile = ProfilesList.SelectedItem as ConnectionProfile;
        // The context menu restores focus when it closes. Open the editor after that handoff.
        Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(() =>
        {
            if (profile != null && SameProfile(ProfilesList.SelectedItem as ConnectionProfile, profile))
                BeginInlineRename();
        }));
    }
    private void MicrophoneCheck_Click(object sender, RoutedEventArgs e)
    {
        if(!_suppressProfileChangeTracking)SetProfileDirty(true);
    }
    private async void DuplicateProfileMenu_Click(object sender, RoutedEventArgs e)
    {
        var selected=ProfilesList.SelectedItem as ConnectionProfile;if(selected==null)return;if(_draftProfileIds.Contains(selected.Id)){MessageBox.Show(ProfileDialogOwner,"Сначала заполните и сохраните новый профиль, затем его можно будет дублировать.","Профиль ещё не сохранён",MessageBoxButton.OK,MessageBoxImage.Information);return;}var copy=ConnectionProfileCopy.Create(selected);_profiles.Add(copy);ProfilesList.SelectedItem=copy;ProfilesList.ScrollIntoView(copy);_ = Dispatcher.BeginInvoke(new Action(BeginInlineRename));await SaveProfilesAsync();
    }
    private void BeginInlineRename()
    {
        var profile=ProfilesList.SelectedItem as ConnectionProfile;if(profile==null)return;
        if (SameProfile(_renamingProfile, profile) && FindRenameEditor() is TextBox currentEditor)
        {
            currentEditor.Focus();
            return;
        }
        if(_renamingProfile!=null)FinishCurrentRename(true);
        var item=ProfilesList.ItemContainerGenerator.ContainerFromItem(profile) as ListBoxItem;if(item==null)return;
        var box=FindTemplateElement<TextBox>(item,"ProfileNameEditor");var label=FindTemplateElement<TextBlock>(item,"ProfileNameText");var panel=FindTemplateElement<Grid>(item,"ProfileNameEditPanel");if(box==null||label==null||panel==null)return;
        _renamingProfile=profile;_renameOriginalName=profile.Name;box.Text=profile.Name;label.Visibility=Visibility.Collapsed;panel.Visibility=Visibility.Visible;box.Focus();box.SelectAll();
    }
    private async Task FinishInlineRenameAsync(TextBox box,bool commit)
    {
        var profile=box.DataContext as ConnectionProfile;if(profile==null||!SameProfile(profile,_renamingProfile))return;
        var name=box.Text.Trim();profile.Name=commit&&!string.IsNullOrWhiteSpace(name)?name:_renameOriginalName;
        var item=FindVisualParent<ListBoxItem>(box);var label=item==null?null:FindTemplateElement<TextBlock>(item,"ProfileNameText");var panel=item==null?null:FindTemplateElement<Grid>(item,"ProfileNameEditPanel");
        if(label!=null)label.Visibility=Visibility.Visible;if(panel!=null)panel.Visibility=Visibility.Collapsed;
        _renamingProfile = null;
        _renameOriginalName = "";
        if (SameProfile(ProfilesList.SelectedItem as ConnectionProfile, profile))
        {
            var wasTrackingSuppressed = _suppressProfileChangeTracking;
            _suppressProfileChangeTracking = true;
            try { ProfileNameBox.Text = profile.Name; }
            finally { _suppressProfileChangeTracking = wasTrackingSuppressed; }
        }
        ProfilesList.Items.Refresh();
        if (!_draftProfileIds.Contains(profile.Id)) await SaveProfilesAsync();
    }
    private async void ProfileNameItem_KeyDown(object sender,System.Windows.Input.KeyEventArgs e){var box=(TextBox)sender;if(e.Key==System.Windows.Input.Key.Enter){e.Handled=true;await FinishInlineRenameAsync(box,true);ProfilesList.Focus();}else if(e.Key==System.Windows.Input.Key.Escape){e.Handled=true;await FinishInlineRenameAsync(box,false);ProfilesList.Focus();}}
    private void ProfileNameEditor_PreviewMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ClickCount != 1 || Keyboard.Modifiers != ModifierKeys.None) return;
        var editor = (TextBox)sender;
        if (editor.Template.FindName("PART_ContentHost", editor) is not ScrollViewer contentHost ||
            e.GetPosition(contentHost).X < contentHost.ActualWidth) return;

        editor.Focus();
        editor.CaretIndex = editor.Text.Length;
        editor.ScrollToHorizontalOffset(editor.ExtentWidth);
        e.Handled = true;
    }
    private async void SaveProfileNameButton_Click(object sender,RoutedEventArgs e){var item=FindVisualParent<ListBoxItem>((DependencyObject)sender);var box=item==null?null:FindTemplateElement<TextBox>(item,"ProfileNameEditor");if(box!=null)await FinishInlineRenameAsync(box,true);}
    private async void CancelProfileNameButton_Click(object sender,RoutedEventArgs e){var item=FindVisualParent<ListBoxItem>((DependencyObject)sender);var box=item==null?null:FindTemplateElement<TextBox>(item,"ProfileNameEditor");if(box!=null)await FinishInlineRenameAsync(box,false);}
    private async void SaveProfileNameMenu_Click(object sender,RoutedEventArgs e){var box=FindRenameEditor();if(box!=null)await FinishInlineRenameAsync(box,true);}
    private async void CancelProfileNameMenu_Click(object sender,RoutedEventArgs e){var box=FindRenameEditor();if(box!=null)await FinishInlineRenameAsync(box,false);}
    private TextBox? FindRenameEditor(){if(_renamingProfile==null)return null;var item=ProfilesList.ItemContainerGenerator.ContainerFromItem(_renamingProfile) as ListBoxItem;return item==null?null:FindTemplateElement<TextBox>(item,"ProfileNameEditor");}
    private void FinishCurrentRename(bool commit){var box=FindRenameEditor();if(box!=null)_=FinishInlineRenameAsync(box,commit);}
    private void ProfilesContextMenu_Opened(object sender,RoutedEventArgs e){var editing=_renamingProfile!=null&&SameProfile(_renamingProfile,ProfilesList.SelectedItem as ConnectionProfile);RenameProfileMenuItem.Visibility=editing?Visibility.Collapsed:Visibility.Visible;SaveProfileNameMenuItem.Visibility=editing?Visibility.Visible:Visibility.Collapsed;CancelProfileNameMenuItem.Visibility=editing?Visibility.Visible:Visibility.Collapsed;}
    private void Window_PreviewMouseDown(object sender,MouseButtonEventArgs e){if(_renamingProfile==null)return;var item=FindVisualParent<ListBoxItem>((DependencyObject)e.OriginalSource);var editingItem=ProfilesList.ItemContainerGenerator.ContainerFromItem(_renamingProfile) as ListBoxItem;if(item!=editingItem)FinishCurrentRename(true);}
    private void ProfilesList_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.OriginalSource is DependencyObject source && FindVisualParent<TextBox>(source) != null) return;
        if (e.Key == Key.F2) { BeginInlineRename(); e.Handled = true; }
        else if (e.Key == Key.Delete) { DeleteProfile_Click(sender, e); e.Handled = true; }
    }

    private void ProfilesList_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (e.OriginalSource is not DependencyObject source || FindVisualParent<TextBox>(source) != null) return;
        var item = FindVisualParent<ListBoxItem>(source);
        if (item == null) return;
        item.IsSelected = true;
        BeginInlineRename();
        e.Handled = true;
    }
    private void ProfilesList_RightClick(object sender,MouseButtonEventArgs e){var item=FindVisualParent<ListBoxItem>((DependencyObject)e.OriginalSource);if(item!=null)item.IsSelected=true;}
    private static T? FindVisualChild<T>(DependencyObject parent) where T:DependencyObject{for(var i=0;i<VisualTreeHelper.GetChildrenCount(parent);i++){var child=VisualTreeHelper.GetChild(parent,i);if(child is T found)return found;var nested=FindVisualChild<T>(child);if(nested!=null)return nested;}return null;}
    private static T? FindVisualParent<T>(DependencyObject child) where T : DependencyObject
    {
        for (var current = child; current != null;)
        {
            if (current is T found) return found;
            current = current is ContentElement content
                ? ContentOperations.GetParent(content) ?? (content as FrameworkContentElement)?.Parent
                : VisualTreeHelper.GetParent(current);
        }
        return null;
    }
    private static T? FindTemplateElement<T>(ListBoxItem item,string name) where T:DependencyObject{item.ApplyTemplate();var presenter=FindVisualChild<ContentPresenter>(item);if(presenter==null)return null;presenter.ApplyTemplate();return presenter.ContentTemplate.FindName(name,presenter) as T;}
    private async void SaveProfile_Click(object sender, RoutedEventArgs e){await TrySaveCurrentProfileAsync();}
    private async Task<bool> TrySaveCurrentProfileAsync()
    {
        try
        {
            var current=ProfilesList.SelectedItem as ConnectionProfile;
            var p=ReadProfileFromForm();
            var duplicate=FindConnectionDuplicate(p,p.Id);
            var duplicateAlreadyExisted=current!=null&&!_draftProfileIds.Contains(current.Id)&&duplicate!=null&&HaveSameConnectionIdentity(current,duplicate);
            if(duplicate!=null&&!duplicateAlreadyExisted)
            {
                var choice=MessageBox.Choose(ProfileDialogOwner,"Профиль с таким же сервером, портом, пользователем и назначением уже существует: «"+duplicate.Name+"».\n\nОткройте существующий профиль либо сохраните отдельную копию только если это сделано намеренно.","Похожий профиль уже существует","Открыть существующий","Сохранить копию","Отмена");
                if(choice==MessageBoxResult.Cancel)return false;
                if(choice==MessageBoxResult.Yes){SetProfileDirty(false);OpenExistingProfileAfterConflict(current,duplicate);return true;}
            }
            _suppressProfileSelectionChanged=true;
            try{UpdateSelectedProfile(p);}finally{_suppressProfileSelectionChanged=false;}
            _loadedProfileId=p.Id;SetProfileDirty(false);_draftProfileIds.Remove(p.Id);_profileBeforeDraftId="";await SaveProfilesAsync();ProfilesList.Items.Refresh();UpdateDraftActions();UpdateProfileContextUi();AppendLog("Профиль «"+p.Name+"» сохранён.");return true;
        }
        catch(Exception ex){MessageBox.Show(ProfileDialogOwner,ex.Message,"Проверьте параметры",MessageBoxButton.OK,MessageBoxImage.Warning);return false;}
    }
    private async void LoadProfileFile_Click(object sender,RoutedEventArgs e)
    {
        var dialog=new OpenFileDialog{Title="Загрузить профиль, RDP-файл, папку или архив",Filter="Все поддерживаемые профили|*.rdp;*.zip;*.rar;*.7z;*.json;*.tlp;*.bscp;*.reg|Профили удалённого рабочего стола|*.rdp|Архивы с профилем|*.zip;*.rar;*.7z|Профили Bitvise|*.tlp;*.bscp|Экспорт сеансов PuTTY|*.reg|Файлы FSRDP JSON|*.json|Все файлы|*.*"};if(dialog.ShowDialog(ProfileDialogOwner)!=true)return;
        if(string.Equals(Path.GetExtension(dialog.FileName),".rdp",StringComparison.OrdinalIgnoreCase)){await ImportRdpProfileAsync(dialog.FileName);return;}
        await ImportProfileSourceAsync(dialog.FileName);
    }

    private async void LoadProfileFolder_Click(object sender,RoutedEventArgs e)
    {
        using(var dialog=new System.Windows.Forms.FolderBrowserDialog{Description="Выберите папку с профилем Bitvise/FSRDP и закрытым ключом",ShowNewFolderButton=false})
            if(dialog.ShowDialog()!=System.Windows.Forms.DialogResult.OK)return;else await ImportProfileSourceAsync(dialog.SelectedPath);
    }

    private async Task ImportProfileSourceAsync(string sourcePath)
    {
        try
        {
            AppendLog("Читаем конфигурацию: "+sourcePath);
            var keyPassphrase=KeyPassphraseBox.Password;
            var result=await Task.Run(()=>ProfileSourceImporter.ImportAsync(sourcePath,keyPassphrase));
            var imported=result.Profiles.ToList();
            if(imported.Count==0){MessageBox.Show(ProfileDialogOwner,"В выбранном источнике нет профилей.","Загрузка профилей",MessageBoxButton.OK,MessageBoxImage.Information);return;}
            var approvedCopies=new HashSet<ConnectionProfile>();
            var approvedReplacements=new Dictionary<ConnectionProfile,ConnectionProfile>();
            ConnectionProfile? existingToOpen=null;
            var skippedBeforeImport=0;
            var profilesToImport=new List<ConnectionProfile>();
            foreach(var profile in imported)
            {
                if(profile.TransportMode==ConnectionTransportMode.SshTunnel)profile.SshHost=EndpointAddressList.Normalize(profile.SshHost);
                var existingById=string.IsNullOrWhiteSpace(profile.Id)?null:_profiles.FirstOrDefault(item=>string.Equals(item.Id,profile.Id,StringComparison.OrdinalIgnoreCase));
                if(existingById!=null)
                {
                    if(HaveEquivalentConfiguration(existingById,profile))
                    {
                        var exactChoice=MessageBox.Choose(ProfileDialogOwner,"Профиль «"+existingById.Name+"» уже загружен. Откройте существующий профиль либо создайте отдельную копию только намеренно.","Профиль уже загружен","Открыть существующий","Создать копию","Отмена");
                        if(exactChoice==MessageBoxResult.Yes){existingToOpen=existingToOpen??existingById;skippedBeforeImport++;AppendLog("Профиль «"+existingById.Name+"» уже загружен. Открыт существующий профиль, копия не создана.");continue;}
                        if(exactChoice==MessageBoxResult.Cancel){skippedBeforeImport++;AppendLog("Повторный импорт профиля «"+existingById.Name+"» отменён.");continue;}
                        approvedCopies.Add(profile);profilesToImport.Add(profile);continue;
                    }
                    var conflictChoice=MessageBox.Choose(ProfileDialogOwner,"Профиль «"+existingById.Name+"» уже существует, но файл содержит изменённые параметры. Заменить существующий профиль или создать отдельную копию?","Повторный импорт профиля","Заменить","Создать копию","Отмена");
                    if(conflictChoice==MessageBoxResult.Cancel){skippedBeforeImport++;AppendLog("Повторный импорт профиля «"+existingById.Name+"» отменён.");continue;}
                    if(conflictChoice==MessageBoxResult.Yes)
                    {
                        if(_sessionManager.IsProfileActive(existingById.Id)){MessageBox.Show(ProfileDialogOwner,"Сначала завершите активное соединение профиля «"+existingById.Name+"».","Профиль подключён",MessageBoxButton.OK,MessageBoxImage.Information);skippedBeforeImport++;continue;}
                        approvedReplacements[profile]=existingById;profilesToImport.Add(profile);continue;
                    }
                    approvedCopies.Add(profile);profilesToImport.Add(profile);continue;
                }
                var duplicate=FindConnectionDuplicate(profile,"");
                if(duplicate!=null)
                {
                    var duplicateChoice=MessageBox.Choose(ProfileDialogOwner,"Подключение из файла совпадает с профилем «"+duplicate.Name+"». Откройте существующий профиль либо создайте отдельную копию только намеренно.","Профиль уже загружен","Открыть существующий","Создать копию","Отмена");
                    if(duplicateChoice==MessageBoxResult.Yes){existingToOpen=existingToOpen??duplicate;skippedBeforeImport++;AppendLog("Открыт существующий профиль «"+duplicate.Name+"», копия не создана.");continue;}
                    if(duplicateChoice==MessageBoxResult.Cancel){skippedBeforeImport++;AppendLog("Импорт совпадающего профиля «"+profile.Name+"» отменён.");continue;}
                    approvedCopies.Add(profile);
                }
                profilesToImport.Add(profile);
            }
            imported=profilesToImport;
            if(imported.Count==0)
            {
                if(existingToOpen!=null){ProfilesList.SelectedItem=existingToOpen;ProfilesList.ScrollIntoView(existingToOpen);}
                AppendLog("Импорт профилей: добавлено 0, заменено 0, пропущено "+skippedBeforeImport+". Источник: "+sourcePath);
                KeyHelpText.Text=LocalizationService.Translate("Профиль уже загружен. Изменения не внесены.");
                return;
            }
            var passwordMigrationNotice="";
            if(result.RdpPasswordInputRequired)
            {
                var passwordCompleted=false;
                if(BitviseProfilePasswordBridge.IsAvailable)
                {
                    var answer=MessageBox.Show(ProfileDialogOwner,
                        "В профиле Bitvise есть сохранённый пароль RDP. На компьютере найден Bitvise SSH Client, поэтому FSRDP может автоматически перенести пароль средствами Bitvise. Окно Bitvise кратко откроется и закроется автоматически. Будет обработана только временная копия профиля; исходный файл не изменится.\n\n"+
                        "Да — перенести автоматически.\nНет — ввести пароль вручную или отложить.",
                        "Перенос пароля RDP",MessageBoxButton.YesNo,MessageBoxImage.Information);
                    if(answer==MessageBoxResult.Yes)
                    {
                        AppendLog("Переносим пароль RDP средствами установленного Bitvise…");
                        var sourceProfile=PortableStorage.ResolvePath(imported[0].BitviseSourceProfilePath);
                        var bridge=await Task.Run(()=>
                        {
                            string notice;
                            var protectedPassword=BitviseProfilePasswordBridge.TryRead(sourceProfile,BitviseProfileImporter.ReadProtectedRdpPassword,out notice);
                            return (ProtectedPassword:protectedPassword,Notice:notice);
                        });
                        var password=CredentialProtector.Unprotect(bridge.ProtectedPassword);
                        if(!string.IsNullOrEmpty(password))
                        {
                            RdpPasswordMigration.SaveInIpLine(imported,password);
                            passwordCompleted=true;
                            passwordMigrationNotice=bridge.Notice;
                        }
                        else
                        {
                            MessageBox.Show(ProfileDialogOwner,"Автоматический перенос средствами Bitvise не удался. Введите известный пароль вручную либо выберите «Ввести позже».","Нужен пароль RDP",MessageBoxButton.OK,MessageBoxImage.Warning);
                        }
                    }
                }
                else
                {
                    MessageBox.Show(ProfileDialogOwner,"В профиле Bitvise есть сохранённый пароль RDP, но Bitvise SSH Client на этом компьютере не установлен. Остальные параметры и SSH-ключ уже прочитаны.\n\nДалее можно ввести известный пароль вручную либо выбрать «Ввести позже».","Требуется пароль RDP",MessageBoxButton.OK,MessageBoxImage.Information);
                }
                if(!passwordCompleted)
                {
                    var passwordDialog=new RdpPasswordMigrationDialog(imported[0]){Owner=this};
                    passwordDialog.ShowDialog();
                    if(passwordDialog.PasswordAccepted)
                    {
                        RdpPasswordMigration.SaveInIpLine(imported,passwordDialog.EnteredPassword);
                        passwordMigrationNotice="Пароль RDP введён пользователем и сохранён в автономном профиле FSRDP.";
                    }
                    else passwordMigrationNotice="Пароль RDP отложен: его можно ввести позже на вкладке RDP и сохранить профиль.";
                }
            }

            if(result.SshPasswordInputRequired)
            {
                foreach(var passwordProfile in imported.Where(p=>p.Authentication==AuthenticationMode.Password && string.IsNullOrEmpty(ReadSshPassword(p))))
                {
                    var passwordDialog=new SshPasswordDialog(passwordProfile){Owner=this};
                    passwordDialog.ShowDialog();
                    if(passwordDialog.PasswordAccepted)
                        AppendLog("Пароль SSH для профиля «"+passwordProfile.Name+"» сохранён в автономном профиле FSRDP.");
                    else
                        AppendLog("Ввод пароля SSH для профиля «"+passwordProfile.Name+"» отложен.");
                }
            }

            var ids=new HashSet<string>(_profiles.Select(x=>x.Id),StringComparer.OrdinalIgnoreCase);
            var names=new HashSet<string>(_profiles.Select(x=>x.Name),StringComparer.CurrentCultureIgnoreCase);
            ConnectionProfile? selectedImported=existingToOpen;var addedCount=0;var replacedCount=0;var skippedCount=skippedBeforeImport;var profilesChanged=false;
            foreach(var profile in imported)
            {
                if(profile.TransportMode==ConnectionTransportMode.SshTunnel)profile.SshHost=EndpointAddressList.Normalize(profile.SshHost);
                var forceCopy=approvedCopies.Contains(profile);
                if(approvedReplacements.TryGetValue(profile,out var approvedReplacement))
                {
                    profile.IsActive=false;var replacementIndex=_profiles.IndexOf(approvedReplacement);_profiles[replacementIndex]=profile;selectedImported=profile;replacedCount++;profilesChanged=true;continue;
                }
                var existingById=string.IsNullOrWhiteSpace(profile.Id)?null:_profiles.FirstOrDefault(item=>string.Equals(item.Id,profile.Id,StringComparison.OrdinalIgnoreCase));
                if(!forceCopy&&existingById!=null)
                {
                    if(HaveEquivalentConfiguration(existingById,profile))
                    {
                        selectedImported=selectedImported??existingById;skippedCount++;AppendLog("Профиль «"+existingById.Name+"» уже загружен. Повторный экземпляр не создан.");continue;
                    }
                    var conflictChoice=MessageBox.Choose(ProfileDialogOwner,"Профиль «"+existingById.Name+"» уже существует, но файл содержит изменённые параметры. Заменить существующий профиль или добавить импорт как отдельную копию?","Повторный импорт профиля","Заменить","Добавить копию","Пропустить");
                    if(conflictChoice==MessageBoxResult.Cancel){skippedCount++;continue;}
                    if(conflictChoice==MessageBoxResult.Yes)
                    {
                        if(_sessionManager.IsProfileActive(existingById.Id)){MessageBox.Show(ProfileDialogOwner,"Сначала завершите активное соединение профиля «"+existingById.Name+"».","Профиль подключён",MessageBoxButton.OK,MessageBoxImage.Information);skippedCount++;continue;}
                        profile.IsActive=false;var index=_profiles.IndexOf(existingById);_profiles[index]=profile;selectedImported=profile;replacedCount++;profilesChanged=true;continue;
                    }
                    forceCopy=true;
                }
                else if(!forceCopy)
                {
                    var duplicate=FindConnectionDuplicate(profile,"");
                    if(duplicate!=null)
                    {
                        var duplicateChoice=MessageBox.Choose(ProfileDialogOwner,"Подключение из файла совпадает с профилем «"+duplicate.Name+"». Откройте существующий профиль либо добавьте отдельную копию только намеренно.","Похожий профиль уже существует","Открыть существующий","Добавить копию","Пропустить");
                        if(duplicateChoice==MessageBoxResult.Cancel){skippedCount++;continue;}
                        if(duplicateChoice==MessageBoxResult.Yes){selectedImported=selectedImported??duplicate;skippedCount++;continue;}
                        forceCopy=true;
                    }
                }
                if(forceCopy){profile.Id=Guid.NewGuid().ToString("N");profile.ManagedSshAccess=new ManagedSshAccessState();profile.LastSuccessfulIp="";profile.IsActive=false;}
                while(string.IsNullOrWhiteSpace(profile.Id)||ids.Contains(profile.Id))profile.Id=Guid.NewGuid().ToString("N");ids.Add(profile.Id);
                profile.Name=GetUniqueImportedProfileName(profile.Name,names);names.Add(profile.Name);_profiles.Add(profile);selectedImported=selectedImported??profile;addedCount++;profilesChanged=true;
            }
            if(selectedImported==null)return;ProfilesList.SelectedItem=selectedImported;if(profilesChanged)await SaveProfilesAsync();
            var keyCatalogStore=new SshKeyCatalogStore();var keyCatalog=await keyCatalogStore.LoadAsync();if(await keyCatalogStore.SynchronizeProfilesAsync(keyCatalog,_profiles))await SaveProfilesAsync();
            AppendLog("Импорт профилей: добавлено "+addedCount+", заменено "+replacedCount+", пропущено "+skippedCount+". Источник: "+sourcePath);AppendLog(result.Notice);if(!string.IsNullOrEmpty(passwordMigrationNotice))AppendLog(passwordMigrationNotice);KeyHelpText.Text=LocalizationService.Translate(string.IsNullOrEmpty(passwordMigrationNotice)?result.Notice:passwordMigrationNotice);
            if(selectedImported.Authentication==AuthenticationMode.PrivateKeyFile&&string.IsNullOrWhiteSpace(selectedImported.PrivateKeyPath))MessageBox.Show(ProfileDialogOwner,LocalizationService.Translate(result.Notice),LocalizationService.Translate("Профиль загружен без закрытого ключа"),MessageBoxButton.OK,MessageBoxImage.Information);
        }
        catch(Exception ex){MessageBox.Show(ProfileDialogOwner,FriendlyError(ex),"Не удалось загрузить профили",MessageBoxButton.OK,MessageBoxImage.Warning);}
    }

    internal static string GetUniqueImportedProfileName(string? requestedName,ISet<string> existingNames)
    {
        var baseName=string.IsNullOrWhiteSpace(requestedName)?"Загруженный профиль":requestedName!.Trim();
        if(!existingNames.Contains(baseName))return baseName;
        var candidate=baseName+" — копия";var number=2;
        while(existingNames.Contains(candidate))candidate=baseName+" — копия "+number++;
        return candidate;
    }

    private ConnectionProfile? FindConnectionDuplicate(ConnectionProfile candidate,string ignoredId)
    {
        return _profiles.FirstOrDefault(profile=>!string.Equals(profile.Id,ignoredId,StringComparison.OrdinalIgnoreCase)&&HaveSameConnectionIdentity(profile,candidate));
    }

    private static bool HaveSameConnectionIdentity(ConnectionProfile left,ConnectionProfile right)
    {
        if(left.TransportMode!=right.TransportMode)return false;
        if(left.TransportMode==ConnectionTransportMode.DirectRdp)
            return SameIdentityText(left.DestinationHost,right.DestinationHost)&&left.DestinationPort==right.DestinationPort&&SameIdentityText(left.RdpUsername,right.RdpUsername);
        if(!string.Equals(EndpointAddressList.GetComparisonKey(left.SshHost),EndpointAddressList.GetComparisonKey(right.SshHost),StringComparison.OrdinalIgnoreCase)||left.SshPort!=right.SshPort||!SameIdentityText(left.Username,right.Username)||left.Authentication!=right.Authentication)return false;
        if(left.RdpEnabled!=right.RdpEnabled)return false;
        return !left.RdpEnabled||(SameIdentityText(left.DestinationHost,right.DestinationHost)&&left.DestinationPort==right.DestinationPort&&SameIdentityText(left.RdpUsername,right.RdpUsername));
    }

    private static bool HaveEquivalentConfiguration(ConnectionProfile left,ConnectionProfile right)
    {
        return HaveSameConnectionIdentity(left,right)&&string.Equals(left.Name,right.Name,StringComparison.CurrentCulture)&&
               SameIdentityText(left.PrivateKeyPath,right.PrivateKeyPath)&&left.RememberSshPassword==right.RememberSshPassword&&
               left.LocalPort==right.LocalPort&&left.ProbeTimeoutSeconds==right.ProbeTimeoutSeconds&&left.SshTimeoutSeconds==right.SshTimeoutSeconds&&
               left.FullScreen==right.FullScreen&&left.RedirectClipboard==right.RedirectClipboard&&left.RedirectMicrophone==right.RedirectMicrophone&&left.RememberRdpPassword==right.RememberRdpPassword;
    }

    private static bool SameIdentityText(string left,string right)
    {
        return string.Equals((left??"").Trim().TrimEnd('.'),(right??"").Trim().TrimEnd('.'),StringComparison.OrdinalIgnoreCase);
    }

    private void OpenExistingProfileAfterConflict(ConnectionProfile? current,ConnectionProfile existing)
    {
        if(current!=null&&_draftProfileIds.Remove(current.Id)){_profiles.Remove(current);_profileBeforeDraftId="";}
        ProfilesList.SelectedItem=existing;ProfilesList.ScrollIntoView(existing);LoadProfile(existing);UpdateEmptyState();
    }
    private async void ExportProfile_Click(object sender,RoutedEventArgs e)
    {
        try
        {
            var profile=ReadProfileFromForm();UpdateSelectedProfile(profile);_draftProfileIds.Remove(profile.Id);await SaveProfilesAsync();
            var directRdp=profile.TransportMode==ConnectionTransportMode.DirectRdp;
            var containsCredentials=(!directRdp&&(profile.Authentication==AuthenticationMode.PrivateKeyFile||profile.RememberSshPassword))||profile.RememberRdpPassword;
            if(containsCredentials&&!MessageBox.Confirm(ProfileDialogOwner,
                directRdp?"Переносимый профиль содержит сохранённый пароль RDP. Получивший файл сможет использовать это подключение через FSRDP.\n\nХраните и передавайте этот файл как пароль. Продолжить экспорт?":"Переносимый профиль может содержать закрытый SSH-ключ и сохранённые пароли. Получивший файл сможет использовать подключение через FSRDP.\n\nХраните и передавайте этот файл как закрытый ключ. Продолжить экспорт?",
                "Безопасность переносимого профиля","Продолжить","Отмена"))return;
            var safeName=string.Join("_",profile.Name.Split(Path.GetInvalidFileNameChars(),StringSplitOptions.RemoveEmptyEntries));if(string.IsNullOrWhiteSpace(safeName))safeName="profile";
            var filter=directRdp?"Готовый пакет FSRDP (*.zip)|*.zip|Старый формат FSRDP (*.json)|*.json":"Готовый пакет FSRDP (*.zip)|*.zip|Автономный профиль Bitvise с ключом (*.bscp)|*.bscp|Старый формат FSRDP (*.json)|*.json";
            var dialog=new SaveFileDialog{Title="Экспортировать профиль",FileName=safeName,DefaultExt=".zip",Filter=filter};if(dialog.ShowDialog(ProfileDialogOwner)!=true)return;
            var outputPath=dialog.FilterIndex==1?Path.ChangeExtension(dialog.FileName,".zip"):!directRdp&&dialog.FilterIndex==2?Path.ChangeExtension(dialog.FileName,".bscp"):Path.ChangeExtension(dialog.FileName,".json");
            if(profile.RememberRdpPassword&&string.IsNullOrEmpty(RdpPasswordBox.Password))throw new InvalidOperationException("Сохранённый RDP-пароль недоступен на этом компьютере. Введите его ещё раз перед экспортом пакета.");
            if(!directRdp&&dialog.FilterIndex==2)
            {
                if(profile.Authentication!=AuthenticationMode.PrivateKeyFile)throw new InvalidOperationException("Экспорт в автономный профиль Bitvise сейчас доступен только для входа по закрытому ключу. Для парольного профиля используйте ZIP FSRDP.");
                AppendLog("Bitvise упаковывает выбранный ключ в автономный Profile 1…");
                await BitvisePortableProfileExporter.ExportAsync(profile,outputPath,RdpPasswordBox.Password);
                AppendLog("Автономный профиль Bitvise экспортирован: "+outputPath);
            }
            else if(dialog.FilterIndex==1)
            {
                PortableProfilePackage.Export(profile,outputPath);
                AppendLog("Готовый пакет FSRDP экспортирован: "+outputPath);
            }
            else
            {
                var copy=JsonConvert.DeserializeObject<ConnectionProfile>(JsonConvert.SerializeObject(profile))!;copy.ProtectedRdpPassword="";copy.ProtectedSshPassword="";copy.PrivateKeyPassphrase="";copy.PortableCredentialKey="";var directory=Path.GetDirectoryName(outputPath)!;
                if(directRdp){copy.PrivateKeyPath="";copy.BitviseSourceProfilePath="";}
                else
                {
                    var keySource=PortableStorage.ResolvePath(profile.PrivateKeyPath);if(File.Exists(keySource)){var keysDirectory=Path.Combine(directory,"Keys");Directory.CreateDirectory(keysDirectory);var keyTarget=Path.Combine(keysDirectory,Path.GetFileName(keySource));File.Copy(keySource,keyTarget,true);if(File.Exists(keySource+".pub"))File.Copy(keySource+".pub",keyTarget+".pub",true);copy.PrivateKeyPath=Path.Combine("Keys",Path.GetFileName(keyTarget));}
                    var bitviseSource=PortableStorage.ResolvePath(profile.BitviseSourceProfilePath);if(!string.IsNullOrWhiteSpace(bitviseSource)&&File.Exists(bitviseSource)){var profilesDirectory=Path.Combine(directory,"BitviseProfiles");Directory.CreateDirectory(profilesDirectory);var target=Path.Combine(profilesDirectory,Path.GetFileName(bitviseSource));File.Copy(bitviseSource,target,true);copy.BitviseSourceProfilePath=Path.Combine("BitviseProfiles",Path.GetFileName(target));}
                }
                File.WriteAllText(outputPath,JsonConvert.SerializeObject(new[]{copy},Formatting.Indented));AppendLog("Переносимый профиль FSRDP экспортирован: "+outputPath);
            }
            MessageBox.Show(ProfileDialogOwner,"Профиль успешно экспортирован.","Экспорт профиля",MessageBoxButton.OK,MessageBoxImage.Information);
        }
        catch(Exception ex){MessageBox.Show(ProfileDialogOwner,ex.Message,"Не удалось экспортировать профиль",MessageBoxButton.OK,MessageBoxImage.Warning);}
    }
    private void CreateProfileShortcut_Click(object sender,RoutedEventArgs e)
    {
        var profile=ProfilesList.SelectedItem as ConnectionProfile;
        if(profile==null)return;
        if(_draftProfileIds.Contains(profile.Id))
        {
            MessageBox.Show(ProfileDialogOwner,"Сначала заполните и сохраните новый профиль. После этого для него можно создать рабочий ярлык.","Профиль ещё не сохранён",MessageBoxButton.OK,MessageBoxImage.Information);
            return;
        }
        var dialog=new ProfileShortcutDialog(profile){Owner=this};if(dialog.ShowDialog()!=true)return;
        try
        {
            var paths=dialog.SelectedTools.Select(tool=>DesktopShortcutService.CreateProfileShortcut(profile,tool,_profiles)).ToArray();
            var names=string.Join("\n",paths.Select(path=>"• "+Path.GetFileNameWithoutExtension(path)));
            MessageBox.Show(ProfileDialogOwner,"На рабочем столе созданы ярлыки:\n\n"+names,"Ярлыки созданы",MessageBoxButton.OK,MessageBoxImage.Information);
        }
        catch(Exception ex){MessageBox.Show(ProfileDialogOwner,ex.Message,"Не удалось создать ярлык",MessageBoxButton.OK,MessageBoxImage.Warning);}
    }
    private async void DeleteProfile_Click(object sender, RoutedEventArgs e)
    {
        var selected=ProfilesList.SelectedItem as ConnectionProfile;if(selected==null)return;
        if(_sessionManager.IsProfileActive(selected.Id)){MessageBox.Show(ProfileDialogOwner,"Сначала завершите соединение этого профиля.","Профиль подключён",MessageBoxButton.OK,MessageBoxImage.Information);return;}
        if(MessageBox.Show(ProfileDialogOwner,"Удалить профиль «"+selected.Name+"»?","Удаление",MessageBoxButton.YesNo,MessageBoxImage.Question)!=MessageBoxResult.Yes)return;
        if(SameProfile(selected,_renamingProfile)){_renamingProfile=null;_renameOriginalName="";}if(_draftProfileIds.Remove(selected.Id))_profileBeforeDraftId="";
        var index=_profiles.IndexOf(selected);_profiles.Remove(selected);
        if(_profiles.Count>0)ProfilesList.SelectedIndex=Math.Min(index,_profiles.Count-1);else ProfilesList.SelectedItem=null;
        UpdateEmptyState();await SaveProfilesAsync();
    }
    private async void ProfilesList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if(_suppressProfileSelectionChanged)return;
        var p=ProfilesList.SelectedItem as ConnectionProfile;
        var previous=_profiles.FirstOrDefault(profile=>profile.Id==_loadedProfileId);
        if(_profileDirty&&!SameProfile(previous,p))
        {
            _suppressProfileSelectionChanged=true;ProfilesList.SelectedItem=previous;_suppressProfileSelectionChanged=false;
            if(!await ResolveUnsavedProfileAsync())return;
            _suppressProfileSelectionChanged=true;ProfilesList.SelectedItem=p;_suppressProfileSelectionChanged=false;
        }
        if(_renamingProfile!=null&&!SameProfile(_renamingProfile,p))FinishCurrentRename(true);
        if(p!=null){LoadProfile(p);ProfilesList.ScrollIntoView(p);SelectSessionContext(p);}UpdateEmptyState();UpdateProfileContextUi();UpdateDraftActions();if(p!=null&&_profilesLoaded&&!_draftProfileIds.Contains(p.Id))await UiSettingsStore.SaveSelectedProfileAsync(p.Id);
    }

    private void LoadProfile(ConnectionProfile p)
    {
        _suppressProfileChangeTracking=true;
        try
        {
            ConnectionModeBox.SelectedIndex=p.TransportMode==ConnectionTransportMode.DirectRdp?1:0;
            ProfileNameBox.Text=p.Name; SshHostBox.Text=p.SshHost; SshPortBox.Text=p.SshPort>0?p.SshPort.ToString():""; UsernameBox.Text=p.Username;
            AuthenticationModeBox.SelectedIndex=p.Authentication==AuthenticationMode.Password?1:0;
            PrivateKeyBox.Text=p.PrivateKeyPath; KeyPassphraseBox.Password=p.PrivateKeyPassphrase;SetSelectedCatalogKey(p.SshKeyId,p.PrivateKeyPath);
            SshPasswordBox.Password=p.RememberSshPassword?ReadSshPassword(p):"";RememberSshPasswordCheck.IsChecked=p.RememberSshPassword;
            EnableRdpCheck.IsChecked=p.RdpEnabled;
            DestinationHostBox.Text=p.TransportMode==ConnectionTransportMode.SshTunnel&&string.IsNullOrWhiteSpace(p.DestinationHost)?"127.0.0.1":p.DestinationHost; DestinationPortBox.Text=p.DestinationPort>0?p.DestinationPort.ToString():"3389"; LoadRdpCredentialSource(p); LocalPortBox.Text=p.LocalPort.ToString(); ProbeTimeoutBox.Text=p.ProbeTimeoutSeconds.ToString(); SshTimeoutBox.Text=p.SshTimeoutSeconds.ToString(); FullScreenCheck.IsChecked=p.FullScreen; ClipboardCheck.IsChecked=p.RedirectClipboard; MicrophoneCheck.IsChecked=p.RedirectMicrophone;
            UpdateAuthenticationUi();UpdateRdpUi();UpdateConnectionModeUi();
        }
        finally{_suppressProfileChangeTracking=false;_loadedProfileId=p.Id;SetProfileDirty(false);}
        UpdateGnomeRemoteLoginNotice();
    }

    private static string ReadRdpPassword(ConnectionProfile profile)
    {
        var value=CredentialProtector.Unprotect(profile.ProtectedRdpPassword);
        if(string.IsNullOrEmpty(value))value=CredentialProtector.UnprotectPortableRdpPasswordCurrent(profile.PortableProtectedRdpPassword,profile.PortableCredentialKeyId);
        if(string.IsNullOrEmpty(value))value=CredentialProtector.UnprotectPortableRdpPassword(profile.PortableProtectedRdpPassword,profile.PortableCredentialKey);
        return value;
    }

    private static string ReadSshPassword(ConnectionProfile profile)
    {
        var value=profile.SshPassword;
        if(string.IsNullOrEmpty(value))value=CredentialProtector.UnprotectSshPassword(profile.ProtectedSshPassword);
        if(string.IsNullOrEmpty(value))value=CredentialProtector.UnprotectPortableSshPasswordCurrent(profile.PortableProtectedSshPassword,profile.PortableCredentialKeyId);
        return value;
    }

    private ConnectionProfile ReadProfileFromForm()
    {
        var transportMode=ReadConnectionMode();
        var directRdp=transportMode==ConnectionTransportMode.DirectRdp;
        if (!directRdp&&string.IsNullOrWhiteSpace(SshHostBox.Text)) throw new ArgumentException("Укажите SSH-сервер.");
        var normalizedSshHost=directRdp?SshHostBox.Text.Trim():EndpointAddressList.Normalize(SshHostBox.Text);
        if (!directRdp&&string.IsNullOrWhiteSpace(UsernameBox.Text)) throw new ArgumentException("Укажите пользователя.");
        var authentication=ReadAuthenticationMode();
        if(!directRdp&&authentication==AuthenticationMode.PrivateKeyFile)ValidatePrivateKeyFile(PrivateKeyBox.Text.Trim());
        var current = ProfilesList.SelectedItem as ConnectionProfile;
        var keyPassphrase=KeyPassphraseBox.Password;
        var rememberSshPassword=!directRdp&&(authentication==AuthenticationMode.Password?RememberSshPasswordCheck.IsChecked==true:current?.RememberSshPassword==true);
        var sshPassword=!directRdp&&authentication==AuthenticationMode.Password?SshPasswordBox.Password:current?.SshPassword??"";
        if(!directRdp&&authentication==AuthenticationMode.Password&&string.IsNullOrEmpty(sshPassword))throw new ArgumentException("Введите пароль SSH.");
        var rdpEnabled=directRdp||EnableRdpCheck.IsChecked==true;
        var destinationHost=DestinationHostBox.Text.Trim();if(!directRdp&&string.IsNullOrWhiteSpace(destinationHost))destinationHost="127.0.0.1";
        if(rdpEnabled&&string.IsNullOrWhiteSpace(destinationHost)) throw new ArgumentException("Укажите адрес RDP.");
        var useSshCredentialsForRdp=!directRdp&&UseSshCredentialsForRdpCheck.IsChecked==true;
        if(!useSshCredentialsForRdp)CaptureIndependentRdpCredentials();
        var rememberRdpPassword=_independentRememberRdpPassword;
        var rdpUsername=_independentRdpUsername.Trim();
        var rdpPassword=_independentRdpPassword;
        var profileName=ProfileNameBox.Text.Trim();if(string.IsNullOrWhiteSpace(profileName)||profileName.StartsWith("Новый профиль",StringComparison.OrdinalIgnoreCase))profileName=directRdp?DestinationHostBox.Text.Trim():UsernameBox.Text.Trim()+" — "+normalizedSshHost;if(string.IsNullOrWhiteSpace(profileName)||profileName==" — ")profileName="Новый профиль";
        var profile=new ConnectionProfile
        {
            FormatVersion=ConnectionProfile.CurrentFormatVersion,Id=current==null?Guid.NewGuid().ToString("N"):current.Id,Name=profileName,TransportMode=transportMode,
            SshHost=normalizedSshHost,SshPort=directRdp?ReadOptionalPort(SshPortBox.Text,22,"SSH-порт",false):ReadPort(SshPortBox.Text,"SSH-порт",false),Username=UsernameBox.Text.Trim(),Authentication=authentication,
            PrivateKeyPath=PrivateKeyBox.Text.Trim(),SshKeyId=GetSelectedCatalogKeyId(PrivateKeyBox.Text.Trim()),PrivateKeyPassphrase=keyPassphrase,SshPassword=sshPassword,RememberSshPassword=rememberSshPassword,
            ProtectedSshPassword=authentication==AuthenticationMode.PrivateKeyFile?(current?.ProtectedSshPassword??""):(rememberSshPassword?ProtectLocalSsh(sshPassword):""),
            PortableProtectedSshPassword=authentication==AuthenticationMode.PrivateKeyFile?(current?.PortableProtectedSshPassword??""):(rememberSshPassword?CredentialProtector.ProtectPortableSshPasswordCurrent(sshPassword):""),
            RdpEnabled=rdpEnabled,DestinationHost=destinationHost,DestinationPort=ReadOptionalPort(DestinationPortBox.Text,3389,"Порт RDP",false),
            RdpUsername=rdpUsername,RdpPassword=rdpPassword,RememberRdpPassword=rememberRdpPassword,UseSshCredentialsForRdp=useSshCredentialsForRdp,
            ProtectedRdpPassword=rememberRdpPassword?ProtectLocalRdp(rdpPassword):"",
            PortableCredentialKeyId=(rememberSshPassword||rememberRdpPassword)?CredentialProtector.CurrentPortableKeyId:"",
            PortableCredentialKey="",
            PortableProtectedRdpPassword=rememberRdpPassword?CredentialProtector.ProtectPortableRdpPasswordCurrent(rdpPassword):"",
            LocalPort=directRdp?0:ReadOptionalPort(LocalPortBox.Text,0,"Локальный порт",true),ProbeTimeoutSeconds=ReadSeconds(ProbeTimeoutBox.Text,"Проверка IP"),SshTimeoutSeconds=ReadSeconds(SshTimeoutBox.Text,"Установка SSH"),
            SshAccessResponseTimeoutSeconds=current?.SshAccessResponseTimeoutSeconds,
            FullScreen=FullScreenCheck.IsChecked==true,RedirectClipboard=ClipboardCheck.IsChecked==true,RedirectMicrophone=MicrophoneCheck.IsChecked==true,
            RedirectPrinters=current?.RedirectPrinters??false,RedirectSmartCards=current?.RedirectSmartCards??false,RdpAudioMode=current?.RdpAudioMode??0,AutoReconnectRdp=current?.AutoReconnectRdp??true,
            PendingBitviseKey=current?.PendingBitviseKey,
            LastSuccessfulIp=current==null?"":current.LastSuccessfulIp,BitviseSourceProfilePath=current==null?"":current.BitviseSourceProfilePath,ManagedSshAccess=current?.ManagedSshAccess??new ManagedSshAccessState()
        };
        if(!directRdp && current!=null && current.SshPort==profile.SshPort &&
            string.Equals(current.SshHost,profile.SshHost,StringComparison.OrdinalIgnoreCase))
        {
            profile.DetectedServerType=current.DetectedServerType;
            profile.WinboxLocalPort=current.WinboxLocalPort;
        }
        if(current?.GnomeRemoteLogin?.MatchesEndpoint(profile)==true)
            profile.GnomeRemoteLogin=current.GnomeRemoteLogin;
        return profile;
    }

    private AuthenticationMode ReadAuthenticationMode(){return AuthenticationModeBox.SelectedIndex==1?AuthenticationMode.Password:AuthenticationMode.PrivateKeyFile;}
    private ConnectionTransportMode ReadConnectionMode(){return ConnectionModeBox.SelectedIndex==1?ConnectionTransportMode.DirectRdp:ConnectionTransportMode.SshTunnel;}
    private static string ProtectLocalSsh(string value){try{return CredentialProtector.ProtectSshPassword(value);}catch{return "";}}
    private static string ProtectLocalRdp(string value){try{return CredentialProtector.Protect(value);}catch{return "";}}
    private static int ReadOptionalPort(string text,int fallback,string name,bool zero){return string.IsNullOrWhiteSpace(text)?fallback:ReadPort(text,name,zero);}

    private void AuthenticationModeBox_SelectionChanged(object sender,SelectionChangedEventArgs e)
    {
        if(!IsInitialized)return;
        UpdateAuthenticationUi();
        if(!_profilesLoaded||_suppressProfileChangeTracking||ProfilesList.SelectedItem is not ConnectionProfile)return;
        SetProfileDirty(_profileDirtyOutsideAuthentication||IsAuthenticationModeChanged());
    }
    private bool IsAuthenticationModeChanged(){var stored=_profiles.FirstOrDefault(profile=>profile.Id==_loadedProfileId);return stored!=null&&stored.Authentication!=ReadAuthenticationMode();}
    private void UpdateAuthenticationUi()
    {
        var password=ReadAuthenticationMode()==AuthenticationMode.Password;PrivateKeyAuthenticationPanel.Visibility=password?Visibility.Collapsed:Visibility.Visible;PasswordAuthenticationPanel.Visibility=password?Visibility.Visible:Visibility.Collapsed;
        if(AuthenticationChangeHint!=null)AuthenticationChangeHint.Visibility=!_suppressProfileChangeTracking&&IsAuthenticationModeChanged()?Visibility.Visible:Visibility.Collapsed;
    }
    private void ConnectionModeBox_SelectionChanged(object sender,SelectionChangedEventArgs e){if(IsInitialized){UpdateConnectionModeUi();UpdateProfileContextUi();}}
    private void SshHostBox_TextChanged(object sender,TextChangedEventArgs e){if(IsInitialized)UpdateReserveIpTabAvailability();}
    private void UpdateConnectionModeUi()
    {
        if(ConnectionModeBox==null||SshConnectionPanel==null||ConnectionModeSelectorPanel==null||DirectModeBanner==null)return;
        var direct=ReadConnectionMode()==ConnectionTransportMode.DirectRdp;
        var selected=ProfilesList.SelectedItem as ConnectionProfile;
        var draft=selected!=null&&_draftProfileIds.Contains(selected.Id);
        ConnectionModeSelectorPanel.Visibility=draft?Visibility.Visible:Visibility.Collapsed;
        DirectModeBanner.Visibility=direct&&!draft?Visibility.Visible:Visibility.Collapsed;
        SshConnectionTab.Visibility=direct?Visibility.Collapsed:Visibility.Visible;
        SshConnectionPanel.IsEnabled=!direct;SshConnectionPanel.Opacity=direct?0.48:1;
        SshConnectionTitle.Text=LocalizationService.Translate(direct?"SSH-туннель не используется":"Встроенный SSH-клиент");
        SshConnectionSubtitle.Text=LocalizationService.Translate(direct?"Подключение выполняется напрямую к RDP-серверу.":"Всё готово для подключения.");
        DestinationHostLabel.Text=LocalizationService.Translate(direct?"Адрес RDP-сервера":"Адрес внутри туннеля");
        LocalPortLabel.Visibility=direct?Visibility.Collapsed:Visibility.Visible;LocalPortBox.Visibility=direct?Visibility.Collapsed:Visibility.Visible;
        EnableRdpCheck.IsChecked=direct||EnableRdpCheck.IsChecked==true;EnableRdpCheck.IsEnabled=!direct;EnableRdpCheck.Visibility=direct?Visibility.Collapsed:Visibility.Visible;
        ReserveIpTab.Visibility=direct?Visibility.Collapsed:Visibility.Visible;UpdateReserveIpTabAvailability();
        TerminalActionGroup.Visibility=direct?Visibility.Collapsed:Visibility.Visible;SftpActionGroup.Visibility=direct?Visibility.Collapsed:Visibility.Visible;
        UpdateRdpUi();
    }
    private void UpdateReserveIpTabAvailability(int? resolvedAddressCount=null)
    {
        if(ReserveIpTab==null||SshHostBox==null||ReadConnectionMode()==ConnectionTransportMode.DirectRdp)return;
        try
        {
            var configured=EndpointAddressList.Parse(SshHostBox.Text);
            var count=resolvedAddressCount??configured.Count;
            var enabled=resolvedAddressCount.HasValue?count>1:configured.Count>1||!EndpointAddressList.IsSingleLiteral(SshHostBox.Text);
            ReserveIpTab.IsEnabled=enabled;ReserveIpTab.Opacity=enabled?1:0.55;
            ReserveIpTab.ToolTip=LocalizationService.Translate(enabled?"Настройки проверки нескольких адресов одного SSH-сервера.":"Для профиля указан только один IP-адрес.");
            if(ReserveIpDescription!=null)ReserveIpDescription.Text=LocalizationService.Translate(enabled?(resolvedAddressCount.HasValue?"Найдено IP-адресов: "+count+". Они проверяются с единым SSH-портом и ключом сервера.":"Можно указать несколько IP или DNS-имён через точку с запятой. Для всех адресов используется единый SSH-порт и ключ сервера."):"Для профиля указан один IP-адрес. Резервное переключение не используется.");
            if(!enabled&&ReserveIpTab.IsSelected&&SshConnectionTab!=null)SshConnectionTab.IsSelected=true;
        }
        catch(Exception ex)
        {
            ReserveIpTab.IsEnabled=false;ReserveIpTab.Opacity=0.55;ReserveIpTab.ToolTip=ex.Message;
        }
    }
    private void EnableRdpCheck_Changed(object sender,RoutedEventArgs e){if(IsInitialized){UpdateRdpUi();UpdateProfileContextUi();}}
    private void UpdateRdpUi(){if(RdpSettingsPanel==null)return;RdpSettingsPanel.IsEnabled=EnableRdpCheck.IsChecked==true;RdpSettingsPanel.Opacity=RdpSettingsPanel.IsEnabled?1:0.48;}

    private static int ReadPort(string text,string name,bool zero) { int value; if(!int.TryParse(text,out value)||value<(zero?0:1)||value>65535) throw new ArgumentException("Поле «"+name+"» должно содержать порт от "+(zero?0:1)+" до 65535."); return value; }
    private static int ReadSeconds(string text,string name) { int value; if(!int.TryParse(text,out value)||value<1||value>120) throw new ArgumentException("Поле «"+name+"» должно быть от 1 до 120 секунд."); return value; }
    private void UpdateSelectedProfile(ConnectionProfile source) { var target=ProfilesList.SelectedItem as ConnectionProfile;source.IsActive=_sessionManager.IsProfileActive(source.Id);if(source.IsActive&&!_preserveLiveProfileWhileSaving)_activeProfile=source;if(target==null){_profiles.Add(source);ProfilesList.SelectedItem=source;UpdateEmptyState();return;} var index=_profiles.IndexOf(target);_profiles[index]=source;ProfilesList.SelectedIndex=index;ProfileNameBox.Text=source.Name;ProfilesList.Items.Refresh(); }

    private static bool SameProfile(ConnectionProfile? left,ConnectionProfile? right){return left!=null&&right!=null&&!string.IsNullOrWhiteSpace(left.Id)&&left.Id==right.Id;}
    private Task SaveProfilesAsync(){return _profileStore.SaveAsync(_profiles.Where(profile=>!_draftProfileIds.Contains(profile.Id)));}

    private void UpdateEmptyState()
    {
        var hasProfile=ProfilesList.SelectedItem is ConnectionProfile;
        EmptyState.Visibility=hasProfile?Visibility.Collapsed:Visibility.Visible;
        ProfileWorkspace.Visibility=Visibility.Visible;
        ProfileWorkspace.IsHitTestVisible=hasProfile;
        ExportProfileButton.IsEnabled=hasProfile;SaveProfileButton.IsEnabled=hasProfile;DraftSaveButton.IsEnabled=hasProfile;
        UpdateDraftActions();
        if(!hasProfile&&_activeSession?.IsConnected!=true){HeaderStatus.Text="●  Добавьте профиль";HeaderStatus.Foreground=(Brush)FindResource("MutedText");}
    }

    private void UpdateDraftActions()
    {
        if(CancelDraftButton==null||SaveProfileButton==null||DraftActionPanel==null||ConnectionActionPanel==null||ProfileFooterSavePanel==null)return;
        var draft=ProfilesList.SelectedItem is ConnectionProfile profile&&_draftProfileIds.Contains(profile.Id);
        DraftActionPanel.Visibility=draft?Visibility.Visible:Visibility.Collapsed;
        ConnectionActionPanel.Visibility=draft?Visibility.Collapsed:Visibility.Visible;
        ProfileFooterSavePanel.Visibility=draft?Visibility.Collapsed:Visibility.Visible;
        UpdateConnectionModeUi();
    }

    private async void ScaleButton_Click(object sender,RoutedEventArgs e)
    {
        var dialog=new UiScaleDialog(_uiScalePercent){Owner=this};if(dialog.ShowDialog()!=true)return;ApplyUiScale(dialog.SelectedPercent,true);await UiSettingsStore.SaveUiScaleAsync(_uiScalePercent);
    }

    private void HelpButton_Click(object sender,RoutedEventArgs e)
    {
        var window=ProfileDialogOwner.OwnedWindows.OfType<HelpWindow>().FirstOrDefault();
        if(window==null)
        {
            window=new HelpWindow{Owner=ProfileDialogOwner};
            window.Show();
            return;
        }

        if(window.WindowState==WindowState.Minimized)window.WindowState=WindowState.Normal;
        window.Activate();
    }

    private void ApplyUiScale(int percent,bool resizeWindow)
    {
        _uiScalePercent=Math.Max(100,Math.Min(150,percent));var factor=_uiScalePercent/100d;ScaleRoot.LayoutTransform=factor==1?Transform.Identity:new ScaleTransform(factor,factor);ScaleScroller.HorizontalScrollBarVisibility=factor==1?ScrollBarVisibility.Disabled:ScrollBarVisibility.Auto;ScaleScroller.VerticalScrollBarVisibility=factor==1?ScrollBarVisibility.Disabled:ScrollBarVisibility.Auto;ScaleButton.Content=LocalizationService.Translate("Масштаб "+_uiScalePercent+"%");
        if(!resizeWindow||WindowState!=WindowState.Normal)return;var area=SystemParameters.WorkArea;Width=Math.Min(area.Width*0.94,1120*factor);Height=Math.Min(area.Height*0.94,800*factor);Left=area.Left+(area.Width-Width)/2;Top=area.Top+(area.Height-Height)/2;
    }

    private void UpdateProfileContextUi()
    {
        UpdateGnomeRemoteLoginNotice();
        if(_isBusy){UpdateTrayIcon();return;}
        var selected=ProfilesList.SelectedItem as ConnectionProfile;
        var selectedSession=selected==null?null:_sessionManager.Find(selected.Id);
        var rdpConfigured=selected!=null&&(selected.TransportMode==ConnectionTransportMode.DirectRdp||EnableRdpCheck.IsChecked==true);
        var connected=_activeSession?.IsConnected==true&&_activeProfile!=null;
        var direct=connected&&_activeProfile!.TransportMode==ConnectionTransportMode.DirectRdp;
        var selectedDirect=selected?.TransportMode==ConnectionTransportMode.DirectRdp;
        HeaderDisconnectButton.IsEnabled=connected;
        if(connected)
        {
            HeaderStatus.Text=LocalizationService.Translate("●  "+_activeProfile!.Name+(direct?"  •  прямой RDP":_activeAddress==null?"":"  •  "+_activeAddress));
            HeaderStatus.Foreground=(Brush)FindResource("HeaderStatusText");
            if(SameProfile(selected,_activeProfile))
            {
                StatusText.Text=LocalizationService.Translate(direct?"Прямое RDP-подключение":"Подключено"+(_activeAddress==null?"":" через "+_activeAddress));StatusText.Foreground=(Brush)FindResource("SuccessText");
                var activeSession=_activeSession!;ConnectButton.Content=LocalizationService.Translate(!rdpConfigured?"RDP не настроен":activeSession.RdpAvailability==LiveRdpAvailabilityState.Checking?"Проверяем RDP…":activeSession.RdpAvailability==LiveRdpAvailabilityState.Unavailable?"RDP недоступен":activeSession.IsRdpOpen?"RDP открыт":"Открыть RDP");ConnectButton.IsEnabled=rdpConfigured&&activeSession.CanOpenRdp;ConnectButton.ToolTip=activeSession.RdpToolTip;
                TerminalButton.IsEnabled=!selectedDirect;SftpButton.IsEnabled=!selectedDirect;TerminalButton.ToolTip=selectedDirect?LocalizationService.Translate("Терминал доступен только в режиме RDP через SSH."):null;SftpButton.ToolTip=selectedDirect?LocalizationService.Translate("SFTP доступен только в режиме RDP через SSH."):null;
            }
            else
            {
                StatusText.Text=LocalizationService.Translate("Сейчас подключён другой профиль: «"+_activeProfile.Name+"»");StatusText.Foreground=(Brush)FindResource("WarningText");
                ConnectButton.Content=LocalizationService.Translate(rdpConfigured?"Переключиться":"RDP не настроен");ConnectButton.IsEnabled=rdpConfigured;ConnectButton.ToolTip=LocalizationService.Translate(rdpConfigured?"Подключить или открыть удалённый рабочий стол":"RDP отключён в настройках профиля.");
                TerminalButton.IsEnabled=!selectedDirect;SftpButton.IsEnabled=!selectedDirect;
                TerminalButton.ToolTip=LocalizationService.Translate("Переключить SSH-сессию на профиль «"+selected?.Name+"» и открыть терминал.");
                SftpButton.ToolTip=LocalizationService.Translate("Переключить SSH-сессию на профиль «"+selected?.Name+"» и открыть файлы SFTP.");
            }
        }
        else
        {
            var lost=selectedSession?.State==LiveSessionState.Disconnected;
            HeaderStatus.Text=LocalizationService.Translate(lost?"SSH-соединение закрыто":selected==null?"●  Добавьте профиль":"●  Готов к подключению");HeaderStatus.Foreground=(Brush)FindResource("HeaderStatusText");
            StatusText.Text=LocalizationService.Translate(lost?"Соединение потеряно. Подключите профиль снова.":selected==null?"Профиль не выбран":"Готов к подключению");StatusText.Foreground=(Brush)FindResource(lost?"WarningText":"MutedText");
            ConnectButton.Content=LocalizationService.Translate(rdpConfigured?"Подключить RDP":"RDP не настроен");ConnectButton.IsEnabled=rdpConfigured;ConnectButton.ToolTip=LocalizationService.Translate(rdpConfigured?"Подключить или открыть удалённый рабочий стол":"RDP отключён в настройках профиля.");
            TerminalButton.IsEnabled=true;SftpButton.IsEnabled=true;TerminalButton.ToolTip=null;SftpButton.ToolTip=null;
        }
        UpdateServerConnectionInfo();UpdateRdpAvailabilityUi(selected,selectedSession);UpdateRouterOsUi(selected,selectedSession);UpdateTrayIcon();
    }

    private void UpdateRdpAvailabilityUi(ConnectionProfile? selected,LiveConnectionSession? session)
    {
        UpdateServerMaintenanceUi(selected,session);
        if(RdpAvailabilityPanel==null||RdpAvailabilityText==null||RetryRdpButton==null)return;
        var sshProfile=selected!=null&&selected.TransportMode==ConnectionTransportMode.SshTunnel;
        var show=sshProfile&&session?.IsRouterOs!=true;
        RdpAvailabilityPanel.Visibility=show?Visibility.Visible:Visibility.Collapsed;
        var endpointMatches=session!=null &&
            string.Equals(SshHostBox.Text.Trim(),session.Profile.SshHost,StringComparison.OrdinalIgnoreCase) &&
            int.TryParse(SshPortBox.Text,out var sshPort) && sshPort==session.Profile.SshPort &&
            string.Equals(UsernameBox.Text.Trim(),session.Profile.Username,StringComparison.OrdinalIgnoreCase) &&
            string.Equals(DestinationHostBox.Text.Trim(),session.Profile.DestinationHost,StringComparison.OrdinalIgnoreCase) &&
            int.TryParse(DestinationPortBox.Text,out var destinationPort) && destinationPort==session.Profile.DestinationPort &&
            EnableRdpCheck.IsChecked==true;
        var currentResult=show && endpointMatches && selected!.RdpEnabled && session?.IsConnected==true;
        var availability=currentResult?session!.RdpAvailability:LiveRdpAvailabilityState.NotChecked;
        var background=Color.FromRgb(239,245,248);
        var border=Color.FromRgb(199,219,228);
        var foreground=Color.FromRgb(76,112,132);
        switch(availability)
        {
            case LiveRdpAvailabilityState.Available:
                background=Color.FromRgb(226,246,234);border=Color.FromRgb(137,199,161);foreground=Color.FromRgb(20,112,67);
                break;
            case LiveRdpAvailabilityState.Unavailable:
                background=Color.FromRgb(252,231,232);border=Color.FromRgb(231,163,167);foreground=Color.FromRgb(161,39,50);
                break;
            case LiveRdpAvailabilityState.Checking:
                background=Color.FromRgb(255,243,214);border=Color.FromRgb(231,199,122);foreground=Color.FromRgb(133,96,24);
                break;
        }
        RdpAvailabilityBadge.Background=new SolidColorBrush(background);
        RdpAvailabilityBadge.BorderBrush=new SolidColorBrush(border);
        RdpAvailabilityText.Foreground=new SolidColorBrush(foreground);
        if(!show)return;
        RdpAvailabilityText.Text=EnableRdpCheck.IsChecked!=true?LocalizationService.Translate("Только SSH"):
            session?.State==LiveSessionState.Disconnected?session.RdpStateText:
            availability==LiveRdpAvailabilityState.Checking?LocalizationService.Translate("Проверяем RDP…"):
            availability==LiveRdpAvailabilityState.Unavailable?LocalizationService.Translate("RDP недоступен"):
            availability==LiveRdpAvailabilityState.Available?session!.RdpStateText:
            LocalizationService.Translate("RDP ожидает проверки");
        RetryRdpButton.Visibility=session?.CanRetryRdp==true?Visibility.Visible:Visibility.Collapsed;
        RetryRdpButton.IsEnabled=session?.CanRetryRdp==true;
    }

    private async void BrowseKeyButton_Click(object sender, RoutedEventArgs e)
    {
        var d=new OpenFileDialog{Title="Выберите закрытый ключ Bitvise, PuTTY или OpenSSH",Filter="Закрытые SSH-ключи|*.bkp;*.ppk;*.pem;*.key;id_*;*.*|Bitvise Keypair Backup|*.bkp|PuTTY / Bitvise PPK|*.ppk|Все файлы|*.*"};
        if(d.ShowDialog(ProfileDialogOwner)==true){try{string format;if(d.FileName.EndsWith(".bkp",StringComparison.OrdinalIgnoreCase)){PrivateKeyBox.Text=BitviseKeyImporter.Import(d.FileName,KeyPassphraseBox.Password);format="Bitvise BKP (импортирован автоматически)";}else{format=ValidatePrivateKeyFile(d.FileName);PrivateKeyBox.Text=PortableStorage.ImportKey(d.FileName);}await RegisterSelectedKeyPathAsync(PrivateKeyBox.Text,Path.GetFileNameWithoutExtension(d.FileName));KeyHelpText.Text="Ключ принят и добавлен в хранилище: "+Path.GetFileName(d.FileName)+" — "+format+".";}catch(Exception ex){MessageBox.Show(ProfileDialogOwner,ex.Message,"Этот файл не подходит",MessageBoxButton.OK,MessageBoxImage.Warning);}}
    }

    private static string ValidatePrivateKeyFile(string path)
    {
        path=PortableStorage.ResolvePath(path);
        if(string.IsNullOrWhiteSpace(path)||!File.Exists(path))throw new ArgumentException("Выберите существующий файл закрытого SSH-ключа.");
        if(path.EndsWith(".pub",StringComparison.OrdinalIgnoreCase))throw new ArgumentException("Это публичный ключ (.pub). Выберите закрытый ключ.");
        string first; using(var reader=new StreamReader(path)){first=reader.ReadLine()??"";}
        if(first.StartsWith("PuTTY-User-Key-File-2:",StringComparison.OrdinalIgnoreCase))return "PuTTY/Bitvise PPK v2";
        if(first.StartsWith("PuTTY-User-Key-File-3:",StringComparison.OrdinalIgnoreCase))return "PuTTY/Bitvise PPK v3";
        if(first.IndexOf("PRIVATE KEY",StringComparison.OrdinalIgnoreCase)>=0)return "OpenSSH/PEM";
        if(path.EndsWith(".bkp",StringComparison.OrdinalIgnoreCase))return "Bitvise BKP";
        throw new ArgumentException("Формат не распознан. Экспортируйте закрытый ключ из Bitvise как PPK или OpenSSH.");
    }

    private void ClearLog_Click(object sender,RoutedEventArgs e){while(_pendingLogLines.TryDequeue(out _)){}LogBox.Clear();CopyLogButton.IsEnabled=false;}
    private async void CopyLog_Click(object sender,RoutedEventArgs e)
    {
        FlushPendingLog();if(string.IsNullOrEmpty(LogBox.Text))return;
        try{Clipboard.SetText(LogBox.Text);CopyLogButton.Content="Скопировано";CopyLogButton.IsEnabled=false;await Task.Delay(1200);CopyLogButton.Content="Копировать";CopyLogButton.IsEnabled=!string.IsNullOrEmpty(LogBox.Text);}catch(Exception ex){MessageBox.Show(ProfileDialogOwner,"Не удалось скопировать журнал: "+ex.Message,"Копирование журнала",MessageBoxButton.OK,MessageBoxImage.Warning);}
    }
    private async void TerminalButton_Click(object sender,RoutedEventArgs e)
    {
        try{if(!await EnsureToolSessionAsync("открыть терминал"))return;var session=_activeSession??throw new InvalidOperationException("Активная SSH-сессия не найдена.");await OpenManagedTerminalAsync(session);RefreshSessionsUi();}catch(Exception ex){MessageBox.Show(ProfileDialogOwner,FriendlyError(ex),"SSH-терминал",MessageBoxButton.OK,MessageBoxImage.Warning);}
    }
    private async void SftpButton_Click(object sender,RoutedEventArgs e)
    {
        try
        {
            if(!await EnsureToolSessionAsync("открыть SFTP"))return;
            var session=_activeSession??throw new InvalidOperationException("Активная SSH-сессия не найдена.");
            await OpenManagedSftpAsync(session);
        }
        catch(Exception ex){MessageBox.Show(ProfileDialogOwner,FriendlyError(ex),"SFTP",MessageBoxButton.OK,MessageBoxImage.Warning);}
        finally{UpdateProfileContextUi();}
    }
    private void AppendLog(string message)
    {
        ClientDiagnostics.Event("ui.log","message",message);
        // Keep startup log-location notices, but leave internal records in the file.
        var visible=message.Replace("\r\n","\n").Split('\n').Where(line =>
            !System.Text.RegularExpressions.Regex.IsMatch(line,
                @"^\s*(?:\[[^\]\r\n]+\]\s*)?(?:\[DEBUG\s|DEBUG:|__FSRDP_)",
                System.Text.RegularExpressions.RegexOptions.CultureInvariant));
        message=string.Join(Environment.NewLine,visible);
        if(string.IsNullOrWhiteSpace(message))return;
        _pendingLogLines.Enqueue(DateTime.Now.ToString("HH:mm:ss.fff")+"  "+LocalizationService.Translate(message)+Environment.NewLine);
        ScheduleLogFlush();
    }

    private void ScheduleLogFlush()
    {
        if(_shutdownInProgress||Interlocked.Exchange(ref _logFlushScheduled,1)!=0)return;
        try{Dispatcher.BeginInvoke(new Action(FlushPendingLog),DispatcherPriority.Background);}
        catch{Interlocked.Exchange(ref _logFlushScheduled,0);}
    }

    private void FlushPendingLog()
    {
        Interlocked.Exchange(ref _logFlushScheduled,0);
        if(_pendingLogLines.IsEmpty)return;var batch=new StringBuilder();var count=0;while(count<200&&_pendingLogLines.TryDequeue(out var line)){batch.Append(LocalizationService.Translate(line));count++;}if(batch.Length==0)return;
        LogBox.AppendText(batch.ToString());
        if(LogBox.Text.Length>120000){var cut=LogBox.Text.Length-90000;var newline=LogBox.Text.IndexOf('\n',cut);LogBox.Text=newline>=0?LogBox.Text.Substring(newline+1):LogBox.Text.Substring(cut);LogBox.CaretIndex=LogBox.Text.Length;}
        LogBox.ScrollToEnd();
        CopyLogButton.IsEnabled=true;
        if(!_pendingLogLines.IsEmpty)ScheduleLogFlush();
    }
    private void SetBusy(bool busy)
    {
        _isBusy=busy;ProfilesList.IsEnabled=!busy;_profileEditorWindow?.SetOperationBusy(busy);
        if(busy)
        {
            ConnectButton.IsEnabled=false;TerminalButton.IsEnabled=false;SftpButton.IsEnabled=false;ManageOpenSshButton.IsEnabled=false;HeaderDisconnectButton.IsEnabled=false;
            StatusText.Text="Подключение…";StatusText.Foreground=(Brush)FindResource("WarningText");
            HeaderStatus.Text="●  Подключаемся: "+((ProfilesList.SelectedItem as ConnectionProfile)?.Name??"профиль");HeaderStatus.Foreground=(Brush)FindResource("HeaderStatusText");
            UpdateTrayIcon();RefreshSessionsUi();return;
        }
        if(_activeSession!=null&&!_activeSession.Tunnel.IsConnected&&_activeSession.State==LiveSessionState.Connecting)
        {
            var failed=_activeSession;failed.MarkDisconnected();_sessionManager.Remove(failed);_activeSession=null;RefreshSessionsUi();
        }
        UpdateProfileContextUi();
    }

    private void UpdateTrayIcon()
    {
        var session=GetTraySession();var connected=session!=null&&session.IsConnected;
        var rdpOpen=session!=null&&session.IsRdpOpen;
        _trayIcon?.Update(_isBusy,connected,session?.ProfileName??"",session?.ActiveAddress?.ToString()??"",rdpOpen,session?.Profile.RdpEnabled==true&&session.LocalPort>0);
    }

    private void ShutdownApplicationNow()
    {
        if(!_shutdownInProgress&&TryActivateSshManagementWindow())return;
        if(_shutdownInProgress)return;
        _shutdownInProgress=true;
        _allowClose=true;
        ReleaseWinboxWindows();
        foreach(var session in _sessionManager.Sessions.ToArray()){session.ConnectionCts?.Cancel();session.CloseEmbeddedRdp();RdpLauncher.StopImmediately(session.RdpProcess);session.RdpProcess=null;}
        try{_trayIcon?.Dispose();}catch{}
        _trayIcon=null;
        Environment.Exit(0);
    }

    private void ShutdownApplicationFromCloseDialog(CancelEventArgs e)
    {
        e.Cancel=false;
        ShutdownApplicationNow();
    }

    internal void PrepareForSystemShutdown()
    {
        _allowClose=true;
        ReleaseWinboxWindows();
        foreach(var session in _sessionManager.Sessions.ToArray())session.ConnectionCts?.Cancel();
        _trayIcon?.Dispose();
        _trayIcon=null;
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if(!_shutdownInProgress&&TryActivateSshManagementWindow()){e.Cancel=true;return;}
        if(_allowClose)
        {
            base.OnClosing(e);
            return;
        }

        if(_profileDirty)
        {
            e.Cancel=true;
            if(_dirtyClosePromptInProgress)return;
            _dirtyClosePromptInProgress=true;
            Dispatcher.BeginInvoke(new Action(async () =>
            {
                var proceed=false;
                try{proceed=await ResolveUnsavedProfileAsync();}finally{_dirtyClosePromptInProgress=false;}
                if(proceed)Close();
            }));
            return;
        }

        e.Cancel=true;
        if(_shutdownInProgress)return;
        var active=_sessionManager.Sessions.Count>0||_isBusy;
        var message=active?(_sessionManager.Sessions.Count>1?"Сейчас работают активные соединения: "+_sessionManager.Sessions.Count+". Как поступить?":"Сейчас работает активное соединение. Как поступить?"):"Как поступить с FSRDP?";
        var choice=MessageBox.ChooseCloseBehavior(this,message,active);
        if(choice==AppCloseChoice.MinimizeToTray)
        {
            if(!HideToTray(true))ShutdownApplicationNow();
        }
        else if(choice==AppCloseChoice.Disconnect)_=DisconnectAllSessionsAsync("Отключено пользователем.");
        else if(choice==AppCloseChoice.Exit){ShutdownApplicationFromCloseDialog(e);return;}
    }
}
