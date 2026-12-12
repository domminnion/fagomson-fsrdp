using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class ConnectionManagerWindow
{
    private readonly ObservableCollection<ConnectionProfile>? _profileSource;
    private readonly Func<ConnectionProfile,Task>? _connectProfile;
    private readonly Func<ConnectionProfile,ProfileConnectionAction,Task>? _connectProfileAction;
    private readonly Func<ConnectionProfile,Task>? _editProfile;
    private readonly Func<ConnectionProfile,bool>? _includeProfile;
    private readonly ObservableCollection<AvailableProfileRow> _availableProfileRows=new ObservableCollection<AvailableProfileRow>();
    private ICollectionView? _availableProfileView;
    private bool _profileLaunchPending;

    private void InitializeAvailableProfiles()
    {
        AvailableProfilesTab.Visibility=_profileSource!=null&&_connectProfile!=null?Visibility.Visible:Visibility.Collapsed;
        if(_profileSource==null||_connectProfile==null)return;
        _availableProfileView=CollectionViewSource.GetDefaultView(_availableProfileRows);
        _availableProfileView.Filter=MatchesAvailableProfile;
        AvailableProfilesList.ItemsSource=_availableProfileView;
        _profileSource.CollectionChanged+=AvailableProfileSource_CollectionChanged;
        UpdateAvailableProfilesLanguage();RefreshAvailableProfiles();
        if(_manager.Sessions.Count==0)AvailableProfilesTab.IsSelected=true;
    }

    private void DetachAvailableProfiles()
    {
        if(_profileSource!=null)_profileSource.CollectionChanged-=AvailableProfileSource_CollectionChanged;
    }

    private void AvailableProfileSource_CollectionChanged(object? sender,NotifyCollectionChangedEventArgs e)=>RefreshAvailableProfiles();

    private void ProfileTabs_SelectionChanged(object sender,SelectionChangedEventArgs e)
    {
        if(ReferenceEquals(e.Source,ProfileTabs)&&AvailableProfilesTab.IsSelected&&_availableProfileView!=null)RefreshAvailableProfiles();
    }

    private void UpdateAvailableProfilesLanguage()
    {
        OpenProfilesTab.Header=LocalizationService.IsEnglish?"Open":"Открытые";
        AvailableProfilesTab.Header=LocalizationService.IsEnglish?"Profiles":"Профили";
        AvailableProfileHintText.Text=LocalizationService.IsEnglish
            ?"Saved profiles. Start new connections without leaving the dispatcher."
            :"Сохранённые профили. Новые подключения открываются здесь же.";
        AvailableProfileSearch.ToolTip=LocalizationService.IsEnglish?"Find a profile by name":"Поиск профиля по имени";
    }

    private bool MatchesAvailableProfile(object item)
    {
        if(!(item is AvailableProfileRow row))return false;
        var search=AvailableProfileSearch.Text.Trim();
        return search.Length==0||row.ProfileName.IndexOf(search,StringComparison.OrdinalIgnoreCase)>=0;
    }

    private void AvailableProfileSearch_TextChanged(object sender,TextChangedEventArgs e)
    {
        if(_availableProfileView==null)return;
        _availableProfileView.Refresh();UpdateAvailableProfilesEmptyState();
    }

    private void RefreshAvailableProfiles()
    {
        if(_profileSource==null||_availableProfileView==null)return;
        var profiles=_profileSource.Where(profile=>_includeProfile?.Invoke(profile)!=false).ToArray();
        var ids=new HashSet<string>(profiles.Select(profile=>profile.Id),StringComparer.OrdinalIgnoreCase);
        foreach(var row in _availableProfileRows.ToArray())
            if(!ids.Contains(row.Profile.Id))_availableProfileRows.Remove(row);
        for(var index=0;index<profiles.Length;index++)
        {
            var profile=profiles[index];
            var row=_availableProfileRows.FirstOrDefault(item=>string.Equals(item.Profile.Id,profile.Id,StringComparison.OrdinalIgnoreCase));
            if(row==null){row=new AvailableProfileRow(profile);_availableProfileRows.Insert(index,row);}
            else if(_availableProfileRows.IndexOf(row)!=index)_availableProfileRows.Move(_availableProfileRows.IndexOf(row),index);
            row.Refresh(profile,_manager.Find(profile.Id),_profileLaunchPending);
        }
        _availableProfileView.Refresh();UpdateAvailableProfilesEmptyState();
    }

    private void RefreshAvailableProfileStates()
    {
        foreach(var row in _availableProfileRows)row.Refresh(row.Profile,_manager.Find(row.Profile.Id),_profileLaunchPending);
    }

    private void UpdateAvailableProfilesEmptyState()
    {
        if(_availableProfileView==null)return;
        AvailableProfilesEmptyText.Visibility=_availableProfileView.IsEmpty?Visibility.Visible:Visibility.Collapsed;
        AvailableProfilesEmptyText.Text=_availableProfileRows.Count==0
            ?(LocalizationService.IsEnglish?"No saved profiles.":"Нет сохранённых профилей.")
            :(LocalizationService.IsEnglish?"No profiles match the search.":"Профили не найдены.");
        if(AvailableProfilesList.SelectedItem==null&&!_availableProfileView.IsEmpty)
            AvailableProfilesList.SelectedItem=_availableProfileView.Cast<AvailableProfileRow>().FirstOrDefault();
    }


    private void AvailableProfileActions_Click(object sender,RoutedEventArgs e)
    {
        if(!(sender is Button button)||!(button.Tag is AvailableProfileRow row))return;
        AvailableProfilesList.SelectedItem=row;
        var menu=BuildProfileActionsMenu(button,row.Profile,_manager.Find(row.Profile.Id));
        button.ContextMenu=menu;menu.IsOpen=true;e.Handled=true;
    }

    private void AddAvailableProfileAction(ContextMenu menu,AvailableProfileRow row,string header,ProfileConnectionAction action)
    {
        var item=new MenuItem{Header=header,IsEnabled=row.CanConnect,Style=(Style)FindResource("FocusMenuItem")};
        item.Click+=async (sender,args)=>await ConnectAvailableProfileAsync(row,action);
        menu.Items.Add(item);
    }

    private async void EditOpenProfile_Click(object sender,RoutedEventArgs e)
    {
        var session=GetProfileActionSession(sender);
        if(session!=null)await EditProfileFromDispatcherAsync(session.ProfileId);
    }

    private async void EditSavedProfile_Click(object sender,RoutedEventArgs e)
    {
        if((sender as FrameworkElement)?.Tag is ConnectionProfile profile)
            await EditProfileFromDispatcherAsync(profile.Id);
    }

    private async Task EditProfileFromDispatcherAsync(string profileId)
    {
        if(_profileLaunchPending||_editProfile==null)return;
        var profile=_profileSource?.FirstOrDefault(item=>item.Id==profileId&&_includeProfile?.Invoke(item)!=false);
        if(profile==null){RefreshAvailableProfiles();return;}
        var session=_manager.Find(profile.Id);
        if(session?.State==LiveSessionState.Connecting||session?.State==LiveSessionState.Disconnecting)return;
        _profileLaunchPending=true;RefreshAvailableProfileStates();
        try{await _editProfile(profile);}
        catch(Exception ex){MessageBox.Show(this,ex.Message,LocalizationService.IsEnglish?"Edit profile":"Редактирование профиля",
            MessageBoxButton.OK,MessageBoxImage.Warning);}
        finally{_profileLaunchPending=false;RefreshAvailableProfiles();}
    }

    private async void ConnectAvailableProfile_Click(object sender,RoutedEventArgs e)
    {
        if((sender as FrameworkElement)?.Tag is AvailableProfileRow row)
            await ConnectAvailableProfileAsync(row,ProfileConnectionAction.Default);
    }

    private async Task ConnectAvailableProfileAsync(AvailableProfileRow row,ProfileConnectionAction action)
    {
        if(_profileLaunchPending||(_connectProfile==null&&_connectProfileAction==null)||!row.CanConnect)return;
        var profile=_profileSource?.FirstOrDefault(item=>item.Id==row.Profile.Id&&_includeProfile?.Invoke(item)!=false);
        if(profile==null){RefreshAvailableProfiles();return;}
        _profileLaunchPending=true;RefreshAvailableProfileStates();
        try
        {
            // Use the main client's launch path; it already owns credentials, tunnels and duplicate checks.
            if(_connectProfileAction!=null)await _connectProfileAction(profile,action);
            else if(_connectProfile!=null)await _connectProfile(profile);
            var session=_manager.Find(profile.Id);
            if(session?.IsConnected==true)
            {
                var active=Workspace.ActiveTab;
                var tab=active!=null&&ReferenceEquals(active.Session,session)?active:
                    Workspace.OpenTabs.FirstOrDefault(candidate=>ReferenceEquals(candidate.Session,session));
                if(tab!=null){Workspace.SelectTab(tab);OpenProfilesTab.IsSelected=true;}
            }
        }
        catch(Exception ex)
        {
            MessageBox.Show(this,ex.Message,LocalizationService.IsEnglish?"Profile connection":"Подключение профиля",MessageBoxButton.OK,MessageBoxImage.Warning);
        }
        finally{_profileLaunchPending=false;RefreshAvailableProfiles();}
    }

    private sealed class AvailableProfileRow : INotifyPropertyChanged
    {
        public AvailableProfileRow(ConnectionProfile profile){Profile=profile;}
        public ConnectionProfile Profile { get; private set; }
        public string ProfileName { get; private set; }="";
        public string ServerType { get; private set; }="";
        public string ConnectionSummary { get; private set; }="";
        public string StateText { get; private set; }="";
        public string ConnectActionText { get; private set; }="";
        public bool CanConnect { get; private set; }
        public bool IsSshActive { get; private set; }
        public bool IsRdpActive { get; private set; }
        public bool IsSftpActive { get; private set; }

        public void Refresh(ConnectionProfile profile,LiveConnectionSession? session,bool pending)
        {
            var serverType=session?.OperatingSystem?.ShortName??profile.DetectedServerType;
            var summary=profile.TransportMode==ConnectionTransportMode.DirectRdp
                ?"RDP  "+profile.DestinationHost+":"+profile.DestinationPort
                :"SSH  "+profile.Username+"@"+profile.SshHost+":"+profile.SshPort;
            var state=session?.StateText??(LocalizationService.IsEnglish?"Not connected":"Не подключён");
            var action=session?.State==LiveSessionState.Connecting
                ?(LocalizationService.IsEnglish?"Connecting...":"Подключение...")
                :session?.IsConnected==true
                    ?(LocalizationService.IsEnglish?"Open":"Открыть")
                    :(LocalizationService.IsEnglish?"Connect":"Подключить");
            var canConnect=!pending&&session?.State!=LiveSessionState.Connecting&&session?.State!=LiveSessionState.Disconnecting;
            var ssh=session?.IsSshActive==true;var rdp=session?.IsRdpActive==true;var sftp=session?.IsSftpActive==true;
            var changed=!ReferenceEquals(Profile,profile)||ProfileName!=profile.Name||ServerType!=serverType||
                ConnectionSummary!=summary||StateText!=state||ConnectActionText!=action||CanConnect!=canConnect||
                IsSshActive!=ssh||IsRdpActive!=rdp||IsSftpActive!=sftp;
            Profile=profile;ProfileName=profile.Name;ServerType=serverType;ConnectionSummary=summary;StateText=state;
            ConnectActionText=action;CanConnect=canConnect;IsSshActive=ssh;IsRdpActive=rdp;IsSftpActive=sftp;
            if(changed)PropertyChanged?.Invoke(this,new PropertyChangedEventArgs(null));
        }

        public event PropertyChangedEventHandler? PropertyChanged;
    }
}

