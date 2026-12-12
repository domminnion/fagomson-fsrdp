using System.Windows;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private void UpdateGnomeRemoteLoginNotice()
    {
        if(GnomeRemoteLoginNotice==null || RdpUsernameLabel==null || RdpPasswordLabel==null)return;
        var selected=ProfilesList.SelectedItem as ConnectionProfile;
        int.TryParse(SshPortBox.Text,out var sshPort);
        int.TryParse(DestinationPortBox.Text,out var rdpPort);
        var destination=DestinationHostBox.Text.Trim();
        var shownEndpoint=new ConnectionProfile
        {
            TransportMode=ReadConnectionMode(),
            SshHost=SshHostBox.Text.Trim(),
            SshPort=sshPort,
            DestinationHost=string.IsNullOrEmpty(destination)?"127.0.0.1":destination,
            DestinationPort=string.IsNullOrWhiteSpace(DestinationPortBox.Text)?3389:rdpPort
        };
        var visible=EnableRdpCheck.IsChecked==true &&
            selected?.GnomeRemoteLogin?.MatchesEndpoint(shownEndpoint)==true;
        GnomeRemoteLoginNotice.Visibility=visible?Visibility.Visible:Visibility.Collapsed;
        GnomeRemoteLoginSystemText.Text=visible?selected!.GnomeRemoteLogin!.SystemName:"";
        UpdateXrdpSessionNotice(selected,shownEndpoint,visible);
        var reuse=UseSshCredentialsForRdpCheck.IsChecked==true;
        GnomeRemoteLoginSshWarning.Visibility=visible&&reuse?Visibility.Visible:Visibility.Collapsed;
        RdpUsernameLabel.Text=LocalizationService.Translate(visible&&!reuse?"Служебный логин GNOME":"Пользователь RDP");
        RdpPasswordLabel.Text=LocalizationService.Translate(visible&&!reuse?"Служебный пароль GNOME":"Пароль RDP");
    }

    private void UpdateXrdpSessionNotice(ConnectionProfile? selected,ConnectionProfile shownEndpoint,bool gnomeVisible)
    {
        if(XrdpSessionNotice==null)return;
        var session=selected==null?null:_sessionManager.Find(selected.Id);
        var sameEndpoint=session!=null &&
            string.Equals(session.Profile.SshHost,shownEndpoint.SshHost,StringComparison.OrdinalIgnoreCase) &&
            session.Profile.SshPort==shownEndpoint.SshPort &&
            string.Equals(session.Profile.DestinationHost,shownEndpoint.DestinationHost,StringComparison.OrdinalIgnoreCase) &&
            session.Profile.DestinationPort==shownEndpoint.DestinationPort;
        var localTarget=shownEndpoint.DestinationHost=="127.0.0.1" ||
            string.Equals(shownEndpoint.DestinationHost,"localhost",StringComparison.OrdinalIgnoreCase);
        var visible=!gnomeVisible && EnableRdpCheck.IsChecked==true &&
            shownEndpoint.TransportMode==ConnectionTransportMode.SshTunnel &&
            session?.CanOpenSshTools==true && !session.IsRouterOs &&
            sameEndpoint && localTarget &&
            session.OperatingSystem?.XrdpLoopbackPorts.Contains(shownEndpoint.DestinationPort)==true;
        XrdpSessionNotice.Visibility=visible?Visibility.Visible:Visibility.Collapsed;
    }

    private void XrdpSessionHelp_Click(object sender,RoutedEventArgs e)
    {
        var window=new HelpWindow("xrdp:"){Owner=ProfileDialogOwner};
        window.Show();
    }

    private async Task ClearGnomeRemoteLoginNoticeAsync(LiveConnectionSession session)
    {
        var profile=_profiles.FirstOrDefault(item=>item.Id==session.ProfileId)??session.Profile;
        if(profile.GnomeRemoteLogin?.MatchesEndpoint(session.Profile)!=true)return;
        profile.GnomeRemoteLogin=null;
        session.UpdateProfile(profile);
        await SaveProfilesAsync();
        UpdateGnomeRemoteLoginNotice();
    }

    private void GnomeRemoteLoginHelp_Click(object sender,RoutedEventArgs e)
    {
        var window=new HelpWindow("GNOME Remote Login"){Owner=ProfileDialogOwner};
        window.Show();
    }
}
