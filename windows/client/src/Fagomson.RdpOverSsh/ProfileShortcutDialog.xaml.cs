namespace Fagomson.RdpOverSsh;

using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;
using System.Windows;

public partial class ProfileShortcutDialog : Window
{
    public ProfileShortcutDialog(ConnectionProfile profile)
    {
        InitializeComponent();ProfileNameText.Text=profile.Name;
        var ssh=profile.TransportMode==ConnectionTransportMode.SshTunnel;
        RdpCheck.IsChecked=profile.RdpEnabled;RdpCheck.IsEnabled=profile.RdpEnabled;
        TerminalCheck.IsEnabled=ssh;SftpCheck.IsEnabled=ssh;DirectModeNote.Visibility=ssh?Visibility.Collapsed:Visibility.Visible;SshOnlyModeNote.Visibility=ssh&&!profile.RdpEnabled?Visibility.Visible:Visibility.Collapsed;
        UpdateCreateButton();
    }

    public IReadOnlyList<ProfileShortcutTool> SelectedTools
    {
        get
        {
            var tools=new List<ProfileShortcutTool>();
            if(RdpCheck.IsChecked==true&&RdpCheck.IsEnabled)tools.Add(ProfileShortcutTool.Rdp);
            if(TerminalCheck.IsChecked==true&&TerminalCheck.IsEnabled)tools.Add(ProfileShortcutTool.Terminal);
            if(SftpCheck.IsChecked==true&&SftpCheck.IsEnabled)tools.Add(ProfileShortcutTool.Sftp);
            return tools;
        }
    }

    private void SelectionChanged(object sender,RoutedEventArgs e)=>UpdateCreateButton();
    private void UpdateCreateButton(){if(CreateButton!=null)CreateButton.IsEnabled=SelectedTools.Count>0;}
    private void CreateButton_Click(object sender,RoutedEventArgs e){if(SelectedTools.Count>0)DialogResult=true;}
}
