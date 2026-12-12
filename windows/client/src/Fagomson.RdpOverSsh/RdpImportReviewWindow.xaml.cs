using System.Windows;
using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh;

public partial class RdpImportReviewWindow : Window
{
    public RdpImportReviewWindow(ConnectionProfile profile,IReadOnlyList<string> notices)
    {
        InitializeComponent();Profile=profile;
        ProfileNameBox.Text=profile.Name;HostBox.Text=profile.DestinationHost;PortBox.Text=profile.DestinationPort.ToString();UsernameBox.Text=profile.RdpUsername;
        FullScreenCheck.IsChecked=profile.FullScreen;ClipboardCheck.IsChecked=profile.RedirectClipboard;MicrophoneCheck.IsChecked=profile.RedirectMicrophone;
        NoticesList.ItemsSource=notices.Select(item=>"•  "+item).ToArray();
    }

    public ConnectionProfile Profile { get; private set; }

    private void Accept_Click(object sender,RoutedEventArgs e)
    {
        var name=ProfileNameBox.Text.Trim();var host=HostBox.Text.Trim();
        if(string.IsNullOrWhiteSpace(name)){MessageBox.Show(this,"Укажите название профиля.","Проверка RDP",MessageBoxButton.OK,MessageBoxImage.Information);return;}
        if(string.IsNullOrWhiteSpace(host)){MessageBox.Show(this,"Укажите адрес удалённого компьютера.","Проверка RDP",MessageBoxButton.OK,MessageBoxImage.Information);return;}
        int port;if(!int.TryParse(PortBox.Text.Trim(),out port)||port<1||port>65535){MessageBox.Show(this,"Порт RDP должен быть от 1 до 65535.","Проверка RDP",MessageBoxButton.OK,MessageBoxImage.Information);return;}
        Profile.Name=name;Profile.DestinationHost=host;Profile.DestinationPort=port;Profile.RdpUsername=UsernameBox.Text.Trim();Profile.FullScreen=FullScreenCheck.IsChecked==true;Profile.RedirectClipboard=ClipboardCheck.IsChecked==true;Profile.RedirectMicrophone=MicrophoneCheck.IsChecked==true;
        DialogResult=true;
    }
}
