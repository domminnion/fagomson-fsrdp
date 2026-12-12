using System.Windows;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class SshRevocationCredentialsWindow : Window
{
    private readonly ConnectionProfile _profile;
    public SshRevocationCredentialsWindow(ConnectionProfile profile)
    {
        InitializeComponent();_profile=profile;TargetText.Text=profile.Username+"@"+profile.SshHost+":"+profile.SshPort;
        var previous=profile.ManagedSshAccess.PreviousAuthentication;
        FallbackHint.Text=previous==AuthenticationMode.Password?"Если предыдущий пароль сохранён в профиле, поле можно оставить пустым. Иначе введите его для контрольного подключения.":"Если прежний ключ защищён другой парольной фразой, введите её в последнем поле.";
    }
    public SshRevocationCredentials Credentials { get; private set; } = new SshRevocationCredentials();
    private void Accept_Click(object sender,RoutedEventArgs e){Credentials=new SshRevocationCredentials{CurrentKeyPassphrase=CurrentPassphraseBox.Password,FallbackPassword=FallbackPasswordBox.Password,FallbackKeyPassphrase=FallbackPassphraseBox.Password};DialogResult=true;}
}
