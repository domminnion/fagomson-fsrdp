using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;
using Renci.SshNet.Common;

namespace Fagomson.RdpOverSsh;

internal sealed class PackageKeyPassphraseDialog : Window
{
    private readonly PasswordBox _password = new PasswordBox();
    private readonly TextBlock _status = new TextBlock { TextWrapping = TextWrapping.Wrap };
    private readonly Button _accept = new Button();
    private readonly ConnectionProfile _profile;
    private readonly CancellationToken _token;
    private bool _closed;
    private SshPublicKeyInformation? _information;

    private static string Ui(string ru,string en)=>LocalizationService.IsEnglish?en:ru;

    private PackageKeyPassphraseDialog(ConnectionProfile profile,CancellationToken token,bool fromPackage)
    {
        _profile=profile;_token=token;
        Title=fromPackage ? Ui("Ключ из полученного комплекта","Key from the received package") : Ui("Ранее проверенный ключ","Previously verified key");
        Width=540;SizeToContent=SizeToContent.Height;ResizeMode=ResizeMode.NoResize;
        WindowStartupLocation=WindowStartupLocation.CenterOwner;ShowInTaskbar=false;
        var panel=new StackPanel { Margin=new Thickness(22) };
        panel.Children.Add(new TextBlock
        {
            Text=fromPackage ? Ui("Парольная фраза ключа из комплекта","Package key passphrase") : Ui("Парольная фраза SSH-ключа","SSH key passphrase"),
            FontSize=20,FontWeight=FontWeights.Bold,TextWrapping=TextWrapping.Wrap
        });
        panel.Children.Add(new TextBlock
        {
            Text=profile.Username+"@"+profile.SshHost,
            Margin=new Thickness(0,8,0,8),TextWrapping=TextWrapping.Wrap
        });
        panel.Children.Add(new TextBlock
        {
            Text=fromPackage ? Ui("Это фраза нового закрытого SSH-ключа, заданная в менеджере. Она может отличаться от фразы текущего ключа, пароля учётной записи и пароля почтового ZIP.",
                "Enter the new SSH private key passphrase set in the manager. It can differ from the current key, account password and email ZIP password.") : Path.GetFileName(profile.PrivateKeyPath),
            TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,0,0,10)
        });
        panel.Children.Add(_password);
        _status.Margin=new Thickness(0,10,0,10);
        _status.Text=fromPackage ? Ui("Фраза не сохраняется на диск. При отмене ZIP останется на сервере.",
            "The passphrase is not saved to disk. Cancelling keeps the ZIP on the server.") : "";
        panel.Children.Add(_status);
        var actions=new StackPanel { Orientation=Orientation.Horizontal,HorizontalAlignment=HorizontalAlignment.Right };
        var cancel=new Button { Content=Ui("Отмена","Cancel"),IsCancel=true };
        _accept.Content=Ui("Открыть ключ","Unlock key");_accept.IsDefault=true;
        _accept.Click+=Accept_Click;
        actions.Children.Add(cancel);actions.Children.Add(_accept);panel.Children.Add(actions);
        Content=panel;
        Loaded+=delegate { _password.Focus(); };
        Closed+=delegate { _closed=true;_password.Clear(); };
    }

    internal static async Task<SshPublicKeyInformation> UnlockAsync(Window owner,ConnectionProfile profile,CancellationToken token,bool fromPackage=true)
    {
        token.ThrowIfCancellationRequested();
        try
        {
            var information=await Task.Run(()=>SshLocalKeyService.OpenPrivateKeyInformation(profile.PrivateKeyPath,""),token);
            token.ThrowIfCancellationRequested();
            profile.PrivateKeyPassphrase="";
            return information;
        }
        catch(SshPassPhraseNullOrEmptyException)
        {
            token.ThrowIfCancellationRequested();
            var dialog=new PackageKeyPassphraseDialog(profile,token,fromPackage) { Owner=owner };
            using(token.Register(()=>owner.Dispatcher.BeginInvoke(new Action(()=>{if(!dialog._closed)dialog.Close();}))))
            {
                if(dialog.ShowDialog()!=true||dialog._information==null)throw new OperationCanceledException(token);
                return dialog._information;
            }
        }
    }

    private async void Accept_Click(object sender,RoutedEventArgs e)
    {
        if(!_accept.IsEnabled)return;
        var passphrase=_password.Password;
        if(string.IsNullOrEmpty(passphrase))
        {
            _status.Text=Ui("Введите парольную фразу ключа.","Enter the key passphrase.");
            _password.Focus();return;
        }
        _accept.IsEnabled=false;_password.IsEnabled=false;
        _status.Text=Ui("Открываем ключ...","Unlocking key...");
        try
        {
            var information=await Task.Run(()=>SshLocalKeyService.OpenPrivateKeyInformation(_profile.PrivateKeyPath,passphrase),_token);
            _token.ThrowIfCancellationRequested();
            if(_closed)return;
            _profile.PrivateKeyPassphrase=passphrase;
            _information=information;
            DialogResult=true;
        }
        catch(OperationCanceledException) { if(!_closed)Close(); }
        catch(Exception)
        {
            if(_closed)return;
            _status.Text=Ui("Ключ не открыт: неверная фраза либо повреждённый/неподдерживаемый ключ. Повторите ввод или отмените. ZIP на сервере не изменён.",
                "The key could not be opened: incorrect passphrase or a damaged/unsupported key. Retry or cancel. The server ZIP is unchanged.");
            _status.Foreground=Brushes.Firebrick;
        }
        finally
        {
            passphrase="";
            if(!_closed){_accept.IsEnabled=true;_password.IsEnabled=true;_password.Clear();_password.Focus();}
        }
    }
}
