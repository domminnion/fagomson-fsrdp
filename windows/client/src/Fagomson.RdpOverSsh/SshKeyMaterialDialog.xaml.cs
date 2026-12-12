using System.Windows;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class SshKeyMaterialDialog : Window
{
    public SshKeyMaterialDialog(string defaultName,bool importMode)
    {
        InitializeComponent();NameBox.Text=defaultName;IsImportMode=importMode;
        if(importMode){Title="Импорт SSH-ключа";HeaderText.Text="Импорт SSH-ключа";SubtitleText.Text="Проверьте название и при необходимости введите парольную фразу";AlgorithmRow.Height=new GridLength(0);AcceptButton.Content="Импортировать";HintText.Text="Парольная фраза используется только для проверки и не сохраняется. Для незашифрованного ключа оставьте поле пустым.";}
    }

    public bool IsImportMode { get; }
    public string KeyName { get; private set; } = "";
    public string Passphrase { get; private set; } = "";
    public ManagedKeyAlgorithm Algorithm { get; private set; }

    private void Accept_Click(object sender,RoutedEventArgs e)
    {
        KeyName=NameBox.Text.Trim();if(string.IsNullOrWhiteSpace(KeyName)){MessageBox.Show(this,"Укажите понятное название ключа.","SSH-ключ",MessageBoxButton.OK,MessageBoxImage.Information);return;}
        Passphrase=PassphraseBox.Password;Algorithm=AlgorithmBox.SelectedIndex==1?ManagedKeyAlgorithm.Rsa3072:ManagedKeyAlgorithm.Ed25519;DialogResult=true;
    }
}
