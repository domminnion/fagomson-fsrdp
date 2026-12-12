using System.Windows;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private string _selectedSshKeyId="";
    private string _selectedSshKeyPath="";

    private void SelectCatalogKeyButton_Click(object sender,RoutedEventArgs e){OpenCatalogKeySelection(false);}
    private void CreateCatalogKeyButton_Click(object sender,RoutedEventArgs e){OpenCatalogKeySelection(true);}

    private void OpenCatalogKeySelection(bool createFirst)
    {
        var window=new SshKeyCatalogWindow(_profiles,true){Owner=ProfileDialogOwner,CreateOnLoad=createFirst};if(window.ShowDialog()!=true||window.SelectedKey==null)return;ApplyCatalogKey(window.SelectedKey);
    }

    private void ApplyCatalogKey(SshKeyRecord key)
    {
        _selectedSshKeyId=key.Id;_selectedSshKeyPath=key.PrivateKeyPath;PrivateKeyBox.Text=key.PrivateKeyPath;KeyHelpText.Text="Выбран ключ из хранилища: "+key.Name+"  •  "+key.Fingerprint+".";
    }

    private void SetSelectedCatalogKey(string keyId,string path){_selectedSshKeyId=keyId??"";_selectedSshKeyPath=path??"";}
    private string GetSelectedCatalogKeyId(string path){return SameCatalogPath(path,_selectedSshKeyPath)?_selectedSshKeyId:"";}

    private async Task RegisterSelectedKeyPathAsync(string path,string name)
    {
        var store=new SshKeyCatalogStore();var document=await store.LoadAsync();var key=await store.RegisterExistingPathAsync(document,path,string.IsNullOrWhiteSpace(name)?"SSH-ключ":name,"Импортирован из профиля");SetSelectedCatalogKey(key.Id,key.PrivateKeyPath);
    }

    private static bool SameCatalogPath(string left,string right){try{return Path.GetFullPath(PortableStorage.ResolvePath(left)).Equals(Path.GetFullPath(PortableStorage.ResolvePath(right)),StringComparison.OrdinalIgnoreCase);}catch{return false;}}
}
