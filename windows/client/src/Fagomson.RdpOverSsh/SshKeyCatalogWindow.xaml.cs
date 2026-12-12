using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class SshKeyCatalogWindow : Window
{
    private readonly IEnumerable<ConnectionProfile> _profiles;
    private readonly bool _selectionMode;
    private readonly SshKeyCatalogStore _store=new SshKeyCatalogStore();
    private readonly ObservableCollection<SshKeyRecord> _keys=new ObservableCollection<SshKeyRecord>();
    private SshKeyCatalogDocument _document=new SshKeyCatalogDocument();
    private bool _busy;

    public SshKeyCatalogWindow(IEnumerable<ConnectionProfile>? profiles,bool selectionMode=false)
    {
        InitializeComponent();_profiles=profiles??Enumerable.Empty<ConnectionProfile>();_selectionMode=selectionMode;KeysList.ItemsSource=_keys;SelectButton.Visibility=selectionMode?Visibility.Visible:Visibility.Collapsed;Loaded+=Window_Loaded;
    }

    public bool CreateOnLoad { get; set; }
    public bool CatalogChanged { get; private set; }
    public SshKeyRecord? SelectedKey { get; private set; }

    private async void Window_Loaded(object sender,RoutedEventArgs e)
    {
        try
        {
            _document=await _store.LoadAsync();if(await _store.SynchronizeProfilesAsync(_document,_profiles))CatalogChanged=true;RefreshKeys();if(CreateOnLoad)CreateKey_Click(this,new RoutedEventArgs());
        }
        catch(Exception ex)
        {
            MessageBox.Show(this,ex.Message,LocalizationService.IsEnglish?"Key storage unavailable":"Хранилище ключей недоступно",MessageBoxButton.OK,MessageBoxImage.Warning);
            Close();
        }
    }

    private void RefreshKeys(SshKeyRecord? select=null)
    {
        _keys.Clear();foreach(var key in _document.Keys.OrderBy(item=>item.Name,StringComparer.CurrentCultureIgnoreCase))_keys.Add(key);CountText.Text=LocalizationService.FormatCount(_keys.Count,"ключ","ключа","ключей","key","keys");KeysList.SelectedItem=select??KeysList.SelectedItem??_keys.FirstOrDefault();UpdateDetails();
    }

    private async void CreateKey_Click(object sender,RoutedEventArgs e)
    {
        if(_busy)return;var dialog=new SshKeyMaterialDialog("Новый SSH-ключ",false){Owner=this};if(dialog.ShowDialog()!=true)return;
        SshKeyRecord? created=null;
        await RunAsync("Создаём локальный ключ…",async token=>
        {
            created=await SshLocalKeyService.GenerateAsync(dialog.KeyName,dialog.Algorithm,dialog.Passphrase,token);_document.Keys.Add(created);await _store.SaveAsync(_document);CatalogChanged=true;RefreshKeys(created);
        });
        if(created!=null&&_selectionMode){SelectedKey=created;DialogResult=true;}
    }

    private async void ImportKey_Click(object sender,RoutedEventArgs e)
    {
        if(_busy)return;var picker=new OpenFileDialog{Title="Выберите закрытый SSH-ключ",Filter="Закрытые SSH-ключи|*.ppk;*.pem;*.key;*.bkp;id_*;*.*|Все файлы|*.*"};if(picker.ShowDialog(this)!=true)return;await ImportOneAsync(picker.FileName,true);
    }

    private async Task ImportOneAsync(string path,bool askDetails)
    {
        var name=Path.GetFileNameWithoutExtension(path);var passphrase="";
        if(askDetails){var dialog=new SshKeyMaterialDialog(name,true){Owner=this};if(dialog.ShowDialog()!=true)return;name=dialog.KeyName;passphrase=dialog.Passphrase;}
        await RunAsync("Импортируем "+Path.GetFileName(path)+"…",async token=>
        {
            var key=await SshLocalKeyService.ImportAsync(path,name,passphrase,token);var existing=FindDuplicate(key);if(existing==null){_document.Keys.Add(key);existing=key;CatalogChanged=true;await _store.SaveAsync(_document);}RefreshKeys(existing);
        });
    }

    private async void ImportFolder_Click(object sender,RoutedEventArgs e)
    {
        if(_busy)return;using(var picker=new System.Windows.Forms.FolderBrowserDialog{Description="Выберите папку с закрытыми SSH-ключами",ShowNewFolderButton=false})
        {
            if(picker.ShowDialog()!=System.Windows.Forms.DialogResult.OK)return;
            var candidates=Directory.EnumerateFiles(picker.SelectedPath,"*",SearchOption.TopDirectoryOnly).Where(IsKeyCandidate).ToArray();if(candidates.Length==0){MessageBox.Show(this,"В выбранной папке не найдены закрытые SSH-ключи.","Ключи SSH",MessageBoxButton.OK,MessageBoxImage.Information);return;}
            var imported=0;var failed=new List<string>();
            foreach(var path in candidates)
            {
                try{var key=await SshLocalKeyService.ImportAsync(path,Path.GetFileNameWithoutExtension(path),"",CancellationToken.None);if(FindDuplicate(key)==null){_document.Keys.Add(key);imported++;}}catch{failed.Add(Path.GetFileName(path));}
            }
            if(imported>0){await _store.SaveAsync(_document);CatalogChanged=true;}RefreshKeys();var message="Добавлено ключей: "+imported+"."+(failed.Count==0?"":"\nНе импортированы зашифрованные или неподдерживаемые файлы: "+string.Join(", ",failed));MessageBox.Show(this,message,"Импорт папки завершён",MessageBoxButton.OK,failed.Count==0?MessageBoxImage.Information:MessageBoxImage.Warning);
        }
    }

    private void KeysList_SelectionChanged(object sender,System.Windows.Controls.SelectionChangedEventArgs e){UpdateDetails();}
    private void DeploymentsList_SelectionChanged(object sender,System.Windows.Controls.SelectionChangedEventArgs e){RevokeButton.IsEnabled=KeysList.SelectedItem is SshKeyRecord key&&_document.Deployments.Any(item=>item.KeyId==key.Id);}

    private void UpdateDetails()
    {
        var key=KeysList.SelectedItem as SshKeyRecord;var available=key!=null;var hasPublic=available&&!string.IsNullOrWhiteSpace(key!.PublicKey);KeyNameText.Text=key?.Name??LocalizationService.Translate("Выберите или создайте ключ");KeySummaryText.Text=key==null?LocalizationService.Translate("Локальное хранилище доступно без подключения и без профилей."):key.Algorithm+"  •  "+LocalizationService.Translate(key.Origin)+"  •  "+key.CreatedUtc.ToLocalTime().ToString("dd.MM.yyyy HH:mm");FingerprintText.Text=key?.Fingerprint??"";PrivatePathText.Text=key?.PrivateKeyPath??"";PublicKeyBox.Text=hasPublic?key!.PublicKey:LocalizationService.Translate("Публичная часть не найдена. Для старого зашифрованного ключа может потребоваться повторный импорт с парольной фразой.");CopyPublicButton.IsEnabled=hasPublic;DeleteButton.IsEnabled=available;SelectButton.IsEnabled=available;
        var profileCount=key==null?0:_profiles.Count(profile=>profile.SshKeyId==key.Id||SamePath(profile.PrivateKeyPath,key.PrivateKeyPath));
        var installs=key==null?new List<SshKeyDeploymentRecord>():_document.Deployments.Where(item=>item.KeyId==key.Id).OrderByDescending(item=>item.InstalledUtc).ToList();
        var unrevoked=installs.Count(item=>item.Status!=SshKeyDeploymentStatus.Revoked);DeploymentsList.ItemsSource=installs;
        UsageText.Text=key==null?"":LocalizationService.FormatCount(profileCount,"профиль","профиля","профилей","profile","profiles")+"  |  "+
            (LocalizationService.IsEnglish?"Installations without confirmed revocation: ":"Установок без подтверждённого отзыва: ")+unrevoked;
        RevokeButton.IsEnabled=installs.Count>0;
        RevokeButton.Content=LocalizationService.IsEnglish?"Manage known installations...":"Управление известными установками...";
        ToolTipService.SetShowOnDisabled(RevokeButton,true);
        RevokeButton.ToolTip=LocalizationService.IsEnglish?"Review known installations and safely clear obsolete references. This button does not revoke keys.":
            "Просмотр известных установок и безопасная очистка устаревших привязок. Кнопка не отзывает ключи.";
    }

    private void CopyPublic_Click(object sender,RoutedEventArgs e){var key=KeysList.SelectedItem as SshKeyRecord;if(key==null||string.IsNullOrWhiteSpace(key.PublicKey))return;Clipboard.SetText(key.PublicKey);StatusText.Text=LocalizationService.Translate("Публичный ключ скопирован.");}
    private void Select_Click(object sender,RoutedEventArgs e){SelectedKey=KeysList.SelectedItem as SshKeyRecord;if(SelectedKey==null)return;DialogResult=true;}

    private async void Delete_Click(object sender,RoutedEventArgs e)
    {
        var key=KeysList.SelectedItem as SshKeyRecord;if(key==null||_busy)return;var references=_profiles.Where(profile=>profile.SshKeyId==key.Id||SamePath(profile.PrivateKeyPath,key.PrivateKeyPath)).Select(profile=>profile.Name).ToArray();var activeInstallations=_document.Deployments.Count(item=>item.KeyId==key.Id&&item.Status!=SshKeyDeploymentStatus.Revoked);
        if(references.Length>0||activeInstallations>0){MessageBox.Show(this,"Ключ нельзя удалить: его используют профили "+(references.Length==0?"нет":string.Join(", ",references))+", известных активных установок: "+activeInstallations+". Сначала отвяжите профили и отзовите установки.","Ключ используется",MessageBoxButton.OK,MessageBoxImage.Warning);return;}
        if(MessageBox.Show(this,"Удалить запись ключа «"+key.Name+"» и его локальные файлы из хранилища FSRDP? Это не изменяет серверы.","Удаление локального ключа",MessageBoxButton.YesNo,MessageBoxImage.Warning)!=MessageBoxResult.Yes)return;
        SshLocalKeyService.DeleteManagedFiles(key);_document.Keys.Remove(key);_document.Deployments.RemoveAll(item=>item.KeyId==key.Id);await _store.SaveAsync(_document);CatalogChanged=true;RefreshKeys();
    }

    private void Revoke_Click(object sender,RoutedEventArgs e)
    {
        if(_busy||KeysList.SelectedItem is not SshKeyRecord key||Application.Current.MainWindow is not MainWindow main)return;
        var selected=(DeploymentsList.SelectedItem as SshKeyDeploymentRecord)?.Id;
        // Selection dialogs must unwind before opening a modeless management window.
        if(_selectionMode){DialogResult=false;Dispatcher.BeginInvoke(new Action(()=>main.OpenKnownInstallations(key.Id,selected)));return;}
        main.OpenKnownInstallations(key.Id,selected);
    }

    internal void AcceptCleanup(SshKeyCatalogDocument document)
    {
        var selected=KeysList.SelectedItem as SshKeyRecord;_document=document;CatalogChanged=true;
        RefreshKeys(selected==null?null:document.Keys.FirstOrDefault(key=>key.Id==selected.Id));
    }

    private void Close_Click(object sender,RoutedEventArgs e){if(_selectionMode)DialogResult=false;else Close();}

    private async Task RunAsync(string status,Func<CancellationToken,Task> action)
    {
        if(_busy)return;_busy=true;StatusText.Text=LocalizationService.Translate(status);IsEnabled=false;
        try{await action(CancellationToken.None);StatusText.Text=LocalizationService.Translate("Готово.");}catch(Exception ex){StatusText.Text=LocalizationService.Translate("Ошибка: ")+ex.Message;MessageBox.Show(this,ex.Message,LocalizationService.Translate("Ключи SSH"),MessageBoxButton.OK,MessageBoxImage.Warning);}finally{IsEnabled=true;_busy=false;}
    }

    private SshKeyRecord? FindDuplicate(SshKeyRecord key){return _document.Keys.FirstOrDefault(item=>(!string.IsNullOrWhiteSpace(key.Fingerprint)&&!key.Fingerprint.StartsWith("Отпечаток",StringComparison.OrdinalIgnoreCase)&&item.Fingerprint==key.Fingerprint)||SamePath(item.PrivateKeyPath,key.PrivateKeyPath));}
    private static bool SamePath(string left,string right){try{return Path.GetFullPath(PortableStorage.ResolvePath(left)).Equals(Path.GetFullPath(PortableStorage.ResolvePath(right)),StringComparison.OrdinalIgnoreCase);}catch{return false;}}
    private static bool IsKeyCandidate(string path){var name=Path.GetFileName(path);var ext=Path.GetExtension(path);return !name.EndsWith(".pub",StringComparison.OrdinalIgnoreCase)&&(name.StartsWith("id_",StringComparison.OrdinalIgnoreCase)||ext.Equals(".ppk",StringComparison.OrdinalIgnoreCase)||ext.Equals(".pem",StringComparison.OrdinalIgnoreCase)||ext.Equals(".key",StringComparison.OrdinalIgnoreCase)||ext.Equals(".bkp",StringComparison.OrdinalIgnoreCase));}
    protected override void OnClosing(CancelEventArgs e){if(_busy){e.Cancel=true;return;}base.OnClosing(e);}
}
