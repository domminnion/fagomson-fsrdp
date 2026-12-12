using System.Windows;
using System.Windows.Input;
using Renci.SshNet;
using System.Windows.Threading;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class SftpWindow : Window
{
    private const string RemoteDragFormat = "FSRDP.RemoteSftpItem";
    private readonly SftpClient _sftp;
    private FileItem[] _localItems = Array.Empty<FileItem>();
    private FileItem[] _remoteItems = Array.Empty<FileItem>();
    private bool _transferRunning;
    private PromptWindow? _namePrompt;
    private bool _closed;
    private bool _disconnected;
    private Point? _dragOrigin;
    private ListView? _dragList;
    private readonly DispatcherTimer _connectionTimer=new DispatcherTimer(DispatcherPriority.Background)
        { Interval=TimeSpan.FromSeconds(2) };
    public Func<Task>? ReopenAsync { get; set; }
    public bool IsChannelConnected => !_closed&&!_disconnected&&_sftp.IsConnected;
    internal ConnectionManagerWindow? WorkspaceHost { get; set; }
    private Window DialogOwner => Window.GetWindow(RemoteList) ?? (Window?)WorkspaceHost ?? this;

    public SftpWindow(SftpClient sftp)
    {
        InitializeComponent();
        _sftp = sftp;
        _sftp.OperationTimeout=TimeSpan.FromSeconds(30);
        _connectionTimer.Tick+=delegate { CheckConnectionState(); };
        _connectionTimer.Start();
        LocalPathBox.Text = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        ConnectionText.Text = sftp.ConnectionInfo.Username + "@" + sftp.ConnectionInfo.Host + ":" + sftp.ConnectionInfo.Port;
        Closed += delegate { _closed=true;_connectionTimer.Stop();CloseNamePrompt();try { _sftp.Disconnect(); _sftp.Dispose(); } catch { } };
        var view = (FrameworkElement)Content;
        view.Loaded += ReadInitialDirectories;
    }

    private async void ReadInitialDirectories(object sender, RoutedEventArgs e)
    {
        ((FrameworkElement)sender).Loaded -= ReadInitialDirectories;
        await RefreshBoth();
    }

    private async Task RefreshBoth()
    {
        CheckConnectionState();
        if(!IsChannelConnected)return;
        try
        {
            SetStatus("Чтение папок…");
            var localPath = LocalPathBox.Text.Trim();
            var remotePath = RemotePathBox.Text.Trim();
            _localItems = await Task.Run(() => new DirectoryInfo(localPath).GetFileSystemInfos()
                .OrderByDescending(x => (x.Attributes & FileAttributes.Directory) != 0).ThenBy(x => x.Name)
                .Select(FileItem.Local).ToArray());
            _remoteItems = await Task.Run(() => _sftp.ListDirectory(remotePath)
                .Where(x => x.Name != "." && x.Name != "..").OrderByDescending(x => x.IsDirectory).ThenBy(x => x.Name)
                .Select(FileItem.Remote).ToArray());
            ApplyFilters();
            SetStatus("Готово. Можно перетаскивать файлы и папки между панелями.");
        }
        catch (Exception ex) { CheckConnectionState();SetStatus("Ошибка");if(IsChannelConnected)MessageBox.Show(DialogOwner, ex.Message, "Не удалось открыть папку", MessageBoxButton.OK, MessageBoxImage.Warning); }
    }

    private void ApplyFilters()
    {
        var lf = LocalFilterBox.Text.Trim(); var rf = RemoteFilterBox.Text.Trim();
        LocalList.ItemsSource = _localItems.Where(x => lf.Length == 0 || x.Name.IndexOf(lf, StringComparison.CurrentCultureIgnoreCase) >= 0);
        RemoteList.ItemsSource = _remoteItems.Where(x => rf.Length == 0 || x.Name.IndexOf(rf, StringComparison.CurrentCultureIgnoreCase) >= 0);
    }

    private void Filter_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e) { if (RemoteList?.IsLoaded == true) ApplyFilters(); }
    private async void Refresh_Click(object sender, RoutedEventArgs e) { if (IsChannelConnected && !_transferRunning && IsChannelConnected) await RefreshBoth(); }
    private async void PathBox_KeyDown(object sender, KeyEventArgs e) { if (e.Key == Key.Enter && !_transferRunning && IsChannelConnected) { await RefreshBoth(); e.Handled = true; } }
    private async void LocalList_DoubleClick(object sender, MouseButtonEventArgs e) { var item = LocalList.SelectedItem as FileItem; if (IsChannelConnected && !_transferRunning && item != null && item.IsDirectory) { LocalPathBox.Text = item.FullPath; await RefreshBoth(); } }
    private async void RemoteList_DoubleClick(object sender, MouseButtonEventArgs e) { var item = RemoteList.SelectedItem as FileItem; if (IsChannelConnected && !_transferRunning && item != null && item.IsDirectory) { RemotePathBox.Text = item.FullPath; await RefreshBoth(); } }
    private async void LocalUp_Click(object sender, RoutedEventArgs e) { try { if (_transferRunning || !IsChannelConnected) return; var parent = Directory.GetParent(LocalPathBox.Text); if (parent != null) LocalPathBox.Text = parent.FullName; await RefreshBoth(); } catch (Exception ex) { MessageBox.Show(DialogOwner, ex.Message); } }
    private async void RemoteUp_Click(object sender, RoutedEventArgs e) { if (_transferRunning || !IsChannelConnected) return; var path = RemotePathBox.Text.TrimEnd('/'); var pos = path.LastIndexOf('/'); RemotePathBox.Text = pos <= 0 ? "/" : path.Substring(0, pos); await RefreshBoth(); }
    private async void LocalHome_Click(object sender, RoutedEventArgs e) { if (_transferRunning || !IsChannelConnected) return; LocalPathBox.Text = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments); await RefreshBoth(); }
    private async void RemoteHome_Click(object sender, RoutedEventArgs e) { if (_transferRunning || !IsChannelConnected) return; RemotePathBox.Text = "."; await RefreshBoth(); }

    private async void Upload_Click(object sender, RoutedEventArgs e)
    {
        var item = LocalList.SelectedItem as FileItem;
        if (item == null) { MessageBox.Show(DialogOwner, "Выберите файл или папку на компьютере."); return; }
        await UploadPathsAsync(new[] { item.FullPath });
    }

    private async void Download_Click(object sender, RoutedEventArgs e)
    {
        var item = RemoteList.SelectedItem as FileItem;
        if (item == null) { MessageBox.Show(DialogOwner, "Выберите файл или папку на сервере."); return; }
        await DownloadItemAsync(item);
    }

    private async Task UploadPathsAsync(IEnumerable<string> sourcePaths)
    {
        if (_transferRunning || !IsChannelConnected) return;
        var succeeded=false;
        try
        {
        SetBusy(true, "Подготовка к загрузке…");
        var sources = sourcePaths.Where(p => File.Exists(p) || Directory.Exists(p)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var roots = new List<UploadRoot>();
        foreach (var source in sources)
        {
            var name = Path.GetFileName(source.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            var target = CombineRemote(RemotePathBox.Text, name);
            if (await Task.Run(() => _sftp.Exists(target)))
            {
                var message = Directory.Exists(source)
                    ? "Папка «" + name + "» уже существует на сервере. Объединить папки и заменить совпадающие файлы?"
                    : "Файл «" + name + "» уже существует на сервере. Заменить его?";
                if (MessageBox.Show(DialogOwner, message, "Подтверждение", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) continue;
            }
            roots.Add(new UploadRoot(source, target));
        }
        if (roots.Count == 0) return;
            var plan = await Task.Run(() => BuildUploadPlan(roots));
            var total = Math.Max(1L, plan.Where(x => !x.IsDirectory).Sum(x => x.Length));
            SetStatus("Отправка на сервер…");
            await Task.Run(() =>
            {
                long completed = 0;
                foreach (var entry in plan)
                {
                    if (entry.IsDirectory) { if (!_sftp.Exists(entry.RemotePath)) _sftp.CreateDirectory(entry.RemotePath); continue; }
                    var before = completed;
                    using (var stream = File.OpenRead(entry.LocalPath)) _sftp.UploadFile(stream, entry.RemotePath, true, value => ReportProgress(before + (long)value, total));
                    completed += entry.Length; ReportProgress(completed, total);
                }
            });
            succeeded=true;
            await RefreshBoth();
        }
        catch (Exception ex) { CheckConnectionState();MessageBox.Show(DialogOwner, ex.Message, "Ошибка загрузки", MessageBoxButton.OK, MessageBoxImage.Error); }
        finally { CheckConnectionState();SetBusy(false, succeeded?"Готово. Передача завершена.":"Передача не завершена. Проверьте соединение и повторите."); }
    }

    private async Task DownloadItemAsync(FileItem item)
    {
        if (_transferRunning || !IsChannelConnected) return;
        var succeeded=false;
        var localRoot = LocalPathBox.Text.Trim();
        var targetRoot = Path.Combine(localRoot, item.Name);
        if (File.Exists(targetRoot) || Directory.Exists(targetRoot))
        {
            var message = item.IsDirectory
                ? "Папка «" + item.Name + "» уже существует на компьютере. Объединить папки и заменить совпадающие файлы?"
                : "Файл «" + item.Name + "» уже существует на компьютере. Заменить его?";
            if (MessageBox.Show(DialogOwner, message, "Подтверждение", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        }
        try
        {
            SetBusy(true, "Подготовка к скачиванию…");
            var plan = await Task.Run(() => BuildDownloadPlan(item));
            var total = Math.Max(1L, plan.Where(x => !x.IsDirectory).Sum(x => x.Length));
            SetStatus("Скачивание с сервера…");
            await Task.Run(() =>
            {
                long completed = 0;
                foreach (var entry in plan)
                {
                    var target = Path.Combine(localRoot, entry.RelativePath);
                    if (entry.IsDirectory) { Directory.CreateDirectory(target); continue; }
                    Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                    var before = completed;
                    using (var stream = File.Create(target)) _sftp.DownloadFile(entry.RemotePath, stream, value => ReportProgress(before + (long)value, total));
                    completed += entry.Length; ReportProgress(completed, total);
                }
            });
            succeeded=true;
            await RefreshBoth();
        }
        catch (Exception ex) { CheckConnectionState();MessageBox.Show(DialogOwner, ex.Message, "Ошибка скачивания", MessageBoxButton.OK, MessageBoxImage.Error); }
        finally { CheckConnectionState();SetBusy(false, succeeded?"Готово. Передача завершена.":"Передача не завершена. Проверьте соединение и повторите."); }
    }

    private static List<UploadEntry> BuildUploadPlan(IEnumerable<UploadRoot> roots)
    {
        var result = new List<UploadEntry>();
        foreach (var root in roots)
        {
            if (File.Exists(root.LocalPath)) { var f = new FileInfo(root.LocalPath); result.Add(new UploadEntry(f.FullName, root.RemotePath, false, f.Length)); }
            else AddLocalDirectory(result, new DirectoryInfo(root.LocalPath), root.RemotePath);
        }
        return result;
    }

    private static void AddLocalDirectory(ICollection<UploadEntry> result, DirectoryInfo directory, string remotePath)
    {
        result.Add(new UploadEntry(directory.FullName, remotePath, true, 0));
        foreach (var file in directory.GetFiles().OrderBy(x => x.Name)) result.Add(new UploadEntry(file.FullName, CombineRemote(remotePath, file.Name), false, file.Length));
        foreach (var child in directory.GetDirectories().OrderBy(x => x.Name))
        {
            if ((child.Attributes & FileAttributes.ReparsePoint) != 0) continue;
            AddLocalDirectory(result, child, CombineRemote(remotePath, child.Name));
        }
    }

    private List<DownloadEntry> BuildDownloadPlan(FileItem root)
    {
        var result = new List<DownloadEntry>();
        if (!root.IsDirectory) result.Add(new DownloadEntry(root.FullPath, root.Name, false, root.Length));
        else AddRemoteDirectory(result, root.FullPath, root.Name);
        return result;
    }

    private void AddRemoteDirectory(ICollection<DownloadEntry> result, string remotePath, string relativePath)
    {
        result.Add(new DownloadEntry(remotePath, relativePath, true, 0));
        foreach (var item in _sftp.ListDirectory(remotePath).Where(x => x.Name != "." && x.Name != "..").OrderBy(x => x.Name))
        {
            if (item.IsSymbolicLink) continue;
            var relative = Path.Combine(relativePath, item.Name);
            if (item.IsDirectory) AddRemoteDirectory(result, item.FullName, relative);
            else result.Add(new DownloadEntry(item.FullName, relative, false, item.Length));
        }
    }

    private void TransferList_MouseDown(object sender,MouseButtonEventArgs e)
    {
        _dragOrigin=null;_dragList=null;
        if(_transferRunning||!IsChannelConnected||sender is not ListView list)return;
        var source=e.OriginalSource as DependencyObject;
        while(source!=null&&source is not ListViewItem)
        {
            if(source is ScrollBar||source is Thumb||source is GridViewColumnHeader)return;
            source=source is Visual?VisualTreeHelper.GetParent(source):null;
        }
        if(source is ListViewItem){_dragOrigin=e.GetPosition(list);_dragList=list;}
    }

    private bool CanStartDrag(ListView list,MouseEventArgs e)
    {
        if(e.LeftButton!=MouseButtonState.Pressed){_dragOrigin=null;_dragList=null;return false;}
        if(_transferRunning||!IsChannelConnected||_dragOrigin==null||!ReferenceEquals(_dragList,list))return false;
        var current=e.GetPosition(list);var origin=_dragOrigin.Value;
        if(Math.Abs(current.X-origin.X)<SystemParameters.MinimumHorizontalDragDistance&&
           Math.Abs(current.Y-origin.Y)<SystemParameters.MinimumVerticalDragDistance)return false;
        _dragOrigin=null;_dragList=null;return true;
    }

    private void LocalList_MouseMove(object sender,MouseEventArgs e)
    {
        if(!CanStartDrag(LocalList,e))return;
        if(LocalList.SelectedItem is FileItem item)
            DragDrop.DoDragDrop(LocalList,new DataObject(DataFormats.FileDrop,new[]{item.FullPath}),DragDropEffects.Copy);
    }

    private void RemoteList_MouseMove(object sender,MouseEventArgs e)
    {
        if(!CanStartDrag(RemoteList,e))return;
        if(RemoteList.SelectedItem is not FileItem item)return;
        var data=new DataObject();data.SetData(RemoteDragFormat,item);
        DragDrop.DoDragDrop(RemoteList,data,DragDropEffects.Copy);
    }
    private void TransferList_DragOver(object sender, DragEventArgs e)
    {
        var accepted = ReferenceEquals(sender, RemoteList)
            ? e.Data.GetDataPresent(DataFormats.FileDrop)
            : e.Data.GetDataPresent(RemoteDragFormat);
        e.Effects = IsChannelConnected && !_transferRunning && accepted ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }
    private async void RemoteList_Drop(object sender, DragEventArgs e) { if (IsChannelConnected && !_transferRunning && e.Data.GetDataPresent(DataFormats.FileDrop) && e.Data.GetData(DataFormats.FileDrop) is string[] paths) await UploadPathsAsync(paths); }
    private async void LocalList_Drop(object sender, DragEventArgs e) { if (IsChannelConnected && !_transferRunning && e.Data.GetDataPresent(RemoteDragFormat) && e.Data.GetData(RemoteDragFormat) is FileItem item) await DownloadItemAsync(item); }

    private async void LocalDelete_Click(object sender, RoutedEventArgs e) { var item = LocalList.SelectedItem as FileItem; if (_transferRunning || !IsChannelConnected || item == null) return; if (MessageBox.Show(DialogOwner, "Удалить «" + item.Name + "»?", "Удаление", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return; try { if (item.IsDirectory) Directory.Delete(item.FullPath, true); else File.Delete(item.FullPath); await RefreshBoth(); } catch (Exception ex) { MessageBox.Show(DialogOwner, ex.Message); } }
    private async void RemoteDelete_Click(object sender, RoutedEventArgs e) { var item = RemoteList.SelectedItem as FileItem; if (_transferRunning || !IsChannelConnected || item == null) return; if (MessageBox.Show(DialogOwner, "Удалить на сервере «" + item.Name + "»?", "Удаление", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return; try { await Task.Run(() => { if (item.IsDirectory) _sftp.DeleteDirectory(item.FullPath); else _sftp.DeleteFile(item.FullPath); }); await RefreshBoth(); } catch (Exception ex) { MessageBox.Show(DialogOwner, ex.Message); } }
    private async Task<string?> AskNameAsync(string title, string prompt, string value)
    {
        if (_namePrompt != null)
        {
            _namePrompt.Activate();
            return null;
        }
        _namePrompt = new PromptWindow(title, prompt, value) { Owner = DialogOwner };
        try { return await _namePrompt.ShowForResultAsync(); }
        finally { _namePrompt = null; }
    }

    private async void LocalRename_Click(object sender, RoutedEventArgs e)
    {
        if (_transferRunning || !IsChannelConnected || LocalList.SelectedItem is not FileItem item) return;
        var name = await AskNameAsync("Переименовать", "Новое имя", item.Name);
        if (string.IsNullOrWhiteSpace(name) || name == item.Name || !IsChannelConnected) return;
        try
        {
            var target = Path.Combine(Path.GetDirectoryName(item.FullPath)!, name!);
            if (item.IsDirectory) Directory.Move(item.FullPath, target);
            else File.Move(item.FullPath, target);
            await RefreshBoth();
        }
        catch (Exception ex) { MessageBox.Show(DialogOwner, ex.Message); }
    }

    private async void RemoteRename_Click(object sender, RoutedEventArgs e)
    {
        if (_transferRunning || !IsChannelConnected || RemoteList.SelectedItem is not FileItem item) return;
        var remoteRoot = RemotePathBox.Text;
        var name = await AskNameAsync("Переименовать", "Новое имя", item.Name);
        if (string.IsNullOrWhiteSpace(name) || name == item.Name || !IsChannelConnected) return;
        try
        {
            await Task.Run(() => _sftp.RenameFile(item.FullPath, CombineRemote(remoteRoot, name!)));
            await RefreshBoth();
        }
        catch (Exception ex) { MessageBox.Show(DialogOwner, ex.Message); }
    }

    private async void RemoteCreateFolder_Click(object sender, RoutedEventArgs e)
    {
        if (_transferRunning || !IsChannelConnected) return;
        var remoteRoot = RemotePathBox.Text;
        var name = await AskNameAsync("Новая папка", "Имя папки", "");
        if (string.IsNullOrWhiteSpace(name) || !IsChannelConnected) return;
        try
        {
            await Task.Run(() => _sftp.CreateDirectory(CombineRemote(remoteRoot, name!)));
            await RefreshBoth();
        }
        catch (Exception ex) { MessageBox.Show(DialogOwner, ex.Message); }
    }

    private void CloseNamePrompt()
    {
        if (_namePrompt?.IsVisible == true) _namePrompt.Close();
    }
    private void ReportProgress(long done, long total) { Dispatcher.BeginInvoke(new Action(() => TransferProgress.Value = Math.Min(100, done * 100d / total))); }
    private void SetBusy(bool value,string text)
    {
        _transferRunning=value;Cursor=value?Cursors.Wait:Cursors.Arrow;
        if (_namePrompt != null) _namePrompt.ConfirmButton.IsEnabled = !value && IsChannelConnected;
        FilePanels.IsEnabled=IsChannelConnected&&!value;TransferActions.IsEnabled=IsChannelConnected&&!value;
        if(value)TransferProgress.Value=0;
        SetStatus(text);
    }
    private void SetStatus(string text)
    {
        if(_closed)return;
        StatusText.Text=LocalizationService.Translate(_disconnected?"SFTP-соединение закрыто. Передача файлов недоступна.":text);
    }

    private void CheckConnectionState()
    {
        if(_closed||_disconnected||_sftp.IsConnected)return;
        _disconnected=true;_connectionTimer.Stop();
        CloseNamePrompt();
        FilePanels.IsEnabled=false;TransferActions.IsEnabled=false;
        ConnectionBanner.Visibility=Visibility.Visible;
        ReopenSftpButton.IsEnabled=ReopenAsync!=null;
        ConnectionBadge.Text=LocalizationService.Translate("Соединение закрыто");
        SetStatus("");
    }

    private async void ReopenSftp_Click(object sender,RoutedEventArgs e)
    {
        if(ReopenAsync==null)return;
        ReopenSftpButton.IsEnabled=false;
        try{await ReopenAsync();}
        catch(Exception ex){MessageBox.Show(DialogOwner,ex.Message,"SFTP",MessageBoxButton.OK,MessageBoxImage.Warning);}
        finally{if(!_closed)ReopenSftpButton.IsEnabled=true;}
    }

    private void CloseSftp_Click(object sender,RoutedEventArgs e)=>Close();
    private static string CombineRemote(string folder, string name) { return folder.TrimEnd('/') + "/" + name; }

    private sealed class UploadRoot { public UploadRoot(string localPath, string remotePath) { LocalPath = localPath; RemotePath = remotePath; } public string LocalPath { get; } public string RemotePath { get; } }
    private sealed class UploadEntry { public UploadEntry(string localPath, string remotePath, bool isDirectory, long length) { LocalPath = localPath; RemotePath = remotePath; IsDirectory = isDirectory; Length = length; } public string LocalPath { get; } public string RemotePath { get; } public bool IsDirectory { get; } public long Length { get; } }
    private sealed class DownloadEntry { public DownloadEntry(string remotePath, string relativePath, bool isDirectory, long length) { RemotePath = remotePath; RelativePath = relativePath; IsDirectory = isDirectory; Length = length; } public string RemotePath { get; } public string RelativePath { get; } public bool IsDirectory { get; } public long Length { get; } }
}

public sealed class FileItem
{
    public string Name { get; set; } = ""; public string FullPath { get; set; } = ""; public bool IsDirectory { get; set; } public long Length { get; set; }
    public string TypeText { get { return IsDirectory ? "Папка" : Path.GetExtension(Name).TrimStart('.').ToUpperInvariant() + " файл"; } }
    public string SizeText { get; set; } = ""; public string ModifiedText { get; set; } = ""; public string Permissions { get; set; } = "";
    public static FileItem Local(FileSystemInfo x) { var dir = (x.Attributes & FileAttributes.Directory) != 0; var length = dir ? 0 : ((FileInfo)x).Length; return new FileItem { Name = x.Name, FullPath = x.FullName, IsDirectory = dir, Length = length, SizeText = dir ? "" : FormatSize(length), ModifiedText = x.LastWriteTime.ToString("dd.MM.yyyy HH:mm") }; }
    public static FileItem Remote(Renci.SshNet.Sftp.ISftpFile x) { return new FileItem { Name = x.Name, FullPath = x.FullName, IsDirectory = x.IsDirectory, Length = x.Length, SizeText = x.IsDirectory ? "" : FormatSize(x.Length), ModifiedText = x.LastWriteTime.ToString("dd.MM.yyyy HH:mm"), Permissions = x.Attributes.ToString() ?? "" }; }
    private static string FormatSize(long value) { if (value < 1024) return value + " Б"; if (value < 1048576) return (value / 1024d).ToString("0.0") + " КБ"; if (value < 1073741824) return (value / 1048576d).ToString("0.0") + " МБ"; return (value / 1073741824d).ToString("0.0") + " ГБ"; }
}
