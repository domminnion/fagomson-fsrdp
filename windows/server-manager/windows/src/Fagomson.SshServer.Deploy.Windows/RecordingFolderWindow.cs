using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;

namespace Fagomson.SshServer.Deploy.Windows;

// The elevated manager reads the protected folder itself; Explorer is not launched
// and no ACL is broadened to grant access to an external, unelevated process.
internal sealed class RecordingFolderWindow : Window
{
    private readonly CancellationTokenSource _lifetime = new();
    private readonly DataGrid _files = new()
    {
        AutoGenerateColumns = false, IsReadOnly = true, CanUserAddRows = false,
        CanUserDeleteRows = false, CanUserReorderColumns = false,
        SelectionMode = DataGridSelectionMode.Single, SelectionUnit = DataGridSelectionUnit.FullRow,
        HeadersVisibility = DataGridHeadersVisibility.Column, RowHeight = 34
    };
    private readonly Button _view = new() { IsEnabled = false };
    private readonly Button _refresh = new();
    private readonly TextBlock _status = new() { TextWrapping = TextWrapping.Wrap };
    private RecordingPlaybackWindow? _player;
    private bool _busy, _opening, _closed;
    internal ObservationJob Job { get; }
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    internal RecordingFolderWindow(ObservationJob job)
    {
        Job = job;
        Title = T("Папка записи: ", "Recording folder: ") + job.User;
        Width = 820; Height = 560; MinWidth = 600; MinHeight = 400;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        FontFamily = new FontFamily("Trebuchet MS"); FontSize = 14;
        Background = new SolidColorBrush(Color.FromRgb(237, 244, 248));
        ManagerDialogStyles.Apply(this);
        var root = new Grid { Margin = new Thickness(24) };
        foreach (var height in new[] { GridLength.Auto, GridLength.Auto, GridLength.Auto,
            new GridLength(1, GridUnitType.Star), GridLength.Auto })
            root.RowDefinitions.Add(new RowDefinition { Height = height });
        root.Children.Add(new TextBlock { Text = job.User + " | ID " + job.TargetSession,
            FontSize = 23, FontWeight = FontWeights.Bold });
        var path = new TextBox
        {
            Text = WindowsSessionRecording.DirectoryFor(job.Id), IsReadOnly = true,
            TextWrapping = TextWrapping.Wrap, Padding = new Thickness(8),
            Margin = new Thickness(0, 12, 0, 12)
        };
        Grid.SetRow(path, 1); root.Children.Add(path);
        var buttons = new WrapPanel { Margin = new Thickness(0, 0, 0, 10) };
        _view.Content = T("Просмотреть", "View");
        _view.Padding = new Thickness(14, 8, 14, 8);
        _view.Click += async (_, _) => await OpenSelectedAsync();
        buttons.Children.Add(_view);
        _refresh.Content = T("Обновить", "Refresh");
        _refresh.Padding = new Thickness(14, 8, 14, 8);
        _refresh.Margin = new Thickness(8, 0, 0, 0);
        _refresh.Click += async (_, _) => await RefreshAsync();
        buttons.Children.Add(_refresh);
        var close = new Button { Content = T("Закрыть", "Close"),
            Padding = new Thickness(14, 8, 14, 8), Margin = new Thickness(8, 0, 0, 0) };
        close.Click += (_, _) => Close(); buttons.Children.Add(close);
        Grid.SetRow(buttons, 2); root.Children.Add(buttons);
        _files.Columns.Add(new DataGridTextColumn { Header = T("Файл", "File"),
            Binding = new Binding(nameof(StoredRecordingFolderFile.NameText)),
            Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        _files.Columns.Add(new DataGridTextColumn { Header = T("Размер", "Size"),
            Binding = new Binding(nameof(StoredRecordingFolderFile.SizeText)), Width = 100 });
        _files.Columns.Add(new DataGridTextColumn { Header = T("Изменён", "Modified"),
            Binding = new Binding(nameof(StoredRecordingFolderFile.ModifiedText)), Width = 160 });
        _files.Columns.Add(new DataGridCheckBoxColumn { Header = T("Готовое видео", "Completed video"),
            Binding = new Binding(nameof(StoredRecordingFolderFile.CompletedVideo)), Width = 120 });
        _files.SelectionChanged += (_, _) =>
            _view.IsEnabled = !_opening && _files.SelectedItem is StoredRecordingFolderFile { CompletedVideo: true };
        _files.MouseDoubleClick += async (_, args) =>
        {
            if (args.OriginalSource is not DependencyObject source) return;
            while (source is not null && source is not DataGridRow)
                source = source is Visual ? VisualTreeHelper.GetParent(source) : LogicalTreeHelper.GetParent(source);
            if (source is DataGridRow) await OpenSelectedAsync();
        };
        Grid.SetRow(_files, 3); root.Children.Add(_files);
        _status.Margin = new Thickness(0, 12, 0, 0);
        Grid.SetRow(_status, 4); root.Children.Add(_status);
        Content = root;
        Loaded += async (_, _) => await RefreshAsync();
        Closed += (_, _) => { _closed = true; _lifetime.Cancel(); };
    }

    private async Task RefreshAsync()
    {
        if (_busy || _closed) return;
        _busy = true; _refresh.IsEnabled = false;
        try
        {
            var selected = (_files.SelectedItem as StoredRecordingFolderFile)?.Name;
            var folder = await WindowsRecordingArchive.ReadFolderAsync(Job.Id, _lifetime.Token);
            if (_closed) return;
            _files.ItemsSource = folder.Files;
            if (selected is not null) _files.SelectedItem = folder.Files.FirstOrDefault(item => item.Name == selected);
            _status.Text = T("Защищённая папка открыта внутри менеджера. Воспроизводятся только завершённые AVI-фрагменты.",
                "Protected folder opened inside the manager. Only completed AVI segments can be played.") +
                (folder.Unavailable == 0 ? "" : T(" Недоступных файлов: ", " Unavailable files: ") + folder.Unavailable) +
                (folder.Truncated ? T(" Список файлов ограничен.", " File listing limit reached.") : "");
        }
        catch (OperationCanceledException) when (_closed) { }
        catch (Exception error) { if (!_closed) Failure(error, "playback.folder-read"); }
        finally { _busy = false; if (!_closed) _refresh.IsEnabled = true; }
    }

    private async Task OpenSelectedAsync()
    {
        if (_opening || _closed || _files.SelectedItem is not StoredRecordingFolderFile { CompletedVideo: true } file)
            return;
        _opening = true; _view.IsEnabled = false;
        try
        {
            var segment = await WindowsRecordingArchive.ReadSegmentAsync(Job.Id, file.Name, _lifetime.Token);
            if (_closed) return;
            if (_player is not null)
            {
                if (_player.Segment == segment)
                {
                    if (_player.WindowState == WindowState.Minimized) _player.WindowState = WindowState.Normal;
                    _player.Activate(); return;
                }
                _player.Close();
            }
            var player = new RecordingPlaybackWindow(segment) { Owner = this };
            _player = player;
            player.Closed += (_, _) => { if (ReferenceEquals(_player, player)) _player = null; };
            player.Show();
        }
        catch (OperationCanceledException) when (_closed) { }
        catch (Exception error) { if (!_closed) Failure(error, "playback.folder-open-video"); }
        finally
        {
            _opening = false;
            if (!_closed) _view.IsEnabled = _files.SelectedItem is StoredRecordingFolderFile { CompletedVideo: true };
        }
    }

    private void Failure(Exception error, string stage)
    {
        var diagnostic = new RecordingDiagnosticAttempt("archive-folder");
        diagnostic.Target(Job.User, Job.TargetSid); diagnostic.Mark(stage, false);
        _status.Text = T("Не удалось прочитать папку или выбранный фрагмент. Код диагностики: ",
            "Unable to read the folder or selected segment. Diagnostic ID: ") + diagnostic.Fail(error).Info.Id;
    }
}
