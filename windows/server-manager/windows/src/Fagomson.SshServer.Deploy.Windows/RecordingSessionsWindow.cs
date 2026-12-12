using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Threading;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class RecordingSessionsWindow : Window
{
    private readonly StackPanel _jobs = new();
    private readonly TextBlock _status = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _archiveStatus = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBox _search = new() { Width = 160 };
    private readonly ComboBox _users = new() { Width = 170, IsTextSearchEnabled = true };
    private readonly Button _openFolder = new() { IsEnabled = false };
    private readonly Button _view = new() { IsEnabled = false };
    private readonly Button _refreshArchive = new();
    private readonly Button _deleteSelected = new(), _clearUser = new(), _clearAll = new();
    private readonly TextBlock _cleanupStatus = new() { TextWrapping = TextWrapping.Wrap };
    private bool _cleanupBusy;
    private sealed record UserFilter(string? Sid, string Label)
    {
        public override string ToString() => Label;
    }
    private readonly DataGrid _recordings = new()
    {
        AutoGenerateColumns = false, IsReadOnly = true, CanUserAddRows = false, CanUserDeleteRows = false,
        CanUserReorderColumns = false, SelectionMode = DataGridSelectionMode.Extended,
        SelectionUnit = DataGridSelectionUnit.FullRow, HeadersVisibility = DataGridHeadersVisibility.Column,
        RowHeight = 34, MinHeight = 140
    };
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(2) };
    private readonly CancellationTokenSource _lifetime = new();
    private IReadOnlyList<StoredRecordingSegment> _segments = [];
    private RecordingPlaybackWindow? _player;
    private RecordingFolderWindow? _folder;
    private long _archiveRefreshed;
    private bool _busy, _archiveBusy, _closed;
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    internal RecordingSessionsWindow()
    {
        Title = T("Записи и наблюдение", "Recordings and observation");
        Width = 980; Height = 680; MinWidth = 700; MinHeight = 500;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        FontFamily = new FontFamily("Trebuchet MS"); FontSize = 14;
        Background = new SolidColorBrush(Color.FromRgb(237, 244, 248)); ManagerDialogStyles.Apply(this);
        var root = new Grid { Margin = new Thickness(24) };
        foreach (var height in new[] { GridLength.Auto, GridLength.Auto, GridLength.Auto, GridLength.Auto,
            GridLength.Auto, new GridLength(1, GridUnitType.Star), GridLength.Auto, GridLength.Auto })
            root.RowDefinitions.Add(new RowDefinition { Height = height });
        root.Children.Add(new TextBlock { Text = Title, FontSize = 24, FontWeight = FontWeights.Bold });
        var description = new TextBlock
        {
            Text = T("Пауза после 60 секунд без ввода. Видео без звука; одна сессия наблюдения.",
                "Pause after 60 seconds without input. Video without audio; one observation session."),
            Margin = new Thickness(0, 12, 0, 12), TextWrapping = TextWrapping.Wrap
        };
        Grid.SetRow(description, 1); root.Children.Add(description);
        var active = new ScrollViewer { Content = _jobs, MaxHeight = 150,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        Grid.SetRow(active, 2); root.Children.Add(active);
        _status.Margin = new Thickness(0, 0, 0, 12);
        Grid.SetRow(_status, 3); root.Children.Add(_status);
        var toolbar = new WrapPanel { Margin = new Thickness(0, 0, 0, 10) };
        toolbar.Children.Add(new TextBlock { Text = T("Завершённые записи", "Completed recordings"),
            FontSize = 18, FontWeight = FontWeights.Bold, VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 18, 0) });
        toolbar.Children.Add(new TextBlock { Text = T("Пользователь: ", "User: "),
            VerticalAlignment = VerticalAlignment.Center });
        _users.Margin = new Thickness(0, 0, 10, 0);
        _users.ItemsSource = new[] { new UserFilter(null, T("Все пользователи", "All users")) };
        _users.SelectedIndex = 0;
        _users.SelectionChanged += (_, _) => ApplyFilter();
        toolbar.Children.Add(_users);
        _search.ToolTip = T("Поиск по части имени пользователя", "Search by part of a user name");
        _search.Padding = new Thickness(8, 6, 8, 6);
        _search.Margin = new Thickness(0, 0, 10, 0);
        _search.TextChanged += (_, _) => ApplyFilter();
        toolbar.Children.Add(_search);
        _view.Content = T("Просмотреть", "View");
        _view.Padding = new Thickness(14, 8, 14, 8);
        _view.Margin = new Thickness(0, 0, 8, 0);
        _view.Click += (_, _) => OpenSelected();
        toolbar.Children.Add(_view);
        _openFolder.Content = T("Открыть папку", "Open folder");
        _openFolder.Padding = new Thickness(14, 8, 14, 8);
        _openFolder.Margin = new Thickness(0, 0, 8, 0);
        _openFolder.Click += (_, _) =>
        {
            if (_recordings.SelectedItem is StoredRecordingSegment segment) OpenFolder(segment.Job);
        };
        toolbar.Children.Add(_openFolder);
        _refreshArchive.Content = T("Обновить список", "Refresh list");
        _refreshArchive.Padding = new Thickness(14, 8, 14, 8);
        _refreshArchive.Click += async (_, _) => await RefreshArchiveAsync();
        toolbar.Children.Add(_refreshArchive);
        AddCleanupButton(_deleteSelected, T("Удалить выбранные...", "Delete selected..."), RecordingCleanupScope.Selected);
        AddCleanupButton(_clearUser, T("Очистить пользователя...", "Clear user recordings..."), RecordingCleanupScope.User);
        AddCleanupButton(_clearAll, T("Очистить все записи...", "Clear all recordings..."), RecordingCleanupScope.All);
        void AddCleanupButton(Button button, string label, RecordingCleanupScope scope)
        {
            button.Content = label; button.Padding = new Thickness(14, 8, 14, 8);
            button.Margin = new Thickness(8, 4, 0, 0);
            button.Click += async (_, _) => await CleanupAsync(scope);
            toolbar.Children.Add(button);
        }
        Grid.SetRow(toolbar, 4); root.Children.Add(toolbar);
        AddColumn(T("Пользователь", "User"), nameof(StoredRecordingSegment.User), 1, star: true);
        AddColumn(T("Сеанс", "Session"), nameof(StoredRecordingSegment.Session), 60);
        AddColumn(T("Начало", "Started"), nameof(StoredRecordingSegment.StartText), 150);
        AddColumn(T("Длительность", "Duration"), nameof(StoredRecordingSegment.DurationText), 100);
        AddColumn(T("Размер", "Size"), nameof(StoredRecordingSegment.SizeText), 90);
        AddColumn(T("Фрагмент", "Segment"), nameof(StoredRecordingSegment.FileText), 160);
        _recordings.SelectionChanged += (_, _) =>
        {
            var selected = _recordings.SelectedItem is StoredRecordingSegment;
            _view.IsEnabled = selected; _openFolder.IsEnabled = selected;
            UpdateCleanupButtons();
        };
        _recordings.MouseDoubleClick += (_, args) =>
        {
            if (args.OriginalSource is not DependencyObject source) return;
            while (source is not null && source is not DataGridRow)
                source = source is Visual ? VisualTreeHelper.GetParent(source) : LogicalTreeHelper.GetParent(source);
            if (source is DataGridRow) OpenSelected();
        };
        Grid.SetRow(_recordings, 5); root.Children.Add(_recordings);
        _archiveStatus.Margin = new Thickness(0, 10, 0, 0);
        var archiveMessages = new StackPanel();
        archiveMessages.Children.Add(_archiveStatus);
        _cleanupStatus.Margin = new Thickness(0, 6, 0, 0);
        archiveMessages.Children.Add(_cleanupStatus);
        Grid.SetRow(archiveMessages, 6); root.Children.Add(archiveMessages);
        var footer = new DockPanel { Margin = new Thickness(0, 12, 0, 0) };
        var close = new Button { Content = T("Закрыть", "Close"), Padding = new Thickness(14, 8, 14, 8),
            HorizontalAlignment = HorizontalAlignment.Right };
        close.Click += (_, _) => Close();
        DockPanel.SetDock(close, Dock.Right); footer.Children.Add(close);
        footer.Children.Add(new TextBlock
        {
            Text = T("Просмотр внутри менеджера. Текущий фрагмент появится после завершения или паузы записи.",
                "Playback inside the manager. The current segment appears after recording stops or pauses."),
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 12, 0),
            VerticalAlignment = VerticalAlignment.Center
        });
        Grid.SetRow(footer, 7); root.Children.Add(footer);
        Content = root;
        UpdateCleanupButtons();
        _timer.Tick += async (_, _) =>
        {
            await RefreshAsync();
            if (!_closed && Environment.TickCount64 - _archiveRefreshed >= 10000) await RefreshArchiveAsync();
        };
        Loaded += async (_, _) => { _timer.Start(); await RefreshAsync(); await RefreshArchiveAsync(); };
        Closed += (_, _) => { _closed = true; _timer.Stop(); _lifetime.Cancel(); };
    }

    private void AddColumn(string title, string property, double width, bool star = false) =>
        _recordings.Columns.Add(new DataGridTextColumn
        {
            Header = title, Binding = new Binding(property),
            Width = new DataGridLength(width, star ? DataGridLengthUnitType.Star : DataGridLengthUnitType.Pixel)
        });

    private void ApplyFilter()
    {
        var selected = _recordings.SelectedItems.Cast<StoredRecordingSegment>().ToArray();
        var query = _search.Text.Trim();
        var userSid = (_users.SelectedItem as UserFilter)?.Sid;
        var visible = _segments.Where(item => (userSid is null || item.Job.TargetSid == userSid) &&
            (query.Length == 0 || item.User.Contains(query, StringComparison.CurrentCultureIgnoreCase))).ToArray();
        _recordings.ItemsSource = visible;
        foreach (var item in visible.Where(item => selected.Any(previous =>
            previous.Job.Id == item.Job.Id && previous.File == item.File)))
            _recordings.SelectedItems.Add(item);
        _view.IsEnabled = _recordings.SelectedItem is StoredRecordingSegment;
        _openFolder.IsEnabled = _view.IsEnabled;
        UpdateCleanupButtons();
    }

    private void UpdateCleanupButtons()
    {
        var owner = false;
        try { owner = WindowsManagerOwnership.RequirePanelAccess().Role == WindowsPanelRole.Owner; }
        catch { /* Backend always rechecks authority; a revoked UI must not grant anything. */ }
        _clearAll.Visibility = owner ? Visibility.Visible : Visibility.Collapsed;
        _deleteSelected.IsEnabled = !_cleanupBusy && _recordings.SelectedItems.Count > 0;
        _clearUser.IsEnabled = !_cleanupBusy && (_users.SelectedItem as UserFilter)?.Sid is not null;
        _clearAll.IsEnabled = !_cleanupBusy && owner;
        _recordings.IsEnabled = _users.IsEnabled = _search.IsEnabled = !_cleanupBusy;
        _view.IsEnabled = _openFolder.IsEnabled = !_cleanupBusy && _recordings.SelectedItem is StoredRecordingSegment;
    }

    private async Task CleanupAsync(RecordingCleanupScope scope)
    {
        if (_cleanupBusy || _closed) return;
        var selected = _recordings.SelectedItems.Cast<StoredRecordingSegment>().ToArray();
        var user = _users.SelectedItem as UserFilter;
        if (scope == RecordingCleanupScope.Selected && selected.Length == 0 ||
            scope == RecordingCleanupScope.User && user?.Sid is null) return;
        _cleanupBusy = true; UpdateCleanupButtons();
        var diagnostic = new RecordingDiagnosticAttempt("archive-cleanup");
        try
        {
            diagnostic.Mark("cleanup.prepare");
            _cleanupStatus.Text = T("Проверяем завершённые записи и права...", "Checking completed recordings and permissions...");
            var plan = await WindowsRecordingCleanup.PrepareAsync(scope, selected, user?.Sid, _lifetime.Token);
            if (_closed) return;
            var skipped = T("Пропущено: активных — ", "Skipped: active — ") + plan.Active +
                T(", открытых — ", ", open — ") + plan.Open + T(", недоступных — ", ", unavailable — ") + plan.Unavailable + ".";
            if (plan.Count == 0 && plan.EmptyJobs == 0)
            {
                _cleanupStatus.Text = T("Доступных для удаления завершённых записей нет. ",
                    "No completed recordings are eligible for deletion. ") + skipped;
                return;
            }
            var subject = scope switch
            {
                RecordingCleanupScope.All => T("Все завершённые записи", "All completed recordings"),
                RecordingCleanupScope.User => T("Записи пользователя: ", "Recordings for: ") + user!.Label,
                _ => T("Выбранные фрагменты", "Selected segments")
            };
            var message = subject + "\n\n" + T("Будет удалено фрагментов: ", "Segments to delete: ") + plan.Count +
                "\n" + T("Пустых завершённых папок: ", "Empty completed folders: ") + plan.EmptyJobs +
                "\n" + T("Видео и связанные файлы: ", "Video and associated files: ") +
                (plan.Bytes / (1024d * 1024)).ToString("N1") + " MiB\n\n" + skipped + "\n\n" +
                T("Активные и открытые в плеере записи не удаляются. Удаление необратимо. Продолжить?",
                    "Active recordings and recordings open in a player are protected. Deletion is permanent. Continue?");
            var confirm = new BrandedMessageBoxWindow(message, T("Очистка записей", "Recording cleanup"),
                MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) { Owner = this };
            if (confirm.ShowDialog() != true) { _cleanupStatus.Text = T("Очистка отменена.", "Cleanup cancelled."); return; }
            diagnostic.Mark("cleanup.apply");
            var result = await WindowsRecordingCleanup.ApplyAsync(plan, _lifetime.Token);
            if (_closed) return;
            _cleanupStatus.Text = T("Удалено фрагментов: ", "Segments deleted: ") + result.Deleted + " | " +
                (result.Bytes / (1024d * 1024)).ToString("N1") + " MiB | " + T("Папок: ", "Folders: ") + result.Folders +
                T(". Пропущено: активных — ", ". Skipped: active — ") + result.Active +
                T(", открытых — ", ", open — ") + result.Open + T(", изменённых — ", ", changed — ") + result.Changed +
                T(". Недоступно/ошибок: ", ". Unavailable/errors: ") + result.Failed +
                (result.Stopped.Length == 0 ? "" : "\n" + result.Stopped);
        }
        catch (OperationCanceledException) when (_closed) { }
        catch (Exception error)
        {
            if (!_closed) _cleanupStatus.Text = T("Очистка не завершена. ", "Cleanup did not complete. ") + diagnostic.Fail(error).Message;
        }
        finally
        {
            _cleanupBusy = false;
            if (!_closed) { await RefreshArchiveAsync(); UpdateCleanupButtons(); }
        }
    }

    private void OpenFolder(ObservationJob job)
    {
        if (_folder is not null)
        {
            if (_folder.Job.Id == job.Id)
            {
                if (_folder.WindowState == WindowState.Minimized) _folder.WindowState = WindowState.Normal;
                _folder.Activate(); return;
            }
            _folder.Close();
        }
        var folder = new RecordingFolderWindow(job) { Owner = this };
        _folder = folder;
        folder.Closed += (_, _) => { if (ReferenceEquals(_folder, folder)) _folder = null; };
        folder.Show();
    }

    private void OpenSelected()
    {
        if (_recordings.SelectedItem is not StoredRecordingSegment segment) return;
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

    private async Task RefreshArchiveAsync()
    {
        if (_archiveBusy || _cleanupBusy || _closed) return;
        _archiveBusy = true; _refreshArchive.IsEnabled = false;
        try
        {
            var catalog = await WindowsRecordingArchive.ReadAsync(_lifetime.Token);
            if (_closed) return;
            if (!_segments.SequenceEqual(catalog.Segments))
            {
                var userSid = (_users.SelectedItem as UserFilter)?.Sid;
                _segments = catalog.Segments;
                var accounts = _segments.GroupBy(item => item.Job.TargetSid, StringComparer.Ordinal)
                    .Select(group => new UserFilter(group.Key, group.First().User)).ToArray();
                var choices = new[] { new UserFilter(null, T("Все пользователи", "All users")) }.Concat(
                    accounts.Select(account => accounts.Count(other => other.Label.Equals(account.Label,
                        StringComparison.CurrentCultureIgnoreCase)) > 1
                            ? account with { Label = account.Label + " | " + account.Sid } : account)
                        .OrderBy(item => item.Label, StringComparer.CurrentCultureIgnoreCase)).ToArray();
                _users.ItemsSource = choices;
                _users.SelectedItem = choices.FirstOrDefault(item => item.Sid == userSid) ?? choices[0];
                ApplyFilter();
            }
            _archiveStatus.Text = T("Завершённых фрагментов: ", "Completed segments: ") + catalog.Segments.Count +
                (catalog.Unavailable == 0 ? "" : T(". Недоступных или повреждённых: ", ". Unavailable or damaged: ") + catalog.Unavailable) +
                (catalog.Truncated ? T(". Список ограничен; часть записей не показана.", ". Listing limit reached; some recordings are not shown.") : "");
        }
        catch (OperationCanceledException) when (_closed) { }
        catch (Exception error)
        {
            if (!_closed)
            {
                var diagnostic = new RecordingDiagnosticAttempt("archive-list");
                diagnostic.Mark("playback.catalog-read", false);
                _archiveStatus.Text = T("Не удалось прочитать список записей. Код диагностики: ",
                    "Unable to read the recording list. Diagnostic ID: ") + diagnostic.Fail(error).Info.Id;
            }
        }
        finally
        {
            _archiveRefreshed = Environment.TickCount64;
            _archiveBusy = false;
            if (!_closed) _refreshArchive.IsEnabled = true;
        }
    }

    private async Task RefreshAsync()
    {
        if (_busy || _closed) return;
        _busy = true;
        try
        {
            var jobs = await WindowsSessionRecording.GetJobsAsync();
            if (_closed) return;
            _jobs.Children.Clear();
            foreach (var job in jobs)
            {
                var row = new StackPanel { Margin = new Thickness(0, 0, 0, 14) };
                var state = job.State switch
                {
                    "recording" => T("Запись", "Recording"),
                    "paused-idle" => T("Пауза: нет ввода", "Paused: no input"),
                    "paused-session" => T("Пауза: сеанс недоступен или заблокирован", "Paused: session unavailable or locked"),
                    _ => job.State
                };
                row.Children.Add(new TextBlock { Text = job.Job.User + " | ID " + job.Job.TargetSession + " | " + state +
                    (job.Detached ? T(" | после закрытия менеджера", " | after manager exit") : ""),
                    TextWrapping = TextWrapping.Wrap, FontWeight = FontWeights.Bold });
                row.Children.Add(new TextBlock { Text = T("Фрагментов: ", "Segments: ") + job.Segments +
                    " | " + (job.Bytes / (1024 * 1024)) + " MiB" });
                var stop = new Button { Content = T("Остановить наблюдение", "Stop observation"), Tag = job,
                    HorizontalAlignment = HorizontalAlignment.Left, Padding = new Thickness(14, 8, 14, 8),
                    Margin = new Thickness(0, 8, 0, 0) };
                stop.Click += async (_, _) =>
                {
                    stop.IsEnabled = false;
                    try
                    {
                        await WindowsSessionRecording.CommandAsync(job, "stop");
                        await RefreshAsync(); await RefreshArchiveAsync();
                    }
                    catch (Exception error) { _status.Text = error is RecordingDiagnosticException ? error.Message :
                        new RecordingDiagnosticAttempt("stop").Fail(error).Message; }
                    finally { stop.IsEnabled = true; }
                };
                var buttons = new WrapPanel();
                buttons.Children.Add(stop);
                var folder = new Button
                {
                    Content = T("Открыть папку", "Open folder"),
                    Padding = new Thickness(14, 8, 14, 8), Margin = new Thickness(8, 8, 0, 0)
                };
                folder.Click += (_, _) => OpenFolder(job.Job);
                buttons.Children.Add(folder);
                row.Children.Add(buttons); _jobs.Children.Add(row);
            }
            _status.Text = jobs.Count == 0 ? T("Активного наблюдения нет. Сохранённые фрагменты доступны ниже.",
                "No active observation. Saved segments are available below.") : "";
        }
        catch (Exception error) { _status.Text = error is RecordingDiagnosticException ? error.Message :
            new RecordingDiagnosticAttempt("list").Fail(error).Message; }
        finally { _busy = false; }
    }
}
