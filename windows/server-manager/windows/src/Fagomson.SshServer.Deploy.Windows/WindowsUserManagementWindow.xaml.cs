using Fagomson.SshServer.Deploy.Core;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Models;
using Fagomson.SshServer.Deploy.Windows.Services;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Input;
using System.Windows.Threading;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class WindowsUserRow : INotifyPropertyChanged
{
    public WindowsUserRow(WindowsLocalAccount account, WindowsUserLifecycleStatus status)
    {
        Account = account; Status = status;
        Protected = WindowsUserSessionService.IsProtected(account.Name, account.Sid) ||
            WindowsManagerOwnership.IsOwnerSid(account.Sid);
    }
    public WindowsLocalAccount Account { get; private set; }
    public string UserName => Account.Name;
    public string ActionsText => DeployLanguage.Text("Действия ▾", "Actions ▾");
    public void RefreshLabels() { Changed(nameof(ActionsText)); RefreshConnectionIndicators(); }
    public string Sid => Account.Sid;
    public bool Protected { get; }
    public WindowsUserLifecycleStatus Status { get; private set; }
    public string SecondaryLine => Status.Administrator ? DeployLanguage.Text("Локальный администратор", "Local administrator")
        : DeployLanguage.Text("Локальный пользователь", "Local user");
    public string AccountLine => Account.TypeText + " | " + Account.StateText;
    public string StateColor => Account.Disabled || Account.LockedOut ? "#9B5F14" : "#577687";
    public string StatusLine => DeployLanguage.Text("Выдача: ", "Transfer: ") +
        (Status.TransferPackageStateKnown ? Status.TransferPackageCount.ToString() : "?") +
        DeployLanguage.Text(" | Хранилище: ", " | Vault: ") +
        (Status.AdministratorPackageStateKnown ? Status.AdministratorPackageCount.ToString() : "?") +
        " | " + (Status.ManagerCreated ? DeployLanguage.Text("Создан менеджером", "Manager-created")
            : Status.Adopted ? DeployLanguage.Text("Принят под управление", "Accepted under management")
            : DeployLanguage.Text("Существующий", "Existing account"));
    private WindowsUserActivity _activity = new();
    private bool _indicatorsCurrent;
    public WindowsUserActivity Activity
    {
        get => _activity;
        set { _activity = value; _indicatorsCurrent = true; Changed(nameof(Activity)); RefreshConnectionIndicators(); }
    }
    private int SshCount => _indicatorsCurrent ? Activity.Sessions.Count(session => session.Ssh is { State: 5 }) : 0;
    private int RdpCount => _indicatorsCurrent ? Activity.Sessions.Count(session => session.Kind == "RDP" &&
        !session.Disconnected && session.State is "Активен" or "Active") : 0;
    private int SftpCount => _indicatorsCurrent && SshCount > 0 ? Activity.SftpChannelCount : 0;
    public bool HasSsh => SshCount > 0;
    public bool HasRdp => RdpCount > 0;
    public bool HasSftp => SftpCount > 0;
    public string SshHint => DeployLanguage.Text($"SSH: активных подключений {SshCount}.", $"SSH: {SshCount} active connections.");
    public string RdpHint => DeployLanguage.Text($"RDP: активных сеансов {RdpCount}.", $"RDP: {RdpCount} active sessions.");
    public string SftpHint => DeployLanguage.Text($"SFTP: подтверждённых каналов {SftpCount}.", $"SFTP: {SftpCount} verified channels.");
    public void InvalidateConnectionIndicators() { _indicatorsCurrent = false; RefreshConnectionIndicators(); }
    private void RefreshConnectionIndicators()
    {
        foreach (var name in new[] { nameof(HasSsh), nameof(HasRdp), nameof(HasSftp), nameof(SshHint), nameof(RdpHint), nameof(SftpHint) })
            Changed(name);
    }
    public void UpdateAccount(WindowsLocalAccount account)
    {
        if (Account == account) return;
        Account = account; Changed(nameof(Account)); Changed(nameof(AccountLine)); Changed(nameof(StateColor));
    }
    public void UpdateStatus(WindowsUserLifecycleStatus status)
    {
        if (Status == status) return;
        Status = status;
        Changed(nameof(Status)); Changed(nameof(StatusLine)); Changed(nameof(SecondaryLine));
    }
    private void Changed(string property) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(property));
    public event PropertyChangedEventHandler? PropertyChanged;
}

public partial class WindowsUserManagementWindow : Window
{
    private ContextMenu? _processMenu;
    private ContextMenu? _userActionsMenu;
    private int? _pendingCleanupCount;
    private WindowsProcessEntry? _processMenuTarget;
    private bool _busy, _polling, _closed, _haveBaseline;
    private int _revision;
    private bool _updatingUsersList;
    // Keep in sync with the UsersList container height (52) and bottom margin (4).
    private const double UserRowExtent = 56;
    private List<WindowsUserRow> _rows = new();
    private WindowsPackageEmailSummary? _emailSummary;
    private HashSet<string> _remoteBaseline = new();
    private readonly Dictionary<string, (WindowsSessionEntry Session, string UserName)> _connectionNotices = new();
    private readonly DispatcherTimer _activityTimer = new() { Interval = TimeSpan.FromSeconds(5) };
    private WindowsUserRow? SelectedRow => UsersList.SelectedItem as WindowsUserRow;

    private bool _resumeCleanupPending, _allowShadowClose;
    internal bool OfferInitialSshTransition { get; init; }

    public WindowsUserManagementWindow()
    {
        InitializeComponent();
        Title = DeployLanguage.Text("Пользователи и ключи | ", "Users and keys | ") + DeployBuildInfo.DisplayVersion;
        ApplyLanguage();
        Activated += (_, _) => { ApplyLanguage(); UpdateSelection(); };
        Loaded += async (_, _) =>
        {
            await RefreshUsersAsync();
            if (OfferInitialSshTransition && !_closed) await OfferInitialSshTransitionAsync();
            if (!_closed) _activityTimer.Start();
        };
        _activityTimer.Tick += async (_, _) => await RefreshActivityAsync();
        Closing += Panel_Closing;
        Closed += (_, _) => { _closed = true; _activityTimer.Stop(); };
    }

    private async Task OfferInitialSshTransitionAsync()
    {
        try
        {
            var openSsh = await Task.Run(WindowsOpenSshInstallationProbe.Inspect);
            if (!openSsh.CanManage || _closed) return;
            if (await WindowsInitialAccountSetup.OfferAsync(this, openSsh.IsManagedByDeploy, () => _closed) && !_closed)
                await RefreshUsersAsync();
        }
        catch (Exception error) { if (!_closed) ShowStatusError(error.Message); }
    }

    private void ApplyLanguage()
    {
        HeaderTitleText.Text = DeployLanguage.Text("Пользователи и ключи", "Users and keys");
        HeaderSubtitleText.Text = DeployLanguage.Text("Управление учётными записями, ключами и отдельными подключениями.",
            "Manage accounts, keys and individual connections.");
        PlatformBadgeText.Text = "WINDOWS";
        ListTitleText.Text = DeployLanguage.Text("Локальные пользователи", "Local users");
        ListHintText.Text = DeployLanguage.Text("Активность скрытых учёток возвращает их в список. Обновление каждые 5 секунд, пока окно открыто.",
            "Hidden accounts with detected activity reappear. Updates every 5 seconds while this window is open.");
        ShowAllAccounts.Content = DeployLanguage.Text("Показывать служебные и отключённые", "Show service and disabled accounts");
        AddUserButton.Content = DeployLanguage.Text("Добавить...", "Add...");
        RefreshButton.Content = DeployLanguage.Text("Обновить", "Refresh");
        BulkAdoptionButton.Content = DeployLanguage.Text("Принять пользователей…", "Accept users…");
        UpdateBulkAdoptionButton();
        DismissNoticeButton.Content = DeployLanguage.Text("Прочитано", "Dismiss");
        NewConnectionText.ToolTip = DeployLanguage.Text("Сейчас не обнаружено: ранее соединение было видно, но при последней проверке отсутствовало. Возможно, клиент отключился или подключился заново.",
            "Not detected now: this connection was seen earlier but was absent at the last check. The client may have disconnected or reconnected.");
        DetailsHeadingText.Text = DeployLanguage.Text("ВЫБРАННАЯ УЧЁТНАЯ ЗАПИСЬ", "SELECTED ACCOUNT");
        AccountKindLabel.Text = DeployLanguage.Text("Тип и состояние учётной записи", "Account type and state");
        AccessLabel.Text = DeployLanguage.Text("Общие ключи", "Shared keys");
        PackageLabel.Text = DeployLanguage.Text("Комплект передачи", "Transfer package");
        ProfileLabel.Text = DeployLanguage.Text("Каталог профиля", "Profile directory");
        RoleLabel.Text = DeployLanguage.Text("Права Windows и роль панели", "Windows rights and panel role");
        ActivityHeadingText.Text = DeployLanguage.Text("Сеансы и подключения", "Sessions and connections");
        ActivityHintText.Text = DeployLanguage.Text(
            "SSH: одна строка на TCP-подключение, включая его каналы SFTP и туннели. Адрес показывает ближайший TCP-узел; за NAT или туннелем исходный адрес может отличаться. Это текущий снимок, не журнал всех входов.",
            "SSH: one row per TCP connection, including its SFTP and tunnel channels. Addresses identify the TCP peer; NAT or tunnels may hide the original source. This is a live snapshot, not a complete login audit.");
        RefreshActivityButton.Content = DeployLanguage.Text("Обновить состояние", "Refresh activity");
        EndSessionButton.Content = DeployLanguage.Text("Завершить выбранный сеанс...", "End selected session...");
        EndAllSessionsButton.Content = DeployLanguage.Text("Завершить все подтверждённые сеансы...", "End all verified sessions...");
        CloseButton.Content = DeployLanguage.Text("Назад", "Back");
        foreach (var row in _rows) row.RefreshLabels();
        PanelSettingsButton.Content = DeployLanguage.Text("Настройки", "Settings");
        ShadowDispatcherButton.Content = DeployLanguage.Text("Диспетчер Shadow-сеансов", "Shadow session dispatcher");
        UserSearch.ToolTip = DeployLanguage.Text("Поиск по имени пользователя или его части.", "Search by user name or part of it.");
        UpdateCleanupButton();
        UpdatePackagePickupNotice();
        UpdatePackageEmailNotice();
    }

    internal void RequestCleanupResume()
    {
        _resumeCleanupPending = true;
        if (!_busy && IsLoaded)
            Dispatcher.BeginInvoke(new Action(() =>
            {
                if (!_busy && !_closed && _resumeCleanupPending)
                {
                    _resumeCleanupPending = false;
                    Cleanup_Click(this, new RoutedEventArgs());
                }
            }));
    }

    private void SetBusy(bool busy)
    {
        if (busy)
        {
            _revision++;
            CloseUserActionsMenu();
        }
        _busy = busy;
        UsersList.IsEnabled = AddUserButton.IsEnabled = RefreshButton.IsEnabled = CloseButton.IsEnabled = !busy;
        BulkAdoptionButton.IsEnabled = !busy;
        ShowAllAccounts.IsEnabled = !busy;
        UpdateCleanupButton();
        UpdateSelection();
        if (!busy && _resumeCleanupPending) RequestCleanupResume();
    }

    private async Task RefreshUsersAsync(string? preferred = null)
    {
        if (_busy || _closed) return;
        preferred ??= SelectedRow?.UserName;
        SetBusy(true);
        StatusText.Text = DeployLanguage.Text("Читаем пользователей и подключения...", "Reading users and connections...");
        try
        {
            var inventory = await Task.Run(() =>
            {
                var accounts = WindowsAccountService.GetLocalAccounts();
                var rows = accounts.Select(a => new WindowsUserRow(a, WindowsUserLifecycleService.Inspect(a.Name))).ToList();
                var snapshot = WindowsUserSessionService.Capture(accounts);
                var pending = WindowsProfileCleanupService.ReadPending();
                return (rows, snapshot, pending, email: WindowsPackageEmailSummary.Read(accounts));
            });
            if (_closed) return;
            _rows = inventory.rows;
            _emailSummary = inventory.email;
            ApplySnapshot(inventory.snapshot, preferred);
            _pendingCleanupCount = inventory.pending.Count;
            UpdateCleanupButton();
            StatusText.Foreground = new SolidColorBrush(Color.FromRgb(69, 101, 118));
            StatusText.Text = DeployLanguage.Text($"Учётных записей: {_rows.Count}.", $"Accounts: {_rows.Count}.");
        }
        catch (Exception error) { MarkUnknown(error.Message); ShowStatusError(error.Message); }
        finally { SetBusy(false); }
    }

    private async Task RefreshActivityAsync()
    {
        if (_busy || _polling || _closed || !IsVisible || _userActionsMenu?.IsOpen == true) return;
        _polling = true;
        var revision = _revision;
        var existing = _rows.ToDictionary(r => r.Sid, StringComparer.OrdinalIgnoreCase);
        try
        {
            var inventory = await Task.Run(() =>
            {
                var accounts = WindowsAccountService.GetLocalAccounts();
                var added = accounts.Where(a => !existing.ContainsKey(a.Sid))
                    .ToDictionary(a => a.Sid, a => new WindowsUserRow(a, WindowsUserLifecycleService.Inspect(a.Name)));
                var packageStates = accounts.Where(a => existing.ContainsKey(a.Sid)).ToDictionary(a => a.Sid,
                    a => WindowsUserLifecycleService.RefreshPackageState(existing[a.Sid].Status, a.Sid),
                    StringComparer.OrdinalIgnoreCase);
                return (accounts, added, packageStates, snapshot: WindowsUserSessionService.Capture(accounts),
                     pending: WindowsProfileCleanupService.ReadPending().Count, email: WindowsPackageEmailSummary.Read(accounts));
            });
            if (_closed || _busy || revision != _revision || _userActionsMenu?.IsOpen == true) return;
            _pendingCleanupCount = inventory.pending;
            UpdateCleanupButton();
            _rows = inventory.accounts.Select(a =>
            {
                if (existing.TryGetValue(a.Sid, out var row))
                {
                    row.UpdateAccount(a);
                    row.UpdateStatus(inventory.packageStates[a.Sid]);
                    return row;
                }
                return inventory.added[a.Sid];
            }).ToList();
            _emailSummary = inventory.email;
            ApplySnapshot(inventory.snapshot);
        }
        catch (Exception error)
        {
            if (!_closed && !_busy && revision == _revision) MarkUnknown(error.Message);
        }
        finally { _polling = false; }
    }

    private void ApplySnapshot(WindowsActivitySnapshot snapshot, string? preferred = null)
    {
        foreach (var row in _rows)
            row.Activity = snapshot.Users.TryGetValue(row.Sid, out var activity) ? activity : new WindowsUserActivity();
        var remote = snapshot.Users.Values.SelectMany(a => a.Sessions).Concat(snapshot.Unassigned)
            .Where(s => s.Kind is "SSH" or "RDP").ToArray();
        if (snapshot.Complete) RefreshConnectionNotices(remote);
        InventoryWarningText.Text = snapshot.Warning;
        InventoryWarningText.Visibility = snapshot.Warning.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        UnassignedSessions.ItemsSource = snapshot.Unassigned.Select(s => s with
        { Evidence = (s.Sid.Length > 0 ? "SID: " + s.Sid + Environment.NewLine : "") + s.Evidence }).ToArray();
        UnassignedExpander.Header = DeployLanguage.Text($"Другие или неопределённые подключения ({snapshot.Unassigned.Count})",
            $"Other or unassigned connections ({snapshot.Unassigned.Count})");
        UnassignedExpander.Visibility = snapshot.Unassigned.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        UpdatePackagePickupNotice();
        UpdatePackageEmailNotice();
        ApplyFilter(preferred);
    }

    private void UpdatePackagePickupNotice()
    {
        PackagePickupPanel.Visibility = _rows.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        if (_rows.Count == 0) return;
        var pickup = WindowsPackagePickupSummary.From(_rows.Select(row =>
            (row.UserName, row.Status.TransferPackageStateKnown ? row.Status.TransferPackageCount : (int?)null)));
        PackagePickupHeading.Text = pickup.Heading();
        PackagePickupDetails.Header = DeployLanguage.Text("Пользователи", "Users");
        PackagePickupDetails.Visibility = pickup.NeedsAttention ? Visibility.Visible : Visibility.Collapsed;
        var details = pickup.NeedsAttention ? pickup.Details().Split(Environment.NewLine) : [];
        if (PackagePickupAccounts.ItemsSource is not string[] current || !current.SequenceEqual(details))
            PackagePickupAccounts.ItemsSource = details;
    }

    private void UpdatePackageEmailNotice()
    {
        var summary = _emailSummary;
        PackageEmailPanel.Visibility = summary is not null && (!summary.Known || summary.Users.Count > 0)
            ? Visibility.Visible : Visibility.Collapsed;
        if (summary is null) return;
        PackageEmailHeading.Text = summary.Heading();
        PackageEmailDetails.Header = DeployLanguage.Text("Отправки по пользователям", "Sends by user");
        PackageEmailDetails.Visibility = summary.Users.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        var details = summary.Users.Select(user => user.Name + " · " + WindowsPackageEmailHistory.Describe(user.Record)).ToArray();
        if (PackageEmailAccounts.ItemsSource is not string[] current || !current.SequenceEqual(details))
            PackageEmailAccounts.ItemsSource = details;
    }

    private void RefreshConnectionNotices(IEnumerable<WindowsSessionEntry> remote)
    {
        var live = remote.GroupBy(s => s.Id).ToDictionary(g => g.Key,
            g => g.FirstOrDefault(s => s.Sid.Length > 0) ?? g.First());
        if (_haveBaseline)
        {
            foreach (var session in live.Values.Where(s => !_remoteBaseline.Contains(s.Id)))
            {
                if (_connectionNotices.Count >= 20)
                    _connectionNotices.Remove(_connectionNotices.Keys.First());
                _connectionNotices[session.Id] = (session, string.Empty);
            }
        }
        foreach (var id in _connectionNotices.Keys.ToArray())
        {
            var notice = _connectionNotices[id];
            if (live.TryGetValue(id, out var current))
            {
                // Keep a verified identity if a later snapshot cannot resolve it.
                if (current.Sid.Length > 0 || notice.Session.Sid.Length == 0)
                    notice.Session = current;
            }
            var name = _rows.FirstOrDefault(r => r.Sid.Equals(notice.Session.Sid,
                StringComparison.OrdinalIgnoreCase))?.UserName;
            if (name is not null) notice.UserName = name;
            _connectionNotices[id] = notice;
        }
        if (_connectionNotices.Count > 0)
        {
            NewConnectionText.Text = DeployLanguage.Text("Уведомления о подключениях:",
                "Connection notifications:") + Environment.NewLine +
                string.Join(Environment.NewLine, _connectionNotices.Select(entry =>
                {
                    var notice = entry.Value;
                    var name = notice.UserName.Length > 0 ? notice.UserName :
                        notice.Session.Sid.Length > 0 ? "SID: " + notice.Session.Sid :
                        DeployLanguage.Text("учётка пока не определена", "account not yet identified");
                    return name + " | " + notice.Session.Kind + " | " + notice.Session.Source +
                        (live.ContainsKey(entry.Key) ? string.Empty : DeployLanguage.Text(
                            " | сейчас не обнаружено", " | not detected now"));
                }));
            NoticePanel.Visibility = Visibility.Visible;
        }
        _remoteBaseline = live.Keys.ToHashSet();
        _haveBaseline = true;
    }

    private void MarkUnknown(string message)
    {
        InventoryWarningText.Text = DeployLanguage.Text("Обновление не выполнено. Ниже последний снимок: ",
            "Refresh failed. The last snapshot is shown below: ") + message;
        InventoryWarningText.Visibility = Visibility.Visible;
        foreach (var row in _rows)
            row.UpdateStatus(row.Status with { TransferPackageStateKnown = false, AdministratorPackageStateKnown = false, MissingReserveCount = null });
        UpdatePackagePickupNotice();
        _emailSummary = WindowsPackageEmailSummary.Unavailable;
        UpdatePackageEmailNotice();
        foreach (var row in _rows)
        {
            row.Activity = new WindowsUserActivity
            {
                Known = false, Error = message, CheckedAt = row.Activity.CheckedAt, Processes = row.Activity.Processes,
                Sessions = row.Activity.Sessions.Select(s => s with
                { CanEnd = false, BlockReason = DeployLanguage.Text("Устаревшие данные: сначала обновите состояние.",
                    "Stale data: refresh before ending a session.") }).ToArray()
            };
            row.InvalidateConnectionIndicators();
        }
        UpdateSelection();
    }

    private void ApplyFilter(string? preferred = null)
    {
        var selected = SelectedRow;
        preferred ??= selected?.UserName;
        var preferredSid = selected is not null &&
            selected.UserName.Equals(preferred, StringComparison.OrdinalIgnoreCase) ? selected.Sid : null;
        var query = UserSearch.Text.Trim();
        var visible = _rows.Where(r => (ShowAllAccounts.IsChecked == true ||
            (!r.Account.ServiceAccount && !r.Account.Disabled) || r.Activity.HasActivity) &&
            (query.Length == 0 || r.UserName.Contains(query, StringComparison.CurrentCultureIgnoreCase)))
            .OrderBy(r => r.UserName, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(r => r.Sid, StringComparer.OrdinalIgnoreCase).ToArray();
        var current = (UsersList.ItemsSource as IEnumerable<WindowsUserRow>)?.ToArray();
        if (current is null || !current.SequenceEqual(visible))
        {
            CloseUserActionsMenu();
            var scroll = FindUsersScrollViewer(UsersList);
            var offset = scroll?.VerticalOffset ?? 0;
            var topIndex = current is { Length: > 0 }
                ? Math.Clamp((int)Math.Floor(offset / UserRowExtent), 0, current.Length - 1) : 0;
            var topSid = current is { Length: > 0 } ? current[topIndex].Sid : null;
            var withinRow = offset - topIndex * UserRowExtent;
            _updatingUsersList = true;
            try
            {
                UsersList.ItemsSource = visible;
                UsersList.SelectedItem = visible.FirstOrDefault(r =>
                    preferredSid is not null && r.Sid.Equals(preferredSid, StringComparison.OrdinalIgnoreCase))
                    ?? visible.FirstOrDefault(r => preferredSid is null &&
                        r.UserName.Equals(preferred, StringComparison.OrdinalIgnoreCase))
                    ?? visible.FirstOrDefault(r => r.UserName.Equals(Environment.UserName, StringComparison.OrdinalIgnoreCase))
                    ?? visible.FirstOrDefault();
                UsersList.UpdateLayout();
                var restoredIndex = Array.FindIndex(visible, r =>
                    topSid is not null && r.Sid.Equals(topSid, StringComparison.OrdinalIgnoreCase));
                scroll ??= FindUsersScrollViewer(UsersList);
                scroll?.ScrollToVerticalOffset(restoredIndex >= 0
                    ? restoredIndex * UserRowExtent + withinRow : offset);
            }
            finally { _updatingUsersList = false; }
        }
        else if (preferred is not null)
            UsersList.SelectedItem = visible.FirstOrDefault(r =>
                preferredSid is not null ? r.Sid.Equals(preferredSid, StringComparison.OrdinalIgnoreCase)
                    : r.UserName.Equals(preferred, StringComparison.OrdinalIgnoreCase)) ?? UsersList.SelectedItem;
        UpdateSelection();
    }

    private static ScrollViewer? FindUsersScrollViewer(DependencyObject parent)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(parent); i++)
        {
            var child = VisualTreeHelper.GetChild(parent, i);
            if (child is ScrollViewer viewer) return viewer;
            var nested = FindUsersScrollViewer(child);
            if (nested is not null) return nested;
        }
        return null;
    }

    private void CloseUserActionsMenu()
    {
        if (_userActionsMenu is not null) _userActionsMenu.IsOpen = false;
    }

    private void UsersList_ScrollChanged(object sender, ScrollChangedEventArgs e)
    {
        if (e.VerticalChange != 0 || e.HorizontalChange != 0) CloseUserActionsMenu();
    }

    private void UsersList_RequestBringIntoView(object sender, RequestBringIntoViewEventArgs e)
    {
        if (_updatingUsersList) e.Handled = true;
    }

    private void UpdateSelection()
    {
        var row = SelectedRow;
        var selectedSession = SessionsList.SelectedItem as WindowsSessionEntry;
        RefreshActivityButton.IsEnabled = !_busy;
        if (row is null)
        {
            SharedKeysNotice.Visibility = Visibility.Collapsed;
            SelectedUserTitle.Text = DeployLanguage.Text("Выберите пользователя", "Select a user");
            SelectedUserSubtitle.Text = "";
            AccountKindText.Text = AccessText.Text = PackageText.Text = ProfileText.Text = RoleText.Text = SafetyText.Text = ActivityText.Text = "";
            SessionsList.ItemsSource = ProcessList.ItemsSource = null;
            ProcessExpander.Header = DeployLanguage.Text("Процессы", "Processes");
            EndSessionButton.IsEnabled = EndAllSessionsButton.IsEnabled = false;
            return;
        }
        var status = row.Status;
        SelectedUserTitle.Text = row.UserName;
        SelectedUserSubtitle.Text = "";
        AccountKindText.Text = row.AccountLine + Environment.NewLine + (status.ManagerCreated
            ? DeployLanguage.Text("Создана менеджером", "Manager-created")
            : row.Status.Adopted ? DeployLanguage.Text("Принята под управление владельцем", "Accepted by the panel owner")
            : DeployLanguage.Text("Существующая учётная запись", "Existing account"));
        SharedKeysNotice.Visibility = status.UnregisteredSharedKeyCount > 0 ? Visibility.Visible : Visibility.Collapsed;
        AccessText.Text = DeployLanguage.Text($"Непривязанных общих ключей: {status.UnregisteredSharedKeyCount}",
            $"Unassigned shared keys: {status.UnregisteredSharedKeyCount}");
        PackageText.Text = DeployLanguage.Text("Доступно для получения: ", "Available for retrieval: ") +
            (status.TransferPackageStateKnown ? status.TransferPackageCount.ToString() : "?") + Environment.NewLine +
            DeployLanguage.Text("В хранилище администратора: ", "In administrator vault: ") +
            (status.AdministratorPackageStateKnown ? status.AdministratorPackageCount.ToString() : "?");
        if (status.MissingReserveCount is > 0)
            PackageText.Text += Environment.NewLine + DeployLanguage.Text(
                $"Комплекты без резерва: {status.MissingReserveCount}.",
                $"Packages without a reserve: {status.MissingReserveCount}.");
        if (_emailSummary?.Users.FirstOrDefault(user => user.Sid == row.Sid) is { } email)
            PackageText.Text += Environment.NewLine + WindowsPackageEmailHistory.Describe(email.Record);
        ProfileText.Text = string.IsNullOrWhiteSpace(status.ProfileDirectory)
            ? DeployLanguage.Text("Профиль ещё не создан", "Profile not created yet") : status.ProfileDirectory;
        RoleText.Text = row.SecondaryLine + Environment.NewLine + WindowsManagerOwnership.RoleLabel(row.Sid);
        SafetyText.Text = row.Protected ? DeployLanguage.Text(
            "Текущий сеанс защищён. Можно отдельно завершать другие подтверждённые подключения этой учётки. Массовое завершение и удаление учётки запрещены.",
            "The current session is protected. Other verified connections for this account can be ended individually. Bulk termination and account deletion are blocked.")
            : DeployLanguage.Text("Завершение сеанса не отзывает пароль или ключ. Фоновые процессы автоматически не уничтожаются. Удаление доступно для созданных менеджером или принятых владельцем учёток с сохранением защитных ограничений.",
                "Ending a session does not revoke its password or key. Background processes are not killed automatically. Manager-created or owner-adopted accounts can be deleted subject to the existing protections.");
        ActivityText.Text = row.Activity.Details;
        if (!ReferenceEquals(SessionsList.ItemsSource, row.Activity.Sessions))
        {
            SessionsList.ItemsSource = row.Activity.Sessions;
            SessionsList.SelectedItem = row.Activity.Sessions.FirstOrDefault(s => s.Id == selectedSession?.Id);
        }
        if (_processMenu?.IsOpen == true)
        {
            if (_processMenu.Items[0] is MenuItem action)
                action.IsEnabled = !_busy && row.Activity.Processes.Any(p =>
                    SameProcess(p, _processMenuTarget) && p.CanTerminate && p.Sid == row.Sid);
        }
        else if (ProcessList.ItemsSource is not IEnumerable<WindowsProcessEntry> shown || !shown.SequenceEqual(row.Activity.Processes))
        {
            var selected = ProcessList.SelectedItem as WindowsProcessEntry;
            ProcessList.ItemsSource = row.Activity.Processes;
            ProcessList.SelectedItem = row.Activity.Processes.FirstOrDefault(p => SameProcess(p, selected));
        }
        ProcessList.IsEnabled = !_busy;
        ProcessExpander.Header = DeployLanguage.Text($"Процессы пользователя ({row.Activity.ProcessCount})",
            $"User processes ({row.Activity.ProcessCount})");
        ProcessExpander.ToolTip = DeployLanguage.Text("Правая кнопка на процессе: завершить только этот процесс. Защищённые процессы доступны только для просмотра.",
            "Right-click a process to end only that process. Protected processes are read-only.");
        EndAllSessionsButton.IsEnabled = !_busy && !row.Protected && row.Activity.Known &&
            row.Activity.Sessions.Count > 0 && row.Activity.Sessions.All(s => s.CanEnd && !s.Current);
        UpdateSessionButton();
    }

    private static bool SameProcess(WindowsProcessEntry current, WindowsProcessEntry? target) =>
        target is not null && current.Id == target.Id && current.Created == target.Created &&
        current.Sid.Equals(target.Sid, StringComparison.OrdinalIgnoreCase);

    private void ProcessRow_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is not ListBoxItem item || item.ContextMenu is not null) return;

        // Each realized row owns its menu. Event-bearing objects in a Style.Setter
        // must not enter the XAML component connector: WPF can assign their
        // connection ID to the next named control and fail during window loading.
        var action = new MenuItem();
        ToolTipService.SetShowOnDisabled(action, true);
        action.Click += EndProcess_Click;
        var menu = new ContextMenu { PlacementTarget = item };
        menu.Items.Add(action);
        menu.Closed += ProcessMenu_Closed;
        item.ContextMenu = menu;
    }

    private void ProcessRow_RightClick(object sender, MouseButtonEventArgs e)
    {
        if (sender is ListBoxItem item) { item.IsSelected = true; item.Focus(); }
    }

    private void ProcessRow_ContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        if (_busy || sender is not ListBoxItem { DataContext: WindowsProcessEntry target } item ||
            SelectedRow is not WindowsUserRow row || !row.Activity.Processes.Any(p => SameProcess(p, target)))
        { e.Handled = true; return; }
        item.IsSelected = true;
        var current = row.Activity.Processes.First(p => SameProcess(p, target));
        _processMenu = item.ContextMenu;
        _processMenuTarget = current;
        if (_processMenu?.Items[0] is MenuItem action)
        {
            action.Header = DeployLanguage.Text("Завершить ", "End ") + current.Name + " (PID " + current.Id + ")...";
            action.DataContext = current;
            action.IsEnabled = current.CanTerminate && current.Sid == row.Sid;
            action.ToolTip = current.BlockReason;
        }
    }

    private void ProcessMenu_Closed(object sender, RoutedEventArgs e)
    {
        _processMenu = null; _processMenuTarget = null;
        if (!_closed) UpdateSelection();
    }

    private async void EndProcess_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || SelectedRow is not WindowsUserRow row ||
            sender is not MenuItem { DataContext: WindowsProcessEntry process } || !process.CanTerminate ||
            !row.Activity.Processes.Any(p => SameProcess(p, process) && p.CanTerminate && p.Sid == row.Sid)) return;
        if (!Confirm(DeployLanguage.Text(
            $"Пользователь: {row.UserName}\nПроцесс: {process.Name}\nPID: {process.Id}; сеанс Windows: {process.SessionId}\n\nЗавершить только этот процесс? Несохранённые данные приложения могут быть потеряны. Выход из учётной записи и массовое завершение не выполняются.",
            $"User: {row.UserName}\nProcess: {process.Name}\nPID: {process.Id}; Windows session: {process.SessionId}\n\nEnd only this process? Unsaved application data may be lost. No account logoff or bulk termination is performed."),
            DeployLanguage.Text("Завершение процесса", "End process"), DeployLanguage.Text("Завершить процесс", "End process"))) return;
        SetBusy(true);
        WindowsManagerAudit.Write("process.terminate", "requested", row.UserName, row.Sid, process.Id);
        try
        {
            await Task.Run(() => WindowsProcessControlService.Terminate(row.UserName, row.Sid, process));
            WindowsManagerAudit.Write("process.terminate", "success", row.UserName, row.Sid, process.Id);
            StatusText.Foreground = new SolidColorBrush(Color.FromRgb(69, 101, 118));
            StatusText.Text = DeployLanguage.Text($"Процесс {process.Name}, PID {process.Id}, завершён.",
                $"Process {process.Name}, PID {process.Id}, was terminated.");
        }
        catch (Exception error)
        {
            WindowsManagerAudit.Write("process.terminate", "failed", row.UserName, row.Sid, process.Id, error.GetType().Name);
            ShowStatusError(error.Message);
        }
        finally { SetBusy(false); await RefreshActivityAsync(); }
    }

    private void UpdateSessionButton()
    {
        var session = SessionsList.SelectedItem as WindowsSessionEntry;
        EndSessionButton.IsEnabled = !_busy && session is { CanEnd: true, Current: false };
        EndSessionButton.ToolTip = session?.BlockReason;
        var shadow = WindowsSessionShadowService.Inspect(session);
        ShadowHintText.Text = shadow.Reason;
        ShadowHintText.Foreground = session is not null && !shadow.CanView && !shadow.CanControl ? Brushes.Firebrick : Brushes.SlateGray;
        PanelSettingsButton.IsEnabled = !_busy;
        var consoleTabs = !WindowsLegacyShadowService.IsLegacy || !WindowsLegacyShadowService.CallerIsRdp();
        ShadowDispatcherButton.IsEnabled = !_busy && consoleTabs && WindowsManagerSettingsStore.Current.ShadowUseDispatcher;
        ShadowDispatcherButton.ToolTip = WindowsLegacyShadowService.IsLegacy
            ? DeployLanguage.Text("Из консоли W7 доступны вкладки и экспериментальный параллельный режим из настроек. Из RDP действует переключение текущего сеанса: Ctrl+Shift+F12.",
                "W7 console tabs support experimental parallel mode from settings. From RDP, the current session is switched; return with Ctrl+Shift+F12.")
            : DeployLanguage.Text("Режим вкладок включается в настройках Shadow-сеансов.", "Enable dispatcher tabs in Shadow settings.");
    }

    private void UserSearch_Changed(object sender, TextChangedEventArgs e)
    {
        if (IsLoaded && !_closed) ApplyFilter();
    }

    private void PanelSettings_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        try { new ProgramSettingsWindow { Owner = this }.ShowDialog(); }
        catch (Exception error) { ShowStatusError(error.Message); }
        ApplyLanguage(); UpdateSessionButton();
    }

    private void ShadowDispatcher_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        try { WindowsShadowWorkspace.Show(this); }
        catch (Exception error) { ShowStatusError(error.Message); }
    }

    private async void Panel_Closing(object? sender, CancelEventArgs args)
    {
        if (_busy) { args.Cancel = true; return; }
        if (_allowShadowClose || !WindowsShadowWorkspace.HasOpenConnections) return;
        args.Cancel = true;
        if (!Confirm(DeployLanguage.Text(
            "Закрыть панель и её Shadow-подключения? Сеансы Windows и программы пользователей продолжат работать.",
            "Close the panel and its Shadow connections? Users' Windows sessions and applications will keep running."),
            DeployLanguage.Text("Закрытие панели", "Close panel"), DeployLanguage.Text("Закрыть", "Close"))) return;
        SetBusy(true);
        try
        {
            await WindowsShadowWorkspace.StopAllAsync();
            _allowShadowClose = true;
        }
        catch (Exception error) { ShowStatusError(error.Message); }
        finally { SetBusy(false); }
        if (_allowShadowClose) Dispatcher.BeginInvoke(new Action(Close));
    }

    private async void StartShadow(bool control, bool observe = false)
    {
        var row = SelectedRow;
        if (_busy || row is null) return;
        var targets = row.Activity.Sessions.Where(item =>
        {
            var capability = WindowsSessionShadowService.Inspect(item);
            return control ? capability.CanControl : capability.CanView;
        }).ToArray();
        if (targets.Length == 0) return;
        var preferred = SessionsList.SelectedItem as WindowsSessionEntry;
        SetBusy(true);
        try
        {
            await WindowsShadowCommands.ChooseAndOpenAsync(this, row.UserName, row.Sid, targets, control, observe, preferred);
            StatusText.Foreground = Brushes.SeaGreen;
            StatusText.Text = DeployLanguage.Text("Запрос обработан. Политики Windows не изменялись.",
                "Request processed. Windows policies were not changed.");
        }
        catch (Exception error) { ShowStatusError(error.Message); }
        finally { SetBusy(false); }
    }

    private bool Confirm(string message, string title, string action)
    {
        var dialog = new BrandedMessageBoxWindow(message, title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No)
            { Owner = this, WindowStartupLocation = WindowStartupLocation.CenterOwner };
        if (dialog.FindName("ButtonsPanel") is StackPanel buttons && buttons.Children.Count == 2)
        {
            ((Button)buttons.Children[0]).Content = action;
            ((Button)buttons.Children[1]).Content = DeployLanguage.Text("Отмена", "Cancel");
        }
        dialog.ShowDialog();
        return dialog.Result == MessageBoxResult.Yes;
    }

    private async void Issue_Click(object sender, RoutedEventArgs e)
    {
        var row = SelectedRow;
        if (_busy || row is null) return;
        WindowsDeploymentRequest? request = null;
        SetBusy(true);
        try
        {
            var ssh = WindowsOpenSshDeploymentService.InspectExistingOpenSsh();
            if (!ssh.IsDetected) throw new InvalidOperationException(
                DeployLanguage.Text("OpenSSH Server не обнаружен.", "OpenSSH Server was not detected."));
            var issuance = WindowsManagedKeyRegistry.InspectIssuance(row.UserName, row.Sid);
            var options = new KeyPassphraseWindow(row.UserName, issuance.Registered, !issuance.Active) { Owner = this };
            if (options.ShowDialog() != true) return;
            request = new WindowsDeploymentRequest
            {
                UserProvisioningOnly = true, MigrateLegacySharedKeys = false,
                DisplayName = Environment.MachineName, UserName = row.UserName,
                CreateAccount = false, SshPort = ssh.ConfiguredPort ?? 22,
                StoreInAdministratorVault = false, CopyToAdministratorVault = true, ExpectedUserSid = row.Sid,
                KeyPassphrase = options.TakePassphrase()
            };
            var progress = new DeploymentProgressWindow(request) { Owner = this };
            if (progress.ShowDialog() == true && progress.Result is not null)
                new WindowsUserPackageResultWindow(progress.Result) { Owner = this }.ShowDialog();
        }
        catch (Exception error)
        {
            BrandedMessageBox.Show(this, error.Message, DeployLanguage.Text("Выпуск остановлен", "Issuance stopped"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally
        {
            if (request is not null) request.KeyPassphrase = string.Empty;
            SetBusy(false);
            await RefreshUsersAsync(row.UserName);
        }
    }

    private async void Email_Click(object sender, RoutedEventArgs e)
    {
        var row = SelectedRow;
        if (_busy || row is null || !CanEmail(row)) return;
        SetBusy(true);
        try { new PackageEmailWindow(row.UserName, row.Sid) { Owner = this }.ShowDialog(); }
        catch (Exception error) { ShowStatusError(error.Message); }
        finally { SetBusy(false); await RefreshActivityAsync(); }
    }

    private async void Revoke_Click(object sender, RoutedEventArgs e)
    {
        var row = SelectedRow;
        if (_busy || row is null || !Confirm(
            DeployLanguage.Text($"Отозвать управляемые ключи пользователя {row.UserName}? Комплекты в хранилище администратора и папке выдачи будут удалены. Учётная запись, её пароль и ручные ключи сохранятся. Уже открытые сеансы не завершаются.",
                $"Revoke managed keys for {row.UserName}? Packages in the administrator vault and transfer folder will be removed. The account, its password and manual keys are preserved. Existing sessions are not ended."),
            DeployLanguage.Text("Отзыв доступа", "Revoke access"), DeployLanguage.Text("Отозвать", "Revoke"))) return;
        SetBusy(true);
        try
        {
            var result = await Task.Run(() => WindowsUserLifecycleService.RevokeAccess(row.UserName, false, row.Sid));
            WindowsManagerAudit.Write("keys.revoke", "success", row.UserName, row.Sid);
            SetBusy(false);
            await RefreshUsersAsync(row.UserName);
            StatusText.Text = DeployLanguage.Text($"Удалено ключей: {result.RemovedKeyCount}.", $"Keys removed: {result.RemovedKeyCount}.");
        }
        catch (Exception error) { ShowStatusError(error.Message); }
        finally { SetBusy(false); }
    }


    private async void Delete_Click(object sender, RoutedEventArgs e)
    {
        var row = SelectedRow;
        if (_busy || row is null || !row.Status.ManagerCreated || row.Protected) return;
        SetBusy(true);
        try
        {
            var options = new UserDeletionOptionsWindow(row.UserName, row.Status.ProfileDirectory) { Owner = this };
            if (options.ShowDialog() != true) return;
            var deleteData = options.DeleteProfileData;
            StatusText.Text = DeployLanguage.Text("Завершаем сеансы и процессы, удаляем учётную запись...",
                "Ending sessions and processes and deleting the account...");
            var progress = new Progress<string>(message =>
            {
                if (!_closed && _busy) StatusText.Text = message;
            });
            var result = await Task.Run(() => WindowsUserLifecycleService.DeleteManagedUser(
                row.UserName, false, row.Sid, deleteProfileData: deleteData, cleanupProgress: progress));
            var complete = result.AccountDeleted && (result.ProfileDeleted || result.FilesPreserved) &&
                result.Warnings.Count == 0;
            WindowsManagerAudit.Write(deleteData ? "account.delete" : "account.delete-keep-files",
                complete ? "success" : "incomplete", row.UserName, row.Sid);
            SetBusy(false);
            await RefreshUsersAsync();
            var message = WindowsUserLifecycleService.DescribeDeletion(result);
            StatusText.Text = message;
            BrandedMessageBox.Show(this, message, DeployLanguage.Text("Результат удаления", "Deletion result"),
                MessageBoxButton.OK, complete ? MessageBoxImage.Information : MessageBoxImage.Warning);
        }
        catch (Exception error)
        {
            WindowsManagerAudit.Write("account.delete", "failed", row.UserName, row.Sid, errorType: error.GetType().Name);
            var report = WindowsManagerCrashLog.WriteOperationFailure("account.delete", error);
            ShowStatusError(error.Message + (report.Length == 0 ? "" : Environment.NewLine +
                DeployLanguage.Text("Диагностический отчёт: ", "Diagnostic report: ") + report));
        }
        finally { SetBusy(false); }
    }

    private async Task EndSessionsAsync(bool selectedOnly)
    {
        var row = SelectedRow;
        var session = SessionsList.SelectedItem as WindowsSessionEntry;
        if (_busy || row is null || (selectedOnly ? session is not { CanEnd: true, Current: false } :
            row.Protected || !row.Activity.Known)) return;
        var target = selectedOnly ? session!.DisplayLine : DeployLanguage.Text("Все подтверждённые сеансы", "All verified sessions");
        if (!Confirm(DeployLanguage.Text(
            $"Пользователь: {row.UserName}\n{target}\n\nЗавершить подключение? Несохранённая работа может быть потеряна. Для SSH закрывается TCP-соединение со всеми его каналами и туннелями. Пароль и ключи не отзываются. Фоновые процессы принудительно не завершаются.",
            $"User: {row.UserName}\n{target}\n\nEnd the connection? Unsaved work may be lost. SSH closes the TCP connection with all its channels and tunnels. Passwords and keys are not revoked. Background processes are not force-killed."),
            DeployLanguage.Text("Завершение сеанса", "End session"), DeployLanguage.Text("Завершить", "End"))) return;
        SetBusy(true);
        StatusText.Text = DeployLanguage.Text("Завершаем выбранные сеансы...", "Ending selected sessions...");
        try
        {
            await Task.Run(() => WindowsUserSessionService.TerminateAsync(row.UserName, row.Sid,
                selectedOnly ? session : null, requireNoProcesses: false));
            WindowsManagerAudit.Write(selectedOnly ? "session.end" : "sessions.end-all", "success", row.UserName, row.Sid);
            StatusText.Text = DeployLanguage.Text("Завершение выбранных сеансов подтверждено. Фоновые процессы показаны отдельно.",
                "Selected sessions are confirmed closed. Background processes are listed separately.");
        }
        catch (Exception error) { ShowStatusError(error.Message); }
        finally { SetBusy(false); await RefreshActivityAsync(); }
    }

    private async void Cleanup_Click(object sender, RoutedEventArgs e)
    {
        try { WindowsManagerOwnership.RequireOwner(); }
        catch (Exception error) { ShowStatusError(error.Message); return; }
        if (_busy || _pendingCleanupCount == 0 && !WindowsProfileCleanupService.HasNotices) return;
        SetBusy(true);
        try { new PendingProfileCleanupWindow { Owner = this }.ShowDialog(); }
        catch (Exception error) { ShowStatusError(error.Message); }
        finally { SetBusy(false); await RefreshUsersAsync(); }
    }

    private void UpdateCleanupButton()
    {
        var count = _pendingCleanupCount?.ToString() ?? "?";
        CleanupButton.Content = DeployLanguage.Text($"Очистка профилей ({count})...", $"Profile cleanup ({count})...");
        CleanupButton.IsEnabled = !_busy && (_pendingCleanupCount != 0 || WindowsProfileCleanupService.HasNotices);
        if (WindowsProfileCleanupService.HasNotices)
            CleanupButton.Content = DeployLanguage.Text("Изменения очереди очистки...", "Cleanup queue updates...");
        CleanupButton.Foreground = _pendingCleanupCount > 0 ? Brushes.DarkGoldenrod : new SolidColorBrush(Color.FromRgb(69, 101, 118));
        CleanupButton.ToolTip = _pendingCleanupCount == 0
            ? DeployLanguage.Text("Незавершённой очистки нет.", "No cleanup is pending.")
            : DeployLanguage.Text("Показать оставшиеся профили, пути и причины. Повторная очистка запускается вручную.",
                "Show remaining profiles, paths and reasons. Cleanup is retried manually.");
        ToolTipService.SetShowOnDisabled(CleanupButton, true);
    }

    private static bool CanEmail(WindowsUserRow row) =>
        WindowsManagerSettingsStore.Current.EmailEnabled && !row.Account.ServiceAccount &&
        !string.IsNullOrWhiteSpace(row.Status.ProfileDirectory) &&
        ((row.Status.TransferPackageStateKnown && row.Status.TransferPackageCount > 0) ||
         (row.Status.AdministratorPackageStateKnown && row.Status.AdministratorPackageCount > 0));

    private void UserActions_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { DataContext: WindowsUserRow row } anchor)
            ShowUserActions(row, anchor, false);
        e.Handled = true;
    }

    private void UserCard_RightClick(object sender, MouseButtonEventArgs e)
    {
        if (sender is FrameworkElement { DataContext: WindowsUserRow row } anchor)
            ShowUserActions(row, anchor, true);
        e.Handled = true;
    }

    private void ShowUserActions(WindowsUserRow row, FrameworkElement anchor, bool atPointer)
    {
        if (_busy || !ReferenceEquals(SelectedRow, row)) return;
        CloseUserActionsMenu();
        _revision++; // Discard polling that started before this menu captured its account.
        var sid = row.Sid;
        try { row.UpdateStatus(WindowsUserLifecycleService.RefreshPackageState(row.Status, sid)); }
        catch { row.UpdateStatus(row.Status with
        {
            TransferPackageStateKnown = false, AdministratorPackageStateKnown = false, MissingReserveCount = null
        }); }
        var menu = new ContextMenu { PlacementTarget = anchor,
            Placement = atPointer ? System.Windows.Controls.Primitives.PlacementMode.MousePoint
                : System.Windows.Controls.Primitives.PlacementMode.Bottom,
            FontFamily = FontFamily, FontSize = 14, MinWidth = 280, Style = (Style)FindResource("UserActionsMenu") };
        _userActionsMenu = menu;
        menu.Items.Add(new MenuItem { Header = row.UserName, IsEnabled = false, FontWeight = FontWeights.Bold });
        menu.Items.Add(new Separator());
        void Add(string ru, string en, bool enabled, Action<WindowsUserRow> action, string? hint = null, bool danger = false)
        {
            var item = new MenuItem { Header = DeployLanguage.Text(ru, en), IsEnabled = enabled,
                ToolTip = hint, Style = (Style)FindResource("UserActionItem"),
                InputGestureText = enabled ? "" : DeployLanguage.Text("недоступно", "unavailable") };
            if (danger) item.Tag = "Danger";
            ToolTipService.SetShowOnDisabled(item, true);
            item.Click += (_, _) =>
            {
                if (_busy || !string.Equals(SelectedRow?.Sid, sid, StringComparison.OrdinalIgnoreCase)) return;
                var target = _rows.FirstOrDefault(r => r.Sid.Equals(sid, StringComparison.OrdinalIgnoreCase));
                if (target is null)
                {
                    ShowStatusError(DeployLanguage.Text("Учётная запись изменилась. Обновите список.",
                        "The account changed. Refresh the list."));
                    return;
                }
                UsersList.SelectedItem = target;
                menu.IsOpen = false;
                action(target);
            };
            menu.Items.Add(item);
        }
        var capabilities = row.Activity.Sessions.Select(WindowsSessionShadowService.Inspect).ToArray();
        Add("Просмотреть", "View", capabilities.Any(item => item.CanView), _ => StartShadow(false));
        Add("Управлять", "Control", capabilities.Any(item => item.CanControl), _ => StartShadow(true));
        Add("Наблюдение с записью...", "Observe and record...", capabilities.Any(item => item.CanView),
            _ => StartShadow(false, observe: true));
        Add("Записи и наблюдение...", "Recordings and observation...", true,
            _ => new RecordingSessionsWindow { Owner = this }.ShowDialog());
        menu.Items.Add(new Separator());
        var profile = !string.IsNullOrWhiteSpace(row.Status.ProfileDirectory);
        var ordinary = !row.Account.BuiltIn && !row.Account.ServiceAccount && !row.Protected;
        var vault = profile && !row.Account.ServiceAccount && row.Status.AdministratorPackageStateKnown &&
            row.Status.AdministratorPackageCount == 1;
        var protectedHint = ordinary ? null : DeployLanguage.Text(
            "Действие недоступно для текущей, встроенной или служебной учётки.",
            "Unavailable for the current, built-in or service account.");
        var vaultHint = vault ? null : DeployLanguage.Text(
            "Нужен один действующий комплект в хранилище администратора.",
            "Exactly one active package is required in the administrator vault.");
        var owner = WindowsManagerOwnership.Inspect().Role == WindowsPanelRole.Owner;
        var panelIdentity = WindowsManagerOwnership.RoleFor(row.Sid) != WindowsPanelRole.None;
        Add("Принять под управление панели...", "Accept under panel management...",
            owner && ordinary && !panelIdentity && !row.Status.Managed, AdoptUser,
            row.Status.Managed || panelIdentity ? DeployLanguage.Text("Учётная запись уже управляется панелью.", "The account is already managed.")
                : !owner ? DeployLanguage.Text("Доступно владельцу панели.", "Available to the panel owner.")
                : protectedHint);
        Add("Сменить пароль...", "Change password...", ordinary,
            target => OpenAccountAction(target, UserAccountAction.Password), protectedHint);
        var profileHint = !profile
            ? DeployLanguage.Text("Профиль Windows ещё не готов.", "The Windows profile is not ready.")
            : row.Account.ServiceAccount ? DeployLanguage.Text("Недоступно для служебной учётной записи.", "Unavailable for service accounts.") : null;
        Add("Новый комплект...", "New package...", profile && !row.Account.Disabled && !row.Account.ServiceAccount,
            _ => Issue_Click(this, new RoutedEventArgs()), profileHint ??
            (row.Account.Disabled ? DeployLanguage.Text("Сначала включите учётную запись.", "Enable the account first.") : null));
        var keyChange = owner ? WindowsManagedKeyRegistry.KeyChangeState(row.Sid) : default;
        if (keyChange.Pending)
            Add("Завершить смену ключа...", "Finish key change...", profile, FinishKeyChange, profileHint);
        else if (keyChange.Registered)
            Add("Подготовить смену ключа...", "Prepare key change...", profile && !row.Account.Disabled && !row.Account.ServiceAccount,
                PrepareKeyChange, profileHint);
        Add("Отправить по email...", "Email package...", CanEmail(row), _ => Email_Click(this, new RoutedEventArgs()),
            !WindowsManagerSettingsStore.Current.EmailEnabled
                ? DeployLanguage.Text("Почтовая отправка выключена в настройках.", "Email delivery is disabled in settings.")
                : profileHint ?? (!row.Status.TransferPackageStateKnown || !row.Status.AdministratorPackageStateKnown
                    ? DeployLanguage.Text("Состояние комплектов неизвестно. Обновите список.", "Package state is unknown. Refresh the list.")
                    : !CanEmail(row) ? DeployLanguage.Text("Нет действующего комплекта. Выпустите новый или восстановите выдачу из резерва.",
                        "No active package. Issue one or restore retrieval from the reserve.") : null));
        Add("В папку выдачи...", "Place for retrieval...", vault,
            target => OpenAccountAction(target, UserAccountAction.Transfer), vaultHint);
        if (profile && !row.Account.ServiceAccount && row.Status.MissingReserveCount is > 0)
            Add("Сохранить копию в резерв...", "Save a reserve copy...", true,
                target => OpenAccountAction(target, UserAccountAction.ReserveCopy));
        var transfer = profile && !row.Account.ServiceAccount && row.Status.TransferPackageStateKnown &&
            row.Status.TransferPackageCount == 1;
        Add("Перенести ZIP в хранилище...", "Move ZIP to vault...", transfer,
            target => OpenAccountAction(target, UserAccountAction.Archive), transfer ? null :
            profileHint ?? DeployLanguage.Text("Нужен один действующий комплект в папке выдачи.",
                "Exactly one active package is required in the transfer folder."));
        Add("Сохранить комплект...", "Save package...", vault,
            target => OpenAccountAction(target, UserAccountAction.Export), vaultHint);
        menu.Items.Add(new Separator());
        Add(row.Account.Disabled ? "Включить учётку..." : "Отключить учётку...",
            row.Account.Disabled ? "Enable account..." : "Disable account...", ordinary,
            target => OpenAccountAction(target, UserAccountAction.State), protectedHint);
        Add("Отозвать доступ...", "Revoke access...", profile && !row.Account.ServiceAccount,
            _ => Revoke_Click(this, new RoutedEventArgs()), profileHint, danger: true);
        Add("Удалить пользователя...", "Delete user...", row.Status.Managed && ordinary && profile,
            _ => Delete_Click(this, new RoutedEventArgs()),
            protectedHint ?? (!row.Status.Managed
                ? DeployLanguage.Text("Эта учётная запись создана вне менеджера.", "This account was created outside the manager.")
                : profileHint), danger: true);
        menu.Closed += (_, _) => { if (ReferenceEquals(_userActionsMenu, menu)) _userActionsMenu = null; };
        menu.IsOpen = true;
    }

    private async void AdoptUser(WindowsUserRow row)
    {
        if (_busy) return;
        SetBusy(true);
        bool adopted = false;
        try
        {
            var plan = WindowsManagerOwnership.PlanAccountAdoption(row.UserName, row.Sid);
            var packages = await Task.Run(WindowsAccountPackageBatch.Inspect);
            var dialog = new AccountAdoptionWindow(plan, packages) { Owner = this };
            dialog.ShowDialog();
            adopted = dialog.Adopted;
            if (dialog.Package is not null) new WindowsUserPackageResultWindow(dialog.Package) { Owner = this }.ShowDialog();
        }
        catch (Exception error) { ShowStatusError(error.Message); }
        finally
        {
            SetBusy(false);
            await RefreshUsersAsync(row.UserName);
            if (adopted) StatusText.Text = DeployLanguage.Text(
                "Учётная запись принята под управление панели.", "The account was accepted under panel management.");
        }
    }

    private async void FinishKeyChange(WindowsUserRow row)
    {
        if (_busy || !Confirm(DeployLanguage.Text(
            $"Подтвердите, что {row.UserName} проверил новый вход. После завершения прежние управляемые ключи перестанут открывать новые подключения.",
            $"Confirm that {row.UserName} tested a new login. Previous managed keys will then stop opening new connections."),
            DeployLanguage.Text("Завершение смены ключа", "Finish key change"),
            DeployLanguage.Text("Отозвать прежние ключи", "Retire previous keys"))) return;
        SetBusy(true);
        try
        {
            await Task.Run(() => WindowsManagedKeyRegistry.FinishPersonalKeyChange(row.UserName, row.Sid));
            await RefreshUsersAsync(row.UserName);
            StatusText.Text = DeployLanguage.Text("Прежние ключи отозваны.", "Previous keys retired.");
        }
        catch (Exception error) { ShowStatusError(error.Message); }
        finally { SetBusy(false); }
    }

    private async void PrepareKeyChange(WindowsUserRow row)
    {
        if (_busy || !Confirm(DeployLanguage.Text(
            $"Выпустить новый комплект для {row.UserName}? Прежние ключи сохранятся до завершения смены.",
            $"Issue a replacement package for {row.UserName}? Previous keys are kept until the change is completed."),
            DeployLanguage.Text("Подготовка смены ключа", "Prepare key change"),
            DeployLanguage.Text("Выпустить комплект", "Issue package"))) return;
        SetBusy(true);
        try
        {
            var packages = await Task.Run(WindowsAccountPackageBatch.Inspect);
            if (packages.Port is null) { ShowStatusError(packages.UnavailableReason); return; }
            var account = new WindowsAccountAdoptionPlan(row.UserName, row.Sid, "", 0);
            var result = await Task.Run(() => packages.IssueAsync(account, WindowsKeyIssuanceMode.StageReplacement));
            new WindowsUserPackageResultWindow(result) { Owner = this }.ShowDialog();
        }
        catch (Exception error) { ShowStatusError(error.Message); }
        finally { SetBusy(false); await RefreshUsersAsync(row.UserName); }
    }

    private void UpdateBulkAdoptionButton()
    {
        try
        {
            var ownership = WindowsManagerOwnership.Inspect();
            BulkAdoptionButton.Visibility = ownership.Status == WindowsOwnershipStatus.Ready && ownership.Role == WindowsPanelRole.Owner
                ? Visibility.Visible : Visibility.Collapsed;
        }
        catch
        {
            BulkAdoptionButton.Visibility = Visibility.Collapsed;
        }
    }

    private async void BulkAdoption_Click(object sender, RoutedEventArgs args)
    {
        if (_busy) return;
        SetBusy(true);
        var count = 0;
        var keysChanged = false;
        try
        {
            if (await Task.Run(WindowsPersonalSshAccess.UsesSharedAdministratorKeys))
            {
                var rotation = new WindowsPersonalSshRotationWindow { Owner = this };
                rotation.ShowDialog();
                count = rotation.AdoptedCount;
                keysChanged = rotation.Applied;
            }
            else
            {
                var plan = await Task.Run(WindowsManagerOwnership.PlanBulkAccountAdoption);
                if (plan.Candidates.Count == 0)
                {
                    StatusText.Text = DeployLanguage.Text("Нет пользователей, подходящих для массового принятия.",
                        "There are no accounts eligible for bulk acceptance.");
                    return;
                }
                var packages = await Task.Run(WindowsAccountPackageBatch.Inspect);
                var dialog = new BulkAccountAdoptionWindow(plan, packages) { Owner = this };
                dialog.ShowDialog();
                count = dialog.AdoptedCount;
                if (count > 0) await Task.Run(WindowsManagerOwnership.CompleteInitialAccountSetup);
            }
        }
        catch (Exception error) { ShowStatusError(error.Message); }
        finally { SetBusy(false); }
        if (count == 0 && !keysChanged) return;
        await RefreshUsersAsync();
        if (count > 0) StatusText.Text = DeployLanguage.Text($"Принято под управление: {count}.", $"Accounts accepted under management: {count}.");
    }

    private async void OpenAccountAction(WindowsUserRow row, UserAccountAction action)
    {
        if (_busy) return;
        SetBusy(true);
        try { new UserAccountActionWindow(row.UserName, row.Sid, action, row.Account.Disabled) { Owner = this }.ShowDialog(); }
        catch (Exception error) { ShowStatusError(error.Message); }
        finally { SetBusy(false); await RefreshUsersAsync(row.UserName); }
    }

    private void ShowStatusError(string message) { StatusText.Foreground = Brushes.Firebrick; StatusText.Text = message; }
    private async void AddUser_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        SetBusy(true);
        try { new WindowsDeployWindow(true) { Owner = this }.ShowDialog(); }
        finally { SetBusy(false); await RefreshUsersAsync(); }
    }
    private async void Refresh_Click(object sender, RoutedEventArgs e) => await RefreshUsersAsync(SelectedRow?.UserName);
    private async void RefreshActivity_Click(object sender, RoutedEventArgs e) => await RefreshActivityAsync();
    private async void EndSession_Click(object sender, RoutedEventArgs e) => await EndSessionsAsync(true);
    private async void EndAllSessions_Click(object sender, RoutedEventArgs e) => await EndSessionsAsync(false);

    private void SessionsList_SelectionChanged(object sender, SelectionChangedEventArgs e) => UpdateSessionButton();
    private void UsersList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        CloseUserActionsMenu();
        if (_updatingUsersList) return;
        if (_processMenu is not null) _processMenu.IsOpen = false;
        SessionsList.SelectedItem = null; ProcessList.SelectedItem = null; UpdateSelection();
    }
    private void AccountsFilter_Changed(object sender, RoutedEventArgs e)
    { if (IsLoaded) ApplyFilter(); }
    private void DismissNotice_Click(object sender, RoutedEventArgs e)
    {
        _connectionNotices.Clear();
        NewConnectionText.Text = string.Empty;
        NoticePanel.Visibility = Visibility.Collapsed;
    }
    private void Close_Click(object sender, RoutedEventArgs e) { if (!_busy) Close(); }
}
