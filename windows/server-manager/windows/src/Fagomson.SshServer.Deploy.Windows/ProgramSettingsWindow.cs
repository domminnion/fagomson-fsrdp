using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;
using MimeKit;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class ProgramSettingsWindow : Window
{
    private readonly CheckBox _shadowDispatcher = new(), _shadowParallel = new();
    private readonly ComboBox _language = new(), _security = new();
    private readonly CheckBox _logging = new(), _email = new(), _protect = new(), _authenticate = new(), _remember = new();
    private readonly CheckBox _alerts = new(), _logins = new(), _brute = new(), _passwordChanges = new(), _keys = new(), _packageUse = new(), _allUsers = new();
    private readonly TextBox _host = new(), _port = new() { Text = "587" }, _sender = new(), _login = new(), _recipient = new(), _threshold = new(), _minutes = new();
    private readonly PasswordBox _smtpPassword = new();
    private readonly StackPanel _authFields = new(), _alertFields = new(), _users = new();
    private readonly Dictionary<string, CheckBox> _userChoices = new(StringComparer.OrdinalIgnoreCase);
    private readonly TextBlock _status = new(), _monitorStatus = new();
    private readonly Button _save = new();
    internal Button AdminPanelShortcutButton { get; } = new();
    private readonly DispatcherTimer _statusTimer = new() { Interval = TimeSpan.FromSeconds(2) };
    private bool _usersLoaded, _testing;
    private readonly TextBox _testRecipient = new();
    private readonly Button _testButton = new();
    private TabControl _tabs = null!;
    private CancellationTokenSource? _testCancellation;
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    public ProgramSettingsWindow(bool showShadow = false)
    {
        Title = T("Настройки программы | ", "Program settings | ") + DeployBuildInfo.DisplayVersion;
        Width = 800; Height = 740; MinWidth = 660; MinHeight = 520;
        MaxHeight = Math.Max(520, SystemParameters.WorkArea.Height - 24);
        WindowStartupLocation = WindowStartupLocation.CenterOwner; ShowInTaskbar = false;
        Background = Brush("#EEF5F7"); FontFamily = new FontFamily("Trebuchet MS"); FontSize = 13;
        ManagerDialogStyles.Apply(this);
        var layout = new DockPanel();
        var heading = new StackPanel();
        heading.Children.Add(Text(T("Настройки программы", "Program settings"), 24, true, Brushes.White));
        heading.Children.Add(Text(T("Общие параметры менеджера. Конфигурация SSH не изменяется.",
            "Shared manager preferences. SSH configuration is unchanged."), 13, false, Brush("#D9EDF4")));
        var header = new Border { Background = Brush("#15536F"), Padding = new Thickness(24,18,24,18), Child = heading };
        DockPanel.SetDock(header, Dock.Top); layout.Children.Add(header);
        var footer = new StackPanel { Margin = new Thickness(20,10,20,16) };
        _status.TextWrapping = TextWrapping.Wrap; _status.Foreground = Brushes.Firebrick; _status.Margin = new Thickness(0,0,0,10);
        footer.Children.Add(_status);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        var cancel = Button(T("Отмена", "Cancel"), "SecondaryButton");
        cancel.Click += (_, _) => DialogResult = false; buttons.Children.Add(cancel);
        _save.Content = T("Сохранить", "Save"); _save.Style = (Style)FindResource("PrimaryButton");
        _save.Margin = new Thickness(10,0,0,0); _save.Click += Save_Click; buttons.Children.Add(_save);
        footer.Children.Add(buttons); DockPanel.SetDock(footer, Dock.Bottom); layout.Children.Add(footer);
        var tabs = _tabs = new TabControl { Margin = new Thickness(20,16,20,0), Background = Brushes.Transparent, BorderThickness = new Thickness(0) };
        layout.Children.Add(tabs);
        var general = Page(tabs, T("Общие", "General"));
        Heading(general, T("Интерфейс", "Interface"));
        _language.Items.Add("Русский"); _language.Items.Add("English"); Field(general, T("Язык программы", "Program language"), _language);
        Hint(general, T("Язык интерфейса не управляет раскладкой клавиатуры Windows или RDP.",
            "The interface language does not control Windows or RDP keyboard layouts."));
        Heading(general, T("Панель администратора", "Administrator panel"));
        Hint(general, T("Управление пользователями, ключами, доступом и сеансами. Ярлык открывает панель без основного окна менеджера.",
            "Manage users, keys, access and sessions. The shortcut opens the panel without the main manager window."));
        var ownership = Button(T("Владелец и полномочия панели…", "Owner and panel permissions…"), "SecondaryButton");
        ownership.HorizontalAlignment = HorizontalAlignment.Left;
        ownership.Margin = new Thickness(0, 0, 0, 10);
        ownership.Click += (_, _) =>
        {
            try { new WindowsManagerOwnershipWindow { Owner = this }.ShowDialog(); }
            catch (Exception error) { _status.Text = error.Message; }
        };
        general.Children.Add(ownership);
        AdminPanelShortcutButton.Content = T("Создать / обновить ярлык на рабочем столе", "Create / update desktop shortcut");
        AdminPanelShortcutButton.Style = (Style)FindResource("SecondaryButton");
        AdminPanelShortcutButton.HorizontalAlignment = HorizontalAlignment.Left;
        var shortcutStatus = Text("", 12);
        shortcutStatus.Visibility = Visibility.Collapsed;
        AdminPanelShortcutButton.Click += (_, _) =>
        {
            shortcutStatus.Visibility = Visibility.Visible;
            try
            {
                var result = WindowsAdminPanelShortcutService.CreateOrUpdateOnDesktop();
                shortcutStatus.Foreground = Brush("#16744F");
                shortcutStatus.Text = (result.Updated
                    ? T("Ярлык обновлён: ", "Shortcut updated: ")
                    : T("Ярлык создан: ", "Shortcut created: ")) + result.Path;
                AdminPanelShortcutButton.Content = T("Обновить ярлык на рабочем столе", "Update desktop shortcut");
            }
            catch (Exception error)
            {
                shortcutStatus.Foreground = Brushes.Firebrick;
                shortcutStatus.Text = T("Не удалось создать ярлык. Проверьте доступ к рабочему столу и убедитесь, что одноимённый ярлык относится к панели менеджера. Причина: ",
                    "Could not create the shortcut. Check desktop access and make sure an existing shortcut with this name belongs to the manager panel. Reason: ") + error.Message;
            }
        };
        general.Children.Add(AdminPanelShortcutButton);
        general.Children.Add(shortcutStatus);
        Hint(general, T("Ярлык создаётся сразу, сохранять настройки не требуется. После переноса папки программы обновите ярлык этой кнопкой.",
            "The shortcut is created immediately; saving settings is not required. Update it here after moving the program folder."));
        Heading(general, T("Журнал действий менеджера", "Manager action log"));
        Check(general, _logging, T("Записывать журнал действий", "Record an action log"));
        Hint(general, T("Сохраняются операции и результаты без паролей, закрытых ключей и содержимого писем. Журналы Windows/OpenSSH эта опция не отключает. Аварийные отчёты crash-*.json пишутся отдельно даже при выключенном журнале действий.",
            "Operations and outcomes are saved without passwords, private keys or email contents. This does not disable Windows/OpenSSH event logs. Fatal reports crash-*.json are recorded separately even with action logging disabled."));
        Hint(general, WindowsManagerAudit.DirectoryPath);
        var openLogs = Button(T("Открыть папку журнала", "Open log folder"), "SecondaryButton");
        openLogs.HorizontalAlignment = HorizontalAlignment.Left;
        openLogs.Click += (_, _) =>
        {
            try { Directory.CreateDirectory(WindowsManagerAudit.DirectoryPath);
                Process.Start(new ProcessStartInfo("explorer.exe", "\"" + WindowsManagerAudit.DirectoryPath + "\"") { UseShellExecute = true }); }
            catch { _status.Text = T("Не удалось открыть папку.", "Could not open the folder."); }
        };
        general.Children.Add(openLogs);
        Hint(general, T("Ротация при достижении 8 МиБ; распознанные неактивные журналы действий старше 7 дней периодически удаляются при записи. Аварийные отчёты хранятся отдельно. Это журнал программы, не полный аудит системы.",
            "Rotation at 8 MiB; recognized inactive action logs older than 7 days are periodically removed during writes. Crash reports have separate retention. This is an application log, not a complete system audit."));


        var shadowIndex = tabs.Items.Count;
        var shadow = Page(tabs, T("Shadow-сеансы", "Shadow sessions"));
        Heading(shadow, T("Окна и подключения", "Windows and connections"));
        Check(shadow, _shadowDispatcher, T("Открывать Shadow во вкладках диспетчера",
            "Open Shadow in dispatcher tabs"));
        Check(shadow, _shadowParallel, T("Разрешить параллельные Shadow-подключения",
            "Allow parallel Shadow connections"));
        Hint(shadow, T("По умолчанию активно одно подключение. Открытие другого закрывает прежний Shadow с подтверждением, но не сеанс пользователя. В параллельном режиме вкладки сохраняют подключения; ввод получает только выбранная вкладка.",
            "One connection is active by default. Opening another closes the previous Shadow after confirmation, not the user's session. Parallel tabs retain their connections; only the selected tab receives input."));
        Hint(shadow, T("Эти параметры не меняют ограничения входа Windows или RDP Wrapper. Для смены режима сначала закройте Shadow-подключения.",
            "These preferences do not change Windows or RDP Wrapper logon limits. Close Shadow connections before changing mode."));
        if (WindowsLegacyShadowService.IsLegacy)
        {
            Hint(shadow, T("Windows 7: из консоли доступен экспериментальный параллельный режим. Каждая вкладка использует отдельный административный транзитный RDP-сеанс; ввод получает выбранная вкладка. Подготовка входов выполняется последовательно. Внутри административного RDP-сеанса сохраняется прежнее переключение одного Shadow; возврат: Ctrl+Shift+F12. Требуется отдельно установленный RDP Wrapper.",
                "Windows 7: experimental parallel mode is available from the console. Each tab uses its own administrator transit RDP session; only the selected tab receives input. Logon preparation is serialized. Inside administrator RDP, the existing single-Shadow switch is retained; return: Ctrl+Shift+F12. A separately installed RDP Wrapper is required."));
        }
        Heading(shadow, T("Политика доступа Windows", "Windows access policy"));
        if (Environment.OSVersion.Version.Major == 6 && Environment.OSVersion.Version.Minor == 1)
        {
            Heading(shadow, T("Транзитный вход Windows 7", "Windows 7 transit logon"));
            var transitCredentials = Button(T("Данные административного RDP-входа...", "Administrator RDP credentials..."), "SecondaryButton");
            transitCredentials.HorizontalAlignment = HorizontalAlignment.Left;
            transitCredentials.Click += (_, _) =>
            {
                try { new LegacyTransitCredentialsWindow { Owner = this }.ShowDialog(); }
                catch (Exception error) { _status.Text = error.Message; }
            };
            shadow.Children.Add(transitCredentials);
            Hint(shadow, T("Сохранение и удаление выполняются отдельно, по явному выбору. Пароль хранится в хранилище Windows, не в настройках программы.",
                "Saving and deletion are separate explicit actions. The password is stored in the Windows vault, not program settings."));
        }
        var shadowPolicy = Button(T("Настроить просмотр, управление и согласие...", "Configure viewing, control and consent..."), "SecondaryButton");
        shadowPolicy.HorizontalAlignment = HorizontalAlignment.Left;
        shadowPolicy.Background = Brush("#E5F0FF"); shadowPolicy.Foreground = Brush("#164F91");
        shadowPolicy.BorderBrush = Brush("#AAC8E9");
        shadowPolicy.Click += (_, _) =>
        {
            try { new ShadowPolicyWindow { Owner = this }.ShowDialog(); }
            catch (Exception error) { _status.Text = error.Message; }
        };
        shadow.Children.Add(shadowPolicy);
        Hint(shadow, T("Общая политика Windows применяется отдельно, с подтверждением. Кнопка сохранения настроек программы её не меняет. На панели сеансов остаётся только выбор подключения без согласия, когда это разрешено политикой.",
            "Computer-wide Windows policy is applied separately with confirmation. Saving program preferences does not change it. The sessions panel only offers skipping consent when policy permits."));

        var maintenance = Page(tabs, T("Обслуживание", "Maintenance"));
        Heading(maintenance, T("Очистка профилей", "Profile cleanup"));
        var cleanup = Button(T("Очистка профилей...", "Profile cleanup..."), "SecondaryButton");
        cleanup.HorizontalAlignment = HorizontalAlignment.Left;
        async Task RefreshCleanupCount()
        {
            try
            {
                var count = await Task.Run(() => WindowsProfileCleanupService.ReadPending().Count);
                cleanup.Content = T("Очистка профилей", "Profile cleanup") + " (" + count + ")...";
            }
            catch { cleanup.Content = T("Очистка профилей (?)...", "Profile cleanup (?)..."); }
        }
        cleanup.Click += async (_, _) =>
        {
            try { new PendingProfileCleanupWindow { Owner = this }.ShowDialog(); }
            catch (Exception error) { _status.Text = error.Message; }
            await RefreshCleanupCount();
        };
        maintenance.Children.Add(cleanup);
        Hint(maintenance, T("Только ранее подтверждённое удаление. Удаление данных автоматически не запускается.",
            "Only previously authorized deletion tasks. Data is never deleted automatically."));
        Loaded += async (_, _) => await RefreshCleanupCount();
        Heading(maintenance, T("Порт в сохранённых комплектах", "Stored package ports"));
        var ports = Button(T("Обновить порт в комплектах...", "Update package ports..."), "SecondaryButton");
        ports.HorizontalAlignment = HorizontalAlignment.Left;
        ports.Click += (_, _) =>
        {
            try { new PackagePortUpdateWindow { Owner = this }.ShowDialog(); }
            catch (Exception error) { _status.Text = error.Message; }
        };
        maintenance.Children.Add(ports);
        Hint(maintenance, T("Меняются только выбранные сохранённые комплекты, не ключи и не настройки службы. Уже отправленные архивы не обновляются.",
            "Changes selected stored packages, not keys or service settings. Already sent archives cannot be updated."));

        var mail = Page(tabs, T("Почта / SMTP", "Email / SMTP"));
        Check(mail, _email, T("Разрешить отправку почты из программы", "Enable email sending"));
        Hint(mail, T("Один SMTP для комплектов и оповещений в этой учётной записи Windows. Настройка SMTP сама по себе не включает оповещения.",
            "One SMTP configuration for packages and alerts under this Windows account. Configuring SMTP does not enable alerts."));
        Field(mail, T("SMTP-сервер", "SMTP host"), _host); _host.MaxLength = 255;
        Field(mail, T("Порт", "Port"), _port); _port.MaxLength = 5;
        _security.Items.Add("STARTTLS"); _security.Items.Add("TLS / SSL");
        Field(mail, T("Защита соединения: TLS обязателен", "Connection security: TLS required"), _security);
        Field(mail, T("Email отправителя", "Sender email"), _sender); _sender.MaxLength = 320;
        Check(mail, _authenticate, T("SMTP требует авторизации", "SMTP requires authentication"));
        mail.Children.Add(_authFields);
        Field(_authFields, T("Имя пользователя SMTP", "SMTP user name"), _login); _login.MaxLength = 320;
        Field(_authFields, T("Пароль SMTP / пароль приложения", "SMTP password / app password"), _smtpPassword);
        Check(_authFields, _remember, T("Сохранять пароль под защитой Windows (DPAPI)", "Remember password with Windows protection (DPAPI)"));
        Hint(mail, T("Без сохранения пароль доступен только до выхода из менеджера. Сертификаты проверяются; OAuth и небезопасный SMTP не поддерживаются.",
            "Without remembering, the password is available only until the manager exits. Certificates are validated; OAuth and insecure SMTP are not supported."));
        Heading(mail, T("Проверка SMTP", "SMTP test"));
        Field(mail, T("Получатель тестового письма", "Test recipient"), _testRecipient);
        _testRecipient.MaxLength = 320;
        _testButton.Content = T("Отправить тестовое письмо", "Send a test message");
        _testButton.Style = (Style)FindResource("SecondaryButton");
        _testButton.HorizontalAlignment = HorizontalAlignment.Left;
        _testButton.Margin = new Thickness(0,12,0,0);
        _testButton.Click += TestSmtp_Click;
        mail.Children.Add(_testButton);
        Hint(mail, T("Явная разовая проверка текущих полей, даже до сохранения и при выключенной почте. Настройки не сохраняются, оповещения не включаются. Принятие SMTP не подтверждает доставку.",
            "An explicit one-time test of the current fields, even before saving and with email disabled. Settings are not saved and alerts are not enabled. SMTP acceptance does not confirm delivery."));
        Heading(mail, T("Комплекты по почте", "Email packages"));
        Check(mail, _protect, T("Защищать почтовую копию ZIP паролем по умолчанию (рекомендуется)",
            "Password-protect emailed ZIP copies by default (recommended)"));
        Hint(mail, T("Защиту можно изменить перед отправкой. Без шифрования потребуется отдельное подтверждение риска. Обычный комплект для получения клиентом не меняется.",
            "Protection can be changed before sending. Unencrypted delivery requires separate risk confirmation. Ordinary client-retrieval packages are unchanged."));
        Hint(mail, WindowsPackageEmailService.ArchivePasswordRequirements);

        var alerts = Page(tabs, T("Оповещения", "Alerts"));
        Check(alerts, _alerts, T("Включить почтовые оповещения администратору", "Enable email alerts to the administrator"));
        Hint(alerts, T("Выключены по умолчанию. Работают только пока менеджер запущен. Старые события при включении не рассылаются.",
            "Off by default. Active only while the manager is running. Historical events are not emailed when enabled."));
        alerts.Children.Add(_alertFields);
        Field(_alertFields, T("Email администратора", "Administrator email"), _recipient); _recipient.MaxLength = 320;
        Heading(_alertFields, T("Какие события отправлять", "Events to send"));
        Check(_alertFields, _logins, T("Успешный вход по SSH или RDP", "Successful SSH or RDP login"));
        Check(_alertFields, _brute, T("Признаки перебора SSH-паролей / аутентификации", "Possible SSH password / authentication guessing"));
        Field(_alertFields, T("Порог отказов с одного IP (2–1000)", "Failures from one IP (2–1000)"), _threshold);
        Field(_alertFields, T("За период, минут (1–60)", "Within, minutes (1–60)"), _minutes);
        Check(_alertFields, _passwordChanges, T("Успешное изменение пароля (журнал Security)", "Successful password change (Security log)"));
        Check(_alertFields, _keys, T("Изменение файлов authorized_keys", "Changes to authorized_keys files"));
        Check(_alertFields, _packageUse, T("Первый обнаруженный вход по ключу комплекта", "First observed login using a package key"));
        Hint(_alertFields, T("Для смены пароля нужен включённый аудит Windows. Изменение файла ключей не доказывает, кто его изменил. Вход по ключу подтверждает его использование, но не импорт ZIP в клиент.",
            "Password changes require Windows auditing. A key-file change does not identify its actor. A key login confirms use, not ZIP import by a client."));
        Heading(_alertFields, T("За кем наблюдать", "Users to watch"));
        Check(_alertFields, _allUsers, T("Все пользователи, включая неизвестные имена в попытках входа",
            "All users, including unknown names in login attempts"));
        _alertFields.Children.Add(_users);
        Hint(_alertFields, T("При выборе отдельных пользователей попытки входа под другими или неизвестными именами не попадают в почту.",
            "When specific users are selected, attempts under other or unknown names are excluded from email."));
        Hint(alerts, T("Проверка каждые 10 секунд. События объединяются: не чаще одного письма в минуту. Повторный сигнал о переборе с одного IP не чаще раза в 15 минут.",
            "Checked every 10 seconds. Events are batched: at most one email per minute. Repeated guessing alerts from one IP are limited to one per 15 minutes."));
        Hint(alerts, T("Настройки включают только наблюдение, не блокировку адресов. Политика аудита и SSH автоматически не изменяется.",
            "These settings enable observation, not IP blocking. Audit and SSH policies are not changed automatically."));
        Heading(alerts, T("Состояние наблюдения", "Monitoring status"));
        _monitorStatus.TextWrapping = TextWrapping.Wrap; alerts.Children.Add(_monitorStatus);
        Content = layout;
        LoadSettings();
        if (showShadow) tabs.SelectedIndex = shadowIndex;
        _testRecipient.Text = _recipient.Text.Length > 0 ? _recipient.Text : _sender.Text;
        Closing += (_, args) => { if (_testing) { args.Cancel = true; _testCancellation?.Cancel(); } };
        _authenticate.Checked += (_, _) => UpdateEnabled(); _authenticate.Unchecked += (_, _) => UpdateEnabled();
        _email.Checked += (_, _) => UpdateEnabled(); _email.Unchecked += (_, _) => UpdateEnabled();
        _alerts.Checked += (_, _) => UpdateEnabled(); _alerts.Unchecked += (_, _) => UpdateEnabled();
        _allUsers.Checked += (_, _) => UpdateEnabled(); _allUsers.Unchecked += (_, _) => UpdateEnabled();
        _security.SelectionChanged += (_, _) => { if (_port.Text is "587" or "465") _port.Text = _security.SelectedIndex == 1 ? "465" : "587"; };
        _statusTimer.Tick += (_, _) => UpdateMonitorStatus();
        Loaded += async (_, _) => { _statusTimer.Start(); await LoadUsersAsync(); };
        Closed += (_, _) => { _statusTimer.Stop(); _smtpPassword.Clear(); };
        UpdateEnabled(); UpdateMonitorStatus();
    }

    private async void TestSmtp_Click(object sender, RoutedEventArgs e)
    {
        if (_testing) return;
        var password = "";
        try
        {
            if (!int.TryParse(_port.Text, out var port))
                throw new ArgumentException(T("Укажите SMTP-порт от 1 до 65535.", "Enter an SMTP port between 1 and 65535."));
            var smtp = new WindowsSmtpSettings { Host = _host.Text.Trim(), Port = port,
                ImplicitTls = _security.SelectedIndex == 1, Sender = _sender.Text.Trim(),
                Authenticate = _authenticate.IsChecked == true, UserName = _login.Text.Trim() };
            var recipient = _testRecipient.Text.Trim();
            password = _smtpPassword.Password;
            _testing = true; _tabs.IsEnabled = false; _save.IsEnabled = false;
            _status.Foreground = Brush("#456576");
            _status.Text = T("Отправляем одно тестовое письмо с обязательным TLS...", "Sending one test message with mandatory TLS...");
            _testCancellation = new CancellationTokenSource();
            await Task.Run(() => WindowsSmtpTestService.SendAsync(smtp, password, recipient, _testCancellation.Token));
            _status.Foreground = Brushes.DarkGreen;
            _status.Text = T("Письмо принято SMTP-сервером. Доставка получателю не подтверждена.",
                "The SMTP server accepted the message. Recipient delivery is not confirmed.");
            WindowsManagerAudit.Write("smtp.test", "smtp-accepted");
        }
        catch (Exception error)
        {
            _status.Foreground = Brushes.Firebrick;
            _status.Text = error switch
            {
                PackageEmailDeliveryUncertainException => error.Message,
                ArgumentException => error.Message,
                InvalidOperationException => error.Message,
                TimeoutException => error.Message,
                OperationCanceledException => T("Тест отменён до передачи письма.", "The test was cancelled before submitting the message."),
                _ => T("Тест не выполнен. Проверьте сеть, SMTP и TLS. Тип ошибки: ",
                       "The test failed. Check the network, SMTP and TLS. Error type: ") + error.GetType().Name
            };
            WindowsManagerAudit.Write("smtp.test", "not-completed");
        }
        finally
        {
            password = "";
            _testCancellation?.Dispose(); _testCancellation = null;
            _testing = false; _tabs.IsEnabled = true; _save.IsEnabled = true;
        }
    }

    private void LoadSettings()
    {
        var options = WindowsManagerSettingsStore.Current;
        _shadowDispatcher.IsChecked = options.ShadowUseDispatcher;
        _shadowParallel.IsChecked = options.ShadowParallelSessions;
        _language.SelectedIndex = DeployLanguage.Current == DeployLanguageKind.Russian ? 0 : 1;
        _logging.IsChecked = options.LoggingEnabled; _email.IsChecked = options.EmailEnabled; _protect.IsChecked = options.ProtectEmailArchive;
        _alerts.IsChecked = options.AlertsEnabled; _recipient.Text = options.AlertRecipient;
        _logins.IsChecked = options.AlertLogins; _brute.IsChecked = options.AlertBruteForce;
        _passwordChanges.IsChecked = options.AlertPasswordChanges; _keys.IsChecked = options.AlertKeyChanges; _packageUse.IsChecked = options.AlertPackageKeyUse;
        _allUsers.IsChecked = options.WatchAllUsers; _threshold.Text = options.FailureThreshold.ToString(); _minutes.Text = options.FailureWindowMinutes.ToString();
        try
        {
            var smtp = WindowsSmtpSettingsStore.Load(out var password, out var unavailable);
            _host.Text = smtp.Host; _port.Text = smtp.Port.ToString(); _sender.Text = smtp.Sender;
            _security.SelectedIndex = smtp.ImplicitTls ? 1 : 0; _authenticate.IsChecked = smtp.Authenticate;
            _login.Text = smtp.UserName; _smtpPassword.Password = password; _remember.IsChecked = smtp.RememberPassword;
            if (unavailable) _status.Text = T("Пароль SMTP недоступен; введите его заново.", "SMTP password unavailable; enter it again.");
        }
        catch { _status.Text = T("Не удалось прочитать SMTP. Укажите настройки заново.", "Could not read SMTP settings. Configure them again."); }
        if (WindowsManagerSettingsStore.LoadWarning.Length > 0)
            _status.Text = T("Настройки программы не удалось прочитать. Оповещения выключены; сохраните корректные параметры.",
                "Program settings could not be read. Alerts are off; save valid settings.");
    }
    private async Task LoadUsersAsync()
    {
        try
        {
            var accounts = await Task.Run(WindowsAccountService.GetLocalAccounts);
            if (!IsLoaded) return;
            var selected = WindowsManagerSettingsStore.Current.WatchedSids;
            foreach (var account in accounts.Where(a => !a.ServiceAccount).OrderBy(a => a.Name))
            {
                var check = new CheckBox { IsChecked = selected.Contains(account.Sid, StringComparer.OrdinalIgnoreCase), ToolTip = account.Sid };
                Check(_users, check, account.Name + (account.Disabled ? T(" (отключена)", " (disabled)") : ""));
                _userChoices[account.Sid] = check;
            }
            foreach (var sid in selected.Where(s => !_userChoices.ContainsKey(s)))
            {
                var check = new CheckBox { IsChecked = true };
                Check(_users, check, T("Недоступная учётная запись: ", "Unavailable account: ") + sid);
                _userChoices[sid] = check;
            }
            _usersLoaded = true; UpdateEnabled();
        }
        catch { _status.Text = T("Не удалось загрузить пользователей. Существующий выбор сохранится.",
            "Could not load users. The existing selection will be preserved."); }
    }
    private void UpdateEnabled()
    {
        _authFields.IsEnabled = _authenticate.IsChecked == true;
        _alerts.IsEnabled = _email.IsChecked == true;
        _alertFields.IsEnabled = _email.IsChecked == true && _alerts.IsChecked == true;
        _users.IsEnabled = _allUsers.IsChecked != true;
    }
    private void UpdateMonitorStatus()
    {
        _monitorStatus.Text = WindowsManagerAlertService.Status + Environment.NewLine + WindowsManagerAlertService.LastDelivery;
        if (WindowsManagerAudit.LastError.Length > 0)
            _monitorStatus.Text += Environment.NewLine + T("Запись журнала недоступна: ", "Action log unavailable: ") + WindowsManagerAudit.LastError;
    }
    private void Save_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var alertsEnabled = _email.IsChecked == true && _alerts.IsChecked == true;
            if (!int.TryParse(_threshold.Text, out var threshold) || threshold is < 2 or > 1000 ||
                !int.TryParse(_minutes.Text, out var minutes) || minutes is < 1 or > 60)
                throw new ArgumentException(T("Проверьте порог отказов и период наблюдения.", "Check the failure threshold and time window."));
            var selected = _usersLoaded ? _userChoices.Where(p => p.Value.IsChecked == true).Select(p => p.Key).ToArray()
                : WindowsManagerSettingsStore.Current.WatchedSids;
            if (alertsEnabled && _allUsers.IsChecked != true && selected.Length == 0)
                throw new ArgumentException(T("Выберите пользователей для наблюдения.", "Select users to watch."));
            if (alertsEnabled && !new[] { _logins, _brute, _passwordChanges, _keys, _packageUse }.Any(c => c.IsChecked == true))
                throw new ArgumentException(T("Выберите хотя бы один тип события.", "Select at least one event type."));
            var recipient = _recipient.Text.Trim();
            if (alertsEnabled && (recipient.Any(char.IsControl) || !MailboxAddress.TryParse(recipient, out var address) ||
                !address.Address.Equals(recipient, StringComparison.OrdinalIgnoreCase)))
                throw new ArgumentException(T("Укажите один корректный email администратора.", "Enter one valid administrator email address."));
            if (!int.TryParse(_port.Text, out var port) || port is < 1 or > 65535)
                throw new ArgumentException(T("Укажите SMTP-порт от 1 до 65535.", "Enter an SMTP port between 1 and 65535."));
            var smtp = new WindowsSmtpSettings { Host = _host.Text.Trim(), Port = port, ImplicitTls = _security.SelectedIndex == 1,
                Sender = _sender.Text.Trim(), UserName = _login.Text.Trim(), Authenticate = _authenticate.IsChecked == true,
                RememberPassword = _remember.IsChecked == true };
            if (smtp.Host.Length > 0 || alertsEnabled) WindowsPackageEmailService.ValidateSmtp(smtp);
            if ((alertsEnabled || smtp.RememberPassword) && smtp.Authenticate && _smtpPassword.Password.Length == 0)
                throw new ArgumentException(T("Введите пароль SMTP; без сохранения он действует до выхода из программы.",
                    "Enter the SMTP password; without remembering it remains available until the application exits."));
            WindowsShadowWorkspace.RequireSettingsChangeAllowed(_shadowDispatcher.IsChecked == true, _shadowParallel.IsChecked == true);
            WindowsSmtpSettingsStore.Save(smtp, _smtpPassword.Password);
            DeployLanguage.SetLanguage(_language.SelectedIndex == 0 ? DeployLanguageKind.Russian : DeployLanguageKind.English);
            WindowsManagerSettingsStore.Save(new WindowsManagerSettings
            {
                ShadowUseDispatcher = _shadowDispatcher.IsChecked == true, ShadowParallelSessions = _shadowParallel.IsChecked == true,
                LoggingEnabled = _logging.IsChecked == true, EmailEnabled = _email.IsChecked == true,
                ProtectEmailArchive = _protect.IsChecked == true, AlertsEnabled = alertsEnabled, AlertRecipient = recipient,
                AlertLogins = _logins.IsChecked == true, AlertBruteForce = _brute.IsChecked == true,
                AlertPasswordChanges = _passwordChanges.IsChecked == true, AlertKeyChanges = _keys.IsChecked == true,
                AlertPackageKeyUse = _packageUse.IsChecked == true, WatchAllUsers = _allUsers.IsChecked == true,
                WatchedSids = selected, FailureThreshold = threshold, FailureWindowMinutes = minutes
            });
            DialogResult = true;
        }
        catch (ArgumentException error) { _status.Text = error.Message; }
        catch (Exception error) { _status.Text = T("Не удалось сохранить настройки: ", "Could not save settings: ") + error.GetType().Name; }
    }
    private static SolidColorBrush Brush(string value) => (SolidColorBrush)new BrushConverter().ConvertFromString(value)!;
    private static TextBlock Text(string text, double size = 13, bool bold = false, Brush? foreground = null) =>
        new() { Text = text, TextWrapping = TextWrapping.Wrap, FontSize = size,
            FontWeight = bold ? FontWeights.Bold : FontWeights.Normal, Foreground = foreground ?? Brush("#153B4B"),
            Margin = new Thickness(0,0,0,7) };
    private static StackPanel Page(TabControl tabs, string title)
    {
        var panel = new StackPanel { Margin = new Thickness(20) };
        tabs.Items.Add(new TabItem { Header = title, Padding = new Thickness(14,9,14,9),
            Content = new Border { CornerRadius = new CornerRadius(12), Background = Brushes.White,
                BorderBrush = Brush("#C7DBE4"), BorderThickness = new Thickness(1),
                Child = new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                    HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled } } });
        return panel;
    }
    private static void Heading(Panel panel, string title)
    { var text = Text(title, 17, true); text.Margin = new Thickness(0,14,0,10); panel.Children.Add(text); }
    private static void Hint(Panel panel, string text)
    { var block = Text(text, 12, false, Brush("#577687")); block.Margin = new Thickness(0,8,0,12); panel.Children.Add(block); }
    private static void Field(Panel panel, string title, Control input)
    {
        var label = Text(title, 13, true); label.Margin = new Thickness(0,10,0,5); panel.Children.Add(label);
        input.MinHeight = 36; input.HorizontalContentAlignment = HorizontalAlignment.Stretch; panel.Children.Add(input);
    }
    private static void Check(Panel panel, CheckBox check, string title)
    { check.Content = Text(title); check.Margin = new Thickness(0,9,0,3); panel.Children.Add(check); }
    private Button Button(string title, string style) => new() { Content = title, Style = (Style)FindResource(style) };
}
