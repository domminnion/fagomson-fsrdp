using System.ComponentModel;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Documents;
using System.Windows.Media;

namespace Fagomson.RdpOverSsh.Services;

public static class LocalizationService
{
    public const string Russian = "ru";
    public const string English = "en";

    private static readonly ConditionalWeakTable<FrameworkElement, SubscriptionBag> Subscriptions = new ConditionalWeakTable<FrameworkElement, SubscriptionBag>();
    private static bool _handlersRegistered;

    public static string CurrentLanguage { get; private set; } = Russian;
    public static bool IsEnglish => CurrentLanguage == English;
    public static event EventHandler? LanguageChanged;

    public static void Initialize(string? language)
    {
        CurrentLanguage = Normalize(language);
        ApplyCulture();
        if (_handlersRegistered) return;
        EventManager.RegisterClassHandler(typeof(FrameworkElement), FrameworkElement.LoadedEvent, new RoutedEventHandler(Element_Loaded));
        EventManager.RegisterClassHandler(typeof(FrameworkElement), FrameworkElement.UnloadedEvent, new RoutedEventHandler(Element_Unloaded));
        _handlersRegistered = true;
    }

    public static void SetLanguage(string? language)
    {
        var normalized = Normalize(language);
        if (normalized == CurrentLanguage) return;
        CurrentLanguage = normalized;
        ApplyCulture();
        if (Application.Current != null)
        {
            foreach (Window window in Application.Current.Windows.Cast<Window>().ToArray()) Apply(window);
        }
        LanguageChanged?.Invoke(null, EventArgs.Empty);
    }

    public static string Translate(string? value)
    {
        var source = value ?? "";
        if (source.Length == 0) return source;
        var exact = IsEnglish ? RussianToEnglish : EnglishToRussian;
        if (exact.TryGetValue(source, out var translated)) return translated;
        var result = source;
        IEnumerable<KeyValuePair<string, string>> phrases;
        if (IsEnglish) phrases = PhraseTranslations.OrderByDescending(item => item.Key.Length);
        else phrases = PhraseTranslations.OrderByDescending(item => item.Value.Length).Select(item => new KeyValuePair<string, string>(item.Value, item.Key));
        foreach (var phrase in phrases)
        {
            if (result.IndexOf(phrase.Key, StringComparison.Ordinal) >= 0) result = result.Replace(phrase.Key, phrase.Value);
        }
        return result;
    }

    public static string FormatCount(int value,string russianOne,string russianFew,string russianMany,string englishOne,string englishMany)
    {
        if(IsEnglish)return value+" "+(value==1?englishOne:englishMany);
        var mod100=value%100;
        var mod10=value%10;
        var word=mod10==1&&mod100!=11?russianOne:mod10>=2&&mod10<=4&&(mod100<12||mod100>14)?russianFew:russianMany;
        return value+" "+word;
    }

    public static void Apply(DependencyObject root)
    {
        var pending = new Stack<DependencyObject>();
        var visited = new HashSet<DependencyObject>(ReferenceComparer.Instance);
        pending.Push(root);
        while (pending.Count > 0)
        {
            var current = pending.Pop();
            if (!visited.Add(current)) continue;
            TranslateElement(current);
            foreach (var child in LogicalTreeHelper.GetChildren(current).OfType<DependencyObject>()) pending.Push(child);
            try
            {
                var count = VisualTreeHelper.GetChildrenCount(current);
                for (var i = 0; i < count; i++) pending.Push(VisualTreeHelper.GetChild(current, i));
            }
            catch (InvalidOperationException) { }
        }
    }

    private static void Element_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement element) return;
        if (element is Window window) Apply(window); else TranslateElement(element);
        AttachDynamicTranslation(element);
    }

    private static void Element_Unloaded(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement element || !Subscriptions.TryGetValue(element, out var bag)) return;
        bag.Detach(element);
        Subscriptions.Remove(element);
    }

    private static void AttachDynamicTranslation(FrameworkElement element)
    {
        if (Subscriptions.TryGetValue(element, out _)) return;
        DependencyProperty? property = null;
        if (element is Window) property = Window.TitleProperty;
        else if (element is TextBlock) property = TextBlock.TextProperty;
        else if (element is HeaderedContentControl) property = HeaderedContentControl.HeaderProperty;
        else if (element is HeaderedItemsControl) property = HeaderedItemsControl.HeaderProperty;
        else if (element is ContentControl) property = ContentControl.ContentProperty;
        if (property == null) return;
        if (element is TextBlock && IsFrameworkManagedText(element, property)) return;
        var descriptor = DependencyPropertyDescriptor.FromProperty(property, element.GetType());
        if (descriptor == null) return;
        EventHandler handler = delegate { TranslateElement(element); };
        descriptor.AddValueChanged(element, handler);
        Subscriptions.Add(element, new SubscriptionBag(descriptor, handler));
    }

    private static void TranslateElement(DependencyObject element)
    {
        if (element is Window window && !BindingOperations.IsDataBound(window, Window.TitleProperty))
            Set(window.Title, value => window.Title = value);
        if (element is TextBlock textBlock && !IsFrameworkManagedText(textBlock, TextBlock.TextProperty))
            Set(textBlock.Text, value => textBlock.Text = value);
        if (element is HeaderedContentControl headeredContent && headeredContent.Header is string contentHeader && !BindingOperations.IsDataBound(headeredContent, HeaderedContentControl.HeaderProperty))
            Set(contentHeader, value => headeredContent.Header = value);
        if (element is HeaderedItemsControl headeredItems && headeredItems.Header is string itemsHeader && !BindingOperations.IsDataBound(headeredItems, HeaderedItemsControl.HeaderProperty))
            Set(itemsHeader, value => headeredItems.Header = value);
        if (element is ContentControl contentControl && contentControl.Content is string content && !BindingOperations.IsDataBound(contentControl, ContentControl.ContentProperty))
            Set(content, value => contentControl.Content = value);
        if (element is FrameworkElement frameworkElement && frameworkElement.ToolTip is string toolTip && !BindingOperations.IsDataBound(frameworkElement, FrameworkElement.ToolTipProperty))
            Set(toolTip, value => frameworkElement.ToolTip = value);
        if (element is Run run && !IsFrameworkManagedText(run, Run.TextProperty)) Set(run.Text, value => run.Text = value);
        if (element is AccessText accessText && !IsFrameworkManagedText(accessText, AccessText.TextProperty))
            Set(accessText.Text, value => accessText.Text = value);
        if (element is TextBox textBox && IsLogTextBox(textBox) && !BindingOperations.IsDataBound(textBox, TextBox.TextProperty))
            Set(textBox.Text, value => textBox.Text = value);
        if (element is DataGrid dataGrid)
        {
            foreach (var column in dataGrid.Columns)
            {
                if (column?.Header is string header) Set(header, value => column.Header = value);
            }
        }
    }

    private static bool IsFrameworkManagedText(DependencyObject element, DependencyProperty property)
    {
        // WPF renders ComboBox selection text through a TemplateBinding. It is not
        // a normal data binding: assigning Text here can pin the previous label.
        // Translate the source ComboBoxItem.Content, not its generated display.
        if (BindingOperations.IsDataBound(element, property)) return true;
        var source = DependencyPropertyHelper.GetValueSource(element, property);
        if (source.IsExpression || source.BaseValueSource == BaseValueSource.ParentTemplate ||
            source.BaseValueSource == BaseValueSource.ParentTemplateTrigger) return true;

        // Generated inlines and AccessText children must not bypass that guard.
        if (element is Run run)
        {
            DependencyObject? parent = run.Parent;
            while (parent is Span span) parent = span.Parent;
            if (parent is TextBlock owner) return IsFrameworkManagedText(owner, TextBlock.TextProperty);
            if (parent is AccessText) return true;
        }
        if (element is TextBlock textBlock && VisualTreeHelper.GetParent(textBlock) is AccessText) return true;
        return false;
    }

    private static void Set(string? current, Action<string> setter)
    {
        var source = current ?? "";
        var translated = Translate(source);
        if (!string.Equals(source, translated, StringComparison.Ordinal)) setter(translated);
    }

    private static bool IsLogTextBox(TextBox textBox)
    {
        var name=textBox.Name??"";
        return name.EndsWith("LogBox",StringComparison.Ordinal)||name.EndsWith("OperationLog",StringComparison.Ordinal);
    }

    private static string Normalize(string? language)
    {
        var value = language ?? "";
        return value.StartsWith("en", StringComparison.OrdinalIgnoreCase) ? English : Russian;
    }

    private static void ApplyCulture()
    {
        var culture = CultureInfo.GetCultureInfo(IsEnglish ? "en-US" : "ru-RU");
        CultureInfo.DefaultThreadCurrentUICulture = culture;
        Thread.CurrentThread.CurrentUICulture = culture;
    }

    private static IReadOnlyDictionary<string, string> BuildRussianToEnglish()
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in ExactTranslationData.Replace("\r\n", "\n").Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = line.IndexOf("|||", StringComparison.Ordinal);
            if (separator > 0) result[line.Substring(0, separator)] = line.Substring(separator + 3);
        }
        return result;
    }

    private sealed class SubscriptionBag
    {
        private readonly DependencyPropertyDescriptor _descriptor;
        private readonly EventHandler _handler;
        public SubscriptionBag(DependencyPropertyDescriptor descriptor, EventHandler handler) { _descriptor = descriptor; _handler = handler; }
        public void Detach(FrameworkElement element) { _descriptor.RemoveValueChanged(element, _handler); }
    }

    private sealed class ReferenceComparer : IEqualityComparer<DependencyObject>
    {
        internal static readonly ReferenceComparer Instance = new ReferenceComparer();
        public bool Equals(DependencyObject? x, DependencyObject? y) => ReferenceEquals(x, y);
        public int GetHashCode(DependencyObject obj) => RuntimeHelpers.GetHashCode(obj);
    }

    private static readonly IReadOnlyDictionary<string, string> RussianToEnglish = BuildRussianToEnglish();
    private static readonly IReadOnlyDictionary<string, string> EnglishToRussian = RussianToEnglish
        .GroupBy(item => item.Value, StringComparer.Ordinal)
        .ToDictionary(group => group.Key, group => group.First().Key, StringComparer.Ordinal);

    private static readonly KeyValuePair<string, string>[] PhraseTranslations =
    {
        new KeyValuePair<string, string>("Ключ из полученного комплекта", "Key from the received package"),
        new KeyValuePair<string, string>("Закрыть вкладку", "Close tab"),
        new KeyValuePair<string, string>("Открыть заново", "Reopen"),
        new KeyValuePair<string, string>("Закрыть подключение", "Close connection"),
        new KeyValuePair<string, string>("Завершить сессию", "End session"),
        new KeyValuePair<string, string>("SSH-соединение закрыто", "SSH connection closed"),
        new KeyValuePair<string, string>("Связь потеряна", "Connection lost"),
        new KeyValuePair<string, string>("Соединение потеряно. Подключите профиль снова.", "Connection lost. Reconnect the profile."),
        new KeyValuePair<string, string>("SFTP-соединение закрыто. Передача файлов недоступна.", "SFTP connection closed. File transfers are unavailable."),
        new KeyValuePair<string, string>("Передача не завершена. Проверьте соединение и повторите.", "Transfer did not complete. Check the connection and retry."),
        new KeyValuePair<string, string>("Подготовка к загрузке…", "Preparing to upload…"),
        new KeyValuePair<string, string>("Подготовка к скачиванию…", "Preparing to download…"),
        new KeyValuePair<string, string>("Отправка на сервер…", "Uploading to server…"),
        new KeyValuePair<string, string>("Скачивание с сервера…", "Downloading from server…"),
        new KeyValuePair<string, string>("RDP-вкладка закрыта.", "RDP tab closed."),
        new KeyValuePair<string, string>("На весь экран", "Full screen"),
        new KeyValuePair<string, string>("Диспетчер на весь экран (F11)", "Full-screen dispatcher (F11)"),
        new KeyValuePair<string, string>("Показать только активную вкладку на весь экран", "Show only the active tab full screen"),
        new KeyValuePair<string, string>("Закрыть текущую вкладку, не остальные подключения", "Close the current tab without closing other connections"),
        new KeyValuePair<string, string>("Фраза текущего ключа или создаваемого здесь ключа. Для ключа из полученного комплекта будет отдельный запрос. Не сохраняется на диск.", "Current key or locally generated key passphrase. A package key has a separate prompt. Not saved to disk."),
        new KeyValuePair<string, string>("Пароль sudo для ", "Sudo password for "),
        new KeyValuePair<string, string>("пользователь не указан", "user not specified"),
        new KeyValuePair<string, string>("доступны (root)", "available (root)"),
        new KeyValuePair<string, string>("доступны (Administrator)", "available (Administrator)"),
        new KeyValuePair<string, string>("доступны (sudo без пароля)", "available (passwordless sudo)"),
        new KeyValuePair<string, string>("доступны (sudo подтверждён одноразовым паролем)", "available (sudo verified with a one-time password)"),
        new KeyValuePair<string, string>("требуется одноразовый пароль sudo", "a one-time sudo password is required"),
        new KeyValuePair<string, string>("нет административного доступа", "no administrative access"),
        new KeyValuePair<string, string>("Есть резервная копия конфигурации SSH-сервера: ", "An SSH server configuration backup is available: "),
        new KeyValuePair<string, string>("Операция отменена пользователем.", "Operation cancelled by the user."),
        new KeyValuePair<string, string>("Операция отменена.", "Operation cancelled."),
        new KeyValuePair<string, string>("Отменяем текущую операцию", "Cancelling the current operation"),
        new KeyValuePair<string, string>("Проверяем отдельный вход только по паролю", "Testing a separate password-only connection"),
        new KeyValuePair<string, string>("Проверка конфигурации Linux SSH: ", "Linux SSH configuration check: "),
        new KeyValuePair<string, string>("Для чтения действующей конфигурации требуется одноразовый пароль sudo", "A one-time sudo password is required to read the effective configuration"),
        new KeyValuePair<string, string>("sudo не разрешил запуск проверки с правами root", "sudo did not allow the check to run as root"),
        new KeyValuePair<string, string>(" (код ", " (code "),
        new KeyValuePair<string, string>("Проверка состояния сервера не завершена. ", "The server status check did not complete. "),
        new KeyValuePair<string, string>("Проверка конфигурации SSH не завершена. ", "The SSH configuration check did not complete. "),
        new KeyValuePair<string, string>("Состояние сервера и политика входа обновлены.", "Server status and authentication policy refreshed."),
        new KeyValuePair<string, string>("sudo не разрешил административную проверку. Проверьте пароль и права учётной записи.", "sudo did not allow the administrative check. Check the password and account privileges."),
        new KeyValuePair<string, string>("Состояние получено, но прав для изменения SSH-сервера нет.", "Status received, but the account has no permission to change the SSH server settings."),
        new KeyValuePair<string, string>("Состояние получено. Для административных изменений потребуется одноразовый пароль sudo.", "Status received. A one-time sudo password is required for administrative changes."),
        new KeyValuePair<string, string>("Сервер отклонил указанный пароль SSH.", "The server rejected the supplied SSH password."),
        new KeyValuePair<string, string>("SSH-сервер отклонил подключение с указанным паролем. Фактический вход не подтверждён.", "The SSH server rejected the connection using the supplied password. Actual authentication was not confirmed."),
        new KeyValuePair<string, string>("Парольный вход не подтверждён: ", "Password authentication was not confirmed: "),
        new KeyValuePair<string, string>("Фактический вход по паролю подтверждён ", "Actual password authentication confirmed "),
        new KeyValuePair<string, string>("Пароль не сохранён.", "The password was not saved."),
        new KeyValuePair<string, string>("Фактический вход по паролю выполнен успешно. Проверочное соединение закрыто, пароль не сохранён.", "Actual password authentication succeeded. The test connection was closed and the password was not saved."),
        new KeyValuePair<string, string>("Контроль пройден: новое подключение с указанным паролем принято сервером.", "Verification passed: the server accepted a new connection using the supplied password."),
        new KeyValuePair<string, string>("Контроль пройден: новое подключение с прежним паролем отклонено сервером.", "Verification passed: the server rejected a new connection using the previous password."),
        new KeyValuePair<string, string>("Перед изменением подтверждено: сервер принимает пароль SSH.", "Confirmed before the change: the server accepts the SSH password."),
        new KeyValuePair<string, string>("Сохраняем конфигурацию SSH и создаём контрольную точку автоматического отката.", "Saving the SSH configuration and creating an automatic rollback checkpoint."),
        new KeyValuePair<string, string>("Контрольная точка получена. Проверяем применённую конфигурацию Linux.", "Checkpoint received. Checking the applied Linux configuration."),
        new KeyValuePair<string, string>("Эффективная конфигурация Linux подтверждена: PasswordAuthentication ", "Effective Linux configuration confirmed: PasswordAuthentication "),
        new KeyValuePair<string, string>("Проверки выполнены. Подтверждаем контрольную точку Linux.", "Checks completed. Committing the Linux checkpoint."),
        new KeyValuePair<string, string>("Контрольная точка получена. Планируем отдельный перезапуск Windows OpenSSH.", "Checkpoint received. Scheduling a separate Windows OpenSSH restart."),
        new KeyValuePair<string, string>("Перезапуск поставлен в очередь. Ожидаем новый процесс Windows OpenSSH.", "Restart queued. Waiting for a new Windows OpenSSH process."),
        new KeyValuePair<string, string>("Контрольный вход после перезапуска подтверждён. Проверяем эффективную конфигурацию Windows OpenSSH.", "Test authentication after the restart was confirmed. Checking the effective Windows OpenSSH configuration."),
        new KeyValuePair<string, string>("Новый процесс Windows OpenSSH подтверждён: PID ", "New Windows OpenSSH process confirmed: PID "),
        new KeyValuePair<string, string>("Проверки выполнены. Подтверждаем контрольную точку Windows OpenSSH.", "Checks completed. Committing the Windows OpenSSH checkpoint."),
        new KeyValuePair<string, string>("Проверяем, что сервер отклоняет новое подключение с ранее принятым паролем.", "Checking that the server rejects a new connection using the previously accepted password."),
        new KeyValuePair<string, string>("PasswordAuthentication уже отключён. Конфигурация и контрольная точка не изменялись; вход по ключу подтверждён.", "PasswordAuthentication is already disabled. The configuration and checkpoint were not changed; key authentication was confirmed."),
        new KeyValuePair<string, string>("PasswordAuthentication уже включён в эффективной конфигурации. Повторное изменение и новая резервная копия не создавались.", "PasswordAuthentication is already enabled in the effective configuration. No further change or new backup was made."),
        new KeyValuePair<string, string>("Парольный вход уже разрешён и подтверждён новым подключением. Настройки не изменялись.", "Password authentication is already allowed and was confirmed by a new connection. Settings were not changed."),
        new KeyValuePair<string, string>("PasswordAuthentication включён. Фактический вход по паролю не проверялся: пароль для проверки не предоставлен.", "PasswordAuthentication is enabled. Actual password authentication was not tested because no test password was provided."),
        new KeyValuePair<string, string>("Вход по паролю SSH включён и подтверждён отдельным подключением.", "SSH password authentication was enabled and verified with a separate connection."),
        new KeyValuePair<string, string>("Вход по паролю SSH включён по конфигурации сервера; фактический вход не проверялся.", "SSH password authentication is enabled in the server configuration; actual authentication was not tested."),
        new KeyValuePair<string, string>("Вход по паролю SSH отключён. Ранее принятый пароль отклонён, вход по ключу повторно проверен.", "SSH password authentication was disabled. The previously accepted password was rejected and key authentication was verified again."),
        new KeyValuePair<string, string>("Вход по паролю SSH отключён по конфигурации сервера. Вход по ключу проверен; фактический отказ пароля не проверялся.", "SSH password authentication is disabled in the server configuration. Key authentication was verified; actual password rejection was not tested."),
        new KeyValuePair<string, string>("ключ FSRDP установлен; фактическая проверка в этом окне ещё не выполнялась.", "the FSRDP key is installed; actual authentication has not yet been tested in this window."),
        new KeyValuePair<string, string>("выбран внешний ключ; фактическая проверка в этом окне ещё не выполнялась.", "an external key is selected; actual authentication has not yet been tested in this window."),
        new KeyValuePair<string, string>("закрытый ключ не выбран.", "no private key is selected."),
        new KeyValuePair<string, string>("по сохранённому состоянию заблокирован политикой; фактическая проверка ещё не выполнялась.", "blocked by policy according to the saved state; actual authentication has not yet been tested."),
        new KeyValuePair<string, string>("по сохранённому состоянию разрешён; фактическая проверка ещё не выполнялась.", "allowed according to the saved state; actual authentication has not yet been tested."),
        new KeyValuePair<string, string>("вход отключён политикой сервера; фактическая проверка не выполнялась.", "authentication is disabled by server policy; actual authentication was not tested."),
        new KeyValuePair<string, string>("фактический вход не подтверждён: ", "actual authentication was not confirmed: "),
        new KeyValuePair<string, string>("Новый ключ FSRDP установлен и фактически проверен.", "A new FSRDP key was installed and verified by actual authentication."),
        new KeyValuePair<string, string>("создание или фактическая проверка не завершены: ", "creation or actual authentication testing did not complete: "),
        new KeyValuePair<string, string>("Помеченная запись ключа FSRDP уже была на сервере; независимый вход повторно подтверждён: ", "The marked FSRDP key entry was already on the server; independent authentication was confirmed again: "),
        new KeyValuePair<string, string>("Этот публичный ключ уже присутствует на сервере без метки FSRDP; независимый вход подтверждён, существующая запись не изменена.", "This public key is already on the server without an FSRDP marker; independent authentication was confirmed and the existing entry was not changed."),
        new KeyValuePair<string, string>("Для включения с проверкой нужен пароль SSH. Настройки сервера не изменены.", "An SSH password is required to enable and verify password authentication. Server settings were not changed."),
        new KeyValuePair<string, string>("Включение парольного входа не подтверждено отдельным подключением.", "Enabling password authentication was not confirmed with a separate connection."),
        new KeyValuePair<string, string>("Сервер отклонил пароль до изменения настроек. Отключение отменено, настройки сервера не изменены. Укажите актуальный пароль и повторите действие.", "The server rejected the password before any settings change. Disabling password authentication was cancelled and server settings were not changed. Enter the current password and try again."),
        new KeyValuePair<string, string>("Изменение политики SSH не подтверждено. Этап: ", "The SSH policy change was not confirmed. Stage: "),
        new KeyValuePair<string, string>("Новая политика не подтверждена. Этап: ", "The new policy was not confirmed. Stage: "),
        new KeyValuePair<string, string>(". Причина: ", ". Reason: "),
        new KeyValuePair<string, string>("создание контрольной точки", "creating the checkpoint"),
        new KeyValuePair<string, string>("проверка применённой конфигурации Linux", "checking the applied Linux configuration"),
        new KeyValuePair<string, string>("планирование перезапуска Windows OpenSSH", "scheduling the Windows OpenSSH restart"),
        new KeyValuePair<string, string>("независимый вход после перезапуска SSH", "independent authentication after the SSH restart"),
        new KeyValuePair<string, string>("проверка эффективной конфигурации Windows OpenSSH", "checking the effective Windows OpenSSH configuration"),
        new KeyValuePair<string, string>("проверка нового парольного входа", "testing a new password connection"),
        new KeyValuePair<string, string>("проверка отказа ранее принятого пароля", "testing rejection of the previously accepted password"),
        new KeyValuePair<string, string>("подтверждение контрольной точки Linux", "committing the Linux checkpoint"),
        new KeyValuePair<string, string>("подтверждение контрольной точки Windows OpenSSH", "committing the Windows OpenSSH checkpoint"),
        new KeyValuePair<string, string>("операция отменена", "operation cancelled"),
        new KeyValuePair<string, string>("Клиент не получил контрольную точку. Нельзя подтвердить применение или откат по одному этому сообщению.", "The client did not receive a checkpoint. This message alone cannot confirm whether the change was applied or rolled back."),
        new KeyValuePair<string, string>("Не удалось подтвердить откат: ", "Rollback could not be confirmed: "),
        new KeyValuePair<string, string>("Сервер подтвердил возврат прежней конфигурации.", "The server confirmed restoration of the previous configuration."),
        new KeyValuePair<string, string>("Сервер уже подтвердил новую конфигурацию; откат не выполнялся. Обновите состояние сервера.", "The server already committed the new configuration; no rollback was performed. Refresh the server status."),
        new KeyValuePair<string, string>("Серверный защитный откат был запланирован через 90 секунд от создания контрольной точки. Проверьте доступ и состояние сервера; его выполнение пока не подтверждено. Резервная копия: ", "The server safety rollback was scheduled for 90 seconds after checkpoint creation. Check access and server status; rollback completion has not yet been confirmed. Backup: "),
        new KeyValuePair<string, string>("Защитный откат Windows OpenSSH запланирован примерно через 90 секунд от создания контрольной точки, а не от появления этого сообщения. Дождитесь отката и проверьте вход. Резервная копия: ", "The Windows OpenSSH safety rollback is scheduled for approximately 90 seconds after checkpoint creation, not after this message appears. Wait for rollback and test authentication. Backup: "),
        new KeyValuePair<string, string>("Резервная копия: ", "Backup: "),
        new KeyValuePair<string, string>("ОШИБКА: ", "ERROR: "),
        new KeyValuePair<string, string>("ОПАСНО: ", "DANGER: "),
        new KeyValuePair<string, string>("ВНИМАНИЕ: ", "WARNING: "),
        new KeyValuePair<string, string>("Готово. Встроенный SSH-клиент готов к подключению.", "Ready. The built-in SSH client is ready to connect."),
        new KeyValuePair<string, string>("Среда: ", "Environment: "),
        new KeyValuePair<string, string>("процесс x64", "x64 process"),
        new KeyValuePair<string, string>("процесс x86", "x86 process"),
        new KeyValuePair<string, string>(" отвечает за ", " responded in "),
        new KeyValuePair<string, string>(" мс", " ms"),
        new KeyValuePair<string, string>(": получено ", ": received "),
        new KeyValuePair<string, string>(", потери ", ", lost "),
        new KeyValuePair<string, string>("Публичная часть ключа профиля установлена и независимый вход подтверждён: ", "The profile public key was installed and independent authentication was confirmed: "),
        new KeyValuePair<string, string>("Независимый вход по ключу выполнен успешно.", "Independent key authentication succeeded."),
        new KeyValuePair<string, string>("фактический вход подтверждён ", "actual authentication confirmed "),
        new KeyValuePair<string, string>("Сервер принял ключ выбранного профиля.", "The server accepted the selected profile key."),
        new KeyValuePair<string, string>("Можно вернуть предыдущий способ входа и точечно удалить только ключ FSRDP.", "The previous authentication method can be restored while removing only the FSRDP key."),
        new KeyValuePair<string, string>("Ключ профиля установлен, но независимый вход по нему не выполнен.", "The profile key was installed, but independent authentication with it failed."),
        new KeyValuePair<string, string>("Добавленная запись удалена, остальные ключи сохранены.", "The added entry was removed; all other keys were preserved."),
        new KeyValuePair<string, string>("Причина проверки: ", "Verification reason: "),
        new KeyValuePair<string, string>("Найденная на сервере запись ключа не прошла независимую проверку.", "The key entry found on the server failed independent verification."),
        new KeyValuePair<string, string>("Серверные файлы не изменены.", "Server files were not changed."),
        new KeyValuePair<string, string>("Ключ профиля не прошёл проверку.", "The profile key failed verification."),
        new KeyValuePair<string, string>("Не удалось точечно удалить добавленную запись из authorized_keys: ", "The added entry could not be removed from authorized_keys: "),
        new KeyValuePair<string, string>("Ключ профиля восстановлен на сервере и фактически проверен.", "The profile key was restored on the server and successfully verified."),
        new KeyValuePair<string, string>("Установленный ключ FSRDP повторно проверен.", "The installed FSRDP key was verified again."),
        new KeyValuePair<string, string>("Существующий серверный ключ принят без создания дубликата.", "The existing server key was accepted without creating a duplicate."),
        new KeyValuePair<string, string>("запись FSRDP уже была на сервере, независимый вход повторно подтверждён", "the FSRDP entry was already present on the server and independent authentication was confirmed again"),
        new KeyValuePair<string, string>("этот ключ уже присутствовал на сервере без метки FSRDP; вход подтверждён, существующая запись не изменена.", "this key was already present on the server without an FSRDP marker; authentication was confirmed and the existing entry was not changed."),
        new KeyValuePair<string, string>("Изменение требует административных прав на сервере. На Windows нужна учётная запись администратора; на Linux/Unix FSRDP при необходимости запросит одноразовый пароль sudo, не сохранит его и не добавит в журнал. Перед отключением пароля FSRDP отдельно проверяет новый вход по ключу, создаёт резервную копию и проверяет sshd_config.", "This change requires administrative privileges on the server. Windows requires an administrator account; on Linux/Unix, FSRDP requests a one-time sudo password when needed, does not save it, and does not add it to the log. Before disabling password authentication, FSRDP separately tests the new key authentication, creates a backup, and validates sshd_config."),
        new KeyValuePair<string, string>("ключ защищён: укажите правильный пароль", "the key is encrypted: enter the correct passphrase"),
        new KeyValuePair<string, string>("данные входа не приняты — ", "credentials were rejected: "),
        new KeyValuePair<string, string>("подключение не удалось — ", "connection failed: "),
        new KeyValuePair<string, string>("Проверяем остальные адреса профиля.", "Checking the remaining profile addresses."),
        new KeyValuePair<string, string>("В профиле сохранён управляемый ключ FSRDP ", "The profile contains the managed FSRDP key "),
        new KeyValuePair<string, string>("Его наличие на текущем сервере можно проверить или восстановить после переустановки.\nЗакрытый ключ: ", "Its presence on the current server can be verified or restored after reinstallation.\nPrivate key: "),
        new KeyValuePair<string, string>("В профиле есть сведения об управляемом ключе FSRDP ", "The profile contains information about the managed FSRDP key "),
        new KeyValuePair<string, string>(", но файл закрытого ключа не найден. Подключите прежнюю папку Data или импортируйте пакет с ключом.", ", but the private-key file was not found. Reconnect the previous Data folder or import a package containing the key."),
        new KeyValuePair<string, string>("Закрытый ключ пока не выбран.", "No private key has been selected yet."),
        new KeyValuePair<string, string>("Выбранный файл закрытого ключа не найден: ", "The selected private-key file was not found: "),
        new KeyValuePair<string, string>("управляемого ключа FSRDP больше нет.", "the managed FSRDP key is no longer present."),
        new KeyValuePair<string, string>("предыдущий парольный способ входа подтверждён; ключ FSRDP точечно удалён.", "the previous password authentication method was confirmed; only the FSRDP key was removed."),
        new KeyValuePair<string, string>("предыдущий ключ подтверждён; ключ FSRDP точечно удалён.", "the previous key was confirmed; only the FSRDP key was removed."),
        new KeyValuePair<string, string>("Ключ FSRDP удалён без изменения остальных серверных ключей.", "The FSRDP key was removed without changing any other server keys."),
        new KeyValuePair<string, string>("Установленный FSRDP ключ удалён, предыдущий способ входа проверен и восстановлен.", "The installed FSRDP key was removed; the previous authentication method was verified and restored."),
        new KeyValuePair<string, string>("Предыдущий способ входа восстановлен.", "The previous authentication method was restored."),
        new KeyValuePair<string, string>("Проверка каждого IP, секунд", "Check each IP, seconds"),
        new KeyValuePair<string, string>("DNS-отказоустойчивость и ручные адреса через точку с запятой: программа проверяет все IPv4-адреса и подключается к доступному. Для всех адресов действует единый SSH-порт и ключ сервера.", "DNS failover and manually specified addresses are separated by semicolons: the application checks every IPv4 address and connects to an available one. The same SSH port and server key are used for all addresses."),
        new KeyValuePair<string, string>("Можно указать несколько IP или DNS-имён через точку с запятой. Для всех адресов используется единый SSH-порт и ключ сервера.", "You can specify multiple IP addresses or DNS names separated by semicolons. The same SSH port and server key are used for all addresses."),
        new KeyValuePair<string, string>("Рекомендуемые значения: проверка IP / установка SSH", "Recommended values: IP check / SSH setup"),
        new KeyValuePair<string, string>("Стабильная проводная сеть или офисный Wi-Fi — 1 / 2 сек.", "Stable wired network or office Wi-Fi: 1 / 2 sec."),
        new KeyValuePair<string, string>("Wi-Fi через VPN или соединение с повышенной задержкой — 2 / 5 сек.", "Wi-Fi over VPN or a high-latency connection: 2 / 5 sec."),
        new KeyValuePair<string, string>("Нестабильная сеть — 3 / 8 сек.", "Unstable network: 3 / 8 sec."),
        new KeyValuePair<string, string>("Настройки проверки нескольких адресов одного SSH-сервера.", "Settings for checking multiple addresses of one SSH server."),
        new KeyValuePair<string, string>("Для профиля указан только один IP-адрес.", "Only one IP address is specified for this profile."),
        new KeyValuePair<string, string>("Для профиля указан один IP-адрес. Резервное переключение не используется.", "One IP address is specified for this profile. Failover is not used."),
        new KeyValuePair<string, string>("Найдено IP-адресов: ", "IP addresses found: "),
        new KeyValuePair<string, string>(". Они проверяются с единым SSH-портом и ключом сервера.", ". They are checked using the same SSH port and server key."),
        new KeyValuePair<string, string>("Закрытый ключ (PPK, OpenSSH, PEM)", "Private key (PPK, OpenSSH, PEM)"),
        new KeyValuePair<string, string>("Если пароль сохранён, любой человек с ZIP-профилем и FSRDP сможет использовать это подключение. Храните профиль как закрытый ключ.", "If the password is saved, anyone with the ZIP profile and FSRDP can use this connection. Protect the profile like a private key."),
        new KeyValuePair<string, string>("Переносим пароль RDP средствами установленного Bitvise", "Transferring the RDP password using the installed Bitvise client"),
        new KeyValuePair<string, string>("Пароль RDP перенесён средствами установленного Bitvise.", "The RDP password was transferred using the installed Bitvise client."),
        new KeyValuePair<string, string>("Пароль RDP введён пользователем и сохранён в автономном профиле FSRDP.", "The RDP password was entered by the user and saved in the portable FSRDP profile."),
        new KeyValuePair<string, string>("Пароль RDP отложен: его можно ввести позже на вкладке RDP и сохранить профиль.", "The RDP password was deferred; it can be entered later on the RDP tab and saved with the profile."),
        new KeyValuePair<string, string>("Параметры TLP и соседний закрытый ключ «", "TLP settings and the adjacent private key “"),
        new KeyValuePair<string, string>("» импортированы автоматически.", "” were imported automatically."),
        new KeyValuePair<string, string>("Импорт профилей: добавлено ", "Profile import: added "),
        new KeyValuePair<string, string>(", заменено ", ", replaced "),
        new KeyValuePair<string, string>(", пропущено ", ", skipped "),
        new KeyValuePair<string, string>(". Источник: ", ". Source: "),
        new KeyValuePair<string, string>("» сохранён.", "” saved."),
        new KeyValuePair<string, string>("Успешный IP: ", "Successful IP: "),
        new KeyValuePair<string, string>(". Туннель ", ". Tunnel "),
        new KeyValuePair<string, string>("RDP профиля «", "RDP for profile “"),
        new KeyValuePair<string, string>("» открыт во вкладке диспетчера подключений.", "” opened in a Connection Manager tab."),
        new KeyValuePair<string, string>("Повторно подключаем RDP профиля «", "Reconnecting RDP for profile “"),
        new KeyValuePair<string, string>("Подключаем RDP профиля «", "Connecting RDP for profile “"),
        new KeyValuePair<string, string>("Открыта существующая RDP-вкладка профиля «", "Opened the existing RDP tab for profile “"),
        new KeyValuePair<string, string>("Соединение профиля «", "Connection for profile “"),
        new KeyValuePair<string, string>("» завершено из менеджера сессий.", "” was ended from Connection Manager."),
        new KeyValuePair<string, string>("FSRDP — удалённый рабочий стол ", "FSRDP - Remote Desktop "),
        new KeyValuePair<string, string>("Устанавливаем публичную часть ключа профиля и проверяем новый вход", "Installing the profile public key and testing the new authentication"),
        new KeyValuePair<string, string>("установка или фактическая проверка не завершены", "installation or actual authentication testing did not complete"),
        new KeyValuePair<string, string>("публичная часть установлена, независимый вход подтверждён", "the public key was installed and independent authentication was confirmed"),
        new KeyValuePair<string, string>("разрешён политикой сервера", "allowed by server policy"),
        new KeyValuePair<string, string>("заблокирован политикой сервера", "blocked by server policy"),
        new KeyValuePair<string, string>("политика сервера не определена", "server policy is unknown"),
        new KeyValuePair<string, string>("фактическая проверка после обновления состояния не выполнялась", "an actual authentication test was not run after refreshing the status"),
        new KeyValuePair<string, string>("фактический вход в этом окне ещё не проверялся", "actual authentication has not yet been tested in this window"),
        new KeyValuePair<string, string>("Ключ профиля принят сервером", "Profile key accepted by server"),
        new KeyValuePair<string, string>("Операция не выполнена", "Operation failed"),
        new KeyValuePair<string, string>("Процесс не обладает необходимой для выполнения данной операции привилегией", "The process does not have the privilege required for this operation"),
        new KeyValuePair<string, string>("Проверка сервера", "Checking server"),
        new KeyValuePair<string, string>("Определяем платформу, права и действующую политику входа", "Detecting the platform, permissions and active authentication policy"),
        new KeyValuePair<string, string>("Проверяем возможности этой учётной записи", "Checking the capabilities of this account"),
        new KeyValuePair<string, string>("После проверки здесь будет показано, какие действия доступны и какие требуют дополнительных прав.", "After the check, this area will show which actions are available and which require additional privileges."),
        new KeyValuePair<string, string>("Подключение не удалось", "Connection failed"),
        new KeyValuePair<string, string>("Подключение отклонено", "Connection rejected"),
        new KeyValuePair<string, string>("Подключение выполнено", "Connected"),
        new KeyValuePair<string, string>("Подключаемся", "Connecting"),
        new KeyValuePair<string, string>("Проверяем состояние SSH-сервера", "Checking SSH server status"),
        new KeyValuePair<string, string>("Проверяем независимый вход по ключу", "Testing independent key authentication"),
        new KeyValuePair<string, string>("Состояние сервера получено", "Server status received"),
        new KeyValuePair<string, string>("Новый SSH-ключ установлен и проверен", "New SSH key installed and verified"),
        new KeyValuePair<string, string>("Ключ принят сервером", "Key accepted by server"),
        new KeyValuePair<string, string>("Профиль подключён", "Profile connected"),
        new KeyValuePair<string, string>("Профиль загружен", "Profile loaded"),
        new KeyValuePair<string, string>("Профиль сохранён", "Profile saved"),
        new KeyValuePair<string, string>("Соединение закрыто", "Connection closed"),
        new KeyValuePair<string, string>("Сессия завершена", "Session ended"),
        new KeyValuePair<string, string>("Сеть недоступна", "Network unavailable"),
        new KeyValuePair<string, string>("Сетевое подключение восстановлено", "Network connection restored"),
        new KeyValuePair<string, string>("ключ SSH-сервера изменился", "SSH server key has changed"),
        new KeyValuePair<string, string>("Пробуем следующий IP", "Trying the next IP"),
        new KeyValuePair<string, string>("Диспетчер подключений", "Connection Manager"),
        new KeyValuePair<string, string>("Готов к подключению", "Ready to connect"),
        new KeyValuePair<string, string>("Инструментов: ", "Tools: "),
        new KeyValuePair<string, string>("Масштаб ", "Scale "),
        new KeyValuePair<string, string>("Профиль «", "Profile “"),
        new KeyValuePair<string, string>("Сессия «", "Session “"),
        new KeyValuePair<string, string>("Подключено через ", "Connected through "),
        new KeyValuePair<string, string>("Права управления: ", "Administrative access: "),
        new KeyValuePair<string, string>(". Вход по паролю: ", ". Password authentication: "),
        new KeyValuePair<string, string>(". Вход по ключу: ", ". Public-key authentication: "),
        new KeyValuePair<string, string>("Файл ключей: ", "Authorized keys file: "),
        new KeyValuePair<string, string>("Ключ: ", "Key: "),
        new KeyValuePair<string, string>("Пароль: ", "Password: "),
        new KeyValuePair<string, string>("Последнее действие ", "Last action "),
        new KeyValuePair<string, string>("Используется существующий ключ: ", "Existing key: "),
        new KeyValuePair<string, string>("Его можно проверить или установить на сервер; чужие серверные ключи не изменяются.", "It can be tested or installed on the server; other server keys are not changed."),
        new KeyValuePair<string, string>("фактическая проверка в этом окне ещё не выполнялась", "an actual authentication test has not yet been run in this window"),
        new KeyValuePair<string, string>("фактическая проверка после обновления состояния не выполнялась", "an actual authentication test was not run after refreshing the status"),
        new KeyValuePair<string, string>("Состояние сервера получено", "Server status received"),
        new KeyValuePair<string, string>("Общая SSH-сессия готова. Успешный IP: ", "Shared SSH session is ready. Successful IP: "),
        new KeyValuePair<string, string>("Изменения управления SSH-доступом сохранены в профиле ", "SSH access management changes were saved to profile "),
        new KeyValuePair<string, string>("Открываем общую SSH-сессию для инструментов", "Opening a shared SSH session for tools"),
        new KeyValuePair<string, string>("Найдены IP: ", "IP addresses found: "),
        new KeyValuePair<string, string>("Попытка SSH: ", "SSH attempt: "),
        new KeyValuePair<string, string>("Согласованы SSH-алгоритмы: ", "Negotiated SSH algorithms: "),
        new KeyValuePair<string, string>("Сохранён ключ SSH-сервера ", "Saved SSH server key "),
        new KeyValuePair<string, string>("Передаём служебный сценарий Windows безопасными блоками.", "Sending the Windows service script in safe blocks."),
        new KeyValuePair<string, string>("«", "“"),
        new KeyValuePair<string, string>("»", "”")
    };

    private const string ExactTranslationData = @"Безопасные подключения без лишних окон|||Secure connections without extra windows
Встроенный SSH-клиент|||Built-in SSH client
Всё готово для подключения.|||Ready to connect.
Для отключения с полной проверкой нужен пароль SSH. Настройки сервера не изменены.|||An SSH password is required to disable password authentication with complete verification. Server settings were not changed.
Сервер отклонил пароль до изменения настроек. Отключение отменено, настройки сервера не изменены. Укажите актуальный пароль и повторите действие.|||The server rejected the password before any settings were changed. Disabling was cancelled and server settings were left unchanged. Enter the current password and try again.
Документация|||Documentation
?  Документация|||?  Documentation
Размер интерфейса|||Interface scale
Масштаб 100%|||Scale 100%
Настройки|||Settings
⚙  Настройки|||⚙  Settings
Настройки FSRDP|||FSRDP Settings
Поведение подключений и рабочих сессий|||Connection and workspace behavior
ЯЗЫК ИНТЕРФЕЙСА|||INTERFACE LANGUAGE
Язык приложения|||Application language
Изменение применяется ко всем новым и уже открытым окнам после сохранения.|||The change is applied to new and already open windows after saving.
РЕЖИМ ПОДКЛЮЧЕНИЙ|||CONNECTION MODE
Определяет, сколько удалённых подключений FSRDP может поддерживать одновременно.|||Controls how many remote connections FSRDP can keep active at once.
Одна активная сессия|||One active session
Текущее надёжное поведение: новое подключение заменяет предыдущее.|||A new connection replaces the previous one.
АКТИВЕН|||ACTIVE
Параллельные сессии|||Parallel sessions
Несколько независимых профилей под управлением менеджера подключений.|||Multiple independent profiles managed in Connection Manager.
ДОСТУПЕН|||AVAILABLE
В параллельном режиме каждый профиль получает независимые SSH-туннель, RDP и окна инструментов. Управление выполняется кнопкой «Диспетчер подключений» в верхней панели.|||In parallel mode each profile has its own SSH tunnel, RDP and tool windows. Use Connection Manager in the top bar to manage them.
Восстанавливать SSH-подключения после сна или возврата сети|||Restore SSH connections after sleep or network recovery
FSRDP проверит туннель и пересоздаст только потерянные подключения. Открытые терминалы и SFTP при этом закрываются.|||FSRDP checks the tunnel and recreates only lost connections. Open terminals and SFTP windows are closed.
КЛЮЧИ SSH|||SSH KEYS
Создание, импорт, просмотр и известные установки. Профиль и подключение не требуются.|||Create, import and inspect keys and known installations. No profile or connection is required.
Открыть хранилище…|||Open key store...
Данные SSH для RDP|||Use SSH credentials for RDP
Использовать имя пользователя и пароль SSH также для входа RDP.|||Use the SSH username and password to sign in to RDP as well.
Пароль sudo|||Sudo password
Требуются права администратора|||Administrator privileges required
FSRDP передаст пароль sudo удалённому серверу через защищённый ввод только для административных операций этого окна.|||FSRDP sends the sudo password to the remote server through secure input, only for administrative operations in this window.
Пароль хранится только в памяти до закрытия окна и не попадает в команды, профиль или журнал.|||The password is kept only in memory until the window is closed. It is not included in commands, the profile or the log.
Введите пароль sudo.|||Enter the sudo password.
Проверка входа по паролю|||Password authentication test
FSRDP создаст отдельное SSH-подключение только с указанным паролем. Ключ и текущая управляющая сессия для этой проверки не используются.|||FSRDP opens a separate SSH connection using only the supplied password. The key and the current management session are not used for this test.
Пароль для однократной проверки|||Password for a one-time test
Пароль используется только для этой проверки и не сохраняется.|||The password is used only for this test and is not saved.
Введите пароль для проверки.|||Enter the password to test.
Нужен пароль SSH|||SSH password required
Параметры подключения перенесены в FSRDP, но исходная программа не экспортирует пароль SSH. Его можно ввести сейчас или позже в профиле.|||The connection settings have been imported into FSRDP, but the source application does not export the SSH password. You can enter it now or later in the profile.
Введите известный вам пароль SSH|||Enter your SSH password
Введите пароль либо выберите «Ввести позже».|||Enter a password or select ""Enter later"".
Пароль сохранится в переносимом профиле FSRDP.|||The password will be saved in the portable FSRDP profile.
Ввести позже|||Enter later
Сохранить в FSRDP|||Save in FSRDP
Отмена|||Cancel
Сохранить|||Save
ОК|||OK
Да|||Yes
Нет|||No
Продолжить|||Continue
Закрыть|||Close
Свернуть|||Minimize
Отключиться|||Disconnect
Закрытие FSRDP|||Close FSRDP
Удаление FSRDP|||Uninstall FSRDP
ПРОФИЛИ|||PROFILES
Профили|||Profiles
＋  Создать вручную|||+  Create manually
Создать вручную|||Create manually
ВЫБРАН|||SELECTED
ПОДКЛЮЧЁН|||CONNECTED
ВЫБРАННЫЙ ПРОФИЛЬ|||SELECTED PROFILE
Профиль не выбран|||No profile selected
Профилей пока нет|||No profiles yet
Готов к подключению|||Ready to connect
●  Готов к подключению|||●  Ready to connect
●  Добавьте профиль|||●  Add a profile
Терминал|||Terminal
Справочник команд|||Command reference
Справочник команд…|||Command reference…
Все команды|||All commands
Комментарий (обязательно)|||Comment (required)
Коротко укажите, что делает команда.|||Briefly explain what the command does.
Отправить Enter в SSH-терминал.|||Send Enter to the SSH terminal.
Вставить текст в терминал. Для выполнения нажмите кнопку Enter.|||Paste the text into the terminal. Use the Enter button to run it.
Файлы SFTP|||SFTP Files
Отключить|||Disconnect
Подключение|||Connection
Резервные IP|||Backup IPs
ЖУРНАЛ ПОДКЛЮЧЕНИЯ|||CONNECTION LOG
ЖУРНАЛ ОПЕРАЦИЙ|||OPERATION LOG
Очистить|||Clear
Загрузить профиль…|||Load profile...
Загрузить папку…|||Load folder...
Экспортировать…|||Export...
Сохранить профиль|||Save profile
Способ подключения|||Connection type
Через защищённый SSH-туннель|||Through a secure SSH tunnel
Прямое RDP-подключение|||Direct RDP connection
Без SSH-туннеля. Адрес и учётные данные удалённого компьютера указываются ниже.|||No SSH tunnel. Enter the remote computer address and credentials below.
SSH-сервер|||SSH server
SSH-порт|||SSH port
Пользователь|||User
Способ входа|||Authentication
Закрытый ключ|||Private key
Пароль SSH|||SSH password
Файл…|||File...
Пароль ключа|||Key passphrase
Не сохраняется|||Not saved
Сохранить и переносить|||Save and include in exports
Управление доступом SSH|||SSH Access Management
Доступ SSH этого профиля|||SSH Access for This Profile
Открыть…|||Open...
Использовать удалённый рабочий стол Windows (RDP)|||Use Windows Remote Desktop (RDP)
Использовать удалённый рабочий стол (RDP)|||Use Remote Desktop (RDP)
ТОЛЬКО SSH|||SSH ONLY
Только SSH|||SSH only
RDP отключён в настройках профиля.|||RDP is disabled in the profile settings.
Для профиля без RDP доступны только ярлыки терминала и SFTP.|||Only Terminal and SFTP shortcuts are available for a profile without RDP.
Адрес внутри туннеля|||Address inside tunnel
Адрес RDP-сервера|||RDP server address
Порт RDP|||RDP port
Пользователь RDP|||RDP user
Пароль RDP|||RDP password
Полный экран|||Full screen
Общий буфер обмена|||Shared clipboard
Передавать микрофон|||Redirect microphone
Передавать микрофон этого компьютера в RDP-сеанс. Применяется при новом подключении; ограничения сервера сохраняются.|||Redirect this computer's microphone to the RDP session. Applies to new connections; server restrictions still apply.
Локальный порт|||Local port
0 — подобрать автоматически|||0 - choose automatically
Проверка IP, секунд|||IP probe, seconds
Установка SSH, секунд|||SSH connection, seconds
Создать ярлык на рабочем столе|||Create desktop shortcut
Дублировать профиль|||Duplicate profile
Удалить профиль|||Delete profile
Диспетчер подключений|||Connection Manager
FSRDP — удалённый рабочий стол|||FSRDP - Remote Desktop
FSRDP — диспетчер подключений|||FSRDP - Connection Manager
АКТИВНЫЕ ПРОФИЛИ|||ACTIVE PROFILES
Активные подключения и окна|||Active connections and windows
Развернуть вкладку|||Expand tab
← Главное окно|||← Main window
Настройки панели|||Toolbar settings
← В диспетчер|||← Connection Manager
Одновременно отображается одна вкладка|||One tab is displayed at a time
Завершить сессию|||End session
⏻  Завершить сессию|||⏻  End session
Действия|||Actions
Следующая вкладка (Ctrl+Alt+PageDown)|||Next tab (Ctrl+Alt+PageDown)
Предыдущая вкладка (Ctrl+Alt+PageUp)|||Previous tab (Ctrl+Alt+PageUp)
RDP готов|||RDP ready
RDP недоступен|||RDP unavailable
Проверяем RDP…|||Checking RDP...
RDP ожидает проверки|||RDP check pending
Проверить снова|||Check again
Повторно проверить доступность RDP через SSH-туннель|||Check RDP availability through the SSH tunnel again
Проверяем доступность RDP через SSH-туннель…|||Checking RDP availability through the SSH tunnel...
RDP доступен через SSH-туннель.|||RDP is available through the SSH tunnel.
RDP через SSH-туннель временно недоступен. Терминал и SFTP продолжают работать.|||RDP through the SSH tunnel is temporarily unavailable. Terminal and SFTP remain available.
RDP-сервис на удалённом компьютере не отвечает. SSH, терминал и SFTP продолжают работать.|||The RDP service on the remote computer is not responding. SSH, Terminal, and SFTP remain available.
RDP подключён|||RDP connected
RDP закрыт|||RDP closed
Подключить снова|||Connect again
Отключить RDP|||Disconnect RDP
RDP отключён|||RDP disconnected
Рабочий стол отключён пользователем.|||The remote desktop was disconnected by the user.
Не удалось отключить RDP.|||Could not disconnect RDP.
Повторить подключение|||Retry connection
RDP-подключение прервано|||RDP connection interrupted
Этот компьютер|||This computer
Удалённый сервер|||Remote server
Имя|||Name
Размер|||Size
Тип|||Type
Изменён|||Modified
Загрузить →|||Upload →
← Скачать|||← Download
Скачать на компьютер|||Download to computer
Загрузить на сервер|||Upload to server
Создать папку…|||New folder...
Фильтр файлов на компьютере|||Filter local files
Фильтр файлов на сервере|||Filter server files
Готово. Можно перетаскивать файлы и папки между панелями.|||Ready. Drag files and folders between the panels.
Управление ключами и способом входа выбранного SSH-профиля|||Manage keys and authentication for the selected SSH profile
Состояние сервера|||Server status
Проверка сервера…|||Checking server...
Проверка сервера...|||Checking server...
Определяем платформу, права и действующую политику входа…|||Detecting the platform, permissions and active authentication policy...
Проверяем возможности этой учётной записи…|||Checking the capabilities of this account...
После проверки здесь будет показано, какие действия доступны и какие требуют дополнительных прав.|||After the check, this area will show which actions are available and which require additional privileges.
Проверить|||Check
1. Ключ этого профиля|||1. Key for this profile
Тип нового ключа|||New key type
Парольная фраза|||Passphrase
Создать и установить|||Create and install
Проверить вход по ключу|||Test key authentication
Удалить установленный ключ|||Remove installed key
2. Политика входа SSH-сервера|||2. SSH server authentication policy
Разрешить вход по паролю|||Enable password authentication
Отключить пароль после проверки|||Disable password after verification
3. Резервная копия и откат|||3. Backup and rollback
Откатить последнее изменение|||Roll back last change
Хранилище ключей|||Key Store
Хранилище SSH-ключей|||SSH Key Store
ХРАНИЛИЩЕ SSH-КЛЮЧЕЙ|||SSH KEY STORE
Способ входа изменён. Сохраните профиль, чтобы использовать его при следующем подключении.|||The sign-in method has changed. Save the profile to use it for the next connection.
Предварительная проверка необязательна. Если для действия потребуются административные права, FSRDP запросит подтверждение либо сообщит, как продолжить.|||The preliminary check is optional. If an action requires administrative privileges, FSRDP will request confirmation or explain how to continue.
Недостаточно прав для изменения настроек SSH-сервера. Подключитесь к этому серверу под учётной записью администратора Windows.|||Insufficient rights to change the SSH server settings. Connect to this server using a Windows administrator account.
Недостаточно прав для изменения настроек SSH-сервера. Подключитесь к этому серверу под учётной записью администратора Windows и повторите операцию.|||Insufficient rights to change the SSH server settings. Connect to this server using a Windows administrator account and try again.
Создать ключ|||Create key
＋ Создать ключ|||+ Create key
Импортировать ключ|||Import key
ПУБЛИЧНЫЙ КЛЮЧ|||PUBLIC KEY
Алгоритм|||Algorithm
Установлен|||Installed
Известные установки|||Known installations
Безопасный отзыв ключа|||Safe key revocation
Создание SSH-ключа|||Create SSH Key
Импорт SSH-ключа|||Import SSH Key
Понятное имя|||Friendly name
Ed25519 — современный и компактный|||Ed25519 - modern and compact
RSA 3072 — совместимость|||RSA 3072 - compatibility
RSA 3072 — для старых SSH-серверов|||RSA 3072 - for older SSH servers
Парольная фраза ключа не сохраняется.|||The key passphrase is not saved.
Создать|||Create
Импортировать|||Import
Ярлыки профиля|||Profile Shortcuts
Выберите, какие инструменты вынести на рабочий стол.|||Choose which tools to place on the desktop.
Создание ярлыков|||Create Shortcuts
Сбросить до 100%|||Reset to 100%
Применить|||Apply
Увеличиваются текст, кнопки и поля. Диапазон ограничен 100–150%.|||Text, buttons and fields are enlarged. The range is limited to 100-150%.
FSRDP — подсказки|||FSRDP - Help
Быстрый старт|||Quick start
Работа с профилями|||Working with profiles
Вход по закрытому ключу|||Private key authentication
Вход по паролю SSH|||SSH password authentication
Терминал и SFTP|||Terminal and SFTP
RDP через SSH|||RDP through SSH
Системный трей|||System tray
Импорт Bitvise и PuTTY|||Importing Bitvise and PuTTY
Переносимый профиль|||Portable profile
Частые ошибки|||Common problems
Подключение не выполнено|||Connection failed
Ошибка RDP|||RDP error
Предупреждение|||Warning
Удаление|||Uninstall
Управление удалёнными подключениями|||Remote connection management
Открыть менеджер активных подключений|||Open Connection Manager
Настройки режима подключений|||Connection mode settings
Параллельный режим|||Parallel mode
Параллельный режим: сессии работают независимо.|||Parallel mode: sessions run independently.
Одиночный режим: одновременно работает одна сессия.|||Single-session mode: one session is active at a time.
Отключение профиля закрывает все связанные вкладки.|||Disconnecting a profile closes all related tabs.
Нет открытых вкладок|||No open tabs
Подключите профиль в главном окне FSRDP.|||Connect a profile in the main FSRDP window.
Нет активных подключений.|||No active connections.
Нет открытых инструментов|||No open tools
Локальные ключи и известные установки на серверах|||Local keys and known server installations
МОИ КЛЮЧИ|||MY KEYS
Выберите ключ|||Select a key
Выберите или создайте ключ|||Select or create a key
Отпечаток|||Fingerprint
Использование|||Usage
Копировать публичный ключ|||Copy public key
Проверить и отозвать выбранную установку|||Verify and revoke selected installation
Удалить локальный ключ|||Delete local key
Выбрать для профиля|||Select for profile
Импортировать файл…|||Import file...
Добавить из папки…|||Add from folder...
Из профиля|||From profile
Локальное хранилище доступно без подключения и без профилей.|||The local key store is available without a connection or profiles.
Публичная часть не найдена. Для старого зашифрованного ключа может потребоваться повторный импорт с парольной фразой.|||The public key was not found. An older encrypted key may need to be imported again with its passphrase.
Публичный ключ скопирован.|||Public key copied.
Хранилище ключей|||Key Store
Выбрать…|||Select...
Создать новый…|||Create new...
Поддерживаются ключи Bitvise/PuTTY PPK v2/v3, OpenSSH и PEM — напрямую, без преобразования.|||Bitvise/PuTTY PPK v2/v3, OpenSSH and PEM keys are supported directly, without conversion.
Создание и установка ключа, проверка входа, политика пароля и безопасный откат.|||Create and install a key, test authentication, manage password policy and safely roll back.
Копировать|||Copy
Установить ключ профиля|||Install profile key
Проверить вход по паролю…|||Test password authentication...
Контроль доступа|||Access verification
Парольная фраза ключа не сохраняется. Если она задана, после перезапуска приложения её потребуется вводить вручную.|||The key passphrase is not saved. If one is set, it must be entered again after restarting the application.
Изменение выполняется с правами root/Administrator или через sudo. Если sudo требует пароль, FSRDP запросит его однократно, не сохранит и не добавит в журнал. Перед отключением пароля FSRDP отдельно проверяет новый вход по ключу, создаёт резервную копию и проверяет sshd_config.|||Changes require root/Administrator rights or sudo. If sudo requires a password, FSRDP asks for it once, does not save it and does not add it to the log. Before disabling password authentication, FSRDP separately tests key authentication, creates a backup and validates sshd_config.
Изменение требует административных прав на сервере. На Windows нужна учётная запись администратора; на Linux/Unix FSRDP при необходимости запросит одноразовый пароль sudo, не сохранит его и не добавит в журнал. Перед отключением пароля FSRDP отдельно проверяет новый вход по ключу, создаёт резервную копию и проверяет sshd_config.|||This change requires administrative privileges on the server. On Windows, an administrator account is required; on Linux/Unix, FSRDP requests a one-time sudo password when necessary and does not save it or write it to the log. Before disabling password authentication, FSRDP separately tests the new key authentication, creates a backup and validates sshd_config.
FSRDP не отключает пароль «вслепую». Если проверочный вход по ключу после применения не состоялся, Linux-конфигурация возвращается сразу, а Windows OpenSSH использует отложенный автоматический откат.|||FSRDP never disables password authentication blindly. If the key authentication test fails after applying the change, the Linux configuration is restored immediately, while Windows OpenSSH uses a delayed automatic rollback.
FSRDP пока не создавал изменений, доступных для отката.|||FSRDP has not yet made any changes that can be rolled back.
Для серверных изменений потребуется sudo|||sudo is required for server changes
Полное управление доступно|||Full access is available
Ограниченное управление|||Limited access
Административные действия недоступны|||Administrative actions are unavailable
Возможности не определены|||Capabilities could not be determined
Состояние получено. Для административных изменений потребуется одноразовый пароль sudo.|||Status received. A one-time sudo password is required for administrative changes.
политика сервера не определена; фактическая проверка после обновления состояния не выполнялась.|||the server policy is unknown; an actual authentication test was not run after refreshing the status.
фактический вход в этом окне ещё не проверялся.|||an actual authentication test has not yet been run in this window.
буфер обмена включён|||clipboard enabled
буфер обмена отключён|||clipboard disabled
передача микрофона запрошена|||microphone redirection requested
передача микрофона отключена|||microphone redirection disabled
учётные данные будут запрошены|||credentials will be requested
RDP готов к запуску|||RDP is ready to start
Подготовка RDP…|||Preparing RDP...
Проверить RDP|||Check RDP
Проверить доступность RDP; для GNOME Remote Login также синхронизировать технические данные входа|||Check RDP availability; also synchronize service credentials for GNOME Remote Login
GNOME Remote Login: вход в два этапа|||GNOME Remote Login: two-step sign-in
Операционная система:|||Operating system:
Для первого приглашения рабочего стола используются служебные данные GNOME, полученные с сервера.|||GNOME service credentials retrieved from the server are used to open the desktop sign-in screen.
В появившемся окне входа выберите своего пользователя и введите личный пароль этой системы. Автоматический вход в рабочий стол не выполняется.|||On the sign-in screen, select your own account and enter its password for that system. Desktop sign-in is not automatic.
Синхронизация заменяет данные RDP в этом профиле и выключает «Данные SSH для RDP». Ваши данные SSH не меняются.|||Synchronization replaces this profile's RDP credentials and turns off SSH credentials for RDP. Your SSH credentials stay unchanged.
Сейчас включены «Данные SSH для RDP». Для GNOME Remote Login нужны служебные данные. Нажмите «Проверить RDP», чтобы синхронизировать их снова.|||SSH credentials for RDP is currently enabled. GNOME Remote Login requires service credentials. Select Check RDP to synchronize them again.
Подробнее о входе в GNOME|||About GNOME sign-in
Служебный логин GNOME|||GNOME service user
Служебный пароль GNOME|||GNOME service password
Служебные данные GNOME открывают приглашение входа. Затем выберите своего пользователя и введите личный пароль системы. Данные SSH не менялись.|||GNOME service credentials open the sign-in screen. Then select your own account and enter its system password. SSH credentials were not changed.
xrdp: локальный сеанс того же пользователя|||xrdp: the same user's local session
Если этот пользователь уже вошёл в локальный графический рабочий стол, вход через xrdp может закончиться ошибкой, чёрным экраном или закрытием окна.|||If this user is already signed in to the local graphical desktop, xrdp sign-in may fail, show a black screen, or close the window.
Сохраните работу и завершите локальный сеанс через «Выйти», либо подключитесь другим пользователем. Блокировка экрана не завершает сеанс.|||Save your work and log out of the local desktop, or connect as a different user. Locking the screen does not end the session.
Обычный вход по SSH сам по себе не мешает. Это подсказка об ограничении xrdp, а не обнаружение занятого сеанса.|||An ordinary SSH login does not itself cause this conflict. This notice explains an xrdp limitation; it does not detect an occupied session.
Подробнее о сеансах xrdp|||About xrdp sessions
SSH-сервер отклонил вход по паролю.|||The SSH server rejected password sign-in.
Проверьте имя пользователя, пароль SSH, раскладку клавиатуры и Caps Lock. Сервер также может запрещать парольный вход или доступ этой учётной записи.|||Check the user name, SSH password, keyboard layout, and Caps Lock. The server may also prohibit password sign-in or access for this account.
Ответ SSH не позволяет достоверно отличить неверное имя пользователя от неверного пароля или запрета входа.|||The SSH response does not reliably distinguish an incorrect user name, an incorrect password, or a sign-in restriction.
SSH-сервер отклонил вход по ключу.|||The SSH server rejected key sign-in.
Проверьте имя пользователя и выбранный закрытый ключ. Соответствующий открытый ключ должен быть разрешён для этого пользователя на сервере. Парольная фраза ключа не является паролем учётной записи.|||Check the user name and selected private key. The matching public key must be authorized for this user on the server. The key passphrase is not the account password.
SSH-сервер отклонил вход выбранным способом.|||The SSH server rejected the selected sign-in method.
Проверьте имя пользователя, данные выбранного способа входа и разрешения на сервере. Точная причина отказа в ответе сервера не указана.|||Check the user name, credentials for the selected sign-in method, and server permissions. The server response does not specify the exact reason for rejection.
SSH-сервер не предложил выбранный способ входа или требует дополнительную аутентификацию.|||The SSH server did not offer the selected sign-in method or requires additional authentication.
Проверьте способ входа в профиле и настройки сервера. Это не подтверждает ошибку пароля или ключа.|||Check the profile's sign-in method and the server settings. This does not confirm an incorrect password or key.
Истекло время ожидания ответа SSH-сервера.|||The SSH server response timed out.
Сервер не завершил запрос вовремя. Проверьте сеть, SSH-порт и время ожидания. Тайм-аут сам по себе не означает, что логин, пароль или ключ неверны.|||The server did not complete the request in time. Check the network, SSH port, and timeout. A timeout alone does not mean that the user name, password, or key is incorrect.
Не удалось открыть закрытый SSH-ключ.|||Could not open the SSH private key.
Проверьте файл, его формат и парольную фразу, если ключ зашифрован. Это ошибка подготовки ключа на клиенте, а не отказ сервера в доступе.|||Check the file, its format, and its passphrase if the key is encrypted. This is a client-side key preparation error, not a server access rejection.
Закрытый SSH-ключ не найден. Выберите существующий файл ключа или восстановите комплект профиля. Вход на сервер с этим ключом не выполнялся.|||The SSH private key was not found. Select an existing key file or restore the profile package. Server sign-in with this key was not attempted.
Пароль SSH не задан. Введите его в настройках профиля; это не пароль RDP и не парольная фраза ключа.|||The SSH password is missing. Enter it in the profile settings; this is not the RDP password or the key passphrase.
Не удалось подключиться к SSH-порту ни по одному адресу. Проверьте адрес, порт, VPN и брандмауэр. На этом этапе пароль и ключ ещё не проверялись.|||Could not connect to the SSH port at any address. Check the address, port, VPN, and firewall. The password and key have not been checked at this stage.
Не удалось получить IPv4-адрес SSH-сервера. Проверьте имя сервера и DNS.|||Could not resolve an IPv4 address for the SSH server. Check the server name and DNS.
Соединение с SSH-портом отклонено. Проверьте порт, запуск службы SSH и правила брандмауэра. Это не отказ проверки пароля.|||The connection to the SSH port was refused. Check the port, SSH service, and firewall rules. This is not a password rejection.
SSH-сервер недоступен по сети. Проверьте подключение, маршрут и VPN; данные входа этим не проверяются.|||The SSH server is unreachable over the network. Check the connection, route, and VPN; this does not validate sign-in credentials.
SSH-соединение было прервано. Проверьте журнал и состояние сервера. Это само по себе не подтверждает неверный пароль.|||The SSH connection was interrupted. Check the log and server status. This alone does not confirm an incorrect password.
В этой попытке также были ошибки на других адресах. Подробности по каждому адресу приведены в журнале.|||Other addresses also failed during this attempt. The log lists the details for each address.
Техническая причина SSH: |||SSH technical detail: 
Для ожидания SSH используется минимум {0} сек. вместо {1} сек.; быстрый ответ обрабатывается сразу.|||SSH uses a minimum wait of {0} seconds instead of {1}; a prompt response is handled immediately.
Для входа по паролю и для Windows 7 используется минимум 8 секунд ожидания SSH. Проверка доступности IP имеет отдельный тайм-аут.|||Password sign-in and Windows 7 use a minimum SSH timeout of 8 seconds. IP availability probing has a separate timeout.
Действия для профиля активной вкладки|||Actions for the profile in the active tab";
}
