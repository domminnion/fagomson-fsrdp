using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;
using MimeKit;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace Fagomson.SshServer.Deploy.Windows;

public partial class PackageEmailWindow : Window
{
    private readonly string _userName, _sid;
    private readonly string? _preferredPackage;
    private CancellationTokenSource? _sendCancellation;
    private bool _busy, _sent, _loadingEndpoint;
    private int _endpointVersion;
    private WindowsEmailEndpointSnapshot? _endpoint;

    public PackageEmailWindow(string userName, string sid, string? preferredPackage = null)
    {
        _userName = userName; _sid = sid; _preferredPackage = preferredPackage;
        InitializeComponent();
        MaxHeight = Math.Max(520, SystemParameters.WorkArea.Height - 24);
        Title = T("Отправить комплект по email", "Email a package");
        Heading.Text = Title;
        Subtitle.Text = T("Пользователь: ", "User: ") + userName;
        RecipientLabel.Text = T("Email получателя", "Recipient email");
        PackageLabel.Text = T("Откуда взять комплект", "Package source");
        RefreshPackagesButton.Content = T("Обновить", "Refresh");
        EndpointHeading.Text = T("Подключение получателя", "Recipient connection");
        EndpointHostLabel.Text = T("DNS-имя или IP-адрес", "DNS name or IP address");
        EndpointPortLabel.Text = T("SSH-порт", "SSH port");
        ResetEndpointButton.Content = T("Взять из комплекта", "Use package values");
        EndpointHint.Text = T(
            "Укажите адрес и порт, доступные получателю. В локальной сети можно оставить исходные данные; при подключении через роутер нужны внешний DNS/IP и проброшенный порт. Они попадут только в отправляемую копию. Ключи, исходные ZIP и настройки SSH-сервера не меняются. Доступность адреса здесь не проверяется.",
            "Enter the address and port reachable by the recipient. Keep the original values for a local network; through a router, use the external DNS/IP and forwarded port. Only the outgoing copy changes. Keys, source ZIPs and SSH server settings stay unchanged. Reachability is not tested here.");
        ProtectionHeading.Text = T("Защита почтового комплекта", "Email package protection");
        ProtectArchiveText.Text = T("Защитить архив паролем (рекомендуется)", "Protect the archive with a password (recommended)");
        ArchiveRequirementsHint.Text = WindowsPackageEmailService.ArchivePasswordRequirements;
        ArchivePasswordLabel.Text = T("Пароль архива: минимум 9 символов", "Archive password: at least 9 characters");
        ArchiveConfirmLabel.Text = T("Подтверждение пароля архива", "Confirm archive password");
        SeparateChannelHint.Text = T(
            "Используйте длинный уникальный пароль. Сохраните его и передайте другим каналом: менеджер не включает пароль в письмо и не сохраняет его. Пароль SSH-ключа задаётся отдельно.",
            "Use a long, unique password. Keep it and share it through a separate channel: the manager neither includes it in the email nor saves it. The SSH key passphrase is a separate setting.");
        ProgramSettingsButton.Content = T("Настройки программы...", "Program settings...");
        CancelButton.Content = T("Закрыть", "Close");
        ProtectArchiveCheck.IsChecked = WindowsManagerSettingsStore.Current.ProtectEmailArchive;
        UpdateArchiveProtection();
        RefreshSmtpSummary();
        Loaded += async (_, _) => await RefreshPackagesAsync();
        Closing += (_, args) =>
        {
            if (!_busy) return;
            args.Cancel = true;
            _sendCancellation?.Cancel();
            StatusText.Text = T("Ожидаем остановки операции...", "Waiting for the operation to stop...");
        };
        Closed += (_, _) =>
        {
            _endpointVersion++;
            ArchivePasswordInput.Clear(); ArchiveConfirmInput.Clear();
            _sendCancellation?.Dispose();
        };
    }

    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    private void SetBusy(bool busy)
    {
        _busy = busy;
        Form.IsEnabled = !busy;
        CancelButton.Content = busy ? T("Отменить операцию", "Cancel operation") : T("Закрыть", "Close");
        UpdateSendButton();
    }

    private void Recipient_Changed(object sender, TextChangedEventArgs e) => UpdateProviderWarning();

    private void Protection_Changed(object sender, RoutedEventArgs e) => UpdateArchiveProtection();

    private void UpdateArchiveProtection()
    {
        if (ArchiveProtectionFields is null || ArchivePasswordInput is null ||
            ArchiveConfirmInput is null || ProtectionHint is null || SendButton is null) return;
        var protect = ProtectArchiveCheck.IsChecked == true;
        ArchiveProtectionFields.Visibility = protect ? Visibility.Visible : Visibility.Collapsed;
        if (!protect)
        {
            ArchivePasswordInput.Clear();
            ArchiveConfirmInput.Clear();
        }
        ProtectionHint.Text = protect
            ? T("Будет отправлен ZIP с AES-256, внутри которого лежит обычный комплект FSRDP. Из внешнего ZIP извлеките FSRDP-Profile.zip и импортируйте внутренний ZIP целиком. Нужен архиватор с поддержкой ZIP AES, например 7-Zip. Исходный комплект сохраняется; почтовый сервис может отклонить вложение.",
                "An AES-256 ZIP containing the ordinary FSRDP package will be sent. Extract FSRDP-Profile.zip from the outer ZIP, then import that inner ZIP as a whole. Use a ZIP AES-capable archiver, such as 7-Zip. The source is kept; the provider may reject the attachment.")
            : T("Будет отправлена подготовленная копия ZIP без шифрования архива. Получивший письмо сможет извлечь комплект с закрытым SSH-ключом. Отдельный пароль SSH-ключа, если он задан, сохраняется. Перед отправкой потребуется подтверждение риска; TLS остаётся обязательным.",
                "The prepared ZIP copy will be sent without archive encryption. Anyone obtaining the email can extract the package containing the private SSH key. A separate SSH key passphrase, if configured, remains in effect. Sending requires risk confirmation; TLS remains mandatory.");
        UpdateProviderWarning();
        SendButton.Content = protect
            ? T("Отправить защищённый комплект", "Send protected package")
            : T("Отправить без защиты архива", "Send without archive protection");
    }

    private void UpdateProviderWarning()
    {
        if (ProviderWarning is null || ProtectArchiveCheck is null || RecipientInput is null) return;
        var gmail = MailboxAddress.TryParse(RecipientInput.Text.Trim(), out var address) &&
            (address.Address.EndsWith("@gmail.com", StringComparison.OrdinalIgnoreCase) ||
             address.Address.EndsWith("@googlemail.com", StringComparison.OrdinalIgnoreCase));
        ProviderWarning.Visibility = gmail && ProtectArchiveCheck.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ProviderWarning.Text = T(
            "Gmail может отклонить этот комплект: защищённый ZIP с вложенным архивом подпадает под ограничения Google. Выберите другой согласованный канал передачи. Защита автоматически не отключается.",
            "Gmail may reject this package: a password-protected ZIP containing an archive is subject to Google's restrictions. Choose another agreed delivery channel. Protection is never disabled automatically.");
    }

    private void UpdateSendButton()
    {
        if (SendButton is not null)
            SendButton.IsEnabled = !_busy && !_sent && !_loadingEndpoint && _endpoint is not null &&
                WindowsManagerSettingsStore.Current.EmailEnabled && PackageSelector.SelectedItem is WindowsEmailPackage &&
                !string.IsNullOrWhiteSpace(EndpointHostInput.Text) && !string.IsNullOrWhiteSpace(EndpointPortInput.Text);
    }

    private async Task RefreshPackagesAsync()
    {
        if (_busy) return;
        var selected = (PackageSelector.SelectedItem as WindowsEmailPackage)?.Path ?? _preferredPackage;
        SetBusy(true);
        try
        {
            var packages = await Task.Run(() => WindowsPackageEmailService.FindPackages(_userName, _sid));
            PackageSelector.ItemsSource = packages;
            PackageSelector.SelectedItem = selected is null ? packages.FirstOrDefault() :
                packages.FirstOrDefault(p => p.Path.Equals(selected, StringComparison.OrdinalIgnoreCase));
            if (packages.Count == 0)
                ShowError(T("Доступных ZIP-комплектов нет. Возможно, комплект уже получен через FSRDP.",
                    "No ZIP packages are available. The package may already have been retrieved through FSRDP."));
            else if (PackageSelector.SelectedItem is null)
                ShowError(T("Предыдущий комплект недоступен. Выберите нужный комплект из списка.",
                    "The previous package is unavailable. Select a package from the list."));
        }
        catch (Exception error) { ShowError(error.Message); }
        finally { SetBusy(false); }
    }

    private WindowsSmtpSettings ReadSmtpSettings(out string password)
    {
        var settings = WindowsSmtpSettingsStore.Load(out password, out var unavailable);
        WindowsPackageEmailService.ValidateSmtp(settings);
        if (unavailable || settings.Authenticate && password.Length == 0)
            throw new ArgumentException(T("Откройте настройки программы и введите пароль SMTP.",
                "Open program settings and enter the SMTP password."));
        return settings;
    }

    private void RefreshSmtpSummary()
    {
        try
        {
            var settings = WindowsSmtpSettingsStore.Load(out var password, out var unavailable);
            SmtpSummaryText.Text = !WindowsManagerSettingsStore.Current.EmailEnabled
                ? T("Почтовая отправка выключена в настройках программы.", "Email delivery is disabled in program settings.")
                : settings.Host.Length == 0 ? T("Сначала настройте общий SMTP в настройках программы.", "Configure shared SMTP in program settings first.")
                : "SMTP: " + settings.Host + ":" + settings.Port + " | " + settings.Sender +
                    (unavailable || settings.Authenticate && password.Length == 0
                        ? T("\nТребуется пароль SMTP в настройках программы.", "\nEnter the SMTP password in program settings.") : "");
            password = "";
        }
        catch { SmtpSummaryText.Text = T("Настройки SMTP недоступны. Откройте настройки программы.", "SMTP settings unavailable. Open program settings."); }
        UpdateSendButton();
    }

    private void ProgramSettings_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        new ProgramSettingsWindow { Owner = this }.ShowDialog();
        RefreshSmtpSummary();
    }

    private async void Send_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || _sent || _loadingEndpoint || _endpoint is null ||
            PackageSelector.SelectedItem is not WindowsEmailPackage package) return;
        WindowsPackageEmailRequest? request = null;
        try
        {
            var protect = ProtectArchiveCheck.IsChecked == true;
            if (protect && !string.Equals(ArchivePasswordInput.Password, ArchiveConfirmInput.Password, StringComparison.Ordinal))
                throw new ArgumentException(T("Пароли архива не совпадают.", "Archive passwords do not match."));
            if (!int.TryParse(EndpointPortInput.Text.Trim(), System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out var endpointPort))
                throw new ArgumentException(T("SSH-порт должен быть числом от 1 до 65535.",
                    "The SSH port must be a number from 1 to 65535."));
            var endpointHost = WindowsPackageEmailEndpoint.NormalizeHost(EndpointHostInput.Text);
            var smtp = ReadSmtpSettings(out var smtpPassword);
            request = new WindowsPackageEmailRequest
            {
                UserName = _userName, Sid = _sid, PackagePath = package.Path,
                ExpectedPackageDigest = _endpoint.Digest, ConnectionHost = endpointHost, ConnectionPort = endpointPort,
                Recipient = RecipientInput.Text.Trim(), Smtp = smtp,
                SmtpPassword = smtpPassword, ProtectArchive = protect,
                ArchivePassword = protect ? ArchivePasswordInput.Password : string.Empty
            };
            WindowsPackageEmailService.Validate(request);
            var endpointSummary = T(
                $"В исходном комплекте: {WindowsPackageEmailEndpoint.Display(_endpoint.Host, _endpoint.Port)}\nВ письме: {WindowsPackageEmailEndpoint.Display(request.ConnectionHost, request.ConnectionPort)}\n\nУбедитесь, что эти реквизиты доступны получателю. Исходные комплекты не изменятся.\n\n",
                $"Source package: {WindowsPackageEmailEndpoint.Display(_endpoint.Host, _endpoint.Port)}\nEmail attachment: {WindowsPackageEmailEndpoint.Display(request.ConnectionHost, request.ConnectionPort)}\n\nConfirm these details are reachable by the recipient. Source packages will not change.\n\n");
            var answer = BrandedMessageBox.Show(this,
                endpointSummary + (request.ProtectArchive
                    ? T($"Отправить зашифрованный комплект пользователя {_userName}?\n\nПолучатель: {request.Recipient}\nОтправитель: {request.Smtp.Sender}\nSMTP: {request.Smtp.Host}:{request.Smtp.Port}\n\nВложение содержит закрытый SSH-ключ. Пароль архива передайте отдельно.",
                        $"Send the encrypted package for {_userName}?\n\nRecipient: {request.Recipient}\nSender: {request.Smtp.Sender}\nSMTP: {request.Smtp.Host}:{request.Smtp.Port}\n\nThe attachment contains a private SSH key. Share the archive password separately.")
                    : T($"Отправить комплект пользователя {_userName} БЕЗ ШИФРОВАНИЯ АРХИВА?\n\nПолучатель: {request.Recipient}\nОтправитель: {request.Smtp.Sender}\nSMTP: {request.Smtp.Host}:{request.Smtp.Port}\n\nКомплект содержит закрытый SSH-ключ. Любой получивший письмо сможет извлечь его. Если сам ключ не защищён паролем, его могут использовать для входа. TLS защищает соединение с SMTP, но не вложение в почтовом ящике.\n\nОтправить без защиты архива?",
                        $"Send the package for {_userName} WITHOUT ARCHIVE ENCRYPTION?\n\nRecipient: {request.Recipient}\nSender: {request.Smtp.Sender}\nSMTP: {request.Smtp.Host}:{request.Smtp.Port}\n\nThe package contains a private SSH key. Anyone obtaining the email can extract it. If the key itself has no passphrase, it may be used to sign in. TLS protects the SMTP connection, not the attachment in the mailbox.\n\nSend without archive protection?")),
                T("Подтверждение отправки", "Confirm sending"), MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
            if (answer != MessageBoxResult.Yes) return;
            request.UnprotectedSendConfirmed = !request.ProtectArchive;
            SetBusy(true);
            _sendCancellation = new CancellationTokenSource();
            var progress = new Progress<string>(text =>
            {
                if (!_busy || _sent) return;
                StatusText.Foreground = new SolidColorBrush(Color.FromRgb(69, 101, 118));
                StatusText.Text = text;
            });
            var historyRecorded = await Task.Run(() => WindowsPackageEmailService.SendAsync(request, progress, _sendCancellation.Token));
            _sent = true;
            StatusText.Foreground = Brushes.DarkGreen;
            StatusText.Text = request.ProtectArchive
                ? T("SMTP-сервер принял письмо. Это не подтверждение доставки получателю. Исходный ZIP сохранён; пароль архива передайте другим каналом.",
                    "The SMTP server accepted the message. This is not confirmation of recipient delivery. The source ZIP is preserved; share the archive password through another channel.")
                : T("SMTP-сервер принял письмо с ZIP без шифрования архива. Это не подтверждение доставки получателю. Исходный ZIP сохранён.",
                    "The SMTP server accepted the message with a ZIP without archive encryption. This is not confirmation of recipient delivery. The source ZIP is preserved.");
            if (historyRecorded)
                PackageEmailHistoryText.Text = await Task.Run(() => WindowsPackageEmailHistory.DescribeSelectedPackage(_sid, package.Path));
            else
            {
                StatusText.Text += Environment.NewLine + T("Письмо принято, но записать эту отправку в счётчик не удалось.",
                    "The message was accepted, but this send could not be recorded.");
                PackageEmailHistoryText.Text = T("Последняя отправка отсутствует в истории.", "The latest send is missing from the history.");
            }
        }
        catch (PackageEmailDeliveryUncertainException error) { ShowError(error.Message); }
        catch (OperationCanceledException) { ShowError(T("Операция отменена до передачи письма.", "Cancelled before submitting the message.")); }
        catch (ArgumentException error) { ShowError(error.Message); }
        catch (System.IO.FileNotFoundException error) { ShowError(error.Message); }
        catch (System.IO.InvalidDataException error) { ShowError(error.Message); }
        catch (InvalidOperationException error) { ShowError(error.Message); }
        catch (TimeoutException error) { ShowError(error.Message); }
        catch (Exception error)
        {
            ShowError(T("Отправка не выполнена. Проверьте SMTP, TLS и пароль приложения. Тип ошибки: ",
                "Sending failed. Check SMTP, TLS, and the app password. Error type: ") + error.GetType().Name);
        }
        finally
        {
            if (request is not null)
            {
                request.ArchivePassword = string.Empty; request.SmtpPassword = string.Empty;
            }
            if (_busy)
            {
                WindowsManagerAudit.Write("package.email", _sent ? "smtp-accepted" : "not-completed", _userName, _sid);
                ArchivePasswordInput.Clear(); ArchiveConfirmInput.Clear();
                _sendCancellation?.Dispose(); _sendCancellation = null;
                SetBusy(false);
            }
        }
    }

    private void ShowError(string message)
    {
        StatusText.Foreground = Brushes.Firebrick;
        StatusText.Text = message;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        if (_busy)
        {
            _sendCancellation?.Cancel();
            StatusText.Text = T("Ожидаем остановки операции...", "Waiting for the operation to stop...");
        }
        else DialogResult = _sent;
    }

    private async void RefreshPackages_Click(object sender, RoutedEventArgs e) => await RefreshPackagesAsync();
    private async void Package_Changed(object sender, SelectionChangedEventArgs e)
    {
        var version = ++_endpointVersion;
        _endpoint = null;
        _loadingEndpoint = true;
        EndpointFields.IsEnabled = false;
        PackageEmailHistoryText.Visibility = Visibility.Collapsed;
        EndpointHostInput.Clear();
        EndpointPortInput.Clear();
        EndpointSourceText.Text = T("Читаем реквизиты комплекта...", "Reading package connection details...");
        UpdateSendButton();
        try
        {
            if (PackageSelector.SelectedItem is not WindowsEmailPackage package)
            {
                EndpointSourceText.Text = T("Выберите комплект.", "Select a package.");
                return;
            }
            var (endpoint, history) = await Task.Run(async () =>
            {
                var details = await WindowsPackageEmailService.ReadEndpointAsync(_userName, _sid, package.Path);
                return (details, WindowsPackageEmailHistory.DescribeSelectedPackage(_sid, package.Path));
            });
            if (version != _endpointVersion) return;
            _endpoint = endpoint;
            PackageEmailHistoryText.Text = history;
            PackageEmailHistoryText.Visibility = Visibility.Visible;
            EndpointSourceText.Text = T("В исходном комплекте: ", "Source package: ") +
                WindowsPackageEmailEndpoint.Display(endpoint.Host, endpoint.Port);
            ResetEndpoint_Click(this, new RoutedEventArgs());
        }
        catch (Exception error)
        {
            if (version == _endpointVersion)
            {
                EndpointSourceText.Text = T("Не удалось прочитать комплект. Обновите список.",
                    "Could not read the package. Refresh the list.");
                ShowError(error.Message);
            }
        }
        finally
        {
            if (version == _endpointVersion)
            {
                _loadingEndpoint = false;
                EndpointFields.IsEnabled = _endpoint is not null;
                UpdateSendButton();
            }
        }
    }

    private void ResetEndpoint_Click(object sender, RoutedEventArgs e)
    {
        if (_endpoint is null) return;
        EndpointHostInput.Text = _endpoint.Host;
        EndpointPortInput.Text = _endpoint.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
    }

    private void Endpoint_Changed(object sender, TextChangedEventArgs e) => UpdateSendButton();

}
