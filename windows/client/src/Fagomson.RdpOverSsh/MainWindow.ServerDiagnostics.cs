using System.Net;
using System.Windows;
using System.Windows.Documents;
using System.Windows.Media;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private CancellationTokenSource? _pingCts;
    private bool _diagnosticsClosed;
    private ServerProbeResult? _diagnosticResult;
    private long _diagnosticRevision;

    private void InitializeServerDiagnostics()
    {
        if (ClientDiagnostics.Enabled)
        {
            var path = ClientDiagnostics.Initialize();
            AppendLog(path.Length > 0
                ? "[DEBUG] " + (LocalizationService.IsEnglish ? "Diagnostic log: " : "Файл диагностики: ") + path
                : "[DEBUG] " + (LocalizationService.IsEnglish ? "Cannot create the diagnostic log file." : "Не удалось создать файл диагностики."));
        }
        DiagnosticModeBox.SelectedIndex = 0;
        UpdateDiagnosticLabels();
        SshHostBox.TextChanged += DiagnosticContextChanged;
        SshPortBox.TextChanged += DiagnosticContextChanged;
        ProfilesList.SelectionChanged += DiagnosticContextChanged;
        DiagnosticModeBox.SelectionChanged += DiagnosticContextChanged;
        LocalizationService.LanguageChanged += DiagnosticsLanguageChanged;
        Closed += delegate
        {
            _diagnosticsClosed = true;
            _pingCts?.Cancel();
            LocalizationService.LanguageChanged -= DiagnosticsLanguageChanged;
        };
    }

    private void DiagnosticsLanguageChanged(object? sender, EventArgs e)
    {
        UpdateDiagnosticLabels();
        UpdateProfileContextUi();
    }

    private void UpdateDiagnosticLabels()
    {
        DiagnosticPingOption.Content = LocalizationService.IsEnglish ? "Ping" : "Пинг";
        DiagnosticModeBox.ToolTip = LocalizationService.IsEnglish
            ? "SSH: TCP port and SSH identification. Ping: 4 ICMP requests."
            : "SSH: проверка порта и ответа SSH. Пинг: 4 ICMP-запроса.";
        var hint = LocalizationService.IsEnglish
            ? "Run the selected check. Results appear in the log; no sign-in or server changes."
            : "Выполнить выбранную проверку. Результаты в журнале, без входа и изменения сервера.";
        var status = _diagnosticResult == null ? "" : _diagnosticResult.RespondingCount == 0
            ? (LocalizationService.IsEnglish ? "Last check: availability was not confirmed." : "Последняя проверка: доступность не подтверждена.")
            : _diagnosticResult.AllResponded
                ? (LocalizationService.IsEnglish ? "Last check: all addresses responded." : "Последняя проверка: ответили все адреса.")
                : (LocalizationService.IsEnglish ? "Last check: some addresses did not respond." : "Последняя проверка: часть адресов не ответила.");
        if (_diagnosticResult != null && _diagnosticResult.AddressCount > 0)
            status += (LocalizationService.IsEnglish ? " Responding: " : "Ответили: ").Insert(0, LocalizationService.IsEnglish ? "" : " ") +
                _diagnosticResult.RespondingCount + (LocalizationService.IsEnglish ? " of " : " из ") + _diagnosticResult.AddressCount + ".";
        PingServerButton.ToolTip = status.Length == 0 ? hint : status + "\n" + hint;
        System.Windows.Automation.AutomationProperties.SetItemStatus(PingServerButton, status);
        System.Windows.Automation.AutomationProperties.SetItemStatus(DiagnosticModeBox, status);
        System.Windows.Automation.AutomationProperties.SetName(PingServerButton,
            LocalizationService.IsEnglish ? "Run server check" : "Выполнить проверку сервера");
    }

    private void DiagnosticContextChanged(object sender, RoutedEventArgs e)
    {
        if (_diagnosticsClosed) return;
        _diagnosticRevision++;
        SetDiagnosticResult(null);
        _pingCts?.Cancel();
    }

    private void SetDiagnosticResult(ServerProbeResult? result)
    {
        _diagnosticResult = result;
        var partial = result?.PartiallyResponded == true;
        var succeeded = result?.AllResponded == true;
        var foreground = new SolidColorBrush(result == null ? Color.FromRgb(0x28, 0x5C, 0x7B) :
            partial ? Color.FromRgb(0x8C, 0x64, 0x14) :
            succeeded ? Color.FromRgb(0x0E, 0x7A, 0x4A) : Color.FromRgb(0xA5, 0x3C, 0x3C));
        DiagnosticCheckArrow.Fill = foreground;
        if (result != null)
        {
            var background = new SolidColorBrush(partial ? Color.FromRgb(0xFF, 0xF2, 0xCF) :
                succeeded ? Color.FromRgb(0xDD, 0xF4, 0xE8) : Color.FromRgb(0xF8, 0xE5, 0xE5));
            var border = new SolidColorBrush(partial ? Color.FromRgb(0xDF, 0xC0, 0x71) :
                succeeded ? Color.FromRgb(0x9D, 0xD3, 0xB7) : Color.FromRgb(0xE5, 0xB9, 0xB9));
            PingServerButton.Background = background;
            PingServerButton.BorderBrush = border;
            DiagnosticModeBox.Background = background;
            DiagnosticModeBox.BorderBrush = border;
            DiagnosticModeBox.Foreground = foreground;
        }
        else
        {
            PingServerButton.ClearValue(System.Windows.Controls.Control.BackgroundProperty);
            PingServerButton.ClearValue(System.Windows.Controls.Control.BorderBrushProperty);
            DiagnosticModeBox.ClearValue(System.Windows.Controls.Control.BackgroundProperty);
            DiagnosticModeBox.ClearValue(System.Windows.Controls.Control.BorderBrushProperty);
            DiagnosticModeBox.ClearValue(System.Windows.Controls.Control.ForegroundProperty);
        }
        foreach (var option in DiagnosticModeBox.Items.OfType<System.Windows.Controls.ComboBoxItem>())
        {
            if (result != null && option.IsSelected) option.Foreground = foreground;
            else option.ClearValue(System.Windows.Controls.Control.ForegroundProperty);
        }
        UpdateDiagnosticLabels();
    }

    private async void PingServer_Click(object sender, RoutedEventArgs e)
    {
        if (_pingCts != null) return;
        SetDiagnosticResult(null);
        var revision = _diagnosticRevision;
        var host = SshHostBox.Text.Trim();
        var name = (ProfilesList.SelectedItem as ConnectionProfile)?.Name ?? host;
        var ping = DiagnosticModeBox.SelectedIndex == 1;
        var english = LocalizationService.IsEnglish;
        var label = ping ? "PING" : "SSH";
        using (var lifetime = new CancellationTokenSource())
        {
            _pingCts = lifetime;
            PingServerButton.IsEnabled = false;
            DiagnosticModeBox.IsEnabled = false;
            Action<string> log = message => { if (!_diagnosticsClosed) AppendLog("[" + name + "] " + message); };
            try
            {
                var port = ping ? 0 : ReadPort(SshPortBox.Text, "SSH-порт", false);
                IPAddress? endpoint = null;
                var session = _activeSession;
                if (session?.CanOpenSshTools == true &&
                    EndpointAddressList.GetComparisonKey(host) == EndpointAddressList.GetComparisonKey(session.Profile.SshHost) &&
                    (ping || port == session.Profile.SshPort))
                    endpoint = session.ActiveAddress;
                ServerProbeResult result;
                if (ping)
                {
                    result = await ServerPingService.RunAsync(host, endpoint, english, log, lifetime.Token);
                    if (endpoint != null && session?.CanOpenSshTools == true)
                        log(english ? "The existing SSH session remains connected; ICMP results do not change its status."
                            : "Существующая SSH-сессия остаётся подключённой; результат ICMP не меняет её статус.");
                }
                else result = await ServerSshProbeService.RunAsync(host, port, endpoint, english, log, lifetime.Token);
                if (!_diagnosticsClosed && revision == _diagnosticRevision) SetDiagnosticResult(result);
            }
            catch (OperationCanceledException)
            {
                log(label + (english ? ": cancelled." : ": отменено."));
            }
            catch (Exception ex)
            {
                if (!_diagnosticsClosed && revision == _diagnosticRevision) SetDiagnosticResult(new ServerProbeResult(0, 0));
                log(label + ": " + ex.Message);
                if (!ping) log(english
                    ? "Check the address and SSH port in this profile; the server may use a different port."
                    : "Проверьте адрес и SSH-порт профиля: сервер может использовать другой порт.");
            }
            finally
            {
                _pingCts = null;
                if (!_diagnosticsClosed) { PingServerButton.IsEnabled = true; DiagnosticModeBox.IsEnabled = true; }
            }
        }
    }

    private async Task DiscoverServerAsync(LiveConnectionSession session)
    {
        if (!session.CanOpenSshTools) return;
        var connection = session.ConnectionCts;
        var endpoint = session.ActiveAddress;
        var token = connection?.Token ?? CancellationToken.None;
        bool IsCurrentConnection() => !_diagnosticsClosed && !token.IsCancellationRequested &&
            session.CanOpenSshTools && ReferenceEquals(connection, session.ConnectionCts) &&
            Equals(endpoint, session.ActiveAddress);

        for (var attempt = 0; attempt < 2; attempt++)
        {
            if (!IsCurrentConnection()) return;
            using var trace = ClientDiagnostics.Begin("os.background", "profile", session.ProfileId,
                "endpoint", endpoint, "ssh_port", session.Profile.SshPort, "attempt", attempt + 1,
                "transport", session.Tunnel.GetHashCode(), "windows_timeout_ms", 30000);
            string reason;
            try
            {
                if (attempt > 0)
                {
                    await Task.Delay(2000, token);
                    if (!IsCurrentConnection()) return;
                }
                var info = await RemoteServerDiscovery.InspectAsync(session.Tunnel, token,
                    windowsTimeout: TimeSpan.FromSeconds(30));
                if (!IsCurrentConnection()) { trace.Note("discarded", "reason", "connection changed or closed"); return; }
                if (info != null)
                {
                    trace.Note("identified", "os", info.Description, "short_name", info.ShortName);
                    session.OperatingSystem = info;
                    UpdateProfileContextUi();
                    AppendLog("[" + session.ProfileName + "] " + (LocalizationService.IsEnglish
                        ? "Server OS identified: " : "ОС сервера определена: ") + info.Description);
                    return;
                }
                reason = LocalizationService.IsEnglish
                    ? "The server response did not identify the OS."
                    : "Ответ сервера не позволил определить ОС.";
            }
            catch (OperationCanceledException) { return; }
            catch (Exception ex)
            {
                trace.Failure(ex);
                if (!IsCurrentConnection()) return;
                reason = (LocalizationService.IsEnglish ? "OS inspection failed (" : "Ошибка опроса ОС (") +
                    ex.GetType().Name + ").";
            }
            // Another inspection may have succeeded while this request was in flight.
            // Never erase confirmed information because an advisory query failed.
            if (session.OperatingSystem != null) return;
            AppendLog("[" + session.ProfileName + "] " + reason + " " + (attempt == 0
                ? LocalizationService.IsEnglish ? "Retrying once in 2 seconds." : "Повторим опрос один раз через 2 секунды."
                : LocalizationService.IsEnglish ? "The OS remains unknown; SSH, SFTP and RDP operation is unaffected."
                    : "ОС пока не определена; это не меняет работу SSH, SFTP и RDP."));
        }
    }

    private void UpdateServerConnectionInfo()
    {
        HeaderStatus.ToolTip = HeaderStatus.Text;
        StatusText.ToolTip = StatusText.Text;
        var session = _activeSession;
        var selected = ProfilesList.SelectedItem as ConnectionProfile;
        ClientDiagnostics.Event("os.ui", "selected_profile", selected?.Id, "active_profile", session?.ProfileId,
            "ssh_available", session?.CanOpenSshTools, "os", session?.OperatingSystem?.Description);
        if (session?.CanOpenSshTools != true || !SameProfile(selected, session.Profile)) return;

        var endpoint = session.ActiveAddress?.ToString() ?? session.Profile.SshHost;
        var connectedText = (LocalizationService.IsEnglish ? "SSH connected: " : "SSH подключён: ") + endpoint;
        StatusText.Inlines.Clear();
        StatusText.Inlines.Add(new InlineUIContainer(new System.Windows.Shapes.Ellipse
        {
            Width = 6, Height = 6, Fill = StatusText.Foreground,
            Margin = new Thickness(0, 0, 6, 0), ToolTip = connectedText
        }) { BaselineAlignment = BaselineAlignment.Center });
        StatusText.Inlines.Add(new Run(endpoint));

        var system = session.OperatingSystem;
        if (system != null)
        {
            var icon = CreateServerOsIcon(system.ShortName);
            icon.Margin = new Thickness(9, 0, 5, 0);
            icon.ToolTip = system.Description;
            StatusText.Inlines.Add(new InlineUIContainer(icon) { BaselineAlignment = BaselineAlignment.Center });
            StatusText.Inlines.Add(new Run(string.IsNullOrWhiteSpace(system.DisplayName) ? system.ShortName : system.DisplayName));
            StatusText.ToolTip = connectedText + "\n" + system.Description +
                "\n" + (LocalizationService.IsEnglish ? "Checked: " : "Проверено: ") +
                system.CheckedUtc.ToLocalTime().ToString("g");
        }
        else StatusText.ToolTip = connectedText + "\n" + (LocalizationService.IsEnglish ? "OS has not been determined." : "ОС пока не определена.");
    }

    private static System.Windows.Controls.Image CreateServerOsIcon(string shortName)
    {
        var icon = new System.Windows.Controls.Image
        {
            Source = ServerOsIconConverter.GetSource(shortName),
            Width = shortName.StartsWith("Win", StringComparison.OrdinalIgnoreCase) || shortName=="RouterOS" ? 18 : 14,
            Height = shortName.StartsWith("Win", StringComparison.OrdinalIgnoreCase) || shortName=="RouterOS" ? 18 : 14,
            Stretch = Stretch.Uniform
        };
        RenderOptions.SetBitmapScalingMode(icon, BitmapScalingMode.HighQuality);
        return icon;
    }
}
