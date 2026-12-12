using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private object? _rdpActionTag;
    private Image? _winboxActionImage;
    private const string RouterOsForwardingCommand = "/ip ssh set forwarding-enabled=local";

    private static bool IsRouterOsProfile(ConnectionProfile? profile, LiveConnectionSession? session) =>
        profile?.TransportMode == ConnectionTransportMode.SshTunnel &&
        (session?.IsConnected == true ? session.IsRouterOs : profile.DetectedServerType == "RouterOS");

    private void UpdateRouterOsUi(ConnectionProfile? profile, LiveConnectionSession? session)
    {
        if (WinboxTab == null || RdpSettingsTab == null || RemoteActionLabel == null) return;
        var router = IsRouterOsProfile(profile, session);
        _rdpActionTag ??= ConnectButton.Tag;
        if (router && RdpSettingsTab.IsSelected) WinboxTab.IsSelected = true;
        if (!router && WinboxTab.IsSelected) SshConnectionTab.IsSelected = true;
        RdpSettingsTab.Visibility = router ? Visibility.Collapsed : Visibility.Visible;
        WinboxTab.Visibility = router ? Visibility.Visible : Visibility.Collapsed;
        RemoteActionLabel.Text = router ? "Winbox over SSH" : "RDP";
        RemoteActionLabel.FontSize = router ? 10 : 12;
        ConnectButton.Tag = router
            ? _winboxActionImage ??= new Image { Source = ServerOsIconConverter.GetWinboxSource(), Width = 49, Height = 49 }
            : _rdpActionTag;
        if (!router) return;

        RdpAvailabilityPanel.Visibility = Visibility.Collapsed;
        ManageRdpServerButton.Visibility = Visibility.Collapsed;
        UpdateOpenSshButton.IsEnabled = false;
        RouterOsDescriptionText.Text = session?.OperatingSystem?.Description ?? "MikroTik RouterOS";
        WinboxStatusText.Text = session?.WinboxStatusText ?? MaintenanceText("Подключитесь по SSH для проверки Winbox.",
            "Connect through SSH to check Winbox.");
        WinboxStatusText.Foreground = (Brush)FindResource(session?.WinboxProbe?.Available == true && session.IsWinboxChecking == false
            ? "SuccessText" : "MutedText");
        WinboxCheckDetailsText.Text=session?.WinboxCheckDetailsText??"";
        WinboxCheckDetailsText.Visibility=string.IsNullOrEmpty(WinboxCheckDetailsText.Text)?Visibility.Collapsed:Visibility.Visible;
        RouterOsForwardingPanel.Visibility=session?.ShowWinboxForwardingHelp==true?Visibility.Visible:Visibility.Collapsed;
        WinboxCheckHelpText.Text = MaintenanceText(
            "Проверка устанавливает TCP-соединение с сервисом Winbox на роутере через SSH-туннель. Для работы нажмите «Открыть Winbox» и войдите в открывшемся окне. Для запуска нужен Data\\winbox64.exe; в диспетчере доступна экспериментальная вкладка.",
            "The check establishes a TCP connection to the router's Winbox service through the SSH tunnel. To use Winbox, click Open Winbox and sign in in its window. Launch requires Data\\winbox64.exe; an experimental tab is available in the manager.");
        RouterOsForwardingTitle.Text = MaintenanceText("SSH-перенаправление запрещено", "SSH forwarding is disabled");
        CopyRouterOsForwardingButton.Content = MaintenanceText("Копировать", "Copy");
        CopyRouterOsForwardingButton.ToolTip = MaintenanceText("Только копирование команды. Автоматического выполнения нет.",
            "Copies the command only. Nothing is executed automatically.");
        RouterOsForwardingHelp.Text = MaintenanceText(
            "Выполните вручную в терминале роутера, затем нажмите «Проверить доступность». Это общая настройка SSH. Если используется remote, укажите both вместо local.",
            "Run manually in the router terminal, then click Check availability. This is a router-wide SSH setting. If remote forwarding is in use, choose both instead of local.");
        CheckWinboxButton.Content = MaintenanceText("Проверить доступность", "Check availability");
        CheckWinboxButton.ToolTip=MaintenanceText("Проверить TCP-доступ к Winbox через текущий SSH-туннель.","Check TCP access to Winbox through the current SSH tunnel.");
        CheckWinboxButton.IsEnabled = !_isBusy && session?.CanOpenSshTools == true && !session.IsWinboxChecking;
        OpenWinboxButton.Content = MaintenanceText("Открыть Winbox", "Open Winbox");
        OpenWinboxButton.IsEnabled = !_isBusy && session?.CanOpenRemoteTool == true;
        ConnectButton.Content = session?.HasWinbox == true ? MaintenanceText("Показать Winbox", "Show Winbox") : MaintenanceText("Открыть Winbox", "Open Winbox");
        ConnectButton.ToolTip = session?.WinboxStatusText ?? ConnectButton.Content;
        ConnectButton.IsEnabled = !_isBusy && session?.IsWinboxChecking != true && session?.IsWinboxLaunching != true;
    }

    private void CopyRouterOsForwardingButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Clipboard.SetText(RouterOsForwardingCommand);
            CopyRouterOsForwardingButton.Content = MaintenanceText("Скопировано", "Copied");
            AppendLog(MaintenanceText("Команда SSH-перенаправления скопирована. Выполните её вручную в терминале нужного роутера.",
                "SSH forwarding command copied. Run it manually in the intended router's terminal."));
        }
        catch (Exception ex)
        {
            ClientDiagnostics.Failure("routeros.forwarding.copy", ex);
            MessageBox.Show(ProfileDialogOwner, MaintenanceText("Не удалось скопировать команду. Выделите её в поле и нажмите Ctrl+C.",
                "Could not copy the command. Select it in the field and press Ctrl+C."),
                "Winbox over SSH", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private Task<bool> CheckWinboxAvailabilityAsync(LiveConnectionSession session, CancellationToken token)
    {
        // Coalesce repeated clicks without starting concurrent temporary forwarding listeners.
        if (session.WinboxCheckTask != null && !session.WinboxCheckTask.IsCompleted)
            return session.WinboxCheckTask;
        return session.WinboxCheckTask = CheckWinboxAvailabilityCoreAsync(session, token);
    }

    private async Task<bool> CheckWinboxAvailabilityCoreAsync(LiveConnectionSession session, CancellationToken token)
    {
        if (!session.IsRouterOs || !session.CanOpenSshTools) return false;
        var connection = session.ConnectionCts;
        var endpoint = session.ActiveAddress;
        bool IsCurrent() => !token.IsCancellationRequested && session.CanOpenSshTools &&
            ReferenceEquals(connection, session.ConnectionCts) && Equals(endpoint, session.ActiveAddress);
        session.BeginWinboxCheck();
        ClientDiagnostics.Event("winbox.check.started","profile_id",session.ProfileId,"check_number",session.WinboxCheckNumber);
        RefreshWinboxUi(session);
        AppendLog("[" + session.ProfileName + "] " + MaintenanceText("Проверяем Winbox через SSH...",
            "Checking Winbox over SSH..."));
        try
        {
            var result = await session.Tunnel.ProbeWinboxAsync(
                TimeSpan.FromSeconds(Math.Max(3, Math.Min(10, session.Profile.ProbeTimeoutSeconds + 2))), token);
            if (!IsCurrent()) return false;
            session.WinboxProbe = result;
            ClientDiagnostics.Event("winbox.check.completed","profile_id",session.ProfileId,"check_number",session.WinboxCheckNumber,
                "available",result.Available,"state",result.State,"port",result.Port,"completed_utc",result.CompletedAtUtc);
            AppendLog("[" + session.ProfileName + "] " + result.Message);
            return result.Available;
        }
        catch (OperationCanceledException)
        {
            if (ReferenceEquals(connection, session.ConnectionCts))
                session.WinboxProbe = new WinboxProbeResult(false, 0,
                    MaintenanceText("Проверка Winbox отменена.", "Winbox check cancelled."));
            return false;
        }
        finally
        {
            if (ReferenceEquals(connection, session.ConnectionCts))
            {
                session.IsWinboxChecking = false;
                RefreshWinboxUi(session);
            }
        }
    }

    private void RefreshWinboxUi(LiveConnectionSession session)
    {
        session.RefreshRdpState();
        RefreshSessionsUi();
        var selected = ProfilesList.SelectedItem as ConnectionProfile;
        if (selected?.Id == session.ProfileId) UpdateRouterOsUi(selected, session);
    }

    private async void CheckWinboxButton_Click(object sender, RoutedEventArgs e)
    {
        var selected = ProfilesList.SelectedItem as ConnectionProfile;
        var session = selected == null ? null : _sessionManager.Find(selected.Id);
        if (session?.IsRouterOs == true)
            await CheckWinboxAvailabilityAsync(session, session.ConnectionCts?.Token ?? CancellationToken.None);
    }
}
