using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Fagomson.RdpOverSsh.Services;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace Fagomson.RdpOverSsh;

public partial class SshAccessManagementWindow
{
    private const int PackageSftpConnectSeconds = 20;
    private readonly DispatcherTimer _profilePresenceTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(10) };
    private readonly CancellationTokenSource _profilePresenceLifetime = new CancellationTokenSource();
    private CancellationTokenSource? _profilePresenceProbe;
    private Task? _profilePresenceTask;
    private SftpClient? _profilePresenceSftp;
    private bool _profilePresenceChecking;
    private bool _profilePresenceClosed;
    private int _profilePresenceEpoch;
    private ServerProfilePresence _profilePresence = ServerProfilePresence.Unknown;
    private PanelKeyPolicy _panelKeyPolicy = PanelKeyPolicy.Unknown;
    private string _profilePresenceReason = "not-checked";
    private string _profilePresenceDiagnostic = "";

    private void InitializeProfilePresence()
    {
        if (_session.InitialPanelKeyPolicyProbe is { Status: TaskStatus.RanToCompletion } initialProbe)
            _panelKeyPolicy = initialProbe.Result;
        ToolTipService.SetShowOnDisabled(ReceiveProfileButton, true);
        ToolTipService.SetShowOnDisabled(GenerateButton, true);
        ToolTipService.SetShowOnDisabled(InstallProfileKeyButton, true);
        ToolTipService.SetShowOnDisabled(RemoveKeyButton, true);
        ToolTipService.SetShowOnDisabled(DisablePasswordButton, true);
        ToolTipService.SetShowOnDisabled(EnablePasswordButton, true);
        _profilePresenceTimer.Tick += async delegate { await RefreshProfilePresenceAsync(); };
        Loaded += delegate { _profilePresenceTimer.Start(); };
        _session.PropertyChanged += ManagedSession_PropertyChanged;
        ApplyProfilePresence();
    }

    private void ManagedSession_PropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (_profilePresenceClosed || e.PropertyName != nameof(LiveConnectionSession.State)) return;
        if (!_session.IsConnected)
        {
            _lastInspection = null;
            _operationCts?.Cancel();
            _profilePresenceEpoch++;
            _profilePresenceProbe?.Cancel();
            _profilePresence = ServerProfilePresence.Unknown;
            _panelKeyPolicy = PanelKeyPolicy.Unknown;
            _profilePresenceReason = "ssh-disconnected";
            ReleaseProfilePresenceSftp();
            ApplyProfilePresence();
        }
        else { SetBusy(_busy, ""); _ = RefreshProfilePresenceAsync(); }
    }

    private void ShowDisconnectedState()
    {
        SetInspectionNote("");
        BitviseSessionText.Visibility = Visibility.Collapsed;
        PanelKeyPolicyBorder.Visibility = Visibility.Collapsed;
        foreach (var button in new[] { RefreshButton, GenerateButton, ReceiveProfileButton, InstallProfileKeyButton,
            VerifyButton, VerifyPasswordButton, EnablePasswordButton, DisablePasswordButton, RollbackButton, RemoveKeyButton })
            button.IsEnabled = false;
        BusyText.Text = Ui("SSH-соединение закрыто. Закройте это окно и подключите профиль снова.",
            "SSH disconnected. Close this window and reconnect the profile.");
        InspectionText.Text = BusyText.Text;
        ReceiveProfileButton.ToolTip = BusyText.Text;
    }

    private Task RefreshProfilePresenceAsync()
    {
        if (_profilePresenceClosed || _busy || !_service.IsCurrentOpenSsh) return Task.CompletedTask;
        if (_profilePresenceTask != null && !_profilePresenceTask.IsCompleted) return _profilePresenceTask;
        _profilePresenceTask = ProbeProfilePresenceAsync();
        return _profilePresenceTask;
    }

    private async Task ProbeProfilePresenceAsync()
    {
        var epoch = _profilePresenceEpoch;
        _profilePresenceChecking = true;
        // A timer tick does not invalidate the last completed result or toggle the button.
        ApplyProfilePresence();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(_profilePresenceLifetime.Token);
        _profilePresenceProbe = deadline;
        var openingSftp = false;
        try
        {
            var policy = PanelKeyPolicy.Unknown;
            try { policy = await _service.InspectPanelKeyPolicyAsync(deadline.Token); }
            catch (Exception error) when (!deadline.IsCancellationRequested)
            { ClientDiagnostics.Failure("ssh.panel-key-policy", error); }
            if (_profilePresenceClosed || epoch != _profilePresenceEpoch || !_session.IsConnected) return;
            _panelKeyPolicy = policy;
            UpdatePanelKeyPolicyStatus(SshAccessManagerService.KeyPolicyMessage(policy, _profilePresence));
            var sftp = _profilePresenceSftp;
            if (sftp?.IsConnected != true)
            {
                ReleaseProfilePresenceSftp();
                openingSftp = true;
                var started = Stopwatch.StartNew();
                sftp = await _session.Tunnel.CreateSftpClientAsync(_ => { }, deadline.Token, PackageSftpConnectSeconds);
                openingSftp = false;
                if (_profilePresenceClosed || epoch != _profilePresenceEpoch || !_session.IsConnected)
                {
                    DisposePresenceSftpLater(sftp);
                    return;
                }
                sftp.OperationTimeout = TimeSpan.FromSeconds(8);
                _profilePresenceSftp = sftp;
                ClientDiagnostics.Event("ssh.profile-package.sftp-open", "profile", _profile.Id,
                    "elapsed_ms", started.ElapsedMilliseconds, "connect_timeout_ms", sftp.ConnectionInfo.Timeout.TotalMilliseconds);
            }
            deadline.CancelAfter(TimeSpan.FromSeconds(8));
            using var cancellation = deadline.Token.Register(() => DisposePresenceSftpLater(sftp));
            var result = await ServerPackageReceiveService.InspectPresenceAsync(sftp, _profile, deadline.Token);
            if (!_profilePresenceClosed && epoch == _profilePresenceEpoch && _session.IsConnected)
            {
                _profilePresence = result.State;
                _profilePresenceReason = result.Reason;
            }
        }
        catch (Exception error)
        {
            if (!_profilePresenceClosed && epoch == _profilePresenceEpoch)
            {
                _profilePresence = ServerProfilePresence.Unknown;
                var stage = openingSftp ? "sftp-open" : "package-probe";
                _profilePresenceReason = deadline.IsCancellationRequested || error is SshOperationTimeoutException ? stage + "-timeout"
                    : openingSftp && error is SshAuthenticationException ? "sftp-authentication-failed"
                    : stage + "-failed-" + error.GetType().Name;
                if (openingSftp && !deadline.IsCancellationRequested)
                    ClientDiagnostics.Failure("ssh.profile-package.sftp-open", error);
            }
            ReleaseProfilePresenceSftp();
        }
        finally
        {
            _profilePresenceProbe = null;
            _profilePresenceChecking = false;
            if (!_profilePresenceClosed) ApplyProfilePresence();
        }
    }

    private void ApplyProfilePresence()
    {
        if (_profilePresenceClosed) return;
        if (_service.IsCurrentConnection && !_service.IsCurrentOpenSsh) { ApplyNativeKeyButtons(); return; }
        if (!_service.IsCurrentConnection)
        {
            ShowDisconnectedState();
            if (_session.IsConnected) InspectionText.Text = BusyText.Text = _session.OpenSsh.CanManage
                ? Ui("Подключение изменилось. Откройте управление SSH заново.", "Connection changed. Reopen SSH management.")
                : _session.OpenSsh.Reason(false);
            ReportProfilePresence(false);
            return;
        }
        ReceiveProfileButton.IsEnabled = !_busy && _profilePresence == ServerProfilePresence.Present;
        var reason = SshAccessManagerService.KeyPolicyMessage(_panelKeyPolicy, _profilePresence);
        var writable = !_busy && SshAccessManagerService.AllowsOwnKeyWrite(_panelKeyPolicy, _profilePresence);
        UpdatePanelKeyPolicyStatus(reason);
        GenerateButton.IsEnabled = writable;
        InstallProfileKeyButton.IsEnabled = writable && HasLocalPrivateKey();
        RemoveKeyButton.IsEnabled = writable && _profile.ManagedSshAccess.CanRollbackKey;
        if (!_profile.ManagedSshAccess.CanRollbackPolicy)
            RollbackButton.IsEnabled = writable && _profile.ManagedSshAccess.CanRollbackKey;
        GenerateButton.ToolTip = InstallProfileKeyButton.ToolTip = RemoveKeyButton.ToolTip = reason;
        ReceiveProfileButton.ToolTip = _busy
            ? Ui("Дождитесь завершения текущей операции.", "Wait for the current operation to finish.")
            : _profilePresenceChecking
                ? Ui("Проверяем комплект. Последний подтверждённый результат сохраняется до завершения проверки.",
                    "Checking the package. The last confirmed result is retained until this check completes.")
            : _profilePresence == ServerProfilePresence.Missing
                ? Ui("Комплект отсутствует на сервере. Наличие проверяется автоматически.",
                    "No package was found on the server. Availability is checked automatically.")
            : _profilePresence == ServerProfilePresence.Invalid
                ? Ui("ZIP-комплект не прошёл проверку структуры, формата или учётной записи. Получение недоступно.",
                    "The ZIP package did not pass structure, format or account validation. Retrieval is unavailable.")
            : _profilePresence == ServerProfilePresence.Present
                ? Ui("Обнаружен комплект FSRDP: структура и учётная запись проверены. Сам ключ будет проверен отдельным SSH-входом после нажатия.",
                    "An FSRDP package was found: its structure and account were checked. The key will be verified with a separate SSH sign-in after a click.")
            : _profilePresenceReason == "sftp-authentication-failed"
                ? Ui("Сервер отклонил вход для отдельного подключения SFTP. Подключите профиль заново и проверьте данные SSH.",
                    "The server rejected sign-in for the separate SFTP connection. Reconnect the profile and check the SSH credentials.")
            : _profilePresenceReason == "sftp-open-timeout"
                ? Ui("Не дождались открытия SFTP. Клиент автоматически повторит проверку комплекта.",
                    "Opening SFTP timed out. The client will check for the package again automatically.")
            : _profilePresenceReason.StartsWith("sftp-open-", StringComparison.Ordinal)
                ? Ui("Не удалось открыть SFTP. Проверьте работу подсистемы SFTP на сервере.",
                    "Could not open SFTP. Check the SFTP subsystem on the server.")
                : Ui("Наличие корректного комплекта не подтверждено. Кнопка станет доступна после успешной проверки.",
                    "A valid package has not been confirmed. This button becomes available after a successful check.");
        ReportProfilePresence(ReceiveProfileButton.IsEnabled);
    }

    private void UpdatePanelKeyPolicyStatus(string reason)
    {
        PanelKeyPolicyBorder.Visibility = Visibility.Visible;
        PanelKeyPolicyTitle.Text = _panelKeyPolicy switch
        {
            PanelKeyPolicy.Managed => Ui("Ключами управляет Fagomson SSH Server Manager",
                "Keys managed by Fagomson SSH Server Manager"),
            PanelKeyPolicy.NeedsSetup or PanelKeyPolicy.Legacy or PanelKeyPolicy.Independent =>
                Ui("Fagomson SSH Server Manager обнаружен", "Fagomson SSH Server Manager detected"),
            _ => Ui("Управление SSH-ключами", "SSH key management")
        };
        PanelKeyPolicyText.Text = _profilePresenceChecking && _profilePresence == ServerProfilePresence.Unknown
            ? _panelKeyPolicy == PanelKeyPolicy.Unknown
                ? Ui("Проверяем, управляет ли ключами Fagomson SSH Server Manager, и ищем комплект к выдаче…",
                    "Checking whether Fagomson SSH Server Manager manages the keys and looking for a package…")
                : Ui("Проверяем наличие комплекта в папке выдачи…", "Checking the pickup folder for a package…")
            : reason;
    }

    private void ReportProfilePresence(bool enabled)
    {
        var signature = _profilePresence + "|" + _profilePresenceReason + "|" + enabled;
        if (_profilePresenceDiagnostic == signature) return;
        _profilePresenceDiagnostic = signature;
        // Log changes only; never include archive JSON, credentials or private-key data.
        ClientDiagnostics.Event("ssh.profile-package.presence", "profile", _profile.Id,
            "state", _profilePresence, "reason", _profilePresenceReason, "button_enabled", enabled,
            "connected", _session.IsConnected);
    }

    private static void DisposePresenceSftpLater(SftpClient sftp)
    {
        _ = Task.Run(() => { try { sftp.Dispose(); } catch { } });
    }

    private void ReleaseProfilePresenceSftp()
    {
        var sftp = _profilePresenceSftp;
        _profilePresenceSftp = null;
        if (sftp != null) DisposePresenceSftpLater(sftp);
    }

    protected override void OnClosed(EventArgs e)
    {
        _profilePresenceClosed = true;
        _profilePresenceEpoch++;
        _session.PropertyChanged -= ManagedSession_PropertyChanged;
        _profilePresenceTimer.Stop();
        _profilePresenceLifetime.Cancel();
        ReleaseProfilePresenceSftp();
        var pending = _profilePresenceTask ?? Task.CompletedTask;
        _ = pending.ContinueWith(_ => _profilePresenceLifetime.Dispose(), TaskScheduler.Default);
        base.OnClosed(e);
    }
}
