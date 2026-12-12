using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class SshKnownInstallationsWindow : Window
{
    private readonly List<ConnectionProfile> _profiles;
    private readonly SshKeyRecord _key;
    private SshKeyCatalogDocument _catalog;
    private readonly Action<InstallationCleanupResult, ConnectionProfile> _changed;
    private readonly DispatcherTimer _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
    private CancellationTokenSource? _operation;
    private InstallationPasswordProof? _proof;
    private string _verifiedPassword = "";
    private bool _busy;
    private bool _closeRequested;

    internal SshKnownInstallationsWindow(IEnumerable<ConnectionProfile> profiles, SshKeyCatalogDocument catalog,
        SshKeyRecord key, string? selectedInstallation, Action<InstallationCleanupResult, ConnectionProfile> changed)
    {
        _profiles = profiles.ToList(); _catalog = catalog; _key = key; _changed = changed;
        InitializeComponent();
        ApplyLanguage();
        InstallationBox.ItemsSource = _catalog.Deployments.Where(d => d.KeyId == key.Id).OrderByDescending(d => d.InstalledUtc).ToList();
        InstallationBox.SelectedItem = _catalog.Deployments.FirstOrDefault(d => d.KeyId == key.Id && d.Id == selectedInstallation);
        if (InstallationBox.SelectedItem == null) InstallationBox.SelectedIndex = 0;
        _timer.Tick += (_, _) => UpdateButtons();
        _timer.Start();
        LocalizationService.LanguageChanged += LanguageChanged;
        Closed += (_, _) => { _timer.Stop(); LocalizationService.LanguageChanged -= LanguageChanged; _verifiedPassword = ""; PasswordBox.Clear(); };
    }

    private SshKeyDeploymentRecord? SelectedInstallation => InstallationBox.SelectedItem as SshKeyDeploymentRecord;
    private ConnectionProfile? SelectedProfile => _profiles.FirstOrDefault(p => p.Id == SelectedInstallation?.ProfileId);
    private static string Ui(string ru, string en) => LocalizationService.IsEnglish ? en : ru;

    private void LanguageChanged(object? sender, EventArgs e) { ApplyLanguage(); UpdateButtons(); }
    private void ApplyLanguage()
    {
        Title = HeadingText.Text = Ui("Управление известными установками", "Manage known installations");
        SubheadingText.Text = Ui("Безопасная очистка устаревшей привязки", "Safely clear an obsolete installation reference");
        InstallationLabel.Text = Ui("Известная установка", "Known installation");
        AccessLabel.Text = Ui("Проверка запасного входа", "Verify fallback access");
        PasswordHint.Text = Ui("Оставьте поле пустым, чтобы проверить пароль из профиля, или введите пароль SSH. Новый пароль не сохраняется на диск.",
            "Leave blank to check the profile password, or enter the SSH password. A newly entered password is not saved to disk.");
        VerifyButton.Content = Ui("Проверить парольный доступ", "Verify password access");
        ConfirmationText.Text = Ui("Подтверждаю: сервер переустановлен и настроен с новыми ключами; сведения о выбранной прежней установке больше не нужны.",
            "I confirm that the server was reinstalled and configured with new keys; the selected previous installation record is no longer needed.");
        SafetyText.Text = Ui("Очищается только выбранная привязка. Файлы ключей, серверные настройки и другие профили не изменяются. Это не отзыв доступа.",
            "Only the selected reference is cleared. Key files, server settings and other profiles are unchanged. This does not revoke access.");
        CloseButton.Content = Ui("Закрыть", "Close"); ClearButton.Content = Ui("Очистить сведения", "Clear records");
    }

    private void InstallationChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsInitialized) return;
        PasswordBox.Clear(); ConfirmCheck.IsChecked = false; ResultText.Text = "";
        InvalidateProof();
        var deployment = SelectedInstallation;
        var profile = SelectedProfile;
        ProfileText.Text = Ui("Профиль: ", "Profile: ") + (profile?.Name ?? deployment?.ProfileName ?? "-");
        KeyText.Text = Ui("Ключ: ", "Key: ") + _key.Name;
        FingerprintText.Text = _key.Fingerprint;
        RecordedStateText.Text = deployment == null ? Ui("Известных установок больше нет.", "No known installations remain.")
            : Ui("Сведения от ", "Record dated ") + deployment.InstalledUtc.ToLocalTime().ToString("g") +
              Ui(". Наличие ключа на сервере сейчас не подтверждено.", ". Current key presence on the server is not confirmed.");
        if (deployment != null && profile == null)
            AccessStateText.Text = Ui("Связанный профиль не найден. Без него проверка и очистка недоступны.", "The linked profile was not found. Verification and cleanup are unavailable.");
        UpdateButtons();
    }

    private void PasswordChanged(object sender, RoutedEventArgs e) { if (IsInitialized) InvalidateProof(); }
    private void ConfirmationChanged(object sender, RoutedEventArgs e) { if (IsInitialized) UpdateButtons(); }
    private void InvalidateProof()
    {
        _proof = null; _verifiedPassword = "";
        AccessStateText.Text = Ui("Доступ не проверен. Очистка заблокирована.", "Access is unverified. Cleanup is blocked.");
        AccessStateText.Foreground = Brushes.DarkGoldenrod;
        UpdateButtons();
    }

    private bool HasCurrentProof()
    {
        return _proof != null && _proof.IsFresh && SelectedProfile != null && SelectedInstallation != null &&
            _proof.Scope == KnownInstallationCleanupService.Scope(SelectedProfile, SelectedInstallation);
    }

    private void UpdateButtons()
    {
        if (!IsInitialized) return;
        var hasTarget = SelectedProfile != null && SelectedInstallation != null;
        InstallationBox.IsEnabled = !_busy;
        PasswordBox.IsEnabled = !_busy && hasTarget;
        ConfirmCheck.IsEnabled = !_busy && hasTarget;
        VerifyButton.IsEnabled = !_busy && hasTarget;
        ClearButton.IsEnabled = !_busy && hasTarget && HasCurrentProof() && ConfirmCheck.IsChecked == true;
        ClearButton.ToolTip = Ui("Нужны свежая проверка парольного входа и подтверждение очистки. Перед сохранением вход проверяется повторно.",
            "A fresh password check and cleanup confirmation are required. Authentication is checked again before saving.");
        if (!_busy && _proof != null && !HasCurrentProof())
        {
            _proof = null; _verifiedPassword = "";
            AccessStateText.Text = Ui("Проверка устарела или профиль изменился. Проверьте парольный вход повторно.", "Verification expired or the profile changed. Verify password access again.");
            AccessStateText.Foreground = Brushes.DarkGoldenrod;
        }
    }

    private async void Verify_Click(object sender, RoutedEventArgs e)
    {
        var profile = SelectedProfile; var deployment = SelectedInstallation;
        if (_busy || profile == null || deployment == null) return;
        var password = string.IsNullOrEmpty(PasswordBox.Password) ? KnownInstallationCleanupService.ReadSavedPassword(profile) : PasswordBox.Password;
        InvalidateProof();
        await RunAsync(async token =>
        {
            AccessStateText.Text = Ui("Проверяем отдельное подключение по паролю...", "Checking an independent password connection...");
            _proof = await KnownInstallationCleanupService.VerifyPasswordAsync(profile, deployment, password, token);
            _verifiedPassword = password;
            AccessStateText.Text = Ui("Парольный вход подтверждён: ", "Password access confirmed: ") + _proof.Address + ":" + profile.SshPort +
                "  |  " + _proof.VerifiedUtc.ToLocalTime().ToString("T") + "\n" + _proof.HostFingerprint;
            AccessStateText.Foreground = Brushes.SeaGreen;
        });
    }

    private async void Clear_Click(object sender, RoutedEventArgs e)
    {
        var profile = SelectedProfile; var deployment = SelectedInstallation; var proof = _proof;
        if (_busy || profile == null || deployment == null || proof == null || !HasCurrentProof() || ConfirmCheck.IsChecked != true) return;
        if(MessageBox.Show(this,Ui("Очистить только выбранную устаревшую привязку? Ключ на сервере не отзывается, локальный файл ключа не удаляется. Перед сохранением парольный вход будет проверен ещё раз.",
            "Clear only the selected obsolete reference? This does not revoke the server key or delete the local key file. Password access will be verified again before saving.")+
            "\n\n"+profile.Name+"\n"+deployment.Username+"@"+deployment.Host+":"+deployment.Port+"\n"+_key.Fingerprint,
            Ui("Подтверждение очистки","Confirm cleanup"),MessageBoxButton.YesNo,MessageBoxImage.Warning)!=MessageBoxResult.Yes)return;
        var password = _verifiedPassword;
        await RunAsync(async token =>
        {
            AccessStateText.Text = Ui("Повторно проверяем парольный вход перед очисткой...", "Rechecking password authentication before cleanup...");
            var result = await KnownInstallationCleanupService.ClearAsync(profile, deployment, password, proof, token);
            _catalog = result.Catalog;
            _changed(result, profile);
            InstallationBox.ItemsSource = _catalog.Deployments.Where(d => d.KeyId == _key.Id).OrderByDescending(d => d.InstalledUtc).ToList();
            InstallationBox.SelectedIndex = 0;
            PasswordBox.Clear(); _proof = null; _verifiedPassword = ""; ConfirmCheck.IsChecked = false;
            ResultText.Text = Ui("Устаревшая привязка удалена. Новый ключ можно создать в управлении SSH профиля. Файлы ключей и настройки сервера не изменены. Ненужный локальный ключ можно отдельно удалить в хранилище после отвязки всех использующих его профилей. Это не удалит оставшуюся серверную запись.\nРезервная копия сведений: ",
                "The obsolete reference was cleared. Create a new key in the profile SSH access settings. Key files and server settings are unchanged. An unused local key can be deleted separately from key storage after unlinking its profiles. This will not remove a remaining server entry.\nRecord backup: ") + result.BackupDirectory;
        });
    }

    private async Task RunAsync(Func<CancellationToken, Task> action)
    {
        _busy = true; _operation = new CancellationTokenSource(); UpdateButtons();
        try { await action(_operation.Token); }
        catch (OperationCanceledException)
        {
            InvalidateProof();
            AccessStateText.Text = Ui("Проверка отменена. Очистка не выполнена.", "Verification cancelled. Cleanup was not performed.");
        }
        catch (Exception ex)
        {
            InvalidateProof();
            // No command line, passwords or remote diagnostic output is included.
            AccessStateText.Text = ex.Message;
            AccessStateText.Foreground = Brushes.Firebrick;
        }
        finally
        {
            _operation.Dispose(); _operation = null; _busy = false; UpdateButtons();
            if (_closeRequested) Close();
        }
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();
    protected override void OnClosing(CancelEventArgs e)
    {
        if (_busy) { _closeRequested = true; _operation?.Cancel(); e.Cancel = true; }
        base.OnClosing(e);
    }
}
