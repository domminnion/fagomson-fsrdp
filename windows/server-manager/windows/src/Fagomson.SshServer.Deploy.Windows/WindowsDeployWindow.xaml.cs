using Fagomson.SshServer.Deploy.Core;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Localization;
using Fagomson.SshServer.Deploy.Windows.Models;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace Fagomson.SshServer.Deploy.Windows;

public partial class WindowsDeployWindow : Window
{
    private readonly FrameworkElement[] _panels;
    private readonly bool _userProvisioningOnly;
    private WindowsDeploymentResult? _result;
    private Services.OpenSshInstallationState? _existingOpenSsh;
    private readonly bool _createAccountMode;
    private readonly bool _isPanelOwner;
    private bool DelegatedServerView => !_userProvisioningOnly && !_isPanelOwner;
    internal bool StartInUserPanel { get; init; }
    private readonly PackageDeliveryChoice? _deploymentDelivery;
    private string _existingAccountUserName = string.Empty;
    private bool _updatingSuggestedUserName;
    private bool _userNameManuallyEdited;
    private UiResponsivenessDiagnostics? _uiDiagnostics;
    private int _step;
    private bool _syncingLanguage;
    private bool? _passwordAuthenticationEnabled;
    private readonly DispatcherTimer _stateSynchronizationTimer;
    private bool _stateSynchronizationInProgress;
    private bool _stateVerificationInProgress;
    private bool _installationStateReady;
    private bool _initializationInProgress;
    private bool _windowClosed;
    private bool _initialAccountOfferHandled;
    private bool _cleanupStartupComplete;
    private bool _cleanupResumeInProgress;
    private readonly DispatcherTimer _cleanupResumeTimer = new() { Interval = TimeSpan.FromMilliseconds(500) };
    private int _deploymentPortCheckVersion;
    private DateTimeOffset? _stateVerifiedAt;
    private string? _stateVerificationError;

    internal int? KnownOpenSshConfiguredPort =>
        _existingOpenSsh is { CanManage: true, ConfiguredPort: >= 1 and <= 65535 }
            ? _existingOpenSsh.ConfiguredPort : null;

    public WindowsDeployWindow() : this(false)
    {
    }

    internal WindowsDeployWindow(bool userProvisioningOnly) : this(userProvisioningOnly, Services.WindowsManagerOwnership.Inspect())
    {
    }

    internal WindowsDeployWindow(bool userProvisioningOnly, Services.WindowsOwnershipSnapshot authority)
    {
        _isPanelOwner = Services.WindowsManagerOwnership.RequireRole(authority, ownerOnly: false).Role == Services.WindowsPanelRole.Owner;
        _userProvisioningOnly = userProvisioningOnly;
        _createAccountMode = userProvisioningOnly;
        InitializeComponent();
        if (!userProvisioningOnly)
        {
            _deploymentDelivery = new PackageDeliveryChoice();
            DeploymentDeliveryPanel.Content = _deploymentDelivery;
            DeploymentDeliveryPanel.Visibility = Visibility.Visible;
        }
        AdministratorCopyCheck.IsChecked = _createAccountMode;
        UserNameInput.TextChanged += UserNameInput_TextChanged;
        SshPortInput.TextChanged += SshPortInput_TextChanged;
        NewUserRoleSelector.SelectionChanged += NewUserRoleSelector_SelectionChanged;
        ConfigureDiagnostics();
        PreviewKeyDown += (_, _) => _uiDiagnostics?.MarkInput();
        _stateSynchronizationTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
        _stateSynchronizationTimer.Tick += StateSynchronizationTimer_Tick;
        Title = userProvisioningOnly
            ? DeployLanguage.Text("Пользователи и ключи | ", "Users and keys | ") + DeployBuildInfo.DisplayVersion
            : DeployBuildInfo.WindowTitle;
        var defaultDisplayName = Environment.MachineName;
        DisplayNameInput.Text = defaultDisplayName;
        PlanTitle.Text = defaultDisplayName;
        _panels = [SettingsPanel, PlanPanel, ResultPanel];
        ConfigureLanguageSelector();
        InitializeExistingUserSelector();
        if (_userProvisioningOnly)
        {
            StepPlanItem.Visibility = Visibility.Collapsed;
            StepReadyItem.Visibility = Visibility.Collapsed;
            SnapshotCheck.Content = DeployLanguage.Text(
                "Резервный доступ сохранён. Разрешаю создать пользователя и изменить только его ключи.",
                "Recovery access is available. Allow creating the user and changing only this user's keys.");
        }
        ShowStep(0);
        Loaded += (_, _) =>
        {
            UiLocalizer.Apply(this);
        };
        Activated += async (_, _) =>
        {
            if (!_installationStateReady) return;
            UpdateAccountModeUi();
            ProgramSettingsButton.ToolTip = Services.WindowsManagerAlertService.Status;
            await SynchronizeManagerStateAsync();
            await UpdateCleanupSummaryAsync();
            if (_step == 0) await RefreshDeploymentPortStatusAsync();
        };
        Closed += (_, _) =>
        {
            _windowClosed = true;
            _stateSynchronizationTimer.Stop();
            _cleanupResumeTimer.Stop();
            KeyPassphraseEditor.Clear();
            _uiDiagnostics?.Dispose();
        };
        NextButton.IsEnabled = false;
        ShowStartupState();
        ContentRendered += InitializeInstallationStateAsync;
        _cleanupResumeTimer.Tick += ResumeProfileCleanupWhenReady;
    }

    private async void StateSynchronizationTimer_Tick(object? sender, EventArgs e) =>
        await SynchronizeManagerStateAsync();

    private async Task SynchronizeManagerStateAsync()
    {
        if (!_installationStateReady || _userProvisioningOnly || _stateSynchronizationInProgress ||
            !IsLoaded || !IsVisible || !IsEnabled ||
            !LanguageSelector.IsEnabled || _existingOpenSsh is null) return;
        _stateSynchronizationInProgress = true;
        try
        {
            var snapshot = await Task.Run(() =>
            {
                var openSsh = Services.WindowsOpenSshInstallationProbe.Inspect();
                var passwordAuthentication = Services.WindowsOpenSshInstallationProbe.ReadPasswordAuthentication(openSsh);
                return (OpenSsh: openSsh, PasswordAuthentication: passwordAuthentication);
            });
            if (!IsLoaded || !IsVisible || !IsEnabled) return;
            if (SameManagerState(_existingOpenSsh, snapshot.OpenSsh) &&
                _passwordAuthenticationEnabled == snapshot.PasswordAuthentication) return;
            ApplyInstalledServerPanel(snapshot.OpenSsh, snapshot.PasswordAuthentication);
            UiLocalizer.Apply(this);
        }
        catch
        {
            // Background synchronization must not interrupt the current workflow.
        }
        finally
        {
            _stateSynchronizationInProgress = false;
        }
    }

    private static bool SameManagerState(Services.OpenSshInstallationState current, Services.OpenSshInstallationState detected) =>
        current.Kind == detected.Kind && current.Diagnostic == detected.Diagnostic &&
        current.IsDetected == detected.IsDetected &&
        current.IsManagedByDeploy == detected.IsManagedByDeploy &&
        current.ConfiguredPort == detected.ConfiguredPort &&
        string.Equals(current.ServicePath, detected.ServicePath, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(current.Source, detected.Source, StringComparison.Ordinal);

    private void ConfigureDiagnostics()
    {
        _uiDiagnostics?.Dispose();
        _uiDiagnostics = Services.WindowsManagerSettingsStore.Current.LoggingEnabled
            ? UiResponsivenessDiagnostics.Start(DeployBuildInfo.DisplayVersion,
                action => Dispatcher.BeginInvoke(action, DispatcherPriority.Render),
                action => Dispatcher.BeginInvoke(action, DispatcherPriority.Background))
            : null;
    }

    private void Documentation_Click(object sender, RoutedEventArgs e)
    {
        if (!LanguageSelector.IsEnabled || _stateVerificationInProgress) return;
        new ManagerDocumentationWindow { Owner = this }.ShowDialog();
    }

    private void StartupSettings_Click(object sender, RoutedEventArgs e)
    {
        if (_userProvisioningOnly || _windowClosed) return;
        new ProgramSettingsWindow { Owner = this }.ShowDialog();
    }

    private void ProgramSettings_Click(object sender, RoutedEventArgs e)
    {
        if (!LanguageSelector.IsEnabled || _stateVerificationInProgress) return;
        if (new ProgramSettingsWindow { Owner = this }.ShowDialog() != true) return;
        ConfigureDiagnostics();
        ConfigureLanguageSelector();
        UpdateAccountModeUi();
        if (_existingOpenSsh is not null) ApplyInstalledServerPanel(_existingOpenSsh);
        if (_result is not null) PopulateResult(_result);
        ApplyUserProvisioningText();
        ProgramSettingsButton.ToolTip = Services.WindowsManagerAlertService.Status;
    }

    private void ConfigureLanguageSelector()
    {
        ProfileCleanupButton.Content = DeployLanguage.Text("Очистка профилей", "Profile cleanup");
        ProfileCleanupButton.Visibility = Visibility.Collapsed;
        StartupCleanupButton.Content = DeployLanguage.Text("Настройки...", "Settings...");
        StartupCleanupButton.Visibility = _userProvisioningOnly ? Visibility.Collapsed : Visibility.Visible;
        DocumentationButton.Content = DeployLanguage.Text("Документация", "Documentation");
        ProgramSettingsButton.Content = DeployLanguage.Text("Настройки...", "Settings...");
        AdminPanelButtonTitle.Text = DeployLanguage.Text("Панель администратора", "Administrator panel");
        AdminPanelButtonDescription.Text = DeployLanguage.Text(
            "Управление пользователями, ключами, доступом и сеансами",
            "Manage users, keys, access and sessions");
        _syncingLanguage = true;
        LanguageSelector.SelectedIndex = DeployLanguage.Current == DeployLanguageKind.Russian ? 0 : 1;
        _syncingLanguage = false;
        LanguageSelector.ToolTip = DeployLanguage.Text(
            "Язык нельзя изменить во время выполнения операции.",
            "The language cannot be changed while an operation is running.");
        UiLocalizer.Apply(this);
        ApplyUserProvisioningText();
    }

    private void LanguageSelector_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_syncingLanguage || LanguageSelector.SelectedIndex < 0)
        {
            return;
        }

        DeployLanguage.SetLanguage(
            LanguageSelector.SelectedIndex == 0
                ? DeployLanguageKind.Russian
                : DeployLanguageKind.English);
        LanguageSelector.ToolTip = DeployLanguage.Text(
            "Язык нельзя изменить во время выполнения операции.",
            "The language cannot be changed while an operation is running.");
        UiLocalizer.Apply(this);
        UpdateAccountModeUi();
        ApplyUserProvisioningText();
        if (_existingOpenSsh is not null)
        {
            ApplyInstalledServerPanel(_existingOpenSsh);
        }
        if (_result is not null)
        {
            PopulateResult(_result);
        }
    }

    private void InitializeExistingUserSelector()
    {
        try
        {
            var preferredUser = ExistingUserSelector.SelectedItem as string ?? _existingAccountUserName;
            var users = Services.WindowsAccountService.GetUsersWithReadyProfiles();
            if (DelegatedServerView)
                users = users.Where(name => Services.WindowsManagerOwnership.CanManageAccount(
                    Services.WindowsAccountService.GetAccountSid(name))).ToArray();
            ExistingUserSelector.SelectedIndex = -1;
            ExistingUserSelector.Text = string.Empty;
            _existingAccountUserName = string.Empty;
            ExistingUserSelector.ItemsSource = users;
            var currentUser = Services.WindowsAccountService.GetInteractiveUserName();
            var selectedUser = users.FirstOrDefault(user =>
                string.Equals(user, preferredUser, StringComparison.OrdinalIgnoreCase))
                ?? users.FirstOrDefault(user => string.Equals(user, currentUser, StringComparison.OrdinalIgnoreCase));
            if (selectedUser is not null)
            {
                ExistingUserSelector.SelectedItem = selectedUser;
                _existingAccountUserName = selectedUser;
            }
        }
        catch (Exception exception)
        {
            ExistingUserSelector.ItemsSource = Array.Empty<string>();
            ExistingUserSelector.Text = string.Empty;
            _existingAccountUserName = string.Empty;
            ExistingUserSelector.ToolTip = DeployLanguage.Text(
                "Не удалось получить список готовых профилей: " + exception.Message,
                "Could not read the prepared profile list: " + exception.Message);
        }

        UpdateAccountModeUi();
    }

    private void ExistingUserSelector_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (ExistingUserSelector.SelectedItem is string userName)
        {
            _existingAccountUserName = userName;
        }
        UpdateAccountModeUi();
    }

    private string GetSelectedUserName() => _createAccountMode
        ? UserNameInput.Text.Trim()
        : (ExistingUserSelector.SelectedItem as string)?.Trim() ?? string.Empty;

    private void ShowValidationNotice(string message)
    {
        ValidationNoticeText.Text = message;
        ValidationNotice.Visibility = Visibility.Visible;
    }

    private void ClearValidationNotice()
    {
        ValidationNoticeText.Text = string.Empty;
        ValidationNotice.Visibility = Visibility.Collapsed;
    }

    private void UpdateAccountModeUi()
    {
        if (UserNameInput is null || ExistingUserSelector is null || PasswordConfirmPanel is null ||
            PasswordLabel is null || PasswordHintText is null || ExistingUserHintText is null ||
            NewUserRolePanel is null || UserSelectionLabel is null || DeploymentPortStatusPanel is null)
            return;

        DeploymentPortStatusPanel.Visibility = !_userProvisioningOnly && _step == 0 &&
            _existingOpenSsh is { IsDetected: false } ? Visibility.Visible : Visibility.Collapsed;
        HideUserLifecycleActions();
        KeyPassphraseEditor.Visibility = !_userProvisioningOnly && _existingOpenSsh?.IsDetected == true
            ? Visibility.Collapsed : Visibility.Visible;
        var createAccount = _userProvisioningOnly && _createAccountMode;
        var userName = GetSelectedUserName();
        var readyProfile = !createAccount && Services.WindowsAccountService.HasReadyUserProfile(userName);
        UserNameInput.Visibility = createAccount ? Visibility.Visible : Visibility.Collapsed;
        ExistingUserSelector.Visibility = createAccount ? Visibility.Collapsed : Visibility.Visible;
        ExistingUserHintText.Visibility = createAccount ? Visibility.Collapsed : Visibility.Visible;
        PasswordEntryPanel.Visibility = createAccount ? Visibility.Visible : Visibility.Collapsed;
        PasswordConfirmPanel.Visibility = createAccount ? Visibility.Visible : Visibility.Collapsed;
        NewUserRolePanel.Visibility = createAccount ? Visibility.Visible : Visibility.Collapsed;
        AdministratorCopyPanel.Visibility = createAccount ? Visibility.Visible : Visibility.Collapsed;
        if (!createAccount) AdministratorCopyCheck.IsChecked = false;
        AdministratorCopyLabel.Text = DeployLanguage.Text(
            "Сохранить копию комплекта в хранилище администратора", "Keep a package copy in the administrator vault");
        AdministratorCopyHint.Text = DeployLanguage.Text(
            "Тот же ZIP и ключ, без второго выпуска. После получения клиентом копия администратора останется для повторной отправки. Снимите галочку, чтобы сохранить комплект только в папке выдачи.",
            "The same ZIP and key, without issuing another key. Client retrieval leaves the administrator copy available for resending. Uncheck to keep the package only in the transfer folder.");
        // User, password and confirmation remain in consecutive full-width rows.
        UserSelectionLabel.Text = createAccount
            ? DeployLanguage.Text("Имя нового пользователя", "New user name")
            : DeployLanguage.Text("Пользователь первоначального доступа", "Initial access user");
        NewUserRoleLabel.Text = DeployLanguage.Text("Права нового пользователя", "New user permissions");
        StandardUserRoleItem.Content = DeployLanguage.Text("Обычный пользователь", "Standard user");
        AdministratorRoleItem.Content = DeployLanguage.Text("Администратор", "Administrator");
        NewUserRoleHint.Text = DeployLanguage.Text(
            "Обычный пользователь: SSH и разрешённый системой RDP без административных прав. Администратор: полный доступ к системе.",
            "Standard user: SSH and RDP allowed by system policy, without administrative privileges. Administrator: full system access.");
        PasswordLabel.Text = DeployLanguage.Text("Пароль", "Password");

        if (!_userProvisioningOnly && _existingOpenSsh?.IsDetected == true)
            return;

        if (createAccount)
        {
            PasswordHintText.Text = DeployLanguage.Text(
                "Задайте первоначальный пароль новой учётной записи. Мастер не сохраняет его и не записывает в журнал.",
                "Set the new account's initial password. The manager does not save it or write it to the log.");
            return;
        }

        PasswordInput.Clear();
        PasswordConfirmInput.Clear();
        ExistingUserHintText.Text = ExistingUserSelector.Items.Count > 0
            ? DeployLanguage.Text(
                "Выберите существующего администратора с готовым профилем Windows. Его пароль и права не изменяются.",
                "Select an existing administrator with a prepared Windows profile. The password and permissions are unchanged.")
            : DeployLanguage.Text(
                "Готовые профили Windows не найдены. Войдите в систему нужной учётной записью и снова откройте менеджер.",
                "No prepared Windows profiles were found. Sign in locally with the intended account, then reopen the manager.");
        PasswordHintText.Text = readyProfile
            ? DeployLanguage.Text(
                "Для выбранного пользователя будет подготовлен ключевой комплект. Новая учётная запись не создаётся, текущий пароль не запрашивается и не изменяется.",
                "A key package will be prepared for the selected user. No account is created; the current password is neither requested nor changed.")
            : DeployLanguage.Text("Выберите пользователя из списка.", "Select a user from the list.");
    }

    private void UserNameInput_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_updatingSuggestedUserName) _userNameManuallyEdited = true;
    }

    private void NewUserRoleSelector_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_createAccountMode || _userNameManuallyEdited || NewUserRoleSelector.SelectedIndex < 0) return;
        _updatingSuggestedUserName = true;
        try
        {
            UserNameInput.Text = NewUserRoleSelector.SelectedIndex == 1 ? "fsrdp-admin" : "fsrdp-user";
        }
        finally { _updatingSuggestedUserName = false; }
    }

    private void HideUserLifecycleActions()
    {
        if (ExistingUserActionsPanel is null || RevokeUserAccessButton is null ||
            DeleteManagedUserButton is null || ExistingUserActionsStatus is null) return;
        ExistingUserActionsPanel.Visibility = Visibility.Collapsed;
        RevokeUserAccessButton.IsEnabled = false;
        DeleteManagedUserButton.IsEnabled = false;
        ExistingUserActionsStatus.Text = string.Empty;
    }

    private bool IsUserLifecycleContext =>
        _userProvisioningOnly && _step == 0 && !_createAccountMode;

    private void UpdateUserLifecycleActions(string userName)
    {
        HideUserLifecycleActions();
        if (!IsUserLifecycleContext || string.IsNullOrWhiteSpace(userName) ||
            ExistingUserActionsPanel is null) return;

        try
        {
            var status = Services.WindowsUserLifecycleService.Inspect(userName);
            if (!status.Exists) return;
            ExistingUserActionsPanel.Visibility = Visibility.Visible;
            RevokeUserAccessButton.IsEnabled = true;
            DeleteManagedUserButton.IsEnabled = status.Managed;
            ExistingUserActionsStatus.Text = status.Managed
                ? DeployLanguage.Text("Учётная запись находится под управлением панели. Доступны отзыв ключей и полное удаление.", "The account is managed by the panel. Key revocation and complete removal are available.")
                : DeployLanguage.Text("Существующая локальная учётная запись: доступны выпуск комплекта и отзыв FSRDP-доступа; удаление учётной записи запрещено.", "Existing local account: package issuance and FSRDP access revocation are available; account deletion is disabled.");
        }
        catch
        {
            // Unknown account state must never leave destructive actions available.
            HideUserLifecycleActions();
        }
    }

    private bool CanRunUserLifecycleAction(string userName, bool requireManagerCreated)
    {
        if (!IsUserLifecycleContext || string.IsNullOrWhiteSpace(userName))
        {
            HideUserLifecycleActions();
            return false;
        }
        var status = Services.WindowsUserLifecycleService.Inspect(userName);
        if (status.Exists && (!requireManagerCreated || status.Managed)) return true;
        UpdateUserLifecycleActions(userName);
        return false;
    }

    private bool ConfirmLegacySharedKeyMigration(string userName)
    {
        var status = Services.WindowsUserLifecycleService.Inspect(userName);
        if (!status.Administrator || status.UnregisteredSharedKeyCount == 0)
        {
            return false;
        }

        BrandedMessageBox.Show(
            this,
            $"В общем файле администраторов найдено старых FSRDP-ключей без привязки к SID: {status.UnregisteredSharedKeyCount}." +
            Environment.NewLine + Environment.NewLine +
            "Стабилизационная сборка не удаляет и не перепривязывает эти общие ключи. Для выбранной учётной записи операция будет выполнена только над явно зарегистрированными ключами.",
            "Старые общие ключи сохранены",
            MessageBoxButton.OK,
            MessageBoxImage.Information);
        return false;
    }

    private void RevokeUserAccess_Click(object sender, RoutedEventArgs e)
    {
        var userName = GetSelectedUserName();
        try
        {
            if (!CanRunUserLifecycleAction(userName, requireManagerCreated: false)) return;
            var migrateLegacy = ConfirmLegacySharedKeyMigration(userName);
            if (BrandedMessageBox.Show(this,
                    $"Отозвать все управляемые FSRDP-ключи пользователя {userName}? Учётная запись и ручные SSH-ключи сохранятся.",
                    "Отзыв FSRDP-доступа", MessageBoxButton.YesNo, MessageBoxImage.Warning,
                    MessageBoxResult.No) != MessageBoxResult.Yes) return;
            var result = Services.WindowsUserLifecycleService.RevokeAccess(userName, migrateLegacy);
            BrandedMessageBox.Show(this,
                $"FSRDP-доступ отозван. Удалено ключей: {result.RemovedKeyCount}.",
                "Доступ отозван", MessageBoxButton.OK, MessageBoxImage.Information);
            UpdateUserLifecycleActions(userName);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception exception)
        {
            BrandedMessageBox.Show(this, exception.Message, "Отзыв остановлен",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally
        {
            UpdateUserLifecycleActions(GetSelectedUserName());
        }
    }

    private async void DeleteManagedUser_Click(object sender, RoutedEventArgs e)
    {
        var userName = GetSelectedUserName();
        try
        {
            if (!CanRunUserLifecycleAction(userName, requireManagerCreated: true)) return;
            var sid = Services.WindowsAccountService.GetAccountSid(userName);
            var profile = Services.WindowsAccountService.GetProfileDirectory(userName);
            var options = new UserDeletionOptionsWindow(userName, profile) { Owner = this };
            if (options.ShowDialog() != true) return;
            var deleteData = options.DeleteProfileData;
            IsEnabled = false;
            var progress = new Progress<string>(message =>
            {
                if (IsLoaded && !IsEnabled) ExistingUserActionsStatus.Text = message;
            });
            var result = await Task.Run(() => Services.WindowsUserLifecycleService.DeleteManagedUser(
                userName, false, sid, deleteProfileData: deleteData, cleanupProgress: progress));
            IsEnabled = true;
            BrandedMessageBox.Show(this, Services.WindowsUserLifecycleService.DescribeDeletion(result),
                DeployLanguage.Text("Результат удаления", "Deletion result"), MessageBoxButton.OK,
                result.Warnings.Count == 0 ? MessageBoxImage.Information : MessageBoxImage.Warning);
            InitializeExistingUserSelector();
        }
        catch (Exception exception)
        {
            IsEnabled = true;
            var report = Services.WindowsManagerCrashLog.WriteOperationFailure("account.delete", exception);
            BrandedMessageBox.Show(this, exception.Message + (report.Length == 0 ? "" : Environment.NewLine +
                DeployLanguage.Text("Диагностический отчёт: ", "Diagnostic report: ") + report),
                DeployLanguage.Text("Удаление остановлено", "Deletion stopped"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally
        {
            IsEnabled = true;
            UpdateUserLifecycleActions(GetSelectedUserName());
        }
    }

    private void Next_Click(object sender, RoutedEventArgs e)
    {
        if (_step == 0)
        {
            if (!CheckDeploymentPortBeforeAction() || !ValidateSettings())
            {
                return;
            }

            if (_userProvisioningOnly)
            {
                RunDeployment();
            }
            else
            {
                UpdatePlan();
                ShowStep(1);
            }
            return;
        }

        if (_step == 1)
        {
            RunDeployment();
            return;
        }

        if (!_userProvisioningOnly)
        {
            try
            {
                UpdateInstalledServerPanel();
                ShowStep(0);
            }
            catch (Exception exception)
            {
                BrandedMessageBox.Show(this, exception.Message,
                    DeployLanguage.Text("Управление сервером", "Server management"),
                    MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            return;
        }
        Close();
    }

    private void Back_Click(object sender, RoutedEventArgs e)
    {
        if (_step == 2 || _userProvisioningOnly && _step == 0)
        {
            Close();
            return;
        }
        if (_step > 0 && _step < 2)
        {
            ShowStep(_step - 1);
        }
    }

    private void ShowStep(int step)
    {
        _step = step;
        for (var index = 0; index < _panels.Length; index++)
        {
            _panels[index].Visibility = index == step ? Visibility.Visible : Visibility.Collapsed;
        }

        UpdateWizardPresentation();
    }

    private void UpdateWizardPresentation()
    {
        var step = _step;
        StepsList.SelectedIndex = _userProvisioningOnly ? 0 : step;
        StepEyebrow.Text = _userProvisioningOnly ? "УПРАВЛЕНИЕ ПОЛЬЗОВАТЕЛЯМИ И КЛЮЧАМИ" : $"ШАГ {step + 1} ИЗ 3";
        StepTitle.Text = step switch
        {
            0 => DeployLanguage.Text("Первоначальный доступ", "Initial access"),
            1 => "Проверьте план установки",
            _ => "Сервер готов к подключению"
        };
        StepDescription.Text = step switch
        {
            0 => DeployLanguage.Text("Выберите действующего администратора. Мастер установит OpenSSH и подготовит ключевой комплект без создания учётной записи.", "Select an existing administrator. The manager will install OpenSSH and prepare a key package without creating an account."),
            1 => "После подтверждения начнутся реальные изменения Windows.",
            _ => DeployLanguage.Text("Импортируйте ключевой комплект в FSRDP. Для первоначального получения комплекта используется текущий пароль выбранного пользователя.", "Import the key package into FSRDP. Use the selected user's existing password to retrieve the initial package.")
        };
        BackButton.Visibility = _userProvisioningOnly && step == 2
            ? Visibility.Collapsed : Visibility.Visible;
        BackButton.IsEnabled = step is 1 or 2 || _userProvisioningOnly && step == 0;
        BackButton.Content = step == 2
            ? DeployLanguage.Text("Закрыть", "Close")
            : DeployLanguage.Text("Назад", "Back");
        NextButton.Content = step switch
        {
            1 => DeployLanguage.Text("Установить OpenSSH", "Install OpenSSH"),
            2 when !_userProvisioningOnly => DeployLanguage.Text(
                "Перейти к управлению сервером", "Go to server management"),
            2 => DeployLanguage.Text("Закрыть", "Close"),
            _ => DeployLanguage.Text("Продолжить", "Continue")
        };
        NextButton.IsEnabled = step == 2 || _existingOpenSsh is not null &&
            (_userProvisioningOnly ? _existingOpenSsh.CanManage : _existingOpenSsh.CanDeploy);
        NextButton.ToolTip = step == 2 ? null
            : _userProvisioningOnly && _existingOpenSsh?.IsDetected != true
                ? DeployLanguage.Text("OpenSSH Server не обнаружен.", "OpenSSH Server was not detected.")
                : !_userProvisioningOnly && _existingOpenSsh?.IsDetected == true
                    ? DeployLanguage.Text(
                        "Для существующего SSH доступны переустановка / обновление и отдельное удаление.",
                        "Existing SSH can be reinstalled / updated or uninstalled separately.")
                    : null;
        NextButton.Style = (Style)FindResource(!_userProvisioningOnly && step == 1 ? "DangerButton" : "PrimaryButton");
        ApplyInstalledManagementMode(!_userProvisioningOnly && step == 0 && _existingOpenSsh?.IsDetected == true);
        UiLocalizer.Apply(this);
        ApplyUserProvisioningText();
    }

    private async void InitializeInstallationStateAsync(object? sender, EventArgs e)
    {
        ContentRendered -= InitializeInstallationStateAsync;
        if (StartInUserPanel)
        {
            _initialAccountOfferHandled = true;
            OpenUserPanel(offerInitialTransition: _isPanelOwner);
        }
        if (_windowClosed) return;
        await LoadInstallationStateAsync();
        await UpdateCleanupSummaryAsync();
        _cleanupStartupComplete = true;
        if (_isPanelOwner && !_userProvisioningOnly && !_windowClosed)
        {
            try
            {
                if (Services.WindowsProfileCleanupResumeService.Requested) RequestCleanupResume();
            }
            catch (Exception error)
            {
                BrandedMessageBox.Show(this, error.Message, DeployLanguage.Text("Продолжение очистки", "Resume cleanup"),
                    MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }
    }

    internal void RequestCleanupResume()
    {
        if (!_isPanelOwner || _userProvisioningOnly || _windowClosed || _cleanupResumeInProgress) return;
        var existing = Application.Current.Windows.OfType<PendingProfileCleanupWindow>()
            .FirstOrDefault(window => window.IsVisible);
        if (existing is not null)
        {
            Services.WindowsManagerInstanceService.ActivateCurrentWindow();
            return;
        }
        // Only a pending resume starts this timer. An in-progress operation/modal dialog is never interrupted.
        _cleanupResumeTimer.Start();
    }

    private async void ResumeProfileCleanupWhenReady(object? sender, EventArgs e)
    {
        if (!_cleanupStartupComplete || _windowClosed || _cleanupResumeInProgress ||
            !IsVisible || !IsActive || !IsEnabled || !LanguageSelector.IsEnabled ||
            _stateVerificationInProgress || _initializationInProgress ||
            Application.Current.Windows.Cast<Window>().Any(window => window != this && window.IsVisible)) return;
        _cleanupResumeTimer.Stop();
        _cleanupResumeInProgress = true;
        LanguageSelector.IsEnabled = false;
        try
        {
            var pendingCount = await Task.Run(() => Services.WindowsProfileCleanupService.ReadPending().Count);
            if (_windowClosed) return;
            Services.WindowsProfileCleanupResumeService.Consume();
            if (pendingCount > 0) new PendingProfileCleanupWindow { Owner = this }.ShowDialog();
            await UpdateCleanupSummaryAsync();
        }
        catch (Exception error)
        {
            if (!_windowClosed)
                BrandedMessageBox.Show(this, error.Message, DeployLanguage.Text("Продолжение очистки", "Resume cleanup"),
                    MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally
        {
            _cleanupResumeInProgress = false;
            if (!_windowClosed) LanguageSelector.IsEnabled = true;
        }
    }

    private async void RetryStartup_Click(object sender, RoutedEventArgs e) =>
        await LoadInstallationStateAsync();

    private void CloseStartup_Click(object sender, RoutedEventArgs e) => Close();

    private void ShowStartupState(Exception? error = null, bool interfaceError = false)
    {
        StartupTitleText.Text = error is null
            ? DeployLanguage.Text("Определяем наличие OpenSSH...", "Detecting OpenSSH installation...")
            : interfaceError
                ? DeployLanguage.Text("Не удалось открыть интерфейс менеджера", "Could not open the manager interface")
                : DeployLanguage.Text("Не удалось определить наличие OpenSSH", "Could not determine whether OpenSSH is installed");
        StartupDetailsText.Text = error is null
            ? DeployLanguage.Text(
                "Определяем установленный сервер. Настройки и подключения не изменяются.",
                "Detecting the installed server. Settings and connections are not changed.")
            : (interfaceError
                ? DeployLanguage.Text(
                    "Результат обнаружения получен, но интерфейс не удалось подготовить. Это не ошибка SSH-сервера.",
                    "Detection completed, but the interface could not be prepared. This is not an SSH server error.")
                : DeployLanguage.Text(
                    "Не удалось прочитать сведения об установке. Повторите проверку или закройте менеджер.",
                    "Installation information could not be read. Retry the check or close the manager.")) +
                Environment.NewLine + Environment.NewLine + error.Message;
        StartupProgress.Visibility = error is null ? Visibility.Visible : Visibility.Collapsed;
        StartupProgress.IsIndeterminate = error is null;
        RetryStartupButton.Content = interfaceError
            ? DeployLanguage.Text("Повторить открытие", "Retry opening")
            : DeployLanguage.Text("Повторить проверку", "Retry check");
        RetryStartupButton.Visibility = error is null ? Visibility.Collapsed : Visibility.Visible;
        RetryStartupButton.IsEnabled = error is not null;
        CloseStartupButton.Content = DeployLanguage.Text("Закрыть", "Close");
    }

    private async Task LoadInstallationStateAsync()
    {
        if (_initializationInProgress || _installationStateReady || _windowClosed) return;
        _initializationInProgress = true;
        ShowStartupState();
        try
        {
            Services.OpenSshInstallationState openSsh;
            try
            {
                // Only the existing installation probe decides which view to open.
                openSsh = await Task.Run(Services.WindowsOpenSshInstallationProbe.Inspect);
            }
            catch (Exception exception)
            {
                if (!_windowClosed) ShowStartupState(exception);
                return;
            }
            if (_windowClosed) return;

            // This existing read populates a management control; it is not a startup gate.
            var passwordAuthentication = await Task.Run(() =>
            {
                try
                {
                    return !_userProvisioningOnly
                        ? Services.WindowsOpenSshInstallationProbe.ReadPasswordAuthentication(openSsh) : null;
                }
                catch
                {
                    return (bool?)null;
                }
            });
            if (_windowClosed) return;

            try
            {
                ApplyInstalledServerPanel(openSsh, passwordAuthentication);
                ShowStep(_step);

                // Reveal only the resolved view, after all of its controls have been updated.
                _installationStateReady = true;
                WorkflowRoot.IsEnabled = true;
                WorkflowRoot.Visibility = Visibility.Visible;
                StartupProgress.IsIndeterminate = false;
                StartupPanel.Visibility = Visibility.Collapsed;
                if (!_userProvisioningOnly) _stateSynchronizationTimer.Start();
                await RefreshDeploymentPortStatusAsync();
                if (openSsh.CanManage) _ = OfferInitialAccountsAsync(newServer: openSsh.IsManagedByDeploy);
            }
            catch (Exception exception)
            {
                _installationStateReady = false;
                _existingOpenSsh = null;
                NextButton.IsEnabled = false;
                _stateSynchronizationTimer.Stop();
                WorkflowRoot.IsEnabled = false;
                WorkflowRoot.Visibility = Visibility.Collapsed;
                StartupPanel.Visibility = Visibility.Visible;
                ShowStartupState(exception, interfaceError: true);
            }
        }
        finally
        {
            _initializationInProgress = false;
        }
    }

    private bool RequireInstallationForAction(bool management)
    {
        try
        {
            var current = Services.WindowsOpenSshInstallationProbe.Inspect();
            var allowed = management ? current.CanManage : current.CanDeploy;
            if (!allowed)
            {
                ApplyInstalledServerPanel(current);
                BrandedMessageBox.Show(this,
                    current.Diagnostic.Length > 0 ? current.Diagnostic : DeployLanguage.Text(
                        "Состояние установки изменилось. Обновите сведения перед продолжением.",
                        "The installation state changed. Refresh it before continuing."),
                    DeployLanguage.Text("OpenSSH", "OpenSSH"), MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            else _existingOpenSsh = current;
            return allowed;
        }
        catch (Exception error)
        {
            BrandedMessageBox.Show(this, error.Message, DeployLanguage.Text("Состояние OpenSSH", "OpenSSH state"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return false;
        }
    }

    private void InstallationRefresh_Click(object sender, RoutedEventArgs e)
    {
        try { UpdateInstalledServerPanel(); }
        catch (Exception error) { ShowValidationNotice(error.Message); }
    }

    private async void ProfileCleanup_Click(object sender, RoutedEventArgs e)
    {
        if (!_isPanelOwner || _userProvisioningOnly || _stateVerificationInProgress || !LanguageSelector.IsEnabled) return;
        LanguageSelector.IsEnabled = false;
        try { new PendingProfileCleanupWindow { Owner = this }.ShowDialog(); }
        catch (Exception error)
        {
            BrandedMessageBox.Show(this, error.Message, DeployLanguage.Text("Очистка профилей", "Profile cleanup"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally
        {
            LanguageSelector.IsEnabled = true;
            await UpdateCleanupSummaryAsync();
        }
    }

    private async Task UpdateCleanupSummaryAsync()
    {
        if (!_isPanelOwner || _userProvisioningOnly || _windowClosed) return;
        try
        {
            var count = await Task.Run(() => Services.WindowsProfileCleanupService.ReadPending().Count);
            if (_windowClosed) return;
            ProfileCleanupButton.Content = DeployLanguage.Text("Очистка профилей", "Profile cleanup") +
                (count > 0 ? " (" + count + ")" : Services.WindowsProfileCleanupService.HasNotices ? " *" : "");
            ProfileCleanupButton.ToolTip = DeployLanguage.Text(
                "Очередь ранее подтверждённого удаления, причины и продолжение после перезагрузки.",
                "Previously authorized deletion tasks, failure reasons and resume after restart.");
        }
        catch
        {
            ProfileCleanupButton.Content = DeployLanguage.Text("Очистка профилей (?)", "Profile cleanup (?)");
        }
    }

    private void UpdateInstalledServerPanel()
    {
        ApplyInstalledServerPanel(Services.WindowsOpenSshInstallationProbe.Inspect());
        UiLocalizer.Apply(this);
    }

    private void ApplyInstalledManagementMode(bool active)
    {
        // Installed-server status cannot turn a plan/result page into the management page.
        active = active && !_userProvisioningOnly && _step == 0;
        var deploymentFields = false;
        foreach (UIElement child in SettingsPanel.Children)
        {
            if (!deploymentFields && ContainsElement(child, DisplayNameInput)) deploymentFields = true;
            if (deploymentFields && !ReferenceEquals(child, ExistingUserActionsPanel))
                child.Visibility = active ? Visibility.Collapsed : Visibility.Visible;
        }

        // Restore conditional account fields after changing the general installation layout.
        UpdateAccountModeUi();
        StepPlanItem.Visibility = active || _userProvisioningOnly ? Visibility.Collapsed : Visibility.Visible;
        StepReadyItem.Visibility = active || _userProvisioningOnly ? Visibility.Collapsed : Visibility.Visible;
        NavigationFooter.Visibility = active ? Visibility.Collapsed : Visibility.Visible;
        NavigationRow.Height = active ? new GridLength(0) : GridLength.Auto;
        StepsList.SelectedIndex = active || _userProvisioningOnly ? 0 : _step;
        if (active)
        {
            StepsHeaderText.Text = DeployLanguage.Text("УПРАВЛЕНИЕ", "MANAGEMENT");
            StepSettingsItem.Content = DeployLanguage.Text("Управление сервером", "Server management");
            StepSettingsItem.Focusable = false;
            StepSettingsItem.IsHitTestVisible = false;
            StepEyebrow.Text = DeployLanguage.Text("СОСТОЯНИЕ УСТАНОВКИ", "INSTALLATION STATE");
            StepTitle.Text = _existingOpenSsh?.CanManage == true
                ? DeployLanguage.Text("Управление SSH-сервером", "SSH server management")
                : DeployLanguage.Text("Требуется уточнение установки", "Installation needs attention");
            StepDescription.Text = _existingOpenSsh?.CanManage == true ? DeployLanguage.Text(
                "OpenSSH установлен. Остановка службы не отменяет установку; доступны инструменты управления.",
                "OpenSSH is installed. A stopped service is still installed; management tools are available.")
                : DeployLanguage.Text("Чужие службы и остатки установки автоматически не изменяются.",
                    "Other services and installation remnants are not changed automatically.");
        }
        else
        {
            StepsHeaderText.Text = DeployLanguage.Text("ЭТАПЫ", "STAGES");
            StepSettingsItem.Content = DeployLanguage.Text("1   Настройка", "1   Setup");
        }
    }

    private static bool ContainsElement(DependencyObject root, DependencyObject target)
    {
        if (ReferenceEquals(root, target)) return true;
        for (var index = 0; index < VisualTreeHelper.GetChildrenCount(root); index++)
            if (ContainsElement(VisualTreeHelper.GetChild(root, index), target)) return true;
        return false;
    }

    private void ApplyInstalledServerPanel(Services.OpenSshInstallationState existingOpenSsh) =>
        ApplyInstalledServerPanel(existingOpenSsh, !_userProvisioningOnly
            ? Services.WindowsOpenSshInstallationProbe.ReadPasswordAuthentication(existingOpenSsh) : null);

    internal void ApplyInstalledServerPanel(Services.OpenSshInstallationState existingOpenSsh, bool? passwordAuthentication)
    {
        _existingOpenSsh = existingOpenSsh;
        InstallationNoticePanel.Visibility = existingOpenSsh.IsDetected && !existingOpenSsh.CanManage
            ? Visibility.Visible : Visibility.Collapsed;
        InstallationNoticeText.Text = existingOpenSsh.Diagnostic;
        InstallationRefreshButton.Content = DeployLanguage.Text("Обновить сведения", "Refresh installation state");
        var repairAvailable = Services.WindowsOpenSshRepairPayload.Supports(existingOpenSsh.ServicePath);
        IncompleteOpenSshRepairButton.Content = DeployLanguage.Text(
            "Переустановить OpenSSH из GitHub…", "Reinstall OpenSSH from GitHub…");
        IncompleteOpenSshRepairButton.Visibility = !_userProvisioningOnly && repairAvailable &&
            existingOpenSsh.Kind is Services.OpenSshInstallationKind.Incomplete or Services.OpenSshInstallationKind.Unverified
            ? Visibility.Visible : Visibility.Collapsed;
        ExternalPanelRemovalButton.Content = DeployLanguage.Text("Параметры удаления панели…", "Panel removal options…");
        ExternalPanelRemovalButton.Visibility = _isPanelOwner && existingOpenSsh.Kind == Services.OpenSshInstallationKind.ExternalOpenSsh
            ? Visibility.Visible : Visibility.Collapsed;
        if (existingOpenSsh.IsDetected && !existingOpenSsh.CanManage)
        {
            UpdateWizardPresentation();
            UserKeyManagementPanel.Visibility = PasswordRecoveryPanel.Visibility = SshMaintenancePanel.Visibility =
                InstalledServerPanel.Visibility = ExistingOpenSshPanel.Visibility = Visibility.Collapsed;
            if (DelegatedServerView) UserKeyManagementPanel.Visibility = Visibility.Visible;
            _passwordAuthenticationEnabled = null;
            PasswordRecoveryButton.IsEnabled = SshMaintenanceButton.IsEnabled = SshPortChangeButton.IsEnabled = false;
            NextButton.IsEnabled = false;
            return;
        }
        if (_userProvisioningOnly)
        {
            UserKeyManagementPanel.Visibility = Visibility.Collapsed;
            PasswordRecoveryPanel.Visibility = Visibility.Collapsed;
            SshMaintenancePanel.Visibility = Visibility.Collapsed;
            InstalledServerPanel.Visibility = Visibility.Collapsed;
            ExistingOpenSshPanel.Visibility = Visibility.Collapsed;
            if (existingOpenSsh.ConfiguredPort is int configuredPort) SshPortInput.Text = configuredPort.ToString();
            UpdateWizardPresentation();
            return;
        }
        UserKeyManagementPanel.Visibility = existingOpenSsh.IsDetected || DelegatedServerView ? Visibility.Visible : Visibility.Collapsed;
        var managed = _existingOpenSsh.IsManagedByDeploy;
        var unmanaged = _existingOpenSsh.IsDetected && !managed;
        UpdateWizardPresentation();
        PasswordRecoveryPanel.Visibility = existingOpenSsh.IsDetected ? Visibility.Visible : Visibility.Collapsed;
        _passwordAuthenticationEnabled = passwordAuthentication;
        PasswordRecoveryStatusText.Text = _passwordAuthenticationEnabled switch
        {
            true => DeployLanguage.Text("Парольный вход SSH разрешён. Его можно запретить для следующих удалённых подключений.", "SSH password authentication is enabled. It can be disabled for subsequent remote connections."),
            false => DeployLanguage.Text("Парольный вход SSH выключен и может быть восстановлен.", "SSH password authentication is disabled and can be restored."),
            _ => DeployLanguage.Text("Не удалось надёжно определить состояние. Изменение недоступно до ручной проверки.", "The state could not be determined reliably. Changes are unavailable until it is reviewed manually.")
        };
        var enablePassword = _passwordAuthenticationEnabled == false;
        Dispatcher.BeginInvoke(new Action(ApplyPasswordRecoveryVisualState));
        PasswordAccessDescriptionText.Text = enablePassword
            ? DeployLanguage.Text("Включает общий парольный вход SSH. Пароли учётных записей, ключи, порт и firewall не меняются.", "Enables server-wide SSH password authentication. Account passwords, keys, the port, and firewall remain unchanged.")
            : DeployLanguage.Text("Запрещает парольную и интерактивную SSH-аутентификацию. Ключи, учётные записи, порт и firewall не меняются.", "Disables password and keyboard-interactive SSH authentication. Keys, accounts, the port, and firewall remain unchanged.");
        PasswordAccessConfirmText.Text = enablePassword
            ? DeployLanguage.Text("Разрешаю парольный вход SSH на сервере. Соединения могут прерваться.", "I authorize SSH password authentication on this server. Connections may be interrupted.")
            : DeployLanguage.Text("Запрещаю парольный вход SSH. Следующее удалённое подключение потребует рабочего ключа.", "Disable SSH password authentication. The next remote connection will require a working key.");
        PasswordAccessHintText.Text = enablePassword
            ? DeployLanguage.Text("После восстановления ключевого доступа парольный вход можно снова запретить здесь.", "After restoring key-based access, password authentication can be disabled here again.")
            : DeployLanguage.Text("Менеджер не может проверить наличие закрытого ключа. Убедитесь, что ключ сохранён либо доступна локальная консоль.", "The manager cannot verify possession of the private key. Make sure the key is saved or a local console is available.");
        PasswordRecoveryButton.Content = enablePassword
            ? DeployLanguage.Text("Восстановить парольный доступ", "Restore password access")
            : DeployLanguage.Text("Запретить парольный доступ", "Disable password access");
        PasswordRecoveryButton.Style = (Style)FindResource(enablePassword ? "PrimaryButton" : "DangerButton");
        PasswordRecoveryConfirmCheck.IsEnabled = existingOpenSsh.IsDetected && _passwordAuthenticationEnabled.HasValue;
        PasswordRecoveryConfirmCheck.IsChecked = false;
        PasswordRecoveryButton.IsEnabled = existingOpenSsh.IsDetected && _passwordAuthenticationEnabled.HasValue &&
                                           PasswordRecoveryConfirmCheck.IsChecked == true;
        SshMaintenancePanel.Visibility = existingOpenSsh.IsDetected ? Visibility.Visible : Visibility.Collapsed;
        SshMaintenanceButton.IsEnabled = existingOpenSsh.IsDetected && SshMaintenanceConfirmCheck.IsChecked == true;
        SshPortChangeButton.IsEnabled = existingOpenSsh.IsDetected;
        SshPortStatusText.Text = existingOpenSsh.ConfiguredPort is int currentPort
            ? DeployLanguage.Text("Текущий обнаруженный порт SSH: ", "Detected SSH port: ") + currentPort
            : DeployLanguage.Text("Текущий порт будет проверен при открытии окна.", "The current port will be verified when the window opens.");

        InstalledServerPanel.Visibility = managed && _isPanelOwner ? Visibility.Visible : Visibility.Collapsed;
        ExistingOpenSshPanel.Visibility = unmanaged && _isPanelOwner ? Visibility.Visible : Visibility.Collapsed;
        ResetExistingOpenSshCheck.IsEnabled = true;
        ResetDisconnectConfirmCheck.IsEnabled = true;

        if (managed)
        {
            string? accountName = null;
            int? sshPort = existingOpenSsh.ConfiguredPort;
            try
            {
                accountName = Services.WindowsOpenSshDeploymentService.GetManagedAccountName();
                sshPort = Services.WindowsOpenSshDeploymentService.GetManagedSshPort();
            }
            catch
            {
                // Optional descriptive metadata must not prevent server management.
            }
            InstalledServerDetails.Text = DeployLanguage.Text(
                "Найдена управляемая установка FSRDP", "A managed FSRDP installation was found") +
                (sshPort.HasValue ? DeployLanguage.Text(" на порту ", " on port ") + sshPort.Value : string.Empty) +
                (!string.IsNullOrWhiteSpace(accountName)
                    ? DeployLanguage.Text(" для учётной записи ", " for account ") + accountName : string.Empty) +
                DeployLanguage.Text(
                    ". Доступны переустановка / обновление SSH и параметры удаления.",
                    ". SSH reinstall / update and uninstall options are available.");
            return;
        }

        if (!unmanaged)
        {
            ResetExistingOpenSshCheck.IsChecked = false;
            ResetDisconnectConfirmCheck.IsChecked = false;
            return;
        }

        var portText = _existingOpenSsh.ConfiguredPort is int port
            ? " Обнаруженный порт: " + port + "."
            : string.Empty;
        var pathText = string.IsNullOrWhiteSpace(_existingOpenSsh.ServicePath)
            ? string.Empty
            : " Служба: " + _existingOpenSsh.ServicePath + ".";
        ExistingOpenSshDetails.Text =
            "Источник: " + _existingOpenSsh.Source + "." + portText + pathText +
            " Можно переустановить / обновить SSH с сохранением настроек либо отдельно удалить сервер.";

        if (_existingOpenSsh.ConfiguredPort is int detectedPort)
        {
            SshPortInput.Text = detectedPort.ToString();
        }
    }
    private void UserKeyManagement_Click(object sender, RoutedEventArgs e)
    {
        if (!DelegatedServerView && !RequireInstallationForAction(management: true)) return;
        OpenUserPanel();
        InitializeExistingUserSelector();
        UpdateInstalledServerPanel();
    }

    internal void OpenUserPanel(bool offerInitialTransition = false)
    {
        if (_windowClosed || !IsEnabled) return;
        var previouslyEnabled = LanguageSelector.IsEnabled;
        LanguageSelector.IsEnabled = false;
        try
        {
            var panel = new WindowsUserManagementWindow { Owner = this, OfferInitialSshTransition = offerInitialTransition };
            Hide();
            panel.ShowDialog();
        }
        finally
        {
            if (!_windowClosed)
            {
                LanguageSelector.IsEnabled = previouslyEnabled;
                Show();
                Activate();
            }
        }
    }

    private void PasswordRecoveryConfirm_Changed(object sender, RoutedEventArgs e)
    {
        if (PasswordRecoveryButton is not null)
        {
            PasswordRecoveryButton.IsEnabled = _existingOpenSsh?.CanManage == true &&
                _passwordAuthenticationEnabled.HasValue && PasswordRecoveryConfirmCheck.IsChecked == true;
            ApplyPasswordRecoveryVisualState();
        }
    }

    private void ApplyPasswordRecoveryVisualState()
    {
        var buttonPalette = _passwordAuthenticationEnabled switch
        {
            false => (Background: "#C83C3C", Border: "#B73232"),
            true => (Background: "#159669", Border: "#12825B"),
            _ => (Background: "#B8C0C5", Border: "#A5ADB2")
        };
        var statusForeground = _passwordAuthenticationEnabled switch
        {
            true => "#B42318",
            false => "#087A51",
            _ => "#765514"
        };
        PasswordRecoveryButton.Background = new System.Windows.Media.SolidColorBrush(
            (System.Windows.Media.Color)System.Windows.Media.ColorConverter.ConvertFromString(buttonPalette.Background));
        PasswordRecoveryButton.BorderBrush = new System.Windows.Media.SolidColorBrush(
            (System.Windows.Media.Color)System.Windows.Media.ColorConverter.ConvertFromString(buttonPalette.Border));
        PasswordRecoveryButton.Foreground = System.Windows.Media.Brushes.White;
        PasswordRecoveryButton.Opacity = PasswordRecoveryButton.IsEnabled ? 1d : 0.42d;
        PasswordRecoveryStatusText.Foreground = new System.Windows.Media.SolidColorBrush(
            (System.Windows.Media.Color)System.Windows.Media.ColorConverter.ConvertFromString(statusForeground));
    }

    private void UpdateStateVerificationUi()
    {
        StateVerificationButton.IsEnabled = !_stateVerificationInProgress;
        StateVerificationButton.Content = DeployLanguage.Text("Проверить состояние", "Check state");

        if (_stateVerificationInProgress)
        {
            StateVerificationText.Text = DeployLanguage.Text(
                "Проверяем фактическое состояние SSH...",
                "Checking the actual SSH state...");
            return;
        }

        if (!string.IsNullOrWhiteSpace(_stateVerificationError))
        {
            StateVerificationText.Text = DeployLanguage.Text(
                "Не удалось проверить состояние: ",
                "Could not verify the state: ") + _stateVerificationError;
            return;
        }

        if (_stateVerifiedAt.HasValue)
        {
            StateVerificationText.Text = DeployLanguage.Text(
                "Состояние вручную проверено в ",
                "State manually checked at ") + _stateVerifiedAt.Value.ToString("HH:mm:ss") +
                DeployLanguage.Text(". Фоновая синхронизация продолжает работать.", ". Background synchronization remains active.");
            return;
        }

        StateVerificationText.Text = DeployLanguage.Text(
            "Текущее состояние может быть неточным. Для уточнения нажмите «Проверить состояние».",
            "The current state may be stale. Select Check state to verify it.");
    }

    private async void VerifyState_Click(object sender, RoutedEventArgs e)
    {
        if (_stateVerificationInProgress) return;

        _stateVerificationInProgress = true;
        _stateVerificationError = null;
        UpdateStateVerificationUi();

        try
        {
            var inspection = await Task.Run(() =>
            {
                var openSsh = Services.WindowsOpenSshInstallationProbe.Inspect();
                var passwordAuthentication = Services.WindowsOpenSshInstallationProbe.ReadPasswordAuthentication(openSsh);
                return (OpenSsh: openSsh, PasswordAuthentication: passwordAuthentication);
            });

            ApplyInstalledServerPanel(inspection.OpenSsh, inspection.PasswordAuthentication);
            UiLocalizer.Apply(this);
            if (inspection.OpenSsh.CanManage && !inspection.PasswordAuthentication.HasValue)
            {
                throw new InvalidOperationException(DeployLanguage.Text(
                    "Не удалось однозначно определить режим парольной аутентификации OpenSSH.",
                    "The OpenSSH password-authentication mode could not be determined reliably."));
            }

            _stateVerifiedAt = DateTimeOffset.Now;
        }
        catch (Exception error)
        {
            _stateVerifiedAt = null;
            _stateVerificationError = error.Message;
        }
        finally
        {
            _stateVerificationInProgress = false;
            UpdateStateVerificationUi();
        }
    }

    private async void PasswordRecovery_Click(object sender, RoutedEventArgs e)
    {
        if (!LanguageSelector.IsEnabled || !RequireInstallationForAction(management: true)) return;
        if (_existingOpenSsh?.IsDetected != true || !_passwordAuthenticationEnabled.HasValue ||
            PasswordRecoveryConfirmCheck.IsChecked != true) return;
        var enable = _passwordAuthenticationEnabled == false;
        LanguageSelector.IsEnabled = false;
        PasswordRecoveryConfirmCheck.IsEnabled = false;
        PasswordRecoveryButton.IsEnabled = false;
        try
        {
            if (!enable && !await ConfirmPasswordDisableWithPickupStatusAsync()) return;
            if (_windowClosed) return;
            var window = new DeploymentProgressWindow(new SshPasswordRecoveryRequest { Confirmed = true, Enable = enable }) { Owner = this };
            window.ShowDialog();
        }
        finally
        {
            if (!_windowClosed)
            {
                LanguageSelector.IsEnabled = true;
                PasswordRecoveryConfirmCheck.IsChecked = false;
                UpdateInstalledServerPanel();
            }
        }
    }

    private async Task<bool> ConfirmPasswordDisableWithPickupStatusAsync()
    {
        string message;
        try
        {
            var warning = await Task.Run(Services.WindowsPackagePickupSummary.ReadServerWarning);
            if (warning is null) return true;
            message = warning;
        }
        catch
        {
            message = DeployLanguage.Text("Не удалось проверить папки выдачи.", "Could not check the pickup folders.");
        }
        if (_windowClosed) return false;
        message += Environment.NewLine + Environment.NewLine + DeployLanguage.Text(
            "Пользователям без рабочего SSH-ключа понадобится другой способ получить комплект. Запретить парольный доступ?",
            "Users without a working SSH key will need another way to receive their package. Disable password access?");
        return BrandedMessageBox.Show(this, message,
            DeployLanguage.Text("Комплекты в папках выдачи", "Packages awaiting pickup"),
            MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;
    }

    private void SshMaintenanceConfirm_Changed(object sender, RoutedEventArgs e)
    {
        if (SshMaintenanceButton is not null)
            SshMaintenanceButton.IsEnabled = _existingOpenSsh?.CanManage == true &&
                SshMaintenanceConfirmCheck.IsChecked == true;
    }

    private void SshMaintenance_Click(object sender, RoutedEventArgs e)
    {
        if (!RequireInstallationForAction(management: true)) return;
        if (SshMaintenanceConfirmCheck.IsChecked != true || _existingOpenSsh?.IsDetected != true) return;
        ShowSshMaintenance();
    }

    private void SshRepairCurrent_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var current = Services.WindowsOpenSshInstallationProbe.Inspect();
            if (current.Kind is Services.OpenSshInstallationKind.Incomplete or Services.OpenSshInstallationKind.Unverified &&
                Services.WindowsOpenSshRepairPayload.Supports(current.ServicePath))
                ShowSshMaintenance();
            else
                ApplyInstalledServerPanel(current);
        }
        catch (Exception error)
        {
            BrandedMessageBox.Show(this, error.Message, DeployLanguage.Text("Состояние OpenSSH", "OpenSSH state"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void ShowSshMaintenance()
    {
        LanguageSelector.IsEnabled = false;
        try
        {
            var window = new DeploymentProgressWindow(new SshMaintenanceRequest { Confirmed = true }) { Owner = this };
            window.ShowDialog();
            if (window.MaintenanceResult is { } result)
            {
                var message = "OpenSSH переустановлен / обновлён. Настройки и ключи сохранены." +
                    "\n\nВерсия OpenSSH: " + result.Version + "\nРезервная копия: " + result.BackupDirectory;
                if (result.RebootRequired) message += "\nДля завершения требуется перезагрузка.";
                BrandedMessageBox.Show(this, message, "Переустановить / обновить SSH",
                    MessageBoxButton.OK, MessageBoxImage.Information);
            }
        }
        finally
        {
            LanguageSelector.IsEnabled = true;
            SshMaintenanceConfirmCheck.IsChecked = false;
            UpdateInstalledServerPanel();
        }
    }

    private void SshPortChange_Click(object sender, RoutedEventArgs e)
    {
        if (!RequireInstallationForAction(management: true)) return;
        if (_existingOpenSsh?.IsDetected != true) return;
        var currentPort = _existingOpenSsh.ConfiguredPort ??
                          Services.WindowsSshPortChangeService.InspectConfiguredPort() ?? 22;
        var window = new SshPortChangeWindow(currentPort) { Owner = this };
        if (window.ShowDialog() != true || window.Result is not { } result) return;
        UpdateInstalledServerPanel();
        var message = result.Changed
            ? DeployLanguage.Text("Порт SSH-сервера изменён на TCP ", "The SSH server port was changed to TCP ") + result.NewPort +
              Environment.NewLine + result.FirewallSummary + Environment.NewLine +
              DeployLanguage.Text("Резервная копия: ", "Backup: ") + result.BackupDirectory
            : DeployLanguage.Text("Выбранный порт уже используется SSH-сервером. Настройки не изменены.",
                "The selected port is already used by the SSH server. No settings were changed.");
        BrandedMessageBox.Show(this, message, DeployLanguage.Text("Смена порта SSH", "SSH port change"),
            MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void RemoveOpenSsh_Click(object sender, RoutedEventArgs e)
    {
        if (!_isPanelOwner || !RequireInstallationForAction(management: true)) return;
        var accountName = Services.WindowsOpenSshDeploymentService.GetManagedAccountName();
        var optionsWindow = new UninstallOptionsWindow(
            accountName,
            Services.WindowsOpenSshDeploymentService.CanRemoveManagedAccount(),
            externalOpenSsh: _existingOpenSsh is { Kind: Services.OpenSshInstallationKind.ExternalOpenSsh })
        {
            Owner = this
        };

        if (optionsWindow.ShowDialog() != true ||
            optionsWindow.SelectedRequest is not { } removalRequest)
        {
            return;
        }

        var progressWindow = new DeploymentProgressWindow(removalRequest) { Owner = this };
        if (progressWindow.ShowDialog() != true || progressWindow.RemovalResult is null)
        {
            UpdateInstalledServerPanel();
            return;
        }

        UpdateInstalledServerPanel();
        InitializeExistingUserSelector();
        var result = progressWindow.RemovalResult;
        var details = result.Summary;
        if (!string.IsNullOrWhiteSpace(result.BackupDirectory) && !result.SshProfilePreserved)
        {
            details += "\n\nРезервная копия: " + result.BackupDirectory;
        }
        if (result.Warnings.Count > 0)
        {
            details += "\n\nЗамечания:\n" + string.Join("\n", result.Warnings);
        }
        if (result.RebootRequired)
        {
            details += "\n\nДля завершения освобождения компонентов требуется перезагрузка Windows.";
        }

        BrandedMessageBox.Show(
            this,
            details,
            result.SshProfilePreserved ? "SSH-профиль сохранён" : "Удаление завершено",
            MessageBoxButton.OK,
            result.RebootRequired || result.Warnings.Count > 0
                ? MessageBoxImage.Warning
                : MessageBoxImage.Information);

        if (!result.SshProfilePreserved)
        {
            PromptForRestartAfterRemoval();
        }
    }

    private void RemoveExistingOpenSsh_Click(object sender, RoutedEventArgs e)
    {
        if (!_isPanelOwner || !RequireInstallationForAction(management: true)) return;
        if (_existingOpenSsh is not { IsDetected: true, IsManagedByDeploy: false })
        {
            UpdateInstalledServerPanel();
            BrandedMessageBox.Show(
                this,
                "Неуправляемая установка OpenSSH больше не обнаружена.",
                "Проверка",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        if (ResetExistingOpenSshCheck.IsChecked != true ||
            ResetDisconnectConfirmCheck.IsChecked != true)
        {
            BrandedMessageBox.Show(
                this,
                "Подтвердите полное удаление OpenSSH и разрыв текущих SSH-подключений.",
                "Подтверждение удаления",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        var confirmation = BrandedMessageBox.Show(
            this,
            "Найденный OpenSSH Server, его служба, серверная конфигурация, host keys и известные правила Windows Firewall будут удалены. " +
            "Существующие учётные записи Windows сохранятся." + Environment.NewLine + Environment.NewLine +
            "Развёртывание FSRDP после удаления не запускается. Текущие SSH-подключения будут разорваны. Продолжить?",
            "Полное удаление OpenSSH Server",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning,
            MessageBoxResult.No);
        if (confirmation != MessageBoxResult.Yes)
        {
            return;
        }

        var request = new WindowsRemovalRequest
        {
            Mode = WindowsUninstallMode.RemoveOpenSshServer,
            UserName = Services.WindowsOpenSshDeploymentService.GetManagedAccountName(),
            DeleteCreatedAccount = false,
            RemoveProfileTransferPackage = false,
            RemoveKnownOpenSshFirewallRules = true
        };
        var progressWindow = new DeploymentProgressWindow(request) { Owner = this };
        if (progressWindow.ShowDialog() != true || progressWindow.RemovalResult is null)
        {
            UpdateInstalledServerPanel();
            return;
        }

        Services.WindowsOpenSshDeploymentService.ClearPendingOriginalOpenSshReset();
        var result = progressWindow.RemovalResult;
        var details = result.Summary;
        if (!string.IsNullOrWhiteSpace(result.BackupDirectory))
        {
            details += "\n\nРезервная копия: " + result.BackupDirectory;
        }
        if (result.Warnings.Count > 0)
        {
            details += "\n\nЗамечания:\n" + string.Join("\n", result.Warnings);
        }

        details += result.RebootRequired
            ? "\n\nWindows завершит освобождение удерживаемых компонентов при перезагрузке."
            : "\n\nОчистка OpenSSH завершена.";
        details += "\n\nНовое развёртывание FSRDP выполняется отдельным запуском после перезагрузки.";

        BrandedMessageBox.Show(
            this,
            details,
            "OpenSSH удалён",
            MessageBoxButton.OK,
            result.RebootRequired || result.Warnings.Count > 0
                ? MessageBoxImage.Warning
                : MessageBoxImage.Information);
        PromptForRestartAfterRemoval();
    }

    private void PromptForRestartAfterRemoval()
    {
        var restartNow = BrandedMessageBox.Show(
            this,
            "Удаление завершено. Перезагрузить Windows сейчас?" + Environment.NewLine + Environment.NewLine +
            "Выберите «Нет», если хотите выполнить перезагрузку позже.",
            "Перезагрузка Windows",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question,
            MessageBoxResult.No);

        if (restartNow == MessageBoxResult.Yes)
        {
            try
            {
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = System.IO.Path.Combine(Environment.SystemDirectory, "shutdown.exe"),
                    Arguments = "/r /t 0",
                    UseShellExecute = false,
                    CreateNoWindow = true
                });
            }
            catch (Exception exception)
            {
                BrandedMessageBox.Show(
                    this,
                    "Не удалось запустить автоматическую перезагрузку. Перезагрузите Windows вручную." +
                    Environment.NewLine + Environment.NewLine + exception.Message,
                    "Перезагрузка не запущена",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
            }
        }

        Close();
    }
    private bool NeedsDeploymentPortCheck =>
        !_userProvisioningOnly && _step < 2 && _existingOpenSsh is { IsDetected: false };

    private static bool IsTcpPortListening(int port) =>
        System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties()
            .GetActiveTcpListeners().Any(endpoint => endpoint.Port == port);

    private void ShowDeploymentPortStatus(int port, bool? occupied)
    {
        DeploymentPortStatusPanel.Visibility = Visibility.Visible;
        DeploymentPortStatusText.Foreground = (Brush)FindResource(occupied switch
        {
            true => "Red",
            false => "Green",
            _ => "Muted"
        });
        DeploymentPortStatusText.Text = occupied switch
        {
            true => DeployLanguage.Text(
                $"TCP-порт {port} занят. Укажите другой порт перед установкой.",
                $"TCP port {port} is in use. Choose another port before installation."),
            false => DeployLanguage.Text(
                $"TCP-порт {port}: слушающих программ сейчас не обнаружено.",
                $"TCP port {port}: no listening applications were detected."),
            _ => DeployLanguage.Text(
                $"Не удалось предварительно определить занятость TCP-порта {port}. Проверки установщика остаются в силе.",
                $"Could not preview TCP port {port} availability. Installer checks still apply.")
        };
        DeploymentPortStatusText.ToolTip = DeployLanguage.Text(
            "Предварительная проверка не резервирует порт. Перед установкой занятость проверяется повторно.",
            "This preview does not reserve the port. Availability is checked again before installation.");
    }

    private async void SshPortInput_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_installationStateReady) await RefreshDeploymentPortStatusAsync(debounce: true);
    }

    private async Task RefreshDeploymentPortStatusAsync(bool debounce = false)
    {
        if (_windowClosed || !_installationStateReady) return;
        var version = ++_deploymentPortCheckVersion;
        if (!NeedsDeploymentPortCheck)
        {
            DeploymentPortStatusPanel.Visibility = Visibility.Collapsed;
            return;
        }

        DeploymentPortStatusPanel.Visibility = Visibility.Visible;
        DeploymentPortStatusText.Foreground = (Brush)FindResource("Muted");
        DeploymentPortStatusText.ToolTip = null;
        if (!int.TryParse(SshPortInput.Text.Trim(), out var port) || port is < 1 or > 65535)
        {
            DeploymentPortStatusText.Text = DeployLanguage.Text(
                "Укажите TCP-порт от 1 до 65535.", "Enter a TCP port from 1 to 65535.");
            return;
        }

        DeploymentPortStatusText.Text = DeployLanguage.Text(
            $"Проверяем занятость TCP-порта {port}...", $"Checking whether TCP port {port} is in use...");
        if (debounce) await Task.Delay(250);
        if (_windowClosed || version != _deploymentPortCheckVersion || !NeedsDeploymentPortCheck) return;

        bool? occupied;
        try
        {
            occupied = await Task.Run(() => IsTcpPortListening(port));
        }
        catch
        {
            // A failed preview is not evidence that the port is occupied.
            occupied = null;
        }
        if (_windowClosed || version != _deploymentPortCheckVersion || !NeedsDeploymentPortCheck) return;
        ShowDeploymentPortStatus(port, occupied);
    }

    private bool CheckDeploymentPortBeforeAction()
    {
        if (!NeedsDeploymentPortCheck) return true;
        ++_deploymentPortCheckVersion;
        if (!int.TryParse(SshPortInput.Text.Trim(), out var port) || port is < 1 or > 65535)
        {
            ShowStep(0);
            DeploymentPortStatusText.Foreground = (Brush)FindResource("Red");
            DeploymentPortStatusText.Text = DeployLanguage.Text(
                "SSH-порт должен быть целым числом от 1 до 65535.",
                "The SSH port must be an integer from 1 to 65535.");
            return false;
        }

        bool? occupied;
        try
        {
            occupied = IsTcpPortListening(port);
        }
        catch
        {
            occupied = null;
        }
        if (occupied == true) ShowStep(0);
        ShowDeploymentPortStatus(port, occupied);
        return occupied != true;
    }

    private bool ValidateSettings()
    {
        ClearValidationNotice();
        if (!KeyPassphraseEditor.TryGetPassphrase(out _)) return false;

        if (_userProvisioningOnly && _existingOpenSsh?.IsDetected != true)
        {
            BrandedMessageBox.Show(this, "OpenSSH Server не обнаружен.", "Проверка", MessageBoxButton.OK, MessageBoxImage.Warning);
            return false;
        }

        if (!_userProvisioningOnly && _existingOpenSsh is { IsManagedByDeploy: true })
        {
            BrandedMessageBox.Show(
                this,
                "Сначала удалите текущую управляемую установку FSRDP через красный блок.",
                "Проверка",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return false;
        }

        if (!_userProvisioningOnly && _existingOpenSsh is { IsDetected: true, IsManagedByDeploy: false })
        {
            BrandedMessageBox.Show(
                this,
                "Сначала удалите обнаруженный OpenSSH отдельной кнопкой, перезагрузите Windows и снова запустите мастер.",
                "Требуется отдельное удаление",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return false;
        }

        var userName = GetSelectedUserName();
        var password = PasswordInput.Password;
        var createAccount = _createAccountMode;

        if (!int.TryParse(SshPortInput.Text.Trim(), out var sshPort) || sshPort is < 1 or > 65535)
        {
            BrandedMessageBox.Show(this, "SSH-порт должен быть целым числом от 1 до 65535.", "Проверка", MessageBoxButton.OK, MessageBoxImage.Warning);
            return false;
        }

        if (userName.Length == 0)
        {
            BrandedMessageBox.Show(this, "Укажите имя пользователя.", "Проверка", MessageBoxButton.OK, MessageBoxImage.Warning);
            return false;
        }

        if (createAccount)
        {
            try
            {
                if (Services.WindowsAccountService.UserExists(userName))
                {
                    ShowValidationNotice(DeployLanguage.Text(
                        "Пользователь с таким именем уже существует. Укажите другое имя. Для выпуска ключа существующему пользователю выберите его в окне управления пользователями.",
                        "A user with this name already exists. Enter another name. To issue a key for an existing user, select the account in user management."));
                    return false;
                }
            }
            catch (Exception exception)
            {
                ShowValidationNotice(exception.Message);
                return false;
            }
        }

        if (createAccount && password.Length < 8)
        {
            BrandedMessageBox.Show(this, "Пароль должен содержать не менее 8 символов.", "Проверка", MessageBoxButton.OK, MessageBoxImage.Warning);
            return false;
        }

        if (createAccount && !string.Equals(password, PasswordConfirmInput.Password, StringComparison.Ordinal))
        {
            BrandedMessageBox.Show(this, "Введённые пароли не совпадают.", "Проверка", MessageBoxButton.OK, MessageBoxImage.Warning);
            return false;
        }

        if (!createAccount && !Services.WindowsAccountService.HasReadyUserProfile(userName))
        {
            BrandedMessageBox.Show(
                this,
                "Для выбранного пользователя нет готового профиля Windows. Войдите в систему этой учётной записью и снова откройте менеджер.",
                "Требуется текущий пароль",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return false;
        }

        if (!_userProvisioningOnly && !Services.WindowsAccountService.IsAdministrator(userName))
        {
            ShowValidationNotice(DeployLanguage.Text(
                "Для первоначального доступа выберите действующего администратора. Менеджер не повышает права существующих учётных записей.",
                "Select an existing administrator for initial access. The manager does not elevate existing accounts."));
            return false;
        }

        return true;
    }
    private void UpdatePlan()
    {
        var sshPort = GetSelectedSshPortOrDefault();
        var userName = GetSelectedUserName();
        PlanTitle.Text = string.IsNullOrWhiteSpace(DisplayNameInput.Text) ? Environment.MachineName : DisplayNameInput.Text.Trim();
        PlanAccount.Text = _createAccountMode
            ? DeployLanguage.Text(
                $"Будет создан пользователь {userName}. Права: {(NewUserRoleSelector.SelectedIndex == 1 ? "администратор" : "обычный пользователь")}.",
                $"User {userName} will be created. Permissions: {(NewUserRoleSelector.SelectedIndex == 1 ? "administrator" : "standard user")}.")
            : DeployLanguage.Text(
                $"Будет использован существующий пользователь {userName}; пароль и права не изменяются.",
                $"Existing user {userName} will be used; the password and permissions are unchanged.");
        PlanOpenSshActionText.Text = "✓  Скачать и проверить официальный GitHub MSI";
        PlanFirewallText.Text = $"✓  Открыть Windows Firewall TCP {sshPort}";
        PlanLocalCheckText.Text = $"✓  Проверить 127.0.0.1:{sshPort}";
        UiLocalizer.Apply(this);
        if (_userProvisioningOnly)
        {
            PlanOpenSshActionText.Text = DeployLanguage.Text(
                "✓  Использовать действующий OpenSSH без установки и изменения конфигурации",
                "✓  Use the running OpenSSH without installation or configuration changes");
            PlanBackupText.Text = DeployLanguage.Text(
                "✓  Создать резервную копию authorized_keys выбранного пользователя",
                "✓  Back up authorized_keys for the selected user");
            PlanPasswordText.Visibility = Visibility.Collapsed;
            PlanTunnelsText.Visibility = Visibility.Collapsed;
            PlanUserText.Text = _createAccountMode
                ? DeployLanguage.Text("✓  Создать пользователя Windows и подготовить его профиль", "✓  Create the Windows user and prepare the user profile")
                : DeployLanguage.Text("✓  Проверить существующего пользователя и подготовить его профиль", "✓  Validate the existing user and prepare the user profile");
            PlanFirewallText.Visibility = Visibility.Collapsed;
            PlanServiceText.Visibility = Visibility.Collapsed;
            PlanLocalCheckText.Text = DeployLanguage.Text(
                "✓  Создать ключ и одноразовый ZIP-комплект, затем проверить SSH-вход",
                "✓  Create the key and one-time ZIP package, then verify SSH access");
        }
    }
    private void RunDeployment()
    {
        var sshPort = GetSelectedSshPortOrDefault();
        var migrateLegacySharedKeys = false;

        if (!_userProvisioningOnly && SnapshotCheck.IsChecked != true)
        {
            BrandedMessageBox.Show(
                this,
                "Подтвердите, что резервная точка создана и альтернативный доступ к Windows сохранён.",
                "Безопасность",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        if (_userProvisioningOnly && !_createAccountMode)
        {
            try
            {
                migrateLegacySharedKeys = ConfirmLegacySharedKeyMigration(GetSelectedUserName());
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }

        var confirmation = BrandedMessageBox.Show(
            this,
            (_userProvisioningOnly
                ? DeployLanguage.Text(
                    $"Будет создан пользователь {GetSelectedUserName()} с правами {(NewUserRoleSelector.SelectedIndex == 1 ? "администратора" : "обычного пользователя")} и выпущен его ключевой комплект. Конфигурация OpenSSH и Windows Firewall не изменяется.",
                    $"User {GetSelectedUserName()} will be created with {(NewUserRoleSelector.SelectedIndex == 1 ? "administrator" : "standard user")} permissions and a key package. OpenSSH configuration and Windows Firewall are unchanged.")
                : DeployLanguage.Text(
                    "Мастер установит OpenSSH Server, настроит sshd_config, пользователя и правило Windows Firewall для TCP " + sshPort + ".",
                    "The manager will install OpenSSH Server, configure sshd_config, the user, and a Windows Firewall rule for TCP " + sshPort + ".")) +
            Environment.NewLine + Environment.NewLine + DeployLanguage.Text("Продолжить?", "Continue?"),
            _userProvisioningOnly
                ? DeployLanguage.Text("Подтверждение выпуска комплекта", "Confirm package issuance")
                : DeployLanguage.Text("Подтверждение установки", "Confirm installation"),
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning,
            MessageBoxResult.No);

        if (confirmation != MessageBoxResult.Yes)
        {
            return;
        }

        if (!RequireInstallationForAction(management: _userProvisioningOnly)) return;
        if (!CheckDeploymentPortBeforeAction()) return;
        if (!KeyPassphraseEditor.TryGetPassphrase(out var keyPassphrase)) return;
        var request = new WindowsDeploymentRequest
        {
            UserProvisioningOnly = _userProvisioningOnly,
            MigrateLegacySharedKeys = migrateLegacySharedKeys,
            DisplayName = string.IsNullOrWhiteSpace(DisplayNameInput.Text)
                ? Environment.MachineName
                : DisplayNameInput.Text.Trim(),
            UserName = GetSelectedUserName(),
            Password = PasswordInput.Password,
            KeyPassphrase = keyPassphrase,
            CreateAccount = _userProvisioningOnly && _createAccountMode,
            StoreInAdministratorVault = _deploymentDelivery?.VaultOnly == true,
            CopyToAdministratorVault = _userProvisioningOnly && _createAccountMode && AdministratorCopyCheck.IsChecked == true,
            CreateAsAdministrator = _userProvisioningOnly && _createAccountMode && NewUserRoleSelector.SelectedIndex == 1,
            SshPort = sshPort
        };

        var progressWindow = new DeploymentProgressWindow(request) { Owner = this };
        KeyPassphraseEditor.Clear();
        keyPassphrase = string.Empty;
        bool? completed;
        try { completed = progressWindow.ShowDialog(); }
        finally { request.KeyPassphrase = string.Empty; }
        if (completed != true || progressWindow.Result is null)
        {
            return;
        }

        if (!_userProvisioningOnly) Services.WindowsOpenSshDeploymentService.ClearPendingOriginalOpenSshReset();
        _result = progressWindow.Result;
        PasswordInput.Clear();
        PasswordConfirmInput.Clear();
        PopulateResult(_result);
        ShowStep(2);
        if (!_userProvisioningOnly) _ = OfferInitialAccountsAsync(newServer: true);
    }

    private async Task OfferInitialAccountsAsync(bool newServer)
    {
        if (!_isPanelOwner || _userProvisioningOnly || _initialAccountOfferHandled || _windowClosed) return;
        _initialAccountOfferHandled = true;
        try
        {
            if (await WindowsInitialAccountSetup.OfferAsync(this, newServer, () => _windowClosed,
                vaultOnlyByDefault: _deploymentDelivery?.VaultOnly == true) && !_windowClosed)
                await SynchronizeManagerStateAsync();
        }
        catch (Exception error)
        {
            if (!_windowClosed)
                BrandedMessageBox.Show(this, error.Message,
                    DeployLanguage.Text("Первичное принятие пользователей", "Initial account adoption"),
                    MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }
    private void PopulateResult(WindowsDeploymentResult result)
    {
        ResultServer.Text = result.DisplayName;
        ResultAddresses.Text = result.LocalAddresses.Count == 0
            ? "Определите IP через настройки Windows"
            : string.Join(", ", result.LocalAddresses);
        ResultUser.Text = result.UserName;
        ResultPort.Text = result.SshPort.ToString();
        ResultSummaryText.Text =
            _userProvisioningOnly
                ? DeployLanguage.Text(
                    "Комплект пользователя создан. Его можно получить через FSRDP по парольной сессии или сохранить вручную. Настройки OpenSSH не изменялись.",
                    "The user package was created. Retrieve it through FSRDP during a password session or save it manually. OpenSSH settings were not changed.")
                : DeployLanguage.Text(
                    "Локальная служба слушает порт " + result.SshPort +
                    ". Готовый ключевой профиль можно получить через FSRDP по парольной сессии или забрать вручную.",
                    "The local service is listening on port " + result.SshPort +
                    ". Retrieve the prepared key profile through FSRDP during a password session or save it manually.");
        ResultFingerprint.Text = result.HostKeyFingerprint;
        if (result.StoredInAdministratorVault)
            ResultSummaryText.Text = DeployLanguage.Text(
                $"Локальная служба слушает порт {result.SshPort}. Комплект сохранён в хранилище администратора для отправки по почте.",
                $"The local service is listening on port {result.SshPort}. The package is in the administrator vault for email delivery.");
        ResultProfileFingerprint.Text = result.ProfileKeyFingerprint;
        ResultProfileTransfer.Text = result.StoredInAdministratorVault
            ? DeployLanguage.Text("Хранилище администратора: ", "Administrator vault: ") + result.ProfileTransferPath
            : result.ProfileTransferPath;
        if (result.AdministratorCopyPath.Length > 0)
        {
            ResultSummaryText.Text += Environment.NewLine + DeployLanguage.Text(
                "Копия того же комплекта сохранена у администратора и останется после получения клиентом.",
                "A copy of the same package is in the administrator vault and remains after client retrieval.");
            ResultProfileTransfer.Text += Environment.NewLine +
                DeployLanguage.Text("Копия администратора: ", "Administrator copy: ") + result.AdministratorCopyPath;
        }
        ResultBackup.Text = result.BackupDirectory;
        var smtpIssue = Services.WindowsPackageEmailService.ConfigurationProblem();
        EmailProfileButton.IsEnabled = smtpIssue is null;
        EmailProfileHint.Text = smtpIssue ?? "";
        EmailProfileHint.Visibility = smtpIssue is null ? Visibility.Collapsed : Visibility.Visible;
        UiLocalizer.Apply(this);
        ApplyUserProvisioningText();
    }

    private void EmailProfile_Click(object sender, RoutedEventArgs e)
    {
        if (_result is null || !EmailProfileButton.IsEnabled) return;
        try
        {
            var sid = Services.WindowsAccountService.GetAccountSid(_result.UserName);
            var path = System.IO.File.Exists(_result.ProfileTransferPath) ? _result.ProfileTransferPath : _result.AdministratorCopyPath;
            new PackageEmailWindow(_result.UserName, sid, path) { Owner = this }.ShowDialog();
        }
        catch (Exception error)
        {
            BrandedMessageBox.Show(this, error.Message, DeployLanguage.Text("Почтовая отправка", "Email delivery"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void SaveProfile_Click(object sender, RoutedEventArgs e)
    {
        var packagePath = _result is null ? "" : System.IO.File.Exists(_result.ProfileTransferPath)
            ? _result.ProfileTransferPath : _result.AdministratorCopyPath;
        if (string.IsNullOrWhiteSpace(packagePath) || !System.IO.File.Exists(packagePath))
        {
            BrandedMessageBox.Show(
                this,
                "Одноразовый ZIP-профиль уже удалён или недоступен.",
                "FSRDP",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Title = DeployLanguage.Translate("Сохранить одноразовый профиль FSRDP"),
            FileName = BuildProfileArchiveFileName(_result.DisplayName),
            DefaultExt = ".zip",
            Filter = DeployLanguage.Translate("Профиль FSRDP (*.zip)|*.zip"),
            AddExtension = true,
            OverwritePrompt = true
        };
        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        try
        {
            System.IO.File.Copy(packagePath, dialog.FileName, true);
            BrandedMessageBox.Show(
                this,
                "Профиль сохранён. ZIP содержит закрытый SSH-ключ; храните его как конфиденциальный файл.",
                "FSRDP",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch (Exception exception)
        {
            BrandedMessageBox.Show(
                this,
                "Не удалось сохранить профиль:" + Environment.NewLine + Environment.NewLine + exception.Message,
                "FSRDP",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
    }

    private void CopyConnection_Click(object sender, RoutedEventArgs e)
    {
        if (_result is null)
        {
            return;
        }

        var addresses = _result.LocalAddresses.Count == 0
            ? "IP-адрес не определён"
            : string.Join(", ", _result.LocalAddresses);
        var text =
            "Сервер: " + _result.DisplayName + Environment.NewLine +
            "Адреса: " + addresses + Environment.NewLine +
            "SSH-порт: " + _result.SshPort + Environment.NewLine +
            "Пользователь: " + _result.UserName + Environment.NewLine +
            "Host key: " + _result.HostKeyFingerprint + Environment.NewLine +
            "Ключ профиля: " + _result.ProfileKeyFingerprint;
        text = DeployLanguage.Translate(text);

        try
        {
            Clipboard.SetText(text);
            BrandedMessageBox.Show(
                this,
                "Данные подключения скопированы в буфер обмена.",
                "FSRDP",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch (Exception exception)
        {
            BrandedMessageBox.Show(
                this,
                "Не удалось скопировать данные подключения:" +
                Environment.NewLine + Environment.NewLine + exception.Message,
                "FSRDP",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
    }

    private static string BuildProfileArchiveFileName(string? displayName)
    {
        var sourceName = string.IsNullOrWhiteSpace(displayName)
            ? Environment.MachineName
            : displayName.Trim();
        var invalidCharacters = System.IO.Path.GetInvalidFileNameChars();
        var safeName = new System.Text.StringBuilder(sourceName.Length);
        var separatorPending = false;

        foreach (var character in sourceName)
        {
            if (char.IsWhiteSpace(character) || Array.IndexOf(invalidCharacters, character) >= 0)
            {
                separatorPending = safeName.Length > 0;
                continue;
            }

            if (separatorPending && safeName[^1] != '-')
            {
                safeName.Append('-');
            }

            safeName.Append(character);
            separatorPending = false;
        }

        var normalizedName = safeName.ToString().Trim(' ', '.', '-');
        if (normalizedName.Length == 0)
        {
            normalizedName = Environment.MachineName;
        }

        return "FSRDP-Profile-" + normalizedName + ".zip";
    }
    private int GetSelectedSshPortOrDefault()
    {
        return int.TryParse(SshPortInput.Text.Trim(), out var port) && port is > 0 and <= 65535
            ? port
            : 22;
    }

    private void ApplyUserProvisioningText()
    {
        KeyPassphraseEditor?.ApplyLanguage();
        _deploymentDelivery?.ApplyLanguage();
        if (EmailProfileButton is not null)
            EmailProfileButton.Content = DeployLanguage.Text("Отправить по email...", "Send by email...");
        if (!_userProvisioningOnly) return;
        StepsHeaderText.Text = DeployLanguage.Text("УПРАВЛЕНИЕ", "MANAGEMENT");
        StepSettingsItem.Content = DeployLanguage.Text("Пользователь и ключи", "User and keys");
        StepPlanItem.Visibility = Visibility.Collapsed;
        StepReadyItem.Visibility = Visibility.Collapsed;
        HeaderSubtitleText.Text = DeployLanguage.Text(
            "Выпуск комплекта для нового или существующего пользователя",
            "Issue a package for a new or existing user");
        SystemChangeBadgeText.Text = DeployLanguage.Text(
            "OPENSSH НЕ ИЗМЕНЯЕТСЯ",
            "OPENSSH IS NOT CHANGED");
        SafetyNoteText.Text = DeployLanguage.Text(
            "Мастер изменяет только выбранную учётную запись, её authorized_keys и папку передачи профиля.",
            "The wizard changes only the selected account, its authorized_keys, and profile transfer folder.");
        StepEyebrow.Text = DeployLanguage.Text("УПРАВЛЕНИЕ ПОЛЬЗОВАТЕЛЯМИ И КЛЮЧАМИ", "USER AND KEY MANAGEMENT");
        StepTitle.Text = _step switch
        {
            0 => DeployLanguage.Text("Пользователь и комплект FSRDP", "User and FSRDP package"),
            1 => DeployLanguage.Text("Проверьте план выпуска", "Review the issuance plan"),
            _ => DeployLanguage.Text("Комплект пользователя готов", "User package is ready")
        };
        StepDescription.Text = _step switch
        {
            0 => DeployLanguage.Text("Используется существующий OpenSSH Server. Установка и его настройки не изменяются.", "The existing OpenSSH Server is used. Its installation and settings are not changed."),
            1 => DeployLanguage.Text("Будут выполнены только подготовка пользователя и выпуск ключевого комплекта.", "Only user preparation and key package issuance will be performed."),
            _ => DeployLanguage.Text("Сохраните профиль вручную или получите его из папки передачи через FSRDP.", "Save the profile manually or retrieve it from the transfer folder using FSRDP.")
        };
        NextButton.Content = _step switch
        {
            2 => DeployLanguage.Text("Закрыть", "Close"),
            _ when _createAccountMode => DeployLanguage.Text("Создать пользователя", "Create user"),
            _ => DeployLanguage.Text("Выпустить комплект", "Issue package")
        };
        ResultTitleText.Text = DeployLanguage.Text("✓  Комплект пользователя готов", "✓  User package is ready");
    }
}
