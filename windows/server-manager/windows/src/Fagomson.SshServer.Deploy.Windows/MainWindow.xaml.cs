using Fagomson.SshServer.Deploy.Core;
using Microsoft.Win32;
using System.Windows;

namespace Fagomson.SshServer.Deploy.Windows;

public partial class MainWindow : Window
{
    private readonly DeploymentDraft _draft = new();
    private readonly FrameworkElement[] _panels;
    private readonly string[] _titles =
    {
        "Что требуется подготовить?",
        "Какая система будет сервером?",
        "Как выполнить первоначальный вход?",
        "Как настроить авторизацию?",
        "Проверьте план развёртывания",
        "Макет сценария готов"
    };
    private readonly string[] _descriptions =
    {
        "Выберите локальное или удалённое развёртывание.",
        "Локальный мастер начинает с Windows. Удалённая ветка также поддержит Linux.",
        "Пароль используется только для bootstrap и никогда не сохраняется в профиле.",
        "Первый тест оставляет парольный вход, затем FSRDP устанавливает и проверяет ключ.",
        "Здесь будет точный список изменений и точка восстановления.",
        "Можно вернуться назад и проверить другую ветку мастера."
    };
    private int _currentStep;

    public MainWindow()
    {
        InitializeComponent();
        var defaultDisplayName = Environment.MachineName;
        DisplayNameInput.Text = defaultDisplayName;
        PlanServerName.Text = defaultDisplayName;
        _panels =
        [
            ScenarioPanel,
            PlatformPanel,
            AccessPanel,
            AuthenticationPanel,
            PlanPanel,
            ResultPanel
        ];
        Loaded += (_, _) =>
        {
            ApplyScenarioRules();
            ApplyKeyMode();
            ShowStep(0);
        };
    }

    private void Next_Click(object sender, RoutedEventArgs e)
    {
        CaptureDraft();
        if (_currentStep < _panels.Length - 1)
        {
            ShowStep(_currentStep + 1);
            return;
        }
        Close();
    }

    private void Back_Click(object sender, RoutedEventArgs e)
    {
        if (_currentStep > 0)
        {
            CaptureDraft();
            ShowStep(_currentStep - 1);
        }
    }

    private void Reset_Click(object sender, RoutedEventArgs e)
    {
        LocalTargetRadio.IsChecked = true;
        WindowsPlatformRadio.IsChecked = true;
        CreateAccountRadio.IsChecked = true;
        PasswordFirstRadio.IsChecked = true;
        KeepPasswordCheck.IsChecked = true;
        DisplayNameInput.Text = Environment.MachineName;
        HostInput.Clear();
        PortInput.Text = "22";
        UserNameInput.Text = "fsrdp-admin";
        PasswordInput.Clear();
        PublicKeyPathInput.Clear();
        ApplyScenarioRules();
        ApplyKeyMode();
        ShowStep(0);
    }

    private void ShowStep(int step)
    {
        _currentStep = Math.Clamp(step, 0, _panels.Length - 1);
        for (var index = 0; index < _panels.Length; index++)
        {
            _panels[index].Visibility = index == _currentStep ? Visibility.Visible : Visibility.Collapsed;
        }

        StepsList.SelectedIndex = _currentStep;
        StepEyebrow.Text = $"ШАГ {_currentStep + 1} ИЗ {_panels.Length}";
        StepTitle.Text = _titles[_currentStep];
        StepDescription.Text = _descriptions[_currentStep];
        BackButton.IsEnabled = _currentStep > 0;
        NextButton.Content = _currentStep switch
        {
            4 => "Показать результат",
            5 => "Закрыть",
            _ => "Продолжить"
        };

        if (_currentStep == 4)
        {
            UpdatePlan();
        }
        else if (_currentStep == 5)
        {
            UpdateResult();
        }
    }

    private void CaptureDraft()
    {
        _draft.TargetLocation = RemoteTargetRadio.IsChecked == true
            ? DeploymentTargetLocation.RemoteServer
            : DeploymentTargetLocation.LocalComputer;
        _draft.TargetOs = LinuxPlatformRadio.IsChecked == true
            ? DeploymentTargetOs.Linux
            : AutoPlatformRadio.IsChecked == true
                ? DeploymentTargetOs.AutoDetect
                : DeploymentTargetOs.Windows;
        _draft.AuthenticationMode = PublicKeyNowRadio.IsChecked == true
            ? BootstrapAuthenticationMode.PublicKey
            : BootstrapAuthenticationMode.PasswordFirst;
        _draft.DisplayName = string.IsNullOrWhiteSpace(DisplayNameInput.Text)
            ? "Новый SSH-сервер"
            : DisplayNameInput.Text.Trim();
        _draft.Host = _draft.TargetLocation == DeploymentTargetLocation.LocalComputer
            ? "localhost"
            : HostInput.Text.Trim();
        _draft.SshPort = int.TryParse(PortInput.Text, out var port) && port is > 0 and <= 65535 ? port : 22;
        _draft.AdminUser = string.IsNullOrWhiteSpace(UserNameInput.Text)
            ? "fsrdp-admin"
            : UserNameInput.Text.Trim();
        _draft.CreateDedicatedAccount = CreateAccountRadio.IsChecked == true;
        _draft.BootstrapPasswordEntered = PasswordInput.SecurePassword.Length > 0;
        _draft.PublicKeyPath = PublicKeyPathInput.Text.Trim();
        _draft.KeepPasswordAuthentication = KeepPasswordCheck.IsChecked == true;
    }

    private void UpdatePlan()
    {
        CaptureDraft();
        PlanServerName.Text = _draft.DisplayName;
        var location = _draft.TargetLocation == DeploymentTargetLocation.LocalComputer
            ? "Этот компьютер"
            : string.IsNullOrWhiteSpace(_draft.Host) ? "Удалённый сервер" : _draft.Host;
        var operatingSystem = _draft.TargetOs switch
        {
            DeploymentTargetOs.Linux => "Linux",
            DeploymentTargetOs.AutoDetect => "Автоопределение",
            _ => "Windows"
        };
        var authentication = _draft.AuthenticationMode == BootstrapAuthenticationMode.PasswordFirst
            ? "первоначальный вход по паролю"
            : string.IsNullOrWhiteSpace(_draft.PublicKeyPath)
                ? "публичный ключ ещё не выбран"
                : "публичный ключ выбран";

        PlanTargetText.Text = $"{location} • {operatingSystem} • SSH {_draft.SshPort}";
        PlanAccessText.Text = $"Пользователь: {_draft.AdminUser}; {authentication}. Пароль не записывается в план.";
        PlanNotice.Text = _draft.AuthenticationMode == BootstrapAuthenticationMode.PasswordFirst
            ? "Согласованный тест: порт 22 и парольный вход. Ключ затем устанавливается и проверяется из FSRDP."
            : "В функциональном выпуске мастер установит только публичную часть ключа.";
    }

    private void UpdateResult()
    {
        CaptureDraft();
        var target = _draft.TargetLocation == DeploymentTargetLocation.LocalComputer
            ? "локальной Windows-машины"
            : "удалённого сервера";
        ResultSummary.Text =
            $"Будет реализовано развёртывание для {target} с SSH-портом {_draft.SshPort}. " +
            "Сначала появится безопасный аудит, затем установка с резервной копией и откатом.";
    }

    private void TargetChoice_Changed(object sender, RoutedEventArgs e)
    {
        if (IsLoaded)
        {
            ApplyScenarioRules();
        }
    }

    private void KeyMode_Changed(object sender, RoutedEventArgs e)
    {
        if (IsLoaded)
        {
            ApplyKeyMode();
        }
    }

    private void ApplyScenarioRules()
    {
        var isRemote = RemoteTargetRadio.IsChecked == true;
        RemoteHostFields.Visibility = isRemote ? Visibility.Visible : Visibility.Collapsed;
        LinuxPlatformRadio.IsEnabled = isRemote;
        AutoPlatformRadio.IsEnabled = isRemote;
        LocalPlatformHint.Visibility = isRemote ? Visibility.Collapsed : Visibility.Visible;
        if (!isRemote)
        {
            WindowsPlatformRadio.IsChecked = true;
        }
    }

    private void ApplyKeyMode()
    {
        var useKey = PublicKeyNowRadio.IsChecked == true;
        KeyPathGrid.IsEnabled = useKey;
        KeepPasswordCheck.IsEnabled = !useKey;
        KeepPasswordCheck.IsChecked = !useKey;
    }

    private void BrowsePublicKey_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Выберите публичный SSH-ключ",
            Filter = "Публичные SSH-ключи (*.pub)|*.pub|Все файлы (*.*)|*.*",
            CheckFileExists = true
        };
        if (dialog.ShowDialog(this) == true)
        {
            PublicKeyPathInput.Text = dialog.FileName;
        }
    }
}