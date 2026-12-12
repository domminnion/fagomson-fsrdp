using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;
using Microsoft.Win32;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;

namespace Fagomson.SshServer.Deploy.Windows;

internal enum UserAccountAction { Password, State, Transfer, Export, Archive, ReserveCopy }

internal sealed class UserAccountActionWindow : Window
{
    private readonly string _userName, _sid;
    private readonly UserAccountAction _kind;
    private readonly bool _enable;
    private readonly StackPanel _body = new() { Margin = new Thickness(24, 20, 24, 16) };
    private readonly Button _apply, _close;
    private enum ResultTone { Neutral, Success, Warning, Error }
    private readonly TextBlock _result = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _resultHeading = new()
    {
        TextWrapping = TextWrapping.Wrap, FontSize = 17, FontWeight = FontWeights.Bold,
        Margin = new Thickness(0, 0, 0, 8), Visibility = Visibility.Collapsed
    };
    private readonly Border _resultCard = new()
    {
        Margin = new Thickness(0, 16, 0, 0), Padding = new Thickness(16),
        CornerRadius = new CornerRadius(10), BorderThickness = new Thickness(1),
        Background = new SolidColorBrush(Color.FromRgb(243, 248, 250)),
        BorderBrush = new SolidColorBrush(Color.FromRgb(199, 219, 228))
    };
    private readonly PasswordBox _password = new(), _confirmation = new();
    private readonly TextBox _visiblePassword = new() { Visibility = Visibility.Collapsed },
        _visibleConfirmation = new() { Visibility = Visibility.Collapsed };
    private readonly CheckBox _showPassword = new(), _acknowledge = new();
    private readonly TextBlock _keyboard = new() { TextWrapping = TextWrapping.Wrap };
    private readonly DispatcherTimer _keyboardTimer = new() { Interval = TimeSpan.FromMilliseconds(500) };
    private WindowsVaultPackage? _package;
    private IReadOnlyList<string> _missingReserves = [];
    private string _destination = "";
    private bool _busy, _completed;

    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    public UserAccountActionWindow(string userName, string sid, UserAccountAction kind, bool enable = false)
    {
        _userName = userName; _sid = sid; _kind = kind; _enable = enable;
        Title = kind switch
        {
            UserAccountAction.Password => T("Сменить пароль Windows", "Change Windows password"),
            UserAccountAction.State => enable ? T("Включить учётку", "Enable account") : T("Отключить учётку", "Disable account"),
            UserAccountAction.Transfer => T("Разместить комплект в папке выдачи", "Place package in transfer folder"),
            UserAccountAction.Archive => T("В хранилище администратора", "Move to administrator vault"),
            UserAccountAction.ReserveCopy => T("Сохранить копию в резерв", "Save a reserve copy"),
            _ => T("Сохранить комплект", "Save package")
        };
        Width = 680; Height = kind == UserAccountAction.Password ? 680 : 560;
        MinWidth = 500; MinHeight = 380;
        MaxHeight = Math.Max(380, SystemParameters.WorkArea.Height - 24);
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ShowInTaskbar = false; FontFamily = new FontFamily("Trebuchet MS");
        Background = new SolidColorBrush(Color.FromRgb(238, 245, 247));
        Foreground = new SolidColorBrush(Color.FromRgb(21, 59, 75));
        var root = new DockPanel();
        var heading = new StackPanel();
        heading.Children.Add(new TextBlock { Text = Title, FontSize = 23, FontWeight = FontWeights.Bold,
            Foreground = Brushes.White, TextWrapping = TextWrapping.Wrap });
        heading.Children.Add(new TextBlock { Text = userName, FontSize = 16, Foreground = Brushes.White,
            Margin = new Thickness(0, 8, 0, 0), TextWrapping = TextWrapping.Wrap });
        var header = new Border { Padding = new Thickness(24, 18, 24, 18),
            Background = new SolidColorBrush(Color.FromRgb(21, 83, 111)), Child = heading };
        DockPanel.SetDock(header, Dock.Top); root.Children.Add(header);
        var footer = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(20, 12, 20, 16) };
        _close = new Button { Content = T("Отмена", "Cancel"), IsCancel = true, MinWidth = 105,
            Style = (Style)FindResource("SecondaryButton"), Margin = new Thickness(0, 0, 10, 0) };
        _close.Click += (_, _) => Close();
        _apply = new Button { Content = kind switch
            {
                UserAccountAction.Password => T("Сменить пароль", "Change password"),
                UserAccountAction.State => enable ? T("Включить", "Enable") : T("Отключить", "Disable"),
                UserAccountAction.Transfer => T("Разместить копию", "Place copy"),
                UserAccountAction.Archive => T("Перенести в резерв", "Move to reserve"),
                UserAccountAction.ReserveCopy => T("Сохранить копию", "Save a copy"),
                _ => T("Сохранить ZIP", "Save ZIP")
            }, IsDefault = true, MinWidth = 160, Style = (Style)FindResource(
                kind == UserAccountAction.State && !enable ? "DangerButton" : "PrimaryButton") };
        _apply.Click += Apply_Click;
        footer.Children.Add(_close); footer.Children.Add(_apply);
        DockPanel.SetDock(footer, Dock.Bottom); root.Children.Add(footer);
        root.Children.Add(new ScrollViewer { Content = _body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled });
        Content = root;

        if (kind == UserAccountAction.Password) AddPasswordControls();
        else if (kind == UserAccountAction.State)
            AddText(enable
                ? T("Учётная запись Windows будет включена. Файлы, SSH-ключи и комплекты не меняются. Политика парольного входа SSH не изменяется.",
                    "The Windows account will be enabled. Files, SSH keys and packages are unchanged. SSH password authentication policy is unchanged.")
                : T("Учётная запись Windows будет отключена. Файлы, SSH-ключи и комплекты сохранятся. Уже открытые сеансы автоматически не завершаются: управляйте ими отдельно в списке сеансов.",
                    "The Windows account will be disabled. Files, SSH keys and packages are preserved. Existing sessions are not ended automatically; manage them separately in the session list."));
        else
        {
            AddText(kind == UserAccountAction.ReserveCopy
                ? T("Панель сохранит копии действующих ZIP в хранилище администратора. Пользователь сможет забрать свой комплект через FSRDP. Копируется уже выпущенный ключ.",
                    "The panel saves copies of active ZIP files in the administrator vault. The user can still retrieve the package through FSRDP. The archive contains the existing key.")
                : kind == UserAccountAction.Archive
                ? T("Если в резерве ещё нет такого комплекта, он будет сохранён. Если идентичная копия уже есть, она не будет перезаписана. В обоих случаях копия из папки выдачи удаляется только после проверки резервной копии. Ключ и пароль не меняются.",
                    "If the reserve has no such package, it will be saved. If an identical copy already exists, it will not be overwritten. In both cases, the transfer copy is deleted only after the reserve copy is checked. The key and password are unchanged.")
                : kind == UserAccountAction.Transfer
                ? T("В папке выдачи будет размещена копия действующего комплекта. Если точно такая же копия уже есть, она не перезаписывается. При различии содержимого операция остановится без замены. Резерв администратора, ключ и пароль не меняются. После получения клиент удалит только копию из папки выдачи.",
                    "A copy of the active package will be placed in the transfer folder. An identical existing copy is not overwritten. Different contents stop the operation without replacement. The administrator reserve, key and password are unchanged. Client retrieval removes only the transfer copy.")
                : T("Сохраняется копия действующего ZIP из хранилища администратора. Архив содержит закрытый SSH-ключ и может содержать данные входа. Защита самого ZIP не добавляется. Храните его в доверенном месте и передавайте безопасным способом.",
                    "Save a copy of the active ZIP from the administrator vault. It contains a private SSH key and may contain credentials. No ZIP encryption is added. Use trusted storage and a secure delivery method."));
            if (kind == UserAccountAction.Export)
            {
                var destination = new TextBlock { Text = T("Место сохранения не выбрано.", "No destination selected."),
                    TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 10, 0, 0) };
                var browse = new Button { Content = T("Выбрать файл...", "Choose file..."),
                    Style = (Style)FindResource("SecondaryButton"), HorizontalAlignment = HorizontalAlignment.Left };
                browse.Click += (_, _) =>
                {
                    var dialog = new SaveFileDialog { Title = Title, Filter = "ZIP (*.zip)|*.zip",
                        AddExtension = true, DefaultExt = ".zip", OverwritePrompt = true,
                        FileName = _package is null ? "FSRDP-Profile.zip" : Path.GetFileName(_package.Source) };
                    if (dialog.ShowDialog(this) != true) return;
                    _destination = dialog.FileName; destination.Text = _destination; UpdateApply();
                };
                _body.Children.Add(browse); _body.Children.Add(destination);
            }
        }
        var resultBody = new StackPanel();
        resultBody.Children.Add(_resultHeading);
        resultBody.Children.Add(_result);
        _resultCard.Child = resultBody;
        _body.Children.Add(_resultCard);
        Loaded += async (_, _) =>
        {
            if (kind == UserAccountAction.Password) { UpdateKeyboard(); _keyboardTimer.Start(); _password.Focus(); }
            if (kind is UserAccountAction.Transfer or UserAccountAction.Export or UserAccountAction.Archive or UserAccountAction.ReserveCopy)
            {
                SetBusy(true);
                try
                {
                    if (kind == UserAccountAction.ReserveCopy)
                    {
                        _missingReserves = await Task.Run(() => WindowsPackageDeliveryService.DescribeMissingReserves(_userName, _sid));
                        _result.Text = _missingReserves.Count == 0
                            ? T("Комплектов без резерва больше нет.", "All available packages now have a reserve.")
                            : string.Join(Environment.NewLine, _missingReserves.Select(Path.GetFileName));
                    }
                    else
                    {
                        _package = await Task.Run(() => kind == UserAccountAction.Archive
                            ? WindowsPackageDeliveryService.DescribeTransfer(_userName, _sid)
                            : WindowsPackageDeliveryService.Describe(_userName, _sid));
                        _result.Text = T("Комплект: ", "Package: ") + Path.GetFileName(_package.Source) +
                            (kind == UserAccountAction.Transfer ? Environment.NewLine + T("Папка выдачи: ", "Transfer folder: ") +
                                Path.Combine(_package.ProfileDirectory, "FSRDP-Profile-Transfer") : "");
                    }
                }
                catch (Exception error) { _result.Foreground = Brushes.Firebrick; _result.Text = error.Message; }
                finally { SetBusy(false); }
            }
        };
        Closing += (_, e) => { if (_busy) e.Cancel = true; };
        Closed += (_, _) => { _keyboardTimer.Stop(); ClearPasswords(); };
        UpdateApply();
    }

    private void ShowOperationResult(string heading, string message, ResultTone tone)
    {
        var background = Color.FromRgb(243, 248, 250);
        var border = Color.FromRgb(199, 219, 228);
        var foreground = Color.FromRgb(21, 59, 75);
        switch (tone)
        {
            case ResultTone.Success:
                background = Color.FromRgb(230, 247, 238);
                border = Color.FromRgb(145, 202, 165);
                foreground = Color.FromRgb(20, 104, 61);
                break;
            case ResultTone.Warning:
                background = Color.FromRgb(255, 246, 224);
                border = Color.FromRgb(228, 194, 123);
                foreground = Color.FromRgb(123, 83, 23);
                break;
            case ResultTone.Error:
                background = Color.FromRgb(253, 235, 236);
                border = Color.FromRgb(229, 165, 171);
                foreground = Color.FromRgb(156, 42, 49);
                break;
        }
        _resultCard.Background = new SolidColorBrush(background);
        _resultCard.BorderBrush = new SolidColorBrush(border);
        _resultHeading.Foreground = _result.Foreground = new SolidColorBrush(foreground);
        _resultHeading.Text = heading;
        _resultHeading.Visibility = Visibility.Visible;
        _result.Text = message;
    }

    private void AddText(string text)
    {
        _body.Children.Add(new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 16), LineHeight = 20 });
    }

    private void AddPasswordControls()
    {
        AddText(T("Меняется пароль локальной учётной записи Windows. Старый пароль не требуется. SSH-ключ и пароль его защиты не изменяются.",
            "This resets the local Windows account password. The old password is not required. The SSH key and its passphrase are unchanged."));
        AddText(T("Важно: административный сброс может лишить пользователя доступа к EFS-файлам, личным сертификатам и сохранённым секретам, защищённым старым паролем. Не используйте сброс вместо обычной смены известного пользователю пароля без необходимости.",
            "Important: an administrative reset may make EFS files, personal certificates and saved secrets protected by the old password inaccessible. Avoid using a reset instead of a normal password change unless needed."));
        _keyboard.Margin = new Thickness(0, 0, 0, 12); _body.Children.Add(_keyboard);
        _keyboardTimer.Tick += (_, _) => UpdateKeyboard();
        AddPasswordField(T("Новый пароль", "New password"), _password, _visiblePassword);
        AddPasswordField(T("Подтверждение пароля", "Confirm password"), _confirmation, _visibleConfirmation);
        _showPassword.Content = T("Показать оба пароля", "Show both passwords");
        _showPassword.Margin = new Thickness(0, 2, 0, 12);
        _showPassword.Checked += (_, _) =>
        {
            _visiblePassword.Text = _password.Password; _visibleConfirmation.Text = _confirmation.Password;
            _password.Visibility = _confirmation.Visibility = Visibility.Collapsed;
            _visiblePassword.Visibility = _visibleConfirmation.Visibility = Visibility.Visible;
        };
        _showPassword.Unchecked += (_, _) =>
        {
            _password.Password = _visiblePassword.Text; _confirmation.Password = _visibleConfirmation.Text;
            _visiblePassword.Clear(); _visibleConfirmation.Clear();
            _password.Visibility = _confirmation.Visibility = Visibility.Visible;
            _visiblePassword.Visibility = _visibleConfirmation.Visibility = Visibility.Collapsed;
        };
        _body.Children.Add(_showPassword);
        _acknowledge.Content = new TextBlock { Text = T("Риск для зашифрованных данных понятен. Сбросить пароль.",
            "I understand the encrypted-data risk. Reset the password."), TextWrapping = TextWrapping.Wrap };
        _acknowledge.Checked += (_, _) => UpdateApply(); _acknowledge.Unchecked += (_, _) => UpdateApply();
        _body.Children.Add(_acknowledge);
    }

    private void AddPasswordField(string label, PasswordBox hidden, TextBox visible)
    {
        _body.Children.Add(new TextBlock { Text = label, Margin = new Thickness(0, 0, 0, 5) });
        hidden.MaxLength = visible.MaxLength = 256;
        hidden.MinHeight = visible.MinHeight = 38;
        hidden.Margin = visible.Margin = new Thickness(0, 0, 0, 12);
        _body.Children.Add(hidden); _body.Children.Add(visible);
    }

    private void UpdateKeyboard()
    {
        _keyboard.Text = T("Раскладка: ", "Keyboard layout: ") +
            InputLanguageManager.Current.CurrentInputLanguage.DisplayName +
            (Keyboard.IsKeyToggled(Key.CapsLock) ? " | CAPS LOCK" : "");
        _keyboard.Foreground = Keyboard.IsKeyToggled(Key.CapsLock) ? Brushes.Firebrick : Foreground;
    }

    private void ClearPasswords()
    {
        _password.Clear(); _confirmation.Clear(); _visiblePassword.Clear(); _visibleConfirmation.Clear();
    }

    private void SetBusy(bool busy)
    {
        _busy = busy; _body.IsEnabled = !busy && !_completed; _close.IsEnabled = !busy; UpdateApply();
    }

    private void UpdateApply()
    {
        _apply.IsEnabled = !_busy && !_completed && (_kind switch
        {
            UserAccountAction.Password => _acknowledge.IsChecked == true,
            UserAccountAction.Transfer or UserAccountAction.Archive => _package is not null,
            UserAccountAction.ReserveCopy => _missingReserves.Count > 0,
            UserAccountAction.Export => _package is not null && _destination.Length > 0,
            _ => true
        });
    }

    private async void Apply_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || _completed || !_apply.IsEnabled) return;
        var operation = _kind switch
        {
            UserAccountAction.Password => "account.password-reset",
            UserAccountAction.State => _enable ? "account.enable" : "account.disable",
            UserAccountAction.Transfer => "package.place-for-retrieval",
            UserAccountAction.Archive => "package.archive",
            UserAccountAction.ReserveCopy => "package.reserve-copy",
            _ => "package.export"
        };
        SetBusy(true);
        ShowOperationResult(T("Выполняем действие", "Working"),
            T("Дождитесь результата операции.", "Please wait for the operation result."), ResultTone.Neutral);
        string password = "", confirmation = "";
        try
        {
            WindowsPackageDeliveryResult? delivery = null;
            if (_kind == UserAccountAction.Password)
            {
                password = _showPassword.IsChecked == true ? _visiblePassword.Text : _password.Password;
                confirmation = _showPassword.IsChecked == true ? _visibleConfirmation.Text : _confirmation.Password;
                if (password.Length == 0 || password != confirmation)
                    throw new InvalidOperationException(T("Пароли пустые или не совпадают.", "Passwords are empty or do not match."));
                ClearPasswords();
                await Task.Run(() => WindowsUserAccountActions.ResetPassword(_userName, _sid, password));
                _result.Text = T("Пароль Windows изменён. Обновите сохранённый пароль в клиенте. SSH-ключ и пароль ключа не менялись.",
                    "Windows password changed. Update any password saved in the client. The SSH key and its passphrase are unchanged.");
            }
            else if (_kind == UserAccountAction.State)
            {
                await Task.Run(() => WindowsUserAccountActions.SetEnabled(_userName, _sid, _enable));
                _result.Text = _enable ? T("Учётная запись включена.", "Account enabled.")
                    : T("Учётная запись отключена. Уже открытые сеансы не завершались. Для поиска отключённой учётки включите фильтр «Показывать служебные и отключённые».",
                        "Account disabled. Existing sessions were not ended. Enable Show service and disabled accounts to find this account later.");
            }
            else if (_kind == UserAccountAction.Archive)
                delivery = await Task.Run(() => WindowsPackageDeliveryService.Archive(_userName, _sid, _package!));
            else if (_kind == UserAccountAction.ReserveCopy)
            {
                var saved = await Task.Run(() => WindowsPackageDeliveryService.SaveReserves(_userName, _sid, _missingReserves));
                _result.Text = saved == 0
                    ? T("Идентичные копии уже есть в хранилище администратора.", "Identical copies are already in the administrator vault.")
                    : T($"Сохранено резервных копий: {saved}. Комплекты остаются в папке выдачи.",
                        $"Reserve copies saved: {saved}. The packages remain in the transfer folder.");
            }
            else if (_kind == UserAccountAction.Transfer)
                delivery = await Task.Run(() => WindowsPackageDeliveryService.PlaceForRetrievalAsync(_userName, _sid, _package!));
            else
                delivery = await Task.Run(() => WindowsPackageDeliveryService.Export(_userName, _sid, _package!, _destination));
            if (delivery is not null)
            {
                string heading, message;
                var incomplete = delivery.Warnings.Count > 0;
                if (_kind == UserAccountAction.Archive)
                {
                    incomplete |= !delivery.SourceCopyRemoved;
                    heading = incomplete ? T("Перенос завершён не полностью", "Transfer is incomplete") :
                        delivery.ExistingCopyRetained ? T("Лишняя копия удалена", "Redundant copy deleted") :
                        T("Перенос завершён", "Transfer completed");
                    message = delivery.ExistingCopyRetained
                        ? T("Такой комплект уже находится в хранилище администратора. Существующий ZIP не перезаписывался.",
                            "This package is already in the administrator vault. The existing ZIP was not overwritten.")
                        : T("Комплект сохранён в хранилище администратора.",
                            "The package was saved in the administrator vault.");
                    message += Environment.NewLine + (delivery.SourceCopyRemoved
                        ? T("Копия из папки выдачи удалена.", "The copy in the transfer folder was deleted.")
                        : T("Удаление копии из папки выдачи не подтверждено. Резервная копия доступна.",
                            "Deletion of the transfer copy was not confirmed. The reserve copy is available."));
                    message += Environment.NewLine + T("Ключ и пароль не изменялись.", "The key and password were not changed.");
                }
                else if (_kind == UserAccountAction.Transfer)
                {
                    heading = incomplete ? T("Выдача подготовлена, очистка не завершена", "Retrieval is ready; cleanup is incomplete") :
                        delivery.ExistingCopyRetained ? T("Комплект уже доступен для получения", "Package is already available for retrieval") :
                        T("Комплект размещён в папке выдачи", "Package placed in the transfer folder");
                    message = delivery.ExistingCopyRetained
                        ? T("В папке выдачи находится точно такой же комплект. Повторное копирование не потребовалось. Обе копии оставлены без изменений.",
                            "The transfer folder contains an identical package. No additional copy was needed. Both copies were left unchanged.")
                        : T("Копия действующего комплекта размещена в папке выдачи. Комплект в хранилище администратора остался без изменений.",
                            "A copy of the active package was placed in the transfer folder. The administrator-vault package was left unchanged.");
                    if (delivery.RemovedObsoleteCopies > 0)
                        message += Environment.NewLine + T(
                            $"Удалено прежних ZIP из папки выдачи: {delivery.RemovedObsoleteCopies}.",
                            $"Older ZIPs removed from the transfer folder: {delivery.RemovedObsoleteCopies}.");
                    message += Environment.NewLine + T("Новый ключ не выпускался. Ключ и пароль не изменялись.",
                        "No new key was issued. The key and password were not changed.");
                }
                else
                {
                    heading = incomplete ? T("Выполнено с предупреждениями", "Completed with warnings") :
                        T("Комплект сохранён", "Package saved");
                    message = T("Копия ZIP сохранена в выбранном месте.", "A ZIP copy was saved at the selected location.") +
                        Environment.NewLine + T("Копия администратора сохранена.", "The administrator copy is retained.");
                }
                if (delivery.Warnings.Count > 0)
                    message += Environment.NewLine + Environment.NewLine + string.Join(Environment.NewLine, delivery.Warnings);
                if (incomplete)
                    message += Environment.NewLine + T("Устраните указанную причину, затем повторите действие.",
                        "Resolve the reported issue, then repeat the action.");
                message += Environment.NewLine + Environment.NewLine + T("Путь комплекта: ", "Package path: ") + delivery.Path;
                ShowOperationResult(heading, message, incomplete ? ResultTone.Warning : ResultTone.Success);
            }
            else
                ShowOperationResult(T("Действие выполнено", "Action completed"), _result.Text, ResultTone.Success);
            WindowsManagerAudit.Write(operation, delivery?.Warnings.Count > 0 ? "incomplete" : "success", _userName, _sid);
            _completed = true;
            _close.Content = T("Закрыть", "Close");
        }
        catch (Exception error)
        {
            WindowsManagerAudit.Write(operation, error is WindowsPackageConflictException ? "conflict" : "failed", _userName, _sid, errorType: error.GetType().Name);
            // Passwords are never included in audit fields or command-line arguments.
            ShowOperationResult(error is WindowsPackageConflictException
                    ? T("Конфликт комплектов", "Package conflict")
                    : T("Операция не завершена", "Operation did not complete"),
                error.Message, error is WindowsPackageConflictException ? ResultTone.Warning : ResultTone.Error);
        }
        finally
        {
            password = confirmation = "";
            if (_kind == UserAccountAction.Password) ClearPasswords();
            SetBusy(false);
        }
    }
}
