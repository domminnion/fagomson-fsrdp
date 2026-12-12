using Microsoft.Win32;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class WindowsManagerOwnershipWindow : Window
{
    private readonly StackPanel _body = new() { Margin = new Thickness(24) };
    private readonly TextBlock _notice = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 12, 0, 0) };
    private readonly bool _startup;
    private WindowsOwnershipSnapshot _state = null!;

    public WindowsManagerOwnershipWindow(bool startup = false)
    {
        _startup = startup;
        Title = T("Владелец и администраторы | ", "Owner and administrators | ") + DeployBuildInfo.DisplayVersion;
        Width = 740; Height = 760; MinWidth = 620; MinHeight = 520;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        FontFamily = new FontFamily("Trebuchet MS"); FontSize = 14;
        Foreground = new SolidColorBrush(Color.FromRgb(21, 59, 75));
        Background = new SolidColorBrush(Color.FromRgb(236, 244, 248));
        ManagerDialogStyles.Apply(this);
        var layout = new DockPanel();
        var header = new TextBlock { Text = T("Владение и полномочия панели", "Panel ownership and permissions"),
            Foreground = Brushes.White, Background = new SolidColorBrush(Color.FromRgb(21, 83, 111)),
            FontSize = 24, FontWeight = FontWeights.Bold, Padding = new Thickness(24, 20, 24, 20) };
        DockPanel.SetDock(header, Dock.Top); layout.Children.Add(header);
        var close = new Button { Content = T("Закрыть", "Close"), Margin = new Thickness(24, 12, 24, 16),
            Padding = new Thickness(20, 9, 20, 9), HorizontalAlignment = HorizontalAlignment.Right, IsCancel = true };
        close.Click += (_, _) => Close();
        DockPanel.SetDock(close, Dock.Bottom); layout.Children.Add(close);
        layout.Children.Add(new ScrollViewer { Content = _body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        Content = layout;
        Loaded += (_, _) =>
        {
            try { Refresh(); }
            catch (Exception error) { MessageBox.Show(this, error.Message, Title, MessageBoxButton.OK, MessageBoxImage.Warning); Close(); }
        };
    }

    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);
    private void Text(string value, bool heading = false)
    {
        _body.Children.Add(new TextBlock { Text = value, TextWrapping = TextWrapping.Wrap,
            FontWeight = heading ? FontWeights.Bold : FontWeights.Normal,
            FontSize = heading ? 18 : 14, Margin = new Thickness(0, 0, 0, 12) });
    }
    private Button Button(string label, Action action, bool enabled = true)
    {
        var button = new Button { Content = label, IsEnabled = enabled, HorizontalAlignment = HorizontalAlignment.Left,
            Padding = new Thickness(18, 9, 18, 9), Margin = new Thickness(0, 0, 12, 12) };
        button.Click += (_, _) =>
        {
            try { action(); if (IsVisible) Refresh(); }
            catch (Exception error) { _notice.Foreground = Brushes.Firebrick; _notice.Text = error.Message; }
        };
        _body.Children.Add(button);
        return button;
    }
    private bool Confirm(string value) => BrandedMessageBox.Show(this, value, Title, MessageBoxButton.YesNo,
        MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;

    private string? RecoveryOutput()
    {
        var dialog = new SaveFileDialog
        {
            Title = T("Сохранить новый код восстановления владельца", "Save a new owner recovery key"),
            Filter = T("Файл восстановления (*.txt)|*.txt", "Recovery file (*.txt)|*.txt"),
            FileName = "Fagomson-owner-recovery-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".txt",
            AddExtension = true, DefaultExt = ".txt", OverwritePrompt = true
        };
        // The service uses CreateNew: an existing file is never overwritten even after this dialog.
        return dialog.ShowDialog(this) == true ? dialog.FileName : null;
    }

    public static bool EnsureAccess(bool finishingInstallation)
    {
        var state = WindowsManagerOwnership.Inspect();
        if (finishingInstallation || state.Status is WindowsOwnershipStatus.NewInstallation or WindowsOwnershipStatus.MigrationRequired)
            state = OfferProgramDataOwnerRepair(state);
        if (state.Status == WindowsOwnershipStatus.Ready && state.Role != WindowsPanelRole.None)
            return true;
        var dialog = new WindowsManagerOwnershipWindow(startup: true) { WindowStartupLocation = WindowStartupLocation.CenterScreen };
        if (dialog.ShowDialog() != true) return false;
        WindowsManagerOwnership.RequirePanelAccess();
        return true;
    }

    private static WindowsOwnershipSnapshot OfferProgramDataOwnerRepair(WindowsOwnershipSnapshot state, Window? owner = null)
    {
        var repair = WindowsManagerOwnership.PlanProgramDataOwnerRepair(state);
        if (repair is null || !ConfirmProgramDataOwnerRepair(repair, owner)) return state;
        WindowsManagerOwnership.ApplyProgramDataOwnerRepair(repair);
        return WindowsManagerOwnership.Inspect();
    }

    private static bool ConfirmProgramDataOwnerRepair(WindowsProtectedStorage.ProgramDataOwnerRepair repair, Window? owner)
    {
        var title = T("Восстановление прав ProgramData", "Restore ProgramData permissions");
        var message = T(
            $"Каталог {repair.Path} принадлежит учётной записи {repair.Account}. У неё также есть отдельное разрешение «Полный доступ» к самому каталогу. Из-за этого панель может отказать другим назначенным администраторам.\n\n" +
            $"Вернуть владельца «СИСТЕМА» (SYSTEM) и убрать отдельное разрешение для {repair.Account}? Остальные разрешения, вложенные папки, настройки SSH и ключи сохранятся. Панель сохранит прежние права для отката.",
            $"{repair.Path} is owned by {repair.Account}, which also has a separate Full Control entry on the directory itself. The panel may deny access to other appointed administrators.\n\n" +
            $"Restore SYSTEM as the Windows owner and remove the separate entry for {repair.Account}? Other permissions, subfolders, SSH settings and keys are preserved. The panel keeps the previous permissions for rollback.");
        var answer = owner is null
            ? BrandedMessageBox.Show(message, title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No)
            : BrandedMessageBox.Show(owner, message, title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        return answer == MessageBoxResult.Yes;
    }

    private void Refresh()
    {
        _state = WindowsManagerOwnership.Inspect();
        _body.Children.Clear();
        _notice.Text = "";
        Text(T("Текущая учётка: ", "Current account: ") + _state.ActorName, true);
        Text(T("Права Windows и роль в панели независимы. Выпуск SSH-ключа не назначает администратора панели.",
            "Windows rights and panel roles are independent. Issuing an SSH key does not appoint a panel administrator."));
        var storage = WindowsManagerOwnership.InspectStorage();
        if (storage.Error is not null)
        {
            Text(T("Хранилище панели недоступно", "Panel storage is unavailable"), true);
            if (storage.CanRepair)
            {
                Text(T("ProgramData наследует право удаления каталога для группы «Прошедшие проверку». Панель может исправить это разрешение.",
                    "ProgramData inherits a permission for Authenticated Users to delete the directory. The panel can repair that permission."));
                Button(T("Исправить права ProgramData…", "Repair ProgramData permissions…"), () =>
                {
                    if (!Confirm(T(
                        "Сохранить текущие правила ProgramData как явные и убрать у группы «Прошедшие проверку» право удаления самого каталога? Разрешения вложенных папок сохранятся.",
                        "Keep the current ProgramData rules as explicit entries and remove the permission for Authenticated Users to delete the directory itself? Permissions on child folders are preserved.")))
                        return;
                    WindowsManagerOwnership.RepairStorage();
                    if (!_startup) return;
                    var state = OfferProgramDataOwnerRepair(WindowsManagerOwnership.Inspect(), this);
                    if (state.Status == WindowsOwnershipStatus.Ready && state.Role != WindowsPanelRole.None)
                    {
                        DialogResult = true;
                        Close();
                    }
                });
            }
            else
            {
                Text(storage.Error);
            }
            _body.Children.Add(_notice);
            return;
        }
        if (_state.Status is WindowsOwnershipStatus.NewInstallation or WindowsOwnershipStatus.MigrationRequired)
        {
            var migrating = _state.Status == WindowsOwnershipStatus.MigrationRequired;
            Text(migrating ? T("Переход существующей установки", "Existing-installation migration") :
                T("Первоначальное закрепление владельца", "Initial owner registration"), true);
            Text(T("Владельцем станет: ", "The owner will be: ") + _state.ActorName);
            Text(T("Другие администраторы Windows автоматически прав панели не получат. Пользователи, ключи, комплекты, SSH/RDP и личные SMTP-настройки не изменяются.",
                "Other Windows administrators receive no automatic panel role. Users, keys, packages, SSH/RDP and personal SMTP settings remain unchanged."));
            var consent = new CheckBox { Content = T("Подтверждаю назначение этой учётки владельцем.",
                "Confirm this account as the owner."), Margin = new Thickness(0, 0, 0, 16) };
            _body.Children.Add(consent);
            Button(T("Закрепить владельца...", "Register owner..."), () =>
            {
                if (consent.IsChecked != true) throw new InvalidOperationException(T("Подтвердите владельца.", "Confirm the owner."));
                var destination = RecoveryOutput(); if (destination is null) return;
                WindowsManagerOwnership.Initialize(_state.ActorSid, migrating ? "migration" : "new", destination, true);
                if (_startup) { DialogResult = true; Close(); }
            });
        }
        else if (_state.Status == WindowsOwnershipStatus.RecoveryRequired)
        {
            Text(T("Необходимо восстановление владения", "Owner recovery is required"), true);
            Text(_state.Reason);
            Text(T("Автоматического назначения нового владельца нет. Введите код из ранее сохранённого файла восстановления. При восстановлении прежние назначения администраторов панели сбрасываются; SSH-ключи и подключения сохраняются.",
                "A new owner is not assigned automatically. Enter the key from the previously saved recovery file. Recovery clears previous panel-administrator appointments; SSH keys and connections are preserved."));
            var recovery = new PasswordBox { Margin = new Thickness(0, 0, 0, 12), MaxLength = 128 };
            _body.Children.Add(recovery);
            Button(T("Восстановить владение...", "Recover ownership..."), () =>
            {
                if (!Confirm(T("Восстановить владение для текущей административной учётки и сбросить прежние назначения панели?",
                    "Recover ownership for the current administrator and clear previous panel appointments?"))) return;
                var destination = RecoveryOutput(); if (destination is null) return;
                try { WindowsManagerOwnership.Recover(recovery.Password, destination, true); }
                finally { recovery.Clear(); }
                if (_startup) { DialogResult = true; Close(); }
            });
        }
        else
        {
            Text(T("Владелец: ", "Owner: ") + _state.OwnerName, true);
            Text(T("Ваша роль: ", "Your role: ") + (_state.Role == WindowsPanelRole.Owner ?
                T("Владелец панели", "Panel owner") : _state.Role == WindowsPanelRole.Administrator ?
                T("Администратор панели", "Panel administrator") : T("Не назначен", "Not appointed")));
            if (_state.CanAcceptTransfer)
                Button(T("Принять владение...", "Accept ownership..."), () =>
                {
                    if (!Confirm(T("Принять владение? Прежний владелец не станет администратором панели автоматически.",
                        "Accept ownership? The previous owner is not automatically appointed as a panel administrator."))) return;
                    var destination = RecoveryOutput(); if (destination is null) return;
                    WindowsManagerOwnership.AcceptTransfer(_state.Revision, destination);
                    if (_startup) { DialogResult = true; Close(); }
                });
            if (_state.Role == WindowsPanelRole.None && !_state.CanAcceptTransfer)
                Text(T("Владелец должен отдельно назначить вам доступ к панели.",
                    "The owner must separately appoint you to access the panel."));
            if (_state.Role == WindowsPanelRole.Owner) OwnerControls();
        }
        Text(T("Код восстановления храните отдельно и не отправляйте в журнал или чат. Перенос владения не переносит личные SMTP-секреты и приватные ключи.",
            "Keep the recovery key separately; do not send it to logs or chats. Ownership transfer does not transfer personal SMTP secrets or private keys."));
        _body.Children.Add(_notice);
    }

    private void OwnerControls()
    {
        Button(T("Перейти с выпуском новых SSH-ключей…", "Migrate with new SSH keys…"), () =>
            new WindowsPersonalSshRotationWindow { Owner = this }.ShowDialog());
        Button(T("Перенести прежние SSH-ключи…", "Migrate existing SSH keys…"), () =>
            new WindowsPersonalSshAccessWindow { Owner = this }.ShowDialog());
        if (WindowsOpenSshInstallationProbe.Inspect().Kind == OpenSshInstallationKind.ExternalOpenSsh)
            Button(T("Параметры удаления панели…", "Panel removal options…"), () =>
                new UninstallOptionsWindow("", false, externalOpenSsh: true) { Owner = this }.ShowDialog());
        var accounts = WindowsAccountService.GetLocalAccounts();
        Text(T("Назначенные администраторы панели", "Appointed panel administrators"), true);
        foreach (var grant in _state.Administrators)
        {
            var account = accounts.SingleOrDefault(a => a.Sid == grant.Sid);
            var active = account is not null && !account.Disabled && WindowsAccountService.IsAdministrator(account.Name);
            var label = (account?.Name ?? T("Учётка отсутствует", "Account missing")) + " | " + grant.Sid +
                (active ? "" : T(" | Назначение не действует", " | Appointment inactive"));
            Text(label);
            Text(grant.AllUsers ? T("Область: все остальные учётки", "Scope: all other accounts") :
                T("Выбранных учёток: ", "Selected accounts: ") + grant.UserSids.Length);
            Button(T("Отозвать это назначение", "Revoke this appointment"), () =>
            {
                if (!Confirm(T("Отозвать только назначение панели для указанного SID? Пароли, SSH-ключи и права Windows не изменятся.",
                    "Revoke only this SID's panel appointment? Passwords, SSH keys and Windows rights stay unchanged."))) return;
                WindowsManagerOwnership.RevokeAdministratorIdentity(grant.Sid, _state.Revision);
            });
        }
        var eligible = accounts.Where(a => !a.Disabled && !a.ServiceAccount && a.Sid != _state.OwnerSid &&
            WindowsAccountService.IsAdministrator(a.Name)).ToArray();
        Text(T("Назначение администратора панели", "Panel-administrator appointment"), true);
        var administrators = new ComboBox { ItemsSource = eligible, DisplayMemberPath = "Name",
            Margin = new Thickness(0, 0, 0, 12), MinHeight = 36 };
        administrators.SelectedItem = eligible.FirstOrDefault();
        _body.Children.Add(administrators);
        var all = new CheckBox { Content = T("Разрешить управление всеми остальными учётками",
            "Allow managing all other accounts"), Margin = new Thickness(0, 0, 0, 12) };
        _body.Children.Add(all);
        Text(T("Либо выберите разрешённых пользователей. Владелец и другие администраторы панели остаются защищены.",
            "Alternatively select permitted users. The owner and other panel administrators remain protected."));
        var scope = new ListBox { SelectionMode = SelectionMode.Multiple, DisplayMemberPath = "Name", Height = 160,
            ItemsSource = accounts.Where(a => !a.ServiceAccount && a.Sid != _state.OwnerSid &&
                !_state.Administrators.Any(g => g.Sid == a.Sid)).ToArray(), Margin = new Thickness(0, 0, 0, 16) };
        _body.Children.Add(scope);
        void LoadScope()
        {
            scope.SelectedItems.Clear(); all.IsChecked = false;
            if (administrators.SelectedItem is not WindowsLocalAccount selected) return;
            var grant = _state.Administrators.FirstOrDefault(a => a.Sid == selected.Sid);
            if (grant is null) return;
            all.IsChecked = grant.AllUsers;
            foreach (WindowsLocalAccount account in scope.Items)
                if (grant.UserSids.Contains(account.Sid, StringComparer.OrdinalIgnoreCase)) scope.SelectedItems.Add(account);
        }
        administrators.SelectionChanged += (_, _) => LoadScope();
        all.Checked += (_, _) => { scope.SelectedItems.Clear(); scope.IsEnabled = false; };
        all.Unchecked += (_, _) => scope.IsEnabled = true;
        LoadScope();
        Button(T("Назначить / обновить полномочия", "Appoint / update permissions"), () =>
        {
            if (administrators.SelectedItem is not WindowsLocalAccount selected) return;
            if (!Confirm(T("Назначить выбранную учётку администратором панели с указанной областью управления?",
                "Appoint the selected account as a panel administrator with this scope?"))) return;
            var users = all.IsChecked == true ? Array.Empty<string>() :
                scope.SelectedItems.Cast<WindowsLocalAccount>().Select(a => a.Sid).ToArray();
            WindowsManagerOwnership.GrantAdministrator(selected.Name, selected.Sid, _state.Revision, all.IsChecked == true, users);
        }, eligible.Length > 0);
        Button(T("Отозвать полномочия панели", "Revoke panel appointment"), () =>
        {
            if (administrators.SelectedItem is not WindowsLocalAccount selected) return;
            if (!Confirm(T("Отозвать только полномочия панели? Права Windows, пароль и SSH-ключи сохранятся.",
                "Revoke only panel permissions? Windows rights, password and SSH keys remain unchanged."))) return;
            WindowsManagerOwnership.RevokeAdministrator(selected.Name, selected.Sid, _state.Revision);
        }, eligible.Length > 0);
        Button(T("Предложить передачу владения...", "Propose ownership transfer..."), () =>
        {
            if (administrators.SelectedItem is not WindowsLocalAccount selected) return;
            if (!Confirm(T("Предложить передачу владения выбранной учётке? Она должна принять её под своей идентичностью в течение 24 часов.",
                "Propose ownership transfer to this account? It must accept using its own identity within 24 hours."))) return;
            WindowsManagerOwnership.BeginTransfer(selected.Name, selected.Sid, _state.Revision);
        }, eligible.Length > 0);
        if (_state.PendingOwnerSid.Length > 0)
            Button(T("Отменить предложение передачи", "Cancel transfer proposal"), () =>
                WindowsManagerOwnership.CancelTransfer(_state.Revision));
    }
}
