using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Fagomson.SshServer.Deploy.Windows.Services;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class LegacyTransitCredentialsWindow : Window
{
    private readonly int _port;
    private readonly PasswordBox _password = new() { MinHeight = 36 };
    private readonly CheckBox _remember = new();
    private readonly TextBlock _status = new() { TextWrapping = TextWrapping.Wrap };
    private readonly Button _forget = new();
    private static string T(string ru, string en) => WindowsLegacyShadowBridge.T(ru, en);

    internal LegacyTransitCredentialsWindow()
    {
        _port = WindowsLegacyShadowBridge.ReadConfiguration().Port;
        var state = WindowsLegacyTransitCredentialStore.Inspect(_port);
        Title = T("Транзитный вход Windows 7", "Windows 7 transit logon");
        Width = 620; Height = 500; MinWidth = 520; MinHeight = 420;
        WindowStartupLocation = WindowStartupLocation.CenterOwner; ShowInTaskbar = false;
        Background = new SolidColorBrush(Color.FromRgb(238, 245, 247));
        FontFamily = new FontFamily("Trebuchet MS"); FontSize = 13;
        ManagerDialogStyles.Apply(this);
        var panel = new StackPanel { Margin = new Thickness(24) };
        panel.Children.Add(new TextBlock { Text = T("Вход во вспомогательный RDP-сеанс", "Helper RDP session logon"),
            FontSize = 23, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap });
        panel.Children.Add(new TextBlock { Text = T("Администратор: ", "Administrator: ") + state.Account,
            Margin = new Thickness(0, 16, 0, 8), FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap });
        panel.Children.Add(new TextBlock { Text = T(
            "Данные используются только для локального транзитного входа на этом компьютере. Учётная запись целевого пользователя не меняется.",
            "Credentials are used only for local transit logon on this computer. The target user's account is unchanged."),
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 16) });
        panel.Children.Add(new TextBlock { Text = T("Пароль администратора", "Administrator password"), Margin = new Thickness(0, 0, 0, 6) });
        panel.Children.Add(_password);
        _remember.Content = T("Сохранять пароль в хранилище Windows на этом компьютере",
            "Save the password in the Windows vault on this computer");
        _remember.IsChecked = state.Saved; _remember.Margin = new Thickness(0, 14, 0, 10);
        panel.Children.Add(_remember);
        panel.Children.Add(new TextBlock { Text = T(
            "Сохранение добровольное. Пароль не записывается в RDP-файл или журнал. Компрометация административного профиля остаётся риском.",
            "Saving is optional. The password is not written to an RDP file or log. Compromise of the administrator profile remains a risk."),
            TextWrapping = TextWrapping.Wrap, Foreground = Brushes.DarkGoldenrod, Margin = new Thickness(0, 0, 0, 12) });
        panel.Children.Add(_status);
        var buttons = new WrapPanel { Margin = new Thickness(0, 18, 0, 0) };
        var save = new Button { Content = T("Сохранить", "Save"), Style = (Style)FindResource("PrimaryButton") };
        _forget.Content = T("Забыть данные", "Forget credentials"); _forget.Style = (Style)FindResource("SecondaryButton");
        _forget.Margin = new Thickness(10, 0, 0, 0);
        var close = new Button { Content = T("Закрыть", "Close"), Style = (Style)FindResource("SecondaryButton"),
            Margin = new Thickness(10, 0, 0, 0), IsCancel = true };
        buttons.Children.Add(save); buttons.Children.Add(_forget); buttons.Children.Add(close); panel.Children.Add(buttons);
        Content = new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        save.Click += (_, _) =>
        {
            try
            {
                if (_remember.IsChecked != true) WindowsLegacyTransitCredentialStore.Forget(_port);
                else
                {
                    using var password = _password.SecurePassword;
                    if (password.Length > 0)
                    {
                        var current = WindowsLegacyTransitCredentialStore.Inspect(_port);
                        string? approval = null;
                        if (current.Foreign && current.CanReplace)
                        {
                            var answer = MessageBox.Show(this, T(
                                "Для локального транзитного адреса уже есть запись текущего администратора: ",
                                "The local transit address already has a credential for the current administrator: ") +
                                current.Account + T(
                                    "\n\nЗаменить её новым введённым паролем и передать управление записью менеджеру? Предыдущий сохранённый пароль будет перезаписан. Обычные RDP-подключения к этому локальному адресу также будут использовать новую запись.",
                                    "\n\nReplace it with the newly entered password and let the manager manage this credential? The previously saved password will be overwritten. Native RDP connections to this local address will also use the new credential."),
                                T("Замена сохранённых данных RDP", "Replace saved RDP credentials"),
                                MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
                            if (answer != MessageBoxResult.Yes) return;
                            approval = current.ReplacementStamp;
                        }
                        WindowsLegacyTransitCredentialStore.Save(_port, password, approval);
                    }
                    else if (!WindowsLegacyTransitCredentialStore.Inspect(_port).Saved)
                        throw new InvalidOperationException(T("Введите пароль для сохранения.", "Enter the password to save."));
                }
                Refresh();
            }
            catch (Exception error) { _status.Foreground = Brushes.Firebrick; _status.Text = error.Message; }
            finally { _password.Clear(); }
        };
        _forget.Click += (_, _) =>
        {
            try { WindowsLegacyTransitCredentialStore.Forget(_port); Refresh(); }
            catch (Exception error) { _status.Foreground = Brushes.Firebrick; _status.Text = error.Message; }
            finally { _password.Clear(); }
        };
        close.Click += (_, _) => Close();
        Closed += (_, _) => _password.Clear();
        Refresh();
    }

    private void Refresh()
    {
        var state = WindowsLegacyTransitCredentialStore.Inspect(_port);
        _remember.IsChecked = state.Saved; _forget.IsEnabled = state.Saved;
        var reason = WindowsLegacyTransitCredentialStore.PolicyBlockReason();
        _status.Foreground = (state.Foreign && !state.CanReplace) || reason.Length != 0 ? Brushes.Firebrick :
            state.CanReplace ? Brushes.DarkGoldenrod : Brushes.DarkSlateGray;
        _status.Text = reason.Length != 0 ? reason : state.Foreign ?
            state.CanReplace ? T(
                "Найдена прежняя запись текущего администратора. Введите пароль и включите сохранение: менеджер отдельно спросит разрешение на замену.",
                "An existing credential belongs to the current administrator. Enter the password and enable saving; the manager will ask for replacement confirmation.") :
            T("Для этого адреса сохранены данные другой или неподтверждённой учётки; они не изменяются.",
                "Credentials for another or unverified account exist for this address; they are not changed.") :
            state.Saved ? T("Данные сохранены. Следующее транзитное подключение попробует выполнить вход автоматически.",
                "Credentials are saved. The next transit connection will attempt automatic logon.") :
            T("Данные не сохранены. Используется штатное окно входа Windows.",
                "No credentials are saved. Windows will show its native logon window.");
    }
}
