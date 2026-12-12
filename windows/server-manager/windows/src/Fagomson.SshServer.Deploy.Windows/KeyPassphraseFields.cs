using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;

namespace Fagomson.SshServer.Deploy.Windows;

public sealed class KeyPassphraseFields : Border
{
    private readonly TextBlock _title = new() { FontWeight = FontWeights.Bold, FontSize = 15 };
    private readonly TextBlock _hint = new() { TextWrapping = TextWrapping.Wrap, FontSize = 12, Margin = new(0, 7, 0, 12) };
    private readonly TextBlock _passwordLabel = new() { Margin = new(0, 0, 0, 5) };
    private readonly TextBlock _confirmationLabel = new() { Margin = new(0, 12, 0, 5) };
    private readonly TextBlock _error = new()
    {
        TextWrapping = TextWrapping.Wrap, Foreground = Brushes.Firebrick,
        Margin = new(0, 10, 0, 0), Visibility = Visibility.Collapsed
    };
    private readonly PasswordBox _password = new() { MinHeight = 40, Padding = new(10, 6, 10, 6), MaxLength = 512 };
    private readonly PasswordBox _confirmation = new() { MinHeight = 40, Padding = new(10, 6, 10, 6), MaxLength = 512 };

    public KeyPassphraseFields()
    {
        Background = new SolidColorBrush(Color.FromRgb(244, 249, 251));
        BorderBrush = new SolidColorBrush(Color.FromRgb(190, 215, 226));
        BorderThickness = new(1);
        CornerRadius = new(10);
        Padding = new(15);
        var content = new StackPanel();
        foreach (var element in new UIElement[] { _title, _hint, _passwordLabel, _password,
            _confirmationLabel, _confirmation, _error }) content.Children.Add(element);
        Child = content;
        _password.PasswordChanged += (_, _) => _error.Visibility = Visibility.Collapsed;
        _confirmation.PasswordChanged += (_, _) => _error.Visibility = Visibility.Collapsed;
        Unloaded += (_, _) => Clear();
        ApplyLanguage();
    }

    public void ApplyLanguage()
    {
        _title.Text = DeployLanguage.Text("Защита закрытого SSH-ключа", "SSH private-key protection");
        _hint.Text = DeployLanguage.Text(
            "Необязательно. Оставьте оба поля пустыми для ключа без пароля. Это не пароль Windows. Пароль ключа понадобится при подключении; он не включается в ZIP и не восстанавливается менеджером.",
            "Optional. Leave both fields empty for a key without a passphrase. This is not the Windows password. The passphrase is needed to connect; it is not included in the ZIP and cannot be recovered by the manager.");
        _passwordLabel.Text = DeployLanguage.Text("Пароль ключа", "Key passphrase");
        _confirmationLabel.Text = DeployLanguage.Text("Подтверждение пароля ключа", "Confirm key passphrase");
        AutomationProperties.SetName(_password, _passwordLabel.Text);
        AutomationProperties.SetName(_confirmation, _confirmationLabel.Text);
    }

    public bool TryGetPassphrase(out string value)
    {
        value = string.Empty;
        var password = _password.Password;
        if (!string.Equals(password, _confirmation.Password, StringComparison.Ordinal))
        {
            ShowError(DeployLanguage.Text("Пароли ключа не совпадают.", "Key passphrases do not match."));
            _confirmation.Focus();
            return false;
        }
        try { WindowsProfileKeyGenerator.ValidatePassphrase(password); }
        catch (ArgumentException error)
        {
            ShowError(error.Message);
            _password.Focus();
            return false;
        }
        _error.Visibility = Visibility.Collapsed;
        value = password;
        return true;
    }

    private void ShowError(string message)
    {
        _error.Text = message;
        _error.Visibility = Visibility.Visible;
        BringIntoView();
    }

    public void Clear()
    {
        _password.Clear();
        _confirmation.Clear();
        _error.Text = string.Empty;
        _error.Visibility = Visibility.Collapsed;
    }
}
