using System.Windows;
using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh;

public partial class RdpPasswordMigrationDialog : Window
{
    public RdpPasswordMigrationDialog(ConnectionProfile profile)
    {
        InitializeComponent();
        var user = string.IsNullOrWhiteSpace(profile.RdpUsername) ? "пользователь не указан" : profile.RdpUsername;
        ProfileSummary.Text = "RDP: " + profile.DestinationHost + ":" + profile.DestinationPort + "   •   " + user;
    }

    public bool PasswordAccepted { get; private set; }
    public string EnteredPassword { get; private set; } = "";

    private void Window_Loaded(object sender, RoutedEventArgs e)
    {
        PasswordInput.Focus();
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(PasswordInput.Password))
        {
            ValidationText.Visibility = Visibility.Visible;
            PasswordInput.Focus();
            return;
        }
        EnteredPassword = PasswordInput.Password;
        PasswordAccepted = true;
        DialogResult = true;
    }

    private void Later_Click(object sender, RoutedEventArgs e)
    {
        PasswordAccepted = false;
        DialogResult = false;
    }
}
