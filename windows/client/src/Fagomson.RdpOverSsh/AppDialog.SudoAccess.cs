using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

internal sealed class SudoPermissionDeniedException : InvalidOperationException
{
    internal SudoPermissionDeniedException(string message) : base(message) { }
}

public partial class AppDialog
{
    internal static void ShowSudoPermissionDenied(Window owner, string username, string? systemName)
    {
        var english = LocalizationService.IsEnglish;
        var displayName = new string((username ?? "").Where(c => !char.IsControl(c)).Take(64).ToArray());
        var debianFamily = Regex.IsMatch(systemName ?? "", @"\A(?:Debian|Ubuntu)(?:\s|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        // Only show a copyable command for a known family and an unambiguous shell-safe login.
        var safeLogin = !string.IsNullOrEmpty(username) && username.Length <= 64 &&
            Regex.IsMatch(username, @"\A[a-zA-Z_][a-zA-Z0-9_.-]*\$?\z", RegexOptions.CultureInvariant);
        var command = debianFamily && safeLogin ? "adduser " + username + " sudo" : "";
        var title = english ? "Insufficient sudo privileges" : "\u041d\u0435\u0434\u043e\u0441\u0442\u0430\u0442\u043e\u0447\u043d\u043e \u043f\u0440\u0430\u0432 sudo";
        var message = command.Length > 0
            ? (english ? "For user " + displayName + ", run as root:\n"
                : "\u0414\u043b\u044f \u043f\u043e\u043b\u044c\u0437\u043e\u0432\u0430\u0442\u0435\u043b\u044f " + displayName + " \u0432\u044b\u043f\u043e\u043b\u043d\u0438\u0442\u0435 \u043e\u0442 root:\n") + command +
                (english ? "\nThen reconnect the profile." : "\n\u0417\u0430\u0442\u0435\u043c \u043f\u0435\u0440\u0435\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0438\u0442\u0435 \u043f\u0440\u043e\u0444\u0438\u043b\u044c.")
            : (english ? "User " + displayName + " needs sudo privileges.\nAsk an administrator to grant access, then reconnect the profile."
                : "\u041f\u043e\u043b\u044c\u0437\u043e\u0432\u0430\u0442\u0435\u043b\u044e " + displayName + " \u043d\u0443\u0436\u043d\u044b \u043f\u0440\u0430\u0432\u0430 sudo.\n\u041f\u043e\u043f\u0440\u043e\u0441\u0438\u0442\u0435 \u0430\u0434\u043c\u0438\u043d\u0438\u0441\u0442\u0440\u0430\u0442\u043e\u0440\u0430 \u043f\u0440\u0435\u0434\u043e\u0441\u0442\u0430\u0432\u0438\u0442\u044c \u0434\u043e\u0441\u0442\u0443\u043f, \u0437\u0430\u0442\u0435\u043c \u043f\u0435\u0440\u0435\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0438\u0442\u0435 \u043f\u0440\u043e\u0444\u0438\u043b\u044c.");
        var dialog = new AppDialog(message, title, MessageBoxButton.OK, MessageBoxImage.Warning)
        {
            Owner = owner,
            Width = 500,
            MinHeight = 0
        };
        // Do not run dynamic usernames or shell commands through the phrase translator.
        dialog.MessageText.Text = message;
        dialog.MessageText.FontSize = 14;
        dialog.HeadingText.FontSize = 18;
        dialog.ButtonPanel.Children.Clear();
        if (command.Length > 0)
        {
            var copy = new Button
            {
                Content = english ? "Copy command" : "\u041a\u043e\u043f\u0438\u0440\u043e\u0432\u0430\u0442\u044c \u043a\u043e\u043c\u0430\u043d\u0434\u0443",
                MinWidth = 165
            };
            AutomationProperties.SetAutomationId(copy, "SudoCopyCommandButton");
            copy.SetResourceReference(StyleProperty, "NeutralButton");
            copy.Click += delegate
            {
                try
                {
                    Clipboard.SetText(command);
                    copy.Content = english ? "Copied" : "\u0421\u043a\u043e\u043f\u0438\u0440\u043e\u0432\u0430\u043d\u043e";
                }
                catch (ExternalException)
                {
                    copy.Content = english ? "Retry copying" : "\u041f\u043e\u0432\u0442\u043e\u0440\u0438\u0442\u044c \u043a\u043e\u043f\u0438\u0440\u043e\u0432\u0430\u043d\u0438\u0435";
                }
            };
            dialog.ButtonPanel.Children.Add(copy);
        }
        dialog.AddButton(english ? "Close" : "\u0417\u0430\u043a\u0440\u044b\u0442\u044c", MessageBoxResult.OK, "PrimaryButton", true, true);
        dialog.ShowDialog();
    }
}
