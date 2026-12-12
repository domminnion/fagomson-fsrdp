using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

internal sealed class LinuxRemovalDialog : Window
{
    internal bool RemoveDesktop { get; private set; }

    internal LinuxRemovalDialog(LinuxRemovalInventory inventory)
    {
        LinuxDialogLayout.Setup(this, LinuxDialogLayout.Text("Удалить компоненты Linux", "Remove Linux components"),
            out var body, out var buttons);
        Height = 560;
        body.Children.Add(LinuxDialogLayout.Label(inventory.Identity));
        body.Children.Add(LinuxDialogLayout.Label(LinuxDialogLayout.Text(
            "Удаление отличается от отключения службы: пакеты будут сняты с сервера. Сейчас выбирается состав операции; точный список и отдельное подтверждение появятся следующим шагом.",
            "Unlike disabling a service, removal uninstalls packages from the server. Select the scope now; the exact list and a separate confirmation are shown next.")));
        var next = LinuxDialogLayout.Button(LinuxDialogLayout.Text("Показать план удаления", "Show removal plan"), true);
        RemoveDesktop = !inventory.HasRdp && inventory.CanRemoveDesktop;
        AddOption(false, inventory.HasRdp, !RemoveDesktop,
            LinuxDialogLayout.Text("Только RDP (xrdp / xorgxrdp)", "RDP only (xrdp / xorgxrdp)"),
            LinuxDialogLayout.Text("Рабочий стол и его программы остаются установленными.",
                "The desktop and its applications remain installed."));
        AddOption(true, inventory.CanRemoveDesktop, RemoveDesktop,
            LinuxDialogLayout.Text("RDP и рабочий стол, установленный через FSRDP", "RDP and the desktop installed by FSRDP"),
            inventory.CanRemoveDesktop
                ? inventory.Desktops.ToUpperInvariant() + ". " + LinuxDialogLayout.Text(
                    "Удаляются подтверждённо добавленные FSRDP пакеты, кроме общих и защищённых зависимостей.",
                    "Only proven FSRDP-added packages are removed, excluding shared or protected dependencies.")
                : LinuxDialogLayout.Text("Безопасное происхождение рабочего стола не подтверждено. ", "Safe desktop ownership could not be established. ") + inventory.Reason);
        body.Children.Add(LinuxDialogLayout.Label(LinuxDialogLayout.Text(
            "Существующие окружения, GNOME Remote Login, домашние каталоги, SSH и ключи не удаляются. Нет общего autoremove и очистки пользовательских файлов. Активные подключения xrdp могут завершиться.",
            "Pre-existing desktops, GNOME Remote Login, home directories, SSH and keys are not removed. There is no global autoremove or user-file cleanup. Active xrdp connections may end.")));
        next.IsEnabled = inventory.HasRdp || inventory.CanRemoveDesktop;
        next.Click += delegate { DialogResult = true; };
        var cancel = LinuxDialogLayout.Button(LinuxDialogLayout.Text("Отмена", "Cancel"));
        cancel.IsCancel = true;
        cancel.Click += delegate { DialogResult = false; };
        buttons.Children.Add(cancel);
        buttons.Children.Add(next);

        void AddOption(bool desktop, bool enabled, bool selected, string caption, string details)
        {
            var content = new StackPanel();
            content.Children.Add(LinuxDialogLayout.Label(caption, 16));
            content.Children.Add(LinuxDialogLayout.Label(details, 12));
            var radio = new RadioButton
            {
                GroupName = "LinuxRemovalScope", Content = content, IsEnabled = enabled,
                IsChecked = enabled && selected, VerticalContentAlignment = VerticalAlignment.Top
            };
            radio.Checked += delegate { RemoveDesktop = desktop; };
            body.Children.Add(new Border
            {
                Child = radio, Padding = new Thickness(14), Margin = new Thickness(0, 0, 0, 12),
                Background = Brushes.White, BorderBrush = new SolidColorBrush(Color.FromRgb(198, 219, 232)),
                BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(8)
            });
        }
    }
}
