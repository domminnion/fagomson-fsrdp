using Fagomson.SshServer.Deploy.Core.Localization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class UserDeletionOptionsWindow : Window
{
    private readonly RadioButton _deleteFiles;
    public bool DeleteProfileData => _deleteFiles.IsChecked == true;
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    public UserDeletionOptionsWindow(string userName, string profilePath)
    {
        Title = T("Удаление пользователя", "Delete user");
        Width = 660; Height = 530; MinWidth = 500; MinHeight = 360;
        MaxHeight = Math.Max(360, SystemParameters.WorkArea.Height - 24);
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ShowInTaskbar = false;
        FontFamily = new FontFamily("Trebuchet MS");
        Background = new SolidColorBrush(Color.FromRgb(238, 245, 247));
        Foreground = new SolidColorBrush(Color.FromRgb(21, 59, 75));
        var root = new DockPanel();
        var title = new StackPanel();
        title.Children.Add(new TextBlock { Text = T("Удалить учётную запись", "Delete account"),
            FontSize = 23, FontWeight = FontWeights.Bold, Foreground = Brushes.White });
        title.Children.Add(new TextBlock { Text = userName, Foreground = Brushes.White,
            FontSize = 16, Margin = new Thickness(0, 8, 0, 0), TextWrapping = TextWrapping.Wrap });
        var header = new Border { Background = new SolidColorBrush(Color.FromRgb(21, 83, 111)),
            Padding = new Thickness(24, 18, 24, 18), Child = title };
        DockPanel.SetDock(header, Dock.Top); root.Children.Add(header);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(20, 12, 20, 16) };
        var cancel = new Button { Content = T("Отмена", "Cancel"), IsCancel = true,
            Style = (Style)FindResource("SecondaryButton"), MinWidth = 110, Margin = new Thickness(0, 0, 10, 0) };
        var confirm = new Button { Style = (Style)FindResource("DangerButton"), MinWidth = 230 };
        confirm.Click += (_, _) => DialogResult = true;
        cancel.Click += (_, _) => DialogResult = false;
        buttons.Children.Add(cancel); buttons.Children.Add(confirm);
        DockPanel.SetDock(buttons, Dock.Bottom); root.Children.Add(buttons);

        var body = new StackPanel { Margin = new Thickness(24, 20, 24, 12) };
        body.Children.Add(new TextBlock { Text = T(
            "Сеансы и процессы этого пользователя будут завершены. Несохранённая работа может быть потеряна. Управляемые ключи и комплекты удаляются в обоих вариантах.",
            "This user's sessions and processes will be ended. Unsaved work may be lost. Managed keys and packages are removed in either option."),
            TextWrapping = TextWrapping.Wrap, FontSize = 14, Margin = new Thickness(0, 0, 0, 16) });
        var keep = new RadioButton { GroupName = "DataChoice", IsChecked = true,
            Content = new TextBlock { Text = T("Удалить учётку, сохранить личные файлы",
                "Delete the account, keep personal files"), TextWrapping = TextWrapping.Wrap, FontWeight = FontWeights.Bold },
            Margin = new Thickness(0, 0, 0, 10) };
        _deleteFiles = new RadioButton { GroupName = "DataChoice",
            Content = new TextBlock { Text = T("Удалить учётку и все данные профиля",
                "Delete the account and all profile data"), TextWrapping = TextWrapping.Wrap, FontWeight = FontWeights.Bold },
            Margin = new Thickness(0, 0, 0, 12) };
        var choices = new StackPanel { Margin = new Thickness(16) };
        choices.Children.Add(keep); choices.Children.Add(_deleteFiles);
        choices.Children.Add(new TextBlock { Text = T("Папка профиля: ", "Profile folder: ") + profilePath,
            TextWrapping = TextWrapping.Wrap, FontSize = 12 });
        body.Children.Add(new Border { Child = choices, Background = Brushes.White, CornerRadius = new CornerRadius(10),
            BorderBrush = new SolidColorBrush(Color.FromRgb(191, 216, 229)), BorderThickness = new Thickness(1) });
        var hint = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 13, Margin = new Thickness(0, 14, 0, 0) };
        body.Children.Add(hint);
        void UpdateChoice()
        {
            confirm.Content = DeleteProfileData ? T("Удалить учётку и данные", "Delete account and data")
                : T("Удалить, сохранив файлы", "Delete and keep files");
            hint.Text = DeleteProfileData
                ? T("Удаление данных необратимо. Если Windows удерживает файлы, менеджер укажет остаток и предложит повторную очистку.",
                    "Data deletion cannot be undone. If Windows holds files, the manager will report what remains and offer cleanup retry.")
                : T("Файлы останутся в прежней папке, без переноса. Профиль не будет поставлен на автоматическую очистку.",
                    "Files stay in the original folder without being moved. The profile will not be queued for cleanup.");
        }
        keep.Checked += (_, _) => UpdateChoice();
        _deleteFiles.Checked += (_, _) => UpdateChoice();
        UpdateChoice();
        root.Children.Add(new ScrollViewer { Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled });
        Content = root;
    }
}
