using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Localization;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace Fagomson.SshServer.Deploy.Windows;

internal static class BrandedMessageBox
{
    public static MessageBoxResult Show(string messageBoxText) =>
        ShowCore(null, messageBoxText, "FSRDP", MessageBoxButton.OK, MessageBoxImage.None, MessageBoxResult.None);

    public static MessageBoxResult Show(string messageBoxText, string caption) =>
        ShowCore(null, messageBoxText, caption, MessageBoxButton.OK, MessageBoxImage.None, MessageBoxResult.None);

    public static MessageBoxResult Show(
        string messageBoxText,
        string caption,
        MessageBoxButton button,
        MessageBoxImage icon) =>
        ShowCore(null, messageBoxText, caption, button, icon, MessageBoxResult.None);

    public static MessageBoxResult Show(
        string messageBoxText,
        string caption,
        MessageBoxButton button,
        MessageBoxImage icon,
        MessageBoxResult defaultResult) =>
        ShowCore(null, messageBoxText, caption, button, icon, defaultResult);

    public static MessageBoxResult Show(Window owner, string messageBoxText) =>
        ShowCore(owner, messageBoxText, "FSRDP", MessageBoxButton.OK, MessageBoxImage.None, MessageBoxResult.None);

    public static MessageBoxResult Show(Window owner, string messageBoxText, string caption) =>
        ShowCore(owner, messageBoxText, caption, MessageBoxButton.OK, MessageBoxImage.None, MessageBoxResult.None);

    public static MessageBoxResult Show(
        Window owner,
        string messageBoxText,
        string caption,
        MessageBoxButton button) =>
        ShowCore(owner, messageBoxText, caption, button, MessageBoxImage.None, MessageBoxResult.None);

    public static MessageBoxResult Show(
        Window owner,
        string messageBoxText,
        string caption,
        MessageBoxButton button,
        MessageBoxImage icon) =>
        ShowCore(owner, messageBoxText, caption, button, icon, MessageBoxResult.None);

    public static MessageBoxResult Show(
        Window owner,
        string messageBoxText,
        string caption,
        MessageBoxButton button,
        MessageBoxImage icon,
        MessageBoxResult defaultResult) =>
        ShowCore(owner, messageBoxText, caption, button, icon, defaultResult);

    private static MessageBoxResult ShowCore(
        Window? owner,
        string messageBoxText,
        string caption,
        MessageBoxButton button,
        MessageBoxImage icon,
        MessageBoxResult defaultResult)
    {
        var dialog = new BrandedMessageBoxWindow(
            DeployLanguage.Translate(messageBoxText),
            DeployLanguage.Translate(caption),
            button,
            icon,
            defaultResult);

        if (owner is { IsVisible: true })
        {
            dialog.Owner = owner;
            dialog.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        }
        else if (Application.Current?.MainWindow is { IsVisible: true } mainWindow)
        {
            dialog.Owner = mainWindow;
            dialog.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        }
        else
        {
            dialog.WindowStartupLocation = WindowStartupLocation.CenterScreen;
        }

        dialog.ShowDialog();
        return dialog.Result;
    }
}

public partial class BrandedMessageBoxWindow : Window
{
    private readonly MessageBoxButton _buttons;
    private readonly MessageBoxResult _defaultResult;
    private Button? _defaultButton;

    public BrandedMessageBoxWindow(
        string message,
        string caption,
        MessageBoxButton buttons,
        MessageBoxImage image,
        MessageBoxResult defaultResult)
    {
        InitializeComponent();
        _buttons = buttons;
        _defaultResult = defaultResult;
        Result = MessageBoxResult.None;
        CaptionText.Text = string.IsNullOrWhiteSpace(caption) ? "FSRDP" : caption;
        MessageText.Text = message;
        ConfigureKind(image);
        BuildButtons();
        UiLocalizer.Apply(this);
        Loaded += (_, _) =>
        {
            UiLocalizer.Apply(this);
            _defaultButton?.Focus();
        };
        Closing += Window_Closing;
    }

    public MessageBoxResult Result { get; private set; }

    private void ConfigureKind(MessageBoxImage image)
    {
        var (glyph, background, border, foreground) = image switch
        {
            MessageBoxImage.Error => ("X", "#FCEAEA", "#D98A8A", "#A92D2D"),
            MessageBoxImage.Warning => ("!", "#FFF4DA", "#E0B65D", "#9A6500"),
            MessageBoxImage.Question => ("?", "#E4F3F9", "#83BDD6", "#12658C"),
            MessageBoxImage.Information => ("i", "#E5F6EF", "#7EC6A7", "#11764F"),
            _ => ("i", "#E4F3F9", "#83BDD6", "#12658C")
        };

        KindGlyph.Text = glyph;
        KindBadge.Background = Brush(background);
        KindBadge.BorderBrush = Brush(border);
        KindGlyph.Foreground = Brush(foreground);
    }

    private void BuildButtons()
    {
        switch (_buttons)
        {
            case MessageBoxButton.OKCancel:
                AddButton("ОК", MessageBoxResult.OK, true);
                AddButton("Отмена", MessageBoxResult.Cancel, false);
                break;
            case MessageBoxButton.YesNo:
                AddButton("Да", MessageBoxResult.Yes, true);
                AddButton("Нет", MessageBoxResult.No, false);
                break;
            case MessageBoxButton.YesNoCancel:
                AddButton("Да", MessageBoxResult.Yes, true);
                AddButton("Нет", MessageBoxResult.No, false);
                AddButton("Отмена", MessageBoxResult.Cancel, false);
                break;
            default:
                AddButton("ОК", MessageBoxResult.OK, true);
                break;
        }
    }

    private void AddButton(string caption, MessageBoxResult result, bool primary)
    {
        var naturalDefault = _buttons switch
        {
            MessageBoxButton.YesNo or MessageBoxButton.YesNoCancel => MessageBoxResult.Yes,
            _ => MessageBoxResult.OK
        };
        var effectiveDefault = _defaultResult == MessageBoxResult.None ? naturalDefault : _defaultResult;
        var button = new Button
        {
            Content = DeployLanguage.Translate(caption),
            MinWidth = 106,
            Margin = new Thickness(10, 0, 0, 0),
            Style = (Style)FindResource(primary ? "PrimaryButton" : "SecondaryButton"),
            IsDefault = result == effectiveDefault,
            IsCancel = result == MessageBoxResult.Cancel ||
                       (_buttons == MessageBoxButton.YesNo && result == MessageBoxResult.No)
        };
        button.Click += (_, _) => Complete(result);
        ButtonsPanel.Children.Add(button);
        if (button.IsDefault)
        {
            _defaultButton = button;
        }
    }

    private void Complete(MessageBoxResult result)
    {
        Result = result;
        DialogResult = true;
    }

    private void Window_Closing(object? sender, CancelEventArgs e)
    {
        if (Result != MessageBoxResult.None)
        {
            return;
        }

        Result = _buttons switch
        {
            MessageBoxButton.YesNo => MessageBoxResult.No,
            MessageBoxButton.OK => MessageBoxResult.OK,
            _ => MessageBoxResult.Cancel
        };
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();

    private void Header_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton == MouseButton.Left)
        {
            DragMove();
        }
    }

    private static SolidColorBrush Brush(string value) =>
        new((Color)ColorConverter.ConvertFromString(value));
}