using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using Fagomson.RdpOverSsh.Services;
using static Fagomson.RdpOverSsh.Services.TerminalCommandLibrary;

namespace Fagomson.RdpOverSsh.Controls;

public partial class TerminalCommandBar : UserControl
{
    internal TerminalCommandLibrary Library { get; set; } = new TerminalCommandLibrary();
    internal Func<string> CurrentPlatform { get; set; } = () => "any";
    private Func<string, bool>? _transfer;
    private Action? _sendEnter;
    private bool _accepting;
    private List<TerminalCommand> _saved = new List<TerminalCommand>();

    public TerminalCommandBar()
    {
        InitializeComponent();
        InputLabel.Text = Ui("Команда FSRDP", "FSRDP command");
        Placeholder.Text = Ui("Ctrl+Shift+Space · ввод, Tab — подсказки", "Ctrl+Shift+Space to type · Tab for suggestions");
        PasteButton.Content = Ui("Вставить в терминал", "Paste into terminal");
        LibraryButton.Content = LocalizationService.Translate("Справочник команд…");
        Editor.ToolTip = Ui("Ctrl+Shift+Space — перейти из SSH в строку FSRDP. Введите начало команды и нажмите Tab. Щёлкните по подсказке или выберите её клавишами ↑ и ↓, затем нажмите →. В самом SSH клавиша Tab вызывает подсказки удалённой оболочки.",
                            "Press Ctrl+Shift+Space in SSH to focus the FSRDP command bar. Type a prefix and press Tab. Click a suggestion, or select it with ↑ and ↓ and press →. In SSH, Tab completes using the remote shell.");
        InputLabel.ToolTip = Editor.ToolTip;
        System.Windows.Automation.AutomationProperties.SetName(Editor, InputLabel.Text);
        SuggestionPlatform.ToolTip = Ui("Система для подсказок FSRDP", "Operating system for FSRDP suggestions");
        System.Windows.Automation.AutomationProperties.SetName(SuggestionPlatform, (string)SuggestionPlatform.ToolTip);
        SuggestionPlatform.Items.Add(new ComboBoxItem { Tag = "auto" });
        foreach (var os in Platforms.Where(value => value != "any"))
            SuggestionPlatform.Items.Add(new ComboBoxItem { Content = PlatformName(os), Tag = os });
        SuggestionPlatform.SelectedIndex = 0;
        UpdateAutoCaption();
        Editor.GotKeyboardFocus += (_, _) => UpdateAutoCaption();
        Editor.IsKeyboardFocusWithinChanged += (_, _) => UpdatePlaceholder();
        UpdatePlaceholder();
        PasteButton.ToolTip = LocalizationService.Translate("Вставить текст в терминал. Для выполнения нажмите кнопку Enter.");
        EnterButton.ToolTip = LocalizationService.Translate("Отправить Enter в SSH-терминал.");
        EmptyMessage.Text = Ui("Совпадений нет", "No matches");
        PasteButton.IsEnabled = false;
        IsVisibleChanged += (_, _) => { if (!IsVisible) Choices.IsOpen = false; };
    }

    private void UpdatePlaceholder()
    {
        Placeholder.Visibility = Editor.Text.Length == 0 && !Editor.IsKeyboardFocusWithin
            ? Visibility.Visible : Visibility.Collapsed;
    }

    private void Editor_Changed(object sender, TextChangedEventArgs e)
    {
        if (PasteButton == null || Choices == null) return;
        PasteButton.IsEnabled = _transfer != null && TerminalCommandLibrary.ValidCommand(Editor.Text);
        UpdatePlaceholder();
        if (!_accepting && Choices.IsOpen) Populate();
    }

    private void Populate()
    {
        var matches = Suggestions(_saved, EffectivePlatform(), Editor.Text).ToList();
        Matches.ItemsSource = matches;
        Matches.SelectedIndex = matches.Count == 0 ? -1 : 0;
        EmptyMessage.Visibility = matches.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private string EffectivePlatform() => SuggestionPlatform.SelectedItem is ComboBoxItem item && (string)item.Tag != "auto"
        ? (string)item.Tag : CurrentPlatform();

    private void UpdateAutoCaption()
    {
        string platform = CurrentPlatform();
        ((ComboBoxItem)SuggestionPlatform.Items[0]).Content = platform == "any" ? Ui("Авто", "Auto") :
            Ui("Авто", "Auto") + " · " + PlatformName(platform);
    }

    private void Platform_Opened(object sender, EventArgs e) => UpdateAutoCaption();
    private void Platform_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (Choices?.IsOpen == true) Populate();
    }

    internal bool FocusFromTerminal(Key key, ModifierKeys modifiers)
    {
        if (key != Key.Space || modifiers != (ModifierKeys.Control | ModifierKeys.Shift)) return false;
        Editor.Focus();
        Keyboard.Focus(Editor);
        return true;
    }

    private void Editor_KeyDown(object sender, KeyEventArgs e)
    {
        if (Keyboard.Modifiers != ModifierKeys.None) return;
        e.Handled = HandleKey(e.Key);
    }

    internal bool HandleKey(Key key)
    {
        if (key == Key.Tab)
        {
            try { _saved = Library.Read(); UpdateAutoCaption(); Populate(); }
            catch (Exception ex) { ShowError(ex); return true; }
            Choices.IsOpen = true;
            return true;
        }
        if (Choices.IsOpen && (key == Key.Up || key == Key.Down))
        {
            if (Matches.Items.Count > 0)
            {
                Matches.SelectedIndex = Math.Max(0, Math.Min(Matches.Items.Count - 1, Matches.SelectedIndex + (key == Key.Down ? 1 : -1)));
                Matches.ScrollIntoView(Matches.SelectedItem);
            }
            return true;
        }
        if (Choices.IsOpen && key == Key.Right && Matches.SelectedItem is TerminalCommand selected)
        {
            Accept(selected);
            return true;
        }
        if (Choices.IsOpen && key == Key.Escape) { Choices.IsOpen = false; return true; }
        if (key == Key.Enter) { Paste(); return true; }
        return false;
    }

    private void Match_Click(object sender, MouseButtonEventArgs e)
    {
        if (!(e.OriginalSource is DependencyObject source) ||
            !(ItemsControl.ContainerFromElement(Matches, source) is ListBoxItem item) ||
            !(item.Content is TerminalCommand command)) return;
        Accept(command);
        e.Handled = true;
    }

    private void Accept(TerminalCommand command)
    {
        _accepting = true;
        try { Choices.IsOpen = false; Editor.Text = command.Command; Editor.Focus(); Editor.CaretIndex = Editor.Text.Length; }
        finally { _accepting = false; }
    }

    private void Paste_Click(object sender, RoutedEventArgs e) => Paste();

    private void Enter_Click(object sender, RoutedEventArgs e)
    {
        Choices.IsOpen = false;
        _sendEnter?.Invoke();
    }

    internal void BindChannelInput(Func<string, bool> transfer, Action sendEnter)
    {
        _transfer = transfer;
        _sendEnter = sendEnter;
        PasteButton.IsEnabled = TerminalCommandLibrary.ValidCommand(Editor.Text);
        EnterButton.IsEnabled = true;
    }

    internal void CloseChannel()
    {
        _transfer = null;
        _sendEnter = null;
        PasteButton.IsEnabled = false;
        EnterButton.IsEnabled = false;
    }

    private void Paste()
    {
        Choices.IsOpen = false;
        if (TerminalCommandLibrary.ValidCommand(Editor.Text) && _transfer?.Invoke(Editor.Text) == true)
            Editor.Clear();
    }

    private void Library_Click(object sender, RoutedEventArgs e)
    {
        Choices.IsOpen = false;
        try
        {
            var dialog = new TerminalCommandLibraryWindow(Library, EffectivePlatform(), Editor.Text) { Owner = Window.GetWindow(this) };
            if (dialog.ShowDialog() == true && dialog.Selection != null) Accept(dialog.Selection);
        }
        catch (Exception ex) { ShowError(ex); }
    }

    private void ShowError(Exception ex) => MessageBox.Show(Window.GetWindow(this), ex.Message,
        LocalizationService.Translate("Справочник команд"), MessageBoxButton.OK, MessageBoxImage.Warning);
}
