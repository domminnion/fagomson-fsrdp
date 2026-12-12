using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using Fagomson.RdpOverSsh.Services;
using static Fagomson.RdpOverSsh.Services.TerminalCommandLibrary;

namespace Fagomson.RdpOverSsh;

public partial class TerminalCommandLibraryWindow : Window
{
    private readonly TerminalCommandLibrary _library;
    private List<TerminalCommand> _saved = new List<TerminalCommand>();
    private bool _ready;
    internal TerminalCommand? Selection { get; private set; }
    private TerminalCommand? SavedSelection => Entries.SelectedItem as TerminalCommand;
    private TerminalCommand? CurrentSelection => SavedTab.IsSelected ? SavedSelection : CatalogEntries.SelectedItem as TerminalCommand;

    internal TerminalCommandLibraryWindow(TerminalCommandLibrary library, string platform, string draft)
    {
        _library = library;
        InitializeComponent();
        Title = LocalizationService.Translate("Справочник команд");
        CatalogTab.Header = LocalizationService.Translate("Все команды");
        SavedTab.Header = Ui("Мои команды", "My commands");
        FindLabel.Content = Ui("Поиск", "Search");
        Search.ToolTip = Ui("Найти по команде или описанию", "Search commands and descriptions");
        FilterLabel.Content = Ui("Система", "Platform");
        CatalogEmpty.Text = Ui("Совпадений нет", "No matches");
        CommandLabel.Content = Ui("Команда", "Command");
        HintLabel.Content = LocalizationService.Translate("Комментарий (обязательно)");
        HintValue.ToolTip = LocalizationService.Translate("Коротко укажите, что делает команда.");
        PlatformLabel.Content = Ui("Система команды", "Command platform");
        AddButton.Content = Ui("Добавить", "Add");
        UpdateButton.Content = Ui("Сохранить изменения", "Save changes");
        RemoveButton.Content = Ui("Удалить", "Delete");
        UseButton.Content = Ui("Подставить в строку FSRDP", "Fill FSRDP command bar");
        CloseButton.Content = Ui("Закрыть", "Close");
        FilterPlatform.Items.Add(new ComboBoxItem { Content = Ui("Все системы", "All platforms"), Tag = "all" });
        foreach (var os in Platforms)
        {
            if (os != "any") FilterPlatform.Items.Add(new ComboBoxItem { Content = PlatformName(os), Tag = os });
            PlatformValue.Items.Add(new ComboBoxItem { Content = PlatformName(os), Tag = os });
        }
        int index = Math.Max(0, Array.IndexOf(Platforms, platform));
        FilterPlatform.SelectedIndex = index;
        PlatformValue.SelectedIndex = index;
        CommandValue.Text = draft;
        CatalogTab.IsSelected = true;
        _saved = _library.Read();
        _ready = true;
        ApplyFilter();
        Loaded += (_, _) => Search.Focus();
    }

    private bool MatchesFilter(TerminalCommand row)
    {
        string platform = (string)((ComboBoxItem)FilterPlatform.SelectedItem).Tag;
        string search = Search.Text.Trim();
        return (platform == "all" || row.Platform == "any" || row.Platform == platform) &&
            (row.Command.IndexOf(search, StringComparison.OrdinalIgnoreCase) >= 0 ||
             row.Hint.IndexOf(search, StringComparison.OrdinalIgnoreCase) >= 0);
    }

    private void ApplyFilter(TerminalCommand? savedSelection = null)
    {
        if (!_ready) return;
        var current = CatalogEntries.SelectedItem as TerminalCommand;
        savedSelection ??= SavedSelection;
        string platform = (string)((ComboBoxItem)FilterPlatform.SelectedItem).Tag;
        var catalog = Catalog(_saved, platform == "all" ? null : platform).Where(MatchesFilter).ToList();
        var saved = _saved.Where(MatchesFilter).OrderBy(row => row.Command, StringComparer.OrdinalIgnoreCase).ToList();
        CatalogEntries.ItemsSource = catalog;
        CatalogEntries.SelectedItem = (current == null ? null : catalog.FirstOrDefault(row => row.SameKey(current))) ?? catalog.FirstOrDefault();
        CatalogEmpty.Visibility = catalog.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        Entries.ItemsSource = saved;
        Entries.SelectedItem = savedSelection == null ? null : saved.FirstOrDefault(row => row.SameKey(savedSelection));
        SavedEmpty.Visibility = saved.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        SavedEmpty.Text = _saved.Count == 0 ? Ui("Сохранённых команд пока нет. Введите команду и комментарий, затем нажмите «Добавить».",
            "No saved commands yet. Enter a command and a comment, then choose Add.") : CatalogEmpty.Text;
        UpdateButtons();
    }

    private TerminalCommand Draft() => new TerminalCommand
    {
        Command = CommandValue.Text, Hint = HintValue.Text, Platform = (string)((ComboBoxItem)PlatformValue.SelectedItem).Tag
    };

    private void Filter_Changed(object sender, RoutedEventArgs e) => ApplyFilter();
    private void Source_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (e.Source == Sources) UpdateButtons();
    }
    private void Catalog_SelectionChanged(object sender, SelectionChangedEventArgs e) => UpdateButtons();
    private void Selection_Changed(object sender, SelectionChangedEventArgs e)
    {
        var item = SavedSelection;
        if (item != null)
        {
            CommandValue.Text = item.Command;
            HintValue.Text = item.Hint;
            PlatformValue.SelectedIndex = Array.IndexOf(Platforms, item.Platform);
        }
        UpdateButtons();
    }

    private void Draft_Changed(object sender, RoutedEventArgs e) => UpdateButtons();
    private void UpdateButtons()
    {
        if (!_ready) return;
        var draft = Draft();
        var selected = SavedSelection;
        bool valid = ValidCommand(draft.Command) && ValidComment(draft.Hint);
        AddButton.IsEnabled = valid && !_saved.Any(row => row.SameKey(draft));
        UpdateButton.IsEnabled = valid && selected != null && (!selected.SameKey(draft) || selected.Hint != draft.Hint);
        RemoveButton.IsEnabled = selected != null;
        UseButton.IsEnabled = CurrentSelection != null;
    }

    private void Add_Click(object sender, RoutedEventArgs e) => Change(null, Draft());
    private void Update_Click(object sender, RoutedEventArgs e) => Change(SavedSelection, Draft());
    private void Remove_Click(object sender, RoutedEventArgs e)
    {
        if (SavedSelection == null || MessageBox.Show(this, Ui("Удалить выбранную сохранённую команду?", "Delete the selected saved command?"),
                Title, MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        Change(SavedSelection, null);
    }
    private void Change(TerminalCommand? previous, TerminalCommand? next)
    {
        try
        {
            _library.Change(previous, next);
            _saved = _library.Read();
            if (next == null) { CommandValue.Clear(); HintValue.Clear(); }
            else if (!MatchesFilter(next))
            {
                Search.Clear();
                FilterPlatform.SelectedIndex = Math.Max(0, Array.IndexOf(Platforms, next.Platform));
            }
            ApplyFilter(next);
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, Title, MessageBoxButton.OK, MessageBoxImage.Warning); }
    }

    private void Use_Click(object sender, RoutedEventArgs e)
    {
        if (CurrentSelection == null) return;
        Selection = CurrentSelection;
        DialogResult = true;
    }

    private void List_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && CurrentSelection != null) { e.Handled = true; Use_Click(sender, e); }
    }

    private void Use_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (e.OriginalSource is DependencyObject source && ItemsControl.ContainerFromElement((ListBox)sender, source) is ListBoxItem)
            Use_Click(sender, e);
    }
}
