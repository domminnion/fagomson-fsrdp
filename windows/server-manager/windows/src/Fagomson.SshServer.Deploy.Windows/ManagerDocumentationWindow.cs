using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Data;
using System.Globalization;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class ManagerDocumentationWindow : Window
{
    private readonly WindowsHelpDocument _guide;
    private readonly TextBlock _status = new() { VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap };
    internal TextBox SearchBox { get; } = new() { Name = "DocumentationSearch", MinHeight = 32, Margin = new Thickness(0, 6, 0, 12), Padding = new Thickness(6) };
    internal TreeView ContentsTree { get; } = new() { Name = "DocumentationContents", BorderThickness = new Thickness(0) };
    internal FlowDocumentScrollViewer Reader { get; } = new()
    {
        Name = "DocumentationReader", IsToolBarVisible = false, IsSelectionEnabled = true,
        VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
    };
    internal Button CloseButton { get; }
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    public ManagerDocumentationWindow()
    {
        _guide = WindowsManagerDocumentation.Load(DeployLanguage.IsEnglish);
        Title = T("Документация | ", "Documentation | ") + DeployBuildInfo.DisplayVersion;
        Width = 1100; Height = 780; MinWidth = 780; MinHeight = 440;
        MaxHeight = Math.Max(440, SystemParameters.WorkArea.Height - 24);
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ShowInTaskbar = false; FontFamily = new FontFamily("Trebuchet MS"); FontSize = 14;
        Background = new SolidColorBrush(Color.FromRgb(238, 245, 247));
        var root = new DockPanel { Background = Background }; var header = new StackPanel();
        ScrollViewer.SetHorizontalScrollBarVisibility(ContentsTree, ScrollBarVisibility.Disabled);
        header.Children.Add(new TextBlock { Text = T("Руководство менеджера", "Manager guide"), FontSize = 24, FontWeight = FontWeights.Bold, Foreground = Brushes.White });
        header.Children.Add(new TextBlock { Text = T("Выберите задачу в оглавлении или найдите её по слову.", "Choose a task in the contents or search for a word."), Margin = new Thickness(0, 7, 0, 0), Foreground = Brushes.White, TextWrapping = TextWrapping.Wrap });
        var banner = new Border { Background = new SolidColorBrush(Color.FromRgb(21, 83, 111)), Padding = new Thickness(24, 16, 24, 16), Child = header };
        DockPanel.SetDock(banner, Dock.Top); root.Children.Add(banner);
        var footer = new DockPanel { Margin = new Thickness(18, 10, 18, 12), LastChildFill = true };
        CloseButton = new Button { Content = T("Закрыть", "Close"), IsCancel = true, MinWidth = 105, Padding = new Thickness(16, 8, 16, 8), Margin = new Thickness(12, 0, 0, 0) };
        if (TryFindResource("SecondaryButton") is Style style) CloseButton.Style = style;
        CloseButton.Click += (_, _) => Close();
        DockPanel.SetDock(CloseButton, Dock.Right); footer.Children.Add(CloseButton); footer.Children.Add(_status);
        DockPanel.SetDock(footer, Dock.Bottom); root.Children.Add(footer);
        var body = new Grid { Margin = new Thickness(16, 16, 16, 0) };
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(260), MinWidth = 190 });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 330 });
        var sidebar = new DockPanel { Margin = new Thickness(10), LastChildFill = true };
        var find = new StackPanel();
        find.Children.Add(new TextBlock { Text = T("Поиск по справке", "Search the guide"), FontWeight = FontWeights.Bold });
        AutomationProperties.SetName(SearchBox, T("Поиск по справке", "Search the guide")); find.Children.Add(SearchBox);
        find.Children.Add(new TextBlock { Text = T("Содержание", "Contents"), FontSize = 16, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 10) });
        DockPanel.SetDock(find, Dock.Top); sidebar.Children.Add(find); sidebar.Children.Add(ContentsTree);
        body.Children.Add(new Border { Background = Brushes.White, Child = sidebar });
        var splitter = new GridSplitter { Width = 6, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Stretch, Background = Brushes.Transparent };
        Grid.SetColumn(splitter, 1); body.Children.Add(splitter);
        var page = new Border { Background = Brushes.White, Child = Reader };
        Grid.SetColumn(page, 2); body.Children.Add(page); root.Children.Add(body); Content = root;
        ContentsTree.SelectedItemChanged += (_, e) =>
        {
            if (e.NewValue is TreeViewItem { Tag: WindowsHelpSection section })
            {
                if (section.ParentTitle is null) ((TreeViewItem)e.NewValue).IsExpanded = true;
                Reader.Document = WindowsManagerDocumentation.Render(section, ReferenceEquals(section, _guide.Chapters[0]) ? _guide.Introduction : "");
            }
        };
        SearchBox.TextChanged += (_, _) => RebuildContents(); RebuildContents();
    }
    private void RebuildContents()
    {
        var previous = (ContentsTree.SelectedItem as TreeViewItem)?.Tag;
        var query = SearchBox.Text.Trim(); ContentsTree.Items.Clear();
        TreeViewItem? first = null, selected = null; var count = 0;
        foreach (var chapter in _guide.Chapters)
        {
            if (query.Length > 0 && !chapter.Matches(query)) continue;
            var parent = Item(chapter);
            parent.IsExpanded = query.Length > 0 || ReferenceEquals(previous, chapter) || chapter.Children.Any(child => ReferenceEquals(previous, child));
            ContentsTree.Items.Add(parent); first ??= parent; count++;
            if (ReferenceEquals(previous, chapter)) selected = parent;
            var wholeChapter = query.Length == 0 || chapter.Title.Contains(query, StringComparison.OrdinalIgnoreCase);
            foreach (var topic in chapter.Children)
            {
                if (!wholeChapter && !topic.Matches(query)) continue;
                var child = Item(topic); parent.Items.Add(child); count++;
                if (ReferenceEquals(previous, topic)) selected = child;
            }
        }
        _status.Text = T("Разделов в оглавлении: ", "Contents entries: ") + count;
        if ((selected ?? first) is { } target) target.IsSelected = true;
        else Reader.Document = WindowsManagerDocumentation.Render(new WindowsHelpSection(T("Ничего не найдено", "No results"))
        {
            Markdown = T("Попробуйте другое слово или очистите поле поиска.", "Try another word or clear the search field.")
        });
    }
    private TreeViewItem Item(WindowsHelpSection section)
    {
        var header = new TextBlock { Text = section.Title, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 8, 4) };
        header.SetBinding(FrameworkElement.MaxWidthProperty, new Binding(nameof(ActualWidth))
        {
            Source = ContentsTree, Converter = new ContentsWidth(), ConverterParameter = section.ParentTitle is null ? 32 : 50
        });
        return new TreeViewItem { Header = header, Tag = section, HorizontalContentAlignment = HorizontalAlignment.Stretch };
    }
    private sealed class ContentsWidth : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
            Math.Max(100, (value is double width ? width : 220) - (int)parameter);
        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
    }
}
