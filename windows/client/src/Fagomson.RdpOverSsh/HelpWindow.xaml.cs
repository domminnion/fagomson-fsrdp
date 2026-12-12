using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class HelpWindow : Window
{
    private readonly List<HelpChapter> _chapters;

    public HelpWindow(string initialTopic = "")
    {
        _chapters = HelpMarkdownService.LoadChapters();
        InitializeComponent();
        ApplyWindowLanguage();
        var topics = _chapters.SelectMany(chapter => chapter.Topics).ToList();
        var initial = string.IsNullOrWhiteSpace(initialTopic) ? topics.FirstOrDefault() :
            topics.FirstOrDefault(topic => topic.Title.StartsWith(initialTopic, StringComparison.OrdinalIgnoreCase)) ??
            topics.FirstOrDefault(topic => topic.Title.IndexOf(initialTopic, StringComparison.OrdinalIgnoreCase) >= 0);
        RebuildContents("", initial);
    }

    private void ApplyWindowLanguage()
    {
        var english = LocalizationService.IsEnglish;
        Title = english ? "FSRDP Documentation" : "FSRDP — документация";
        HelpTitleText.Text = english ? "FSRDP Documentation" : "Документация FSRDP";
        HelpSubtitleText.Text = english ? "Connections, profiles, tools, and security" : "Подключения, профили, инструменты и безопасность";
        TopicsHeadingText.Text = english ? "CONTENTS" : "ОГЛАВЛЕНИЕ";
        var searchLabel = english ? "Search documentation" : "Поиск по документации";
        SearchBox.ToolTip = searchLabel;
        AutomationProperties.SetName(SearchBox, searchLabel);
        AutomationProperties.SetName(ContentsTree, english ? "Documentation contents" : "Оглавление справки");
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (ContentsTree == null || DocumentViewer == null) return;
        var selected = (ContentsTree.SelectedItem as TreeViewItem)?.Tag as HelpTopic;
        RebuildContents(SearchBox.Text.Trim(), selected);
    }

    private void RebuildContents(string query, HelpTopic? preferred)
    {
        var search = query.Length > 0;
        var expanded = new HashSet<HelpTopic>(ContentsTree.Items.OfType<TreeViewItem>()
            .Where(item => item.IsExpanded).Select(item => (HelpTopic)item.Tag));
        TreeViewItem? first = null, selected = null, activeParent = null;
        ContentsTree.Items.Clear();
        foreach (var chapter in _chapters)
        {
            var matchChapter = !search || chapter.Overview.Matches(query);
            var matchingTopics = chapter.Topics.Where(topic => matchChapter || topic.Matches(query)).ToList();
            if (!matchChapter && matchingTopics.Count == 0) continue;

            var parent = MakeItem(chapter.Overview, true);
            foreach (var topic in matchingTopics)
            {
                var child = MakeItem(topic, false);
                parent.Items.Add(child);
                if (ReferenceEquals(preferred, topic))
                {
                    selected = child;
                    activeParent = parent;
                }
            }
            if (ReferenceEquals(preferred, chapter.Overview)) selected = parent;
            parent.IsExpanded = search || expanded.Contains(chapter.Overview) || ReferenceEquals(activeParent, parent);
            ContentsTree.Items.Add(parent);
            first ??= parent.Items.OfType<TreeViewItem>().FirstOrDefault() ?? parent;
        }

        var active = selected ?? first;
        if (active != null)
        {
            if (ItemsControl.ItemsControlFromItemContainer(active) is TreeViewItem parent) parent.IsExpanded = true;
            active.IsSelected = true;
            active.BringIntoView();
        }
        else
        {
            var english = LocalizationService.IsEnglish;
            DocumentViewer.Document = HelpMarkdownService.Render(new HelpTopic(
                english ? "Nothing found" : "Ничего не найдено",
                english ? "Try another word or clear the search field." : "Попробуйте другое слово или очистите поле поиска."));
        }
    }

    private static TreeViewItem MakeItem(HelpTopic topic, bool chapter) => new TreeViewItem
    {
        Tag = topic,
        Header = new TextBlock
        {
            Text = topic.Title, TextWrapping = TextWrapping.Wrap, MaxWidth = chapter ? 225 : 197,
            FontWeight = chapter ? FontWeights.SemiBold : FontWeights.Normal
        },
        Padding = new Thickness(3, 4, 3, 4)
    };

    private void ContentsTree_SelectedItemChanged(object sender, RoutedPropertyChangedEventArgs<object> e)
    {
        if (e.NewValue is TreeViewItem item && item.Tag is HelpTopic topic)
            DocumentViewer.Document = HelpMarkdownService.Render(topic);
    }
}
