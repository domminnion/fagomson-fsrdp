using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Documents;
using System.Windows.Media;

namespace Fagomson.RdpOverSsh.Services;

public sealed class HelpTopic
{
    public HelpTopic(string title, string markdown) { Title = title; Markdown = markdown; }
    public string Title { get; }
    public string Markdown { get; }
    internal bool Matches(string query) => Title.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0 ||
        Markdown.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0;
    public override string ToString() => Title;
}

internal sealed class HelpChapter
{
    internal HelpChapter(HelpTopic overview) => Overview = overview;
    internal HelpTopic Overview { get; }
    internal List<HelpTopic> Topics { get; } = new List<HelpTopic>();
}

public static class HelpMarkdownService
{
    public static List<HelpTopic> LoadTopics() => LoadChapters()
        .SelectMany(chapter => new[] { chapter.Overview }.Concat(chapter.Topics)).ToList();

    internal static List<HelpChapter> LoadChapters()
    {
        var assembly = typeof(HelpMarkdownService).Assembly;
        var preferredResource = LocalizationService.IsEnglish ? ProductIdentity.EnglishHelpResourceName : ProductIdentity.HelpResourceName;
        using (var stream = assembly.GetManifestResourceStream(preferredResource)
            ?? assembly.GetManifestResourceStream(ProductIdentity.HelpResourceName)
            ?? assembly.GetManifestResourceStream(ProductIdentity.LegacyHelpResourceName)
            ?? throw new InvalidOperationException(LocalizationService.Translate("Встроенная справка не найдена.")))
        using (var reader = new StreamReader(stream)) return ParseChapters(reader.ReadToEnd());
    }

    internal static List<HelpChapter> ParseChapters(string markdown)
    {
        var text = markdown.Replace("\r\n", "\n");
        var headings = Regex.Matches(text, @"(?m)^(#{2,3})[ \t]+(.+)$");
        var chapters = new List<HelpChapter>();
        HelpChapter? current = null;
        for (var i = 0; i < headings.Count; i++)
        {
            var heading = headings[i];
            var start = heading.Index + heading.Length;
            var end = i + 1 < headings.Count ? headings[i + 1].Index : text.Length;
            var topic = new HelpTopic(heading.Groups[2].Value.Trim(), text.Substring(start, end - start).Trim());
            if (heading.Groups[1].Length == 2)
            {
                current = new HelpChapter(topic);
                chapters.Add(current);
            }
            else current?.Topics.Add(topic);
        }
        return chapters;
    }

    public static FlowDocument Render(HelpTopic topic)
    {
        var document = new FlowDocument
        {
            FontFamily = new FontFamily("Segoe UI"), FontSize = 14, Foreground = new SolidColorBrush(Color.FromRgb(48, 67, 86)),
            PagePadding = new Thickness(22), LineHeight = 22, TextAlignment = TextAlignment.Left
        };
        document.Blocks.Add(new Paragraph(new Run(topic.Title))
        {
            FontSize = 25, FontWeight = FontWeights.SemiBold, Foreground = new SolidColorBrush(Color.FromRgb(17, 100, 168)), Margin = new Thickness(0, 0, 0, 16)
        });
        var lines = topic.Markdown.Replace("\r\n", "\n").Split('\n');
        var paragraphLines = new List<string>();
        Action flush = () =>
        {
            if (paragraphLines.Count == 0) return;
            var paragraph = new Paragraph { Margin = new Thickness(0, 0, 0, 12) };
            AddInlineMarkdown(paragraph, string.Join(" ", paragraphLines));
            document.Blocks.Add(paragraph); paragraphLines.Clear();
        };
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0) { flush(); continue; }
            if (line.StartsWith("- ", StringComparison.Ordinal) || Regex.IsMatch(line, @"^\d+\.\s"))
            {
                flush();
                var value = line.StartsWith("- ", StringComparison.Ordinal) ? "•  " + line.Substring(2) : line;
                var item = new Paragraph { Margin = new Thickness(14, 0, 0, 7) }; AddInlineMarkdown(item, value); document.Blocks.Add(item);
            }
            else paragraphLines.Add(line);
        }
        flush();
        return document;
    }

    private static void AddInlineMarkdown(Paragraph paragraph, string text)
    {
        var parts = Regex.Split(text, @"(`[^`]+`|\*\*[^*]+\*\*)");
        foreach (var part in parts)
        {
            if (part.Length >= 2 && part[0] == '`' && part[part.Length - 1] == '`')
            {
                paragraph.Inlines.Add(new Run(part.Substring(1, part.Length - 2))
                {
                    FontFamily = new FontFamily("Consolas"), Background = new SolidColorBrush(Color.FromRgb(232, 243, 252))
                });
            }
            else if (part.StartsWith("**", StringComparison.Ordinal) && part.EndsWith("**", StringComparison.Ordinal) && part.Length >= 4)
                paragraph.Inlines.Add(new Bold(new Run(part.Substring(2, part.Length - 4))));
            else paragraph.Inlines.Add(new Run(part));
        }
    }
}
