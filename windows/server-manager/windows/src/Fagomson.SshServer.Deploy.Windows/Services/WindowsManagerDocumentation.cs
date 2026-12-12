using System.IO;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Documents;
using System.Windows.Media;
using WpfList = System.Windows.Documents.List;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed class WindowsHelpSection(string title, string? parentTitle = null)
{
    internal string Title { get; } = title;
    internal string? ParentTitle { get; } = parentTitle;
    internal string Markdown { get; set; } = "";
    internal List<WindowsHelpSection> Children { get; } = [];
    internal bool Matches(string query) => Title.Contains(query, StringComparison.OrdinalIgnoreCase) ||
        Markdown.Contains(query, StringComparison.OrdinalIgnoreCase) || Children.Any(item => item.Matches(query));
}

internal sealed record WindowsHelpDocument(string Title, string Introduction, IReadOnlyList<WindowsHelpSection> Chapters);

// Embedded guides only: no management operation or external file is opened.
internal static class WindowsManagerDocumentation
{
    internal static WindowsHelpDocument Load(bool english)
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("Fagomson.Manager.Guide." + (english ? "en" : "ru") + ".md")
            ?? throw new InvalidDataException("Embedded manager guide is missing.");
        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        return Parse(reader.ReadToEnd());
    }
    internal static WindowsHelpDocument Parse(string markdown)
    {
        var chapters = new List<WindowsHelpSection>();
        var introduction = new StringBuilder();
        var title = "";
        WindowsHelpSection? chapter = null, current = null;
        var fenced = false;
        foreach (var raw in Lines(markdown))
        {
            var line = raw.TrimEnd();
            if (line.TrimStart().StartsWith("```", StringComparison.Ordinal)) fenced = !fenced;
            if (!fenced && line.StartsWith("### ", StringComparison.Ordinal) && chapter is not null)
            {
                current = new WindowsHelpSection(line[4..].Trim(), chapter.Title);
                chapter.Children.Add(current);
            }
            else if (!fenced && line.StartsWith("## ", StringComparison.Ordinal))
            {
                chapter = current = new WindowsHelpSection(line[3..].Trim()); chapters.Add(chapter);
            }
            else if (!fenced && line.StartsWith("# ", StringComparison.Ordinal) && title.Length == 0) title = line[2..].Trim();
            else if (current is null) introduction.AppendLine(line);
            else current.Markdown += line + "\n";
        }
        if (chapters.Count == 0) throw new InvalidDataException("The manager guide has no chapters.");
        return new(title, introduction.ToString().Trim(), chapters);
    }
    internal static FlowDocument Render(WindowsHelpSection section, string introduction = "")
    {
        var document = new FlowDocument
        {
            FontFamily = new FontFamily("Trebuchet MS"), FontSize = 14, LineHeight = 22,
            PagePadding = new Thickness(24, 18, 24, 24), ColumnWidth = double.PositiveInfinity, TextAlignment = TextAlignment.Left,
            Foreground = new SolidColorBrush(Color.FromRgb(18, 59, 82))
        };
        if (section.ParentTitle is { } parent)
            document.Blocks.Add(new Paragraph(new Run(parent)) { FontSize = 12, Foreground = Brushes.DimGray, Margin = new Thickness(0, 0, 0, 8) });
        document.Blocks.Add(Heading(section.Title, 23));
        AppendMarkdown(document, introduction); AppendMarkdown(document, section.Markdown);
        foreach (var child in section.Children) { document.Blocks.Add(Heading(child.Title, 18)); AppendMarkdown(document, child.Markdown); }
        return document;
    }
    private static Paragraph Heading(string text, double size) => new(new Run(text))
    {
        FontSize = size, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 16, 0, 10), KeepWithNext = true
    };
    private static IEnumerable<string> Lines(string value) => value.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
    private static readonly Regex Ordered = new(@"^\s*(\d+)[.)]\s+(.+)$", RegexOptions.CultureInvariant);
    private static readonly Regex Inline = new(@"\*\*(?<bold>.+?)\*\*|`(?<code>[^`]+)`|\[(?<label>[^\]]+)\]\((?<target>[^)]+)\)", RegexOptions.CultureInvariant);
    private static Paragraph Paragraph(string text)
    {
        var paragraph = new Paragraph { Margin = new Thickness(0, 0, 0, 10) };
        var offset = 0;
        foreach (Match match in Inline.Matches(text))
        {
            if (match.Index > offset) paragraph.Inlines.Add(new Run(text[offset..match.Index]));
            if (match.Groups["bold"].Success) paragraph.Inlines.Add(new Bold(new Run(match.Groups["bold"].Value)));
            else if (match.Groups["code"].Success) paragraph.Inlines.Add(new Run(match.Groups["code"].Value)
            {
                FontFamily = new FontFamily("Consolas"), Background = new SolidColorBrush(Color.FromRgb(237, 244, 248))
            });
            else paragraph.Inlines.Add(new Run(match.Groups["label"].Value));
            offset = match.Index + match.Length;
        }
        if (offset < text.Length) paragraph.Inlines.Add(new Run(text[offset..]));
        return paragraph;
    }
    private static void AppendMarkdown(FlowDocument document, string markdown)
    {
        if (string.IsNullOrWhiteSpace(markdown)) return;
        var pending = new StringBuilder(); var code = new StringBuilder();
        var fenced = false; WpfList? list = null; bool? ordered = null;
        void FlushParagraph()
        {
            if (pending.Length == 0) return;
            document.Blocks.Add(Paragraph(pending.ToString().Trim())); pending.Clear();
        }
        void FlushCode()
        {
            document.Blocks.Add(new Paragraph(new Run(code.ToString().TrimEnd('\n')))
            {
                FontFamily = new FontFamily("Consolas"), FontSize = 12, LineHeight = 18,
                Background = new SolidColorBrush(Color.FromRgb(242, 246, 248)),
                Padding = new Thickness(10), Margin = new Thickness(0, 0, 0, 12)
            }); code.Clear();
        }
        foreach (var raw in Lines(markdown))
        {
            var line = raw.Trim();
            if (line.StartsWith("```", StringComparison.Ordinal))
            {
                FlushParagraph(); list = null; ordered = null;
                if (fenced) FlushCode(); fenced = !fenced; continue;
            }
            if (fenced) { code.AppendLine(raw); continue; }
            if (line.Length == 0) { FlushParagraph(); list = null; ordered = null; continue; }
            var number = Ordered.Match(line); var bullet = line.StartsWith("- ", StringComparison.Ordinal);
            if (number.Success || bullet)
            {
                FlushParagraph();
                if (list is null || ordered != number.Success)
                {
                    list = new WpfList
                    {
                        MarkerStyle = number.Success ? TextMarkerStyle.Decimal : TextMarkerStyle.Disc,
                        Padding = new Thickness(20, 0, 0, 0), Margin = new Thickness(0, 0, 0, 12)
                    };
                    if (number.Success && int.TryParse(number.Groups[1].Value, out var start) && start > 0) list.StartIndex = start;
                    document.Blocks.Add(list); ordered = number.Success;
                }
                list.ListItems.Add(new ListItem(Paragraph(number.Success ? number.Groups[2].Value : line[2..]))); continue;
            }
            list = null; ordered = null;
            if (line.StartsWith("#", StringComparison.Ordinal))
            {
                FlushParagraph(); document.Blocks.Add(Heading(line.TrimStart('#', ' '), 16));
            }
            else if (line.StartsWith("> ", StringComparison.Ordinal))
            {
                FlushParagraph(); var note = Paragraph(line[2..]);
                note.BorderBrush = Brushes.SteelBlue; note.BorderThickness = new Thickness(3, 0, 0, 0);
                note.Padding = new Thickness(12, 4, 0, 4); document.Blocks.Add(note);
            }
            else { if (pending.Length > 0) pending.Append(' '); pending.Append(line); }
        }
        FlushParagraph(); if (fenced) FlushCode();
    }
}
