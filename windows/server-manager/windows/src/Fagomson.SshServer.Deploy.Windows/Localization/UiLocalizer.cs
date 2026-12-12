using Fagomson.SshServer.Deploy.Core.Localization;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Controls;

namespace Fagomson.SshServer.Deploy.Windows.Localization;

internal static class UiLocalizer
{
    private static readonly ConditionalWeakTable<DependencyObject, ElementState> States = new();

    public static void Apply(DependencyObject root)
    {
        var visited = new HashSet<DependencyObject>(ReferenceEqualityComparer.Instance);
        ApplyRecursive(root, visited);
    }

    private static void ApplyRecursive(DependencyObject element, HashSet<DependencyObject> visited)
    {
        if (!visited.Add(element))
        {
            return;
        }

        var state = States.GetOrCreateValue(element);
        if (element is Window window)
        {
            window.Title = Localize(window.Title, ref state.Title);
        }
        if (element is TextBlock textBlock)
        {
            textBlock.Text = Localize(textBlock.Text, ref state.Text);
        }
        if (element is ContentControl contentControl && contentControl.Content is string content)
        {
            contentControl.Content = Localize(content, ref state.Content);
        }
        if (element is HeaderedContentControl headered && headered.Header is string header)
        {
            headered.Header = Localize(header, ref state.Header);
        }
        if (element is FrameworkElement frameworkElement && frameworkElement.ToolTip is string toolTip)
        {
            frameworkElement.ToolTip = Localize(toolTip, ref state.ToolTip);
        }

        foreach (var child in LogicalTreeHelper.GetChildren(element))
        {
            if (child is DependencyObject dependencyObject)
            {
                ApplyRecursive(dependencyObject, visited);
            }
        }
    }

    private static string Localize(string current, ref TextPair? pair)
    {
        if (string.IsNullOrEmpty(current))
        {
            pair = null;
            return current;
        }

        if (pair is null ||
            !string.Equals(current, pair.Russian, StringComparison.Ordinal) &&
            !string.Equals(current, pair.English, StringComparison.Ordinal))
        {
            if (!DeployLanguage.ContainsRussian(current))
            {
                pair = null;
                return current;
            }

            pair = new TextPair(current, DeployLanguage.TranslateToEnglish(current));
        }

        return DeployLanguage.IsEnglish ? pair.English : pair.Russian;
    }

    private sealed class ElementState
    {
        public TextPair? Title;
        public TextPair? Text;
        public TextPair? Content;
        public TextPair? Header;
        public TextPair? ToolTip;
    }

    private sealed record TextPair(string Russian, string English);
}