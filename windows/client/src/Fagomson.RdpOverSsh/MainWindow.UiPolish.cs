using System;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Linq;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private bool _uiPolishApplied;
    private bool _restoringDispatcherContent;
    private Button? _dispatcherButton;
    private StackPanel? _dispatcherContent;
    private TextBlock? _dispatcherCountText;

    static MainWindow()
    {
        EventManager.RegisterClassHandler(
            typeof(MainWindow),
            FrameworkElement.LoadedEvent,
            new RoutedEventHandler(MainWindow_LoadedForUiPolish));
    }

    private static void MainWindow_LoadedForUiPolish(object sender, RoutedEventArgs e)
    {
        if (sender is MainWindow window)
        {
            window.ApplyUiPolish();
        }
    }

    private void ApplyUiPolish()
    {
        if (_uiPolishApplied)
        {
            return;
        }

        _uiPolishApplied = true;
        ConfigureDispatcherButton();
        ConfigureActionTooltips();
    }

    private void ConfigureDispatcherButton()
    {
        _dispatcherButton = FindName("SessionsButton") as Button;
        if (_dispatcherButton == null)
        {
            return;
        }

        _dispatcherCountText = new TextBlock
        {
            Margin = new Thickness(0, 0, 7, 0),
            VerticalAlignment = VerticalAlignment.Center,
            FontWeight = FontWeights.Bold
        };
        _dispatcherCountText.SetBinding(
            TextBlock.ForegroundProperty,
            new Binding(nameof(Control.Foreground)) { Source = _dispatcherButton });

        var title = new TextBlock
        {
            Text = "Диспетчер подключений",
            VerticalAlignment = VerticalAlignment.Center,
            FontWeight = FontWeights.SemiBold
        };
        title.SetBinding(
            TextBlock.ForegroundProperty,
            new Binding(nameof(Control.Foreground)) { Source = _dispatcherButton });

        _dispatcherContent = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center
        };
        _dispatcherContent.Children.Add(_dispatcherCountText);
        _dispatcherContent.Children.Add(title);

        _dispatcherButton.MinWidth = 190;
        _dispatcherButton.ToolTip = "Открыть все активные подключения и вкладки";
        ToolTipService.SetInitialShowDelay(_dispatcherButton, 350);
        ToolTipService.SetShowOnDisabled(_dispatcherButton, true);

        var descriptor = DependencyPropertyDescriptor.FromProperty(
            ContentControl.ContentProperty,
            typeof(Button));
        descriptor?.AddValueChanged(_dispatcherButton, DispatcherButton_ContentChanged);

        _sessionManager.Sessions.CollectionChanged += ActiveSessions_CollectionChanged;
        RestoreDispatcherContent();
        UpdateDispatcherCount();
    }

    private void DispatcherButton_ContentChanged(object? sender, EventArgs e)
    {
        if (_restoringDispatcherContent || _dispatcherButton == null || _dispatcherContent == null)
        {
            return;
        }

        if (!ReferenceEquals(_dispatcherButton.Content, _dispatcherContent))
        {
            RestoreDispatcherContent();
        }
    }

    private void RestoreDispatcherContent()
    {
        if (_dispatcherButton == null || _dispatcherContent == null)
        {
            return;
        }

        _restoringDispatcherContent = true;
        try
        {
            _dispatcherButton.Content = _dispatcherContent;
        }
        finally
        {
            _restoringDispatcherContent = false;
        }
    }

    private void ActiveSessions_CollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        UpdateDispatcherCount();
    }

    private void UpdateDispatcherCount()
    {
        if (_dispatcherCountText != null)
        {
            _dispatcherCountText.Text = _sessionManager.Sessions.Count.ToString();
        }
    }

    private void ConfigureActionTooltips()
    {
        foreach (var button in FindVisualChildren<Button>(this))
        {
            var signature = (button.Name + " " + CollectText(button)).ToLowerInvariant();
            if (signature.Contains("terminal") || signature.Contains("терминал"))
            {
                ApplyToolTip(button, "Открыть SSH-терминал выбранного подключения");
            }
            else if (signature.Contains("sftp"))
            {
                ApplyToolTip(button, "Открыть файловый менеджер выбранного подключения");
            }
        }
    }

    private static void ApplyToolTip(Button button, string text)
    {
        button.ToolTip = text;
        ToolTipService.SetInitialShowDelay(button, 350);
        ToolTipService.SetBetweenShowDelay(button, 100);
        ToolTipService.SetShowDuration(button, 10000);
        ToolTipService.SetShowOnDisabled(button, true);

        if (button.Content is FrameworkElement content)
        {
            content.ToolTip = text;
            ToolTipService.SetInitialShowDelay(content, 350);
            ToolTipService.SetShowOnDisabled(content, true);
        }
    }

    private static string CollectText(DependencyObject root)
    {
        var result = new StringBuilder();
        foreach (var textBlock in FindVisualChildren<TextBlock>(root))
        {
            result.Append(' ').Append(textBlock.Text);
        }

        if (root is ContentControl contentControl && contentControl.Content is string text)
        {
            result.Append(' ').Append(text);
        }

        return result.ToString();
    }

    private static System.Collections.Generic.IEnumerable<T> FindVisualChildren<T>(DependencyObject root)
        where T : DependencyObject
    {
        if (root == null)
        {
            yield break;
        }

        var childCount = VisualTreeHelper.GetChildrenCount(root);
        for (var index = 0; index < childCount; index++)
        {
            var child = VisualTreeHelper.GetChild(root, index);
            if (child is T match)
            {
                yield return match;
            }

            foreach (var descendant in FindVisualChildren<T>(child))
            {
                yield return descendant;
            }
        }
    }
}
