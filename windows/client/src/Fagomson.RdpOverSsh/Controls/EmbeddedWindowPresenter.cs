using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh.Controls
{
    public sealed class EmbeddedWindowPresenter : ContentControl
    {
        private sealed class DetachedWindowContent
        {
            public DetachedWindowContent(object content)
            {
                Content = content;
            }

            public object Content { get; }
        }

        private sealed class PreparedWindowState
        {
            public PreparedWindowState(Window window)
            {
                Opacity = window.Opacity;
                ShowActivated = window.ShowActivated;
                ShowInTaskbar = window.ShowInTaskbar;
                StartupLocation = window.WindowStartupLocation;
                Left = window.Left;
                Top = window.Top;
            }

            public double Opacity { get; }
            public bool ShowActivated { get; }
            public bool ShowInTaskbar { get; }
            public WindowStartupLocation StartupLocation { get; }
            public double Left { get; }
            public double Top { get; }
        }

        private static readonly Dictionary<LiveToolSession, DetachedWindowContent> DetachedContents =
            new Dictionary<LiveToolSession, DetachedWindowContent>();
        private static readonly Dictionary<LiveToolSession, PreparedWindowState> PreparedWindows =
            new Dictionary<LiveToolSession, PreparedWindowState>();

        public static readonly DependencyProperty ToolProperty =
            DependencyProperty.Register(
                nameof(Tool),
                typeof(LiveToolSession),
                typeof(EmbeddedWindowPresenter),
                new PropertyMetadata(null, OnToolChanged));

        private LiveToolSession? _attachedTool;
        private bool _captureScheduled;

        public EmbeddedWindowPresenter()
        {
            HorizontalContentAlignment = HorizontalAlignment.Stretch;
            VerticalContentAlignment = VerticalAlignment.Stretch;
            Loaded += Presenter_Loaded;
            Unloaded += Presenter_Unloaded;
        }

        public LiveToolSession? Tool
        {
            get => (LiveToolSession?)GetValue(ToolProperty);
            set => SetValue(ToolProperty, value);
        }

        public static void RestoreWindows(IEnumerable<LiveToolSession>? tools)
        {
            if (tools == null)
            {
                return;
            }

            foreach (var tool in tools.ToArray())
            {
                RestorePreparedWindow(tool);

                if (!DetachedContents.TryGetValue(tool, out var detached))
                {
                    continue;
                }

                try
                {
                    if (tool.Window is SftpWindow files) files.WorkspaceHost = null;
                    if (tool.Window.Content == null)
                    {
                        tool.Window.Content = detached.Content;
                    }

                    if (tool.Window is WinboxWindow winbox) winbox.ShowExternal(false);
                    else if (!tool.Window.IsVisible)
                    {
                        tool.Window.Show();
                    }
                }
                catch (InvalidOperationException)
                {
                    // The tool window is already closing or closed.
                }

                tool.Window.Closed -= DetachedWindow_Closed;
                DetachedContents.Remove(tool);
            }
        }

        internal static void EmbedSftp(LiveToolSession tool, SftpWindow window, ConnectionManagerWindow manager)
        {
            window.WorkspaceHost = manager;
            if (DetachedContents.ContainsKey(tool)) return;
            if (window.IsVisible) window.Hide();
            var content = window.Content;
            window.Content = null;
            DetachedContents.Add(tool, new DetachedWindowContent(content));
            window.Closed += DetachedWindow_Closed;
        }

        private static void DetachedWindow_Closed(object? sender, EventArgs e)
        {
            if (sender is not SftpWindow window) return;
            window.Closed -= DetachedWindow_Closed;
            window.WorkspaceHost = null;
            var tool = DetachedContents.Keys.FirstOrDefault(candidate => ReferenceEquals(candidate.Window, window));
            if (tool != null) DetachedContents.Remove(tool);
        }

        public static void PrepareForEmbedding(LiveToolSession tool)
        {
            if (tool == null || PreparedWindows.ContainsKey(tool) || DetachedContents.ContainsKey(tool))
            {
                return;
            }

            var window = tool.Window;
            try
            {
                PreparedWindows[tool] = new PreparedWindowState(window);
                window.ShowActivated = false;
                window.ShowInTaskbar = false;
                window.WindowStartupLocation = WindowStartupLocation.Manual;
                window.Left = -32000;
                window.Top = -32000;
                window.Opacity = 0;
                window.Closed += PreparedWindow_Closed;
            }
            catch (InvalidOperationException)
            {
                PreparedWindows.Remove(tool);
            }
        }

        private static void RestorePreparedWindow(LiveToolSession tool)
        {
            if (!PreparedWindows.TryGetValue(tool, out var prepared))
            {
                return;
            }

            var window = tool.Window;
            try
            {
                window.Opacity = prepared.Opacity;
                window.ShowActivated = prepared.ShowActivated;
                window.ShowInTaskbar = prepared.ShowInTaskbar;
                window.WindowStartupLocation = prepared.StartupLocation;
                window.Left = prepared.Left;
                window.Top = prepared.Top;
            }
            catch (InvalidOperationException)
            {
                // The window has already closed.
            }

            window.Closed -= PreparedWindow_Closed;
            PreparedWindows.Remove(tool);
        }

        private static void PreparedWindow_Closed(object? sender, EventArgs e)
        {
            var closedWindow = sender as Window;
            var tool = PreparedWindows.Keys.FirstOrDefault(candidate => ReferenceEquals(candidate.Window, closedWindow));
            if (tool != null)
            {
                PreparedWindows.Remove(tool);
            }
        }

        private static void OnToolChanged(DependencyObject dependencyObject, DependencyPropertyChangedEventArgs e)
        {
            var presenter = (EmbeddedWindowPresenter)dependencyObject;
            presenter.ReleaseVisual();
            presenter.ScheduleCapture();
        }

        private void Presenter_Loaded(object sender, RoutedEventArgs e)
        {
            ScheduleCapture();
        }

        private void Presenter_Unloaded(object sender, RoutedEventArgs e)
        {
            ReleaseVisual();
        }

        private void ScheduleCapture()
        {
            if (!IsLoaded || Tool == null || _captureScheduled)
            {
                return;
            }

            _captureScheduled = true;
            Dispatcher.BeginInvoke(
                new Action(() =>
                {
                    _captureScheduled = false;
                    CaptureToolWindow();
                }),
                DispatcherPriority.ContextIdle);
        }

        private void CaptureToolWindow()
        {
            var tool = Tool;
            if (tool == null || !IsLoaded)
            {
                return;
            }

            if (DetachedContents.TryGetValue(tool, out var existing))
            {
                _attachedTool = tool;
                Content = existing.Content;
                return;
            }

            var window = tool.Window;
            if (window is WinboxWindow winbox) winbox.PrepareForWorkspace();
            if (!window.IsLoaded)
            {
                RoutedEventHandler? loadedHandler = null;
                loadedHandler = (sender, args) =>
                {
                    window.Loaded -= loadedHandler;
                    ScheduleCapture();
                };
                window.Loaded += loadedHandler;
                return;
            }

            var windowContent = window.Content;
            if (windowContent == null)
            {
                return;
            }

            try
            {
                if (window.IsVisible)
                {
                    window.Hide();
                }

                window.Content = null;
            }
            catch (InvalidOperationException)
            {
                return;
            }

            var detached = new DetachedWindowContent(windowContent);
            DetachedContents[tool] = detached;
            RestorePreparedWindow(tool);
            _attachedTool = tool;
            Content = detached.Content;

            window.Closed += ToolWindow_Closed;
        }

        private void ToolWindow_Closed(object sender, EventArgs e)
        {
            var closedWindow = sender as Window;
            var tool = DetachedContents.Keys.FirstOrDefault(candidate => ReferenceEquals(candidate.Window, closedWindow));
            if (tool == null)
            {
                return;
            }

            if (ReferenceEquals(_attachedTool, tool))
            {
                ReleaseVisual();
            }

            DetachedContents.Remove(tool);
        }

        private void ReleaseVisual()
        {
            Content = null;
            _attachedTool = null;
        }
    }
}
