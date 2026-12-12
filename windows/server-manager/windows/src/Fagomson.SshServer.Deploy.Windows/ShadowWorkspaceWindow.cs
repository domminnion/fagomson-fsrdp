using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Controls;
using Fagomson.SshServer.Deploy.Windows.Services;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class ShadowWorkspaceWindow : Window
{
    private sealed class Page
    {
        internal TabItem Tab = null!;
        internal Grid Surface = null!;
        internal Border Screen = null!;
        internal TextBlock Status = null!;
        internal Button Retry = null!;
        internal Button NativeWindow = null!;
        internal Button InputGuard = null!;
        internal ShadowClientHost? Host;
        internal bool Attaching, WaitReported, LayoutReady;
        internal readonly ShadowViewportStability LayoutStability = new();
        internal string SurfaceSignature = "";
        internal string WindowSignature = "", ReadySignature = "", ReadinessReason = "";
        internal string PresentationReason = "", ViewportSignature = "";
        internal long ReadySince;
        internal int Generation;
    }

    private readonly TabControl _tabs = new() { BorderThickness = new Thickness(0), Background = Brushes.Transparent };
    private readonly Grid _screens = new();
    private readonly TextBlock _mode = new(), _empty = new(), _footer = new();
    private readonly Dictionary<ShadowClientSession, Page> _pages = new();
    private readonly DispatcherTimer _poll = new(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(100) };
    private readonly ShadowWindowAspectController _windowAspect;
    private bool _polling, _closing, _allowClose;
    internal bool IsShuttingDown => _closing || _allowClose;
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);
    private static SolidColorBrush Brush(string color) => (SolidColorBrush)new BrushConverter().ConvertFromString(color)!;

    internal ShadowWorkspaceWindow()
    {
        Title = T("Диспетчер Shadow-сеансов", "Shadow session dispatcher");
        Width = 1280; Height = 820; MinWidth = 800; MinHeight = 540;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        FontFamily = new FontFamily("Trebuchet MS"); FontSize = 13;
        Background = Brush("#EDF4F8");
        ManagerDialogStyles.Apply(this);
        var root = new DockPanel();
        var header = new DockPanel { Margin = new Thickness(22, 16, 22, 16) };
        var settings = ActionButton(T("Настройки", "Settings"), "#E6F1FC", "#164F91", "#ADC9E5");
        settings.HorizontalAlignment = HorizontalAlignment.Right;
        settings.Click += (_, _) =>
        {
            try { new ProgramSettingsWindow(true) { Owner = this }.ShowDialog(); }
            catch (Exception error) { _footer.Text = error.Message; }
        };
        DockPanel.SetDock(settings, Dock.Right); header.Children.Add(settings);
        var connect = WindowsShadowCommands.CreateConnectButton(this);
        DockPanel.SetDock(connect, Dock.Right); header.Children.Add(connect);
        var recordings = WindowsShadowCommands.CreateRecordingButton(this);
        DockPanel.SetDock(recordings, Dock.Right); header.Children.Add(recordings);
        var titles = new StackPanel();
        titles.Children.Add(new TextBlock { Text = Title, FontSize = 25, FontWeight = FontWeights.Bold, Foreground = Brushes.White });
        _mode.Foreground = Brush("#D5EAF2"); _mode.Margin = new Thickness(0, 6, 18, 0); _mode.TextWrapping = TextWrapping.Wrap;
        titles.Children.Add(_mode); header.Children.Add(titles);
        var headerFrame = new Border { Background = Brush("#15536F"), Child = header };
        DockPanel.SetDock(headerFrame, Dock.Top); root.Children.Add(headerFrame);
        _footer.Text = T("Закрытие вкладки отключает только Shadow. Сеанс Windows и приложения пользователя сохраняются.",
            "Closing a tab disconnects only Shadow. The user's Windows session and applications stay open.");
        _footer.Foreground = Brush("#456576"); _footer.TextWrapping = TextWrapping.Wrap; _footer.Margin = new Thickness(22, 12, 22, 12);
        DockPanel.SetDock(_footer, Dock.Bottom); root.Children.Add(_footer);
        _tabs.Margin = new Thickness(16, 12, 16, 0);
        DockPanel.SetDock(_tabs, Dock.Top); root.Children.Add(_tabs);
        _screens.Margin = new Thickness(16, 0, 16, 6); root.Children.Add(_screens);
        _empty.Text = T("Выберите пользователя и нажмите «Просмотр сеанса» или «Управление сеансом» в панели администратора.",
            "Select a user and choose View session or Control session in the administrator panel.");
        _empty.TextWrapping = TextWrapping.Wrap; _empty.MaxWidth = 520;
        _empty.HorizontalAlignment = HorizontalAlignment.Center; _empty.VerticalAlignment = VerticalAlignment.Center;
        _empty.Foreground = Brush("#456576"); _empty.FontSize = 18;
        _screens.Children.Add(_empty);
        Content = root;
        _tabs.SelectionChanged += (_, _) => UpdateVisibility();
        _poll.Tick += Poll;
        Loaded += (_, _) => { _poll.Start(); TraceContexts("workspace-loaded"); };
        Activated += (_, _) => TraceContexts("workspace-activated");
        Deactivated += (_, _) => TraceContexts("workspace-deactivated");
        LocationChanged += (_, _) => TraceContexts("workspace-moved");
        SizeChanged += (_, _) => TraceContexts("workspace-sized");
        StateChanged += (_, _) => TraceContexts("workspace-state");
        Closing += ClosingWindow;
        Closed += (_, _) => { _poll.Stop(); foreach (var page in _pages.Values) page.Host?.Dispose(); };
        _windowAspect = new ShadowWindowAspectController(this, () =>
        {
            foreach (var pair in _pages) InvalidateViewport(pair.Key, pair.Value);
        });
        ShadowViewportWindowTracking.Attach(this, () =>
        {
            foreach (var pair in _pages) InvalidateViewport(pair.Key, pair.Value);
        });
        UpdateMode();
    }

    internal void Track(ShadowClientSession session)
    {
        if (_pages.ContainsKey(session)) return;
        var tab = new TabItem { Tag = session };
        var surface = new Grid { Visibility = Visibility.Hidden };
        surface.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        surface.RowDefinitions.Add(new RowDefinition());
        var toolbar = new DockPanel { Margin = new Thickness(12, 10, 12, 10) };
        var actions = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        var retry = ActionButton(T("Подключиться снова", "Reconnect"), "#E5F0FF", "#164F91", "#AAC8E9");
        retry.Margin = new Thickness(0, 0, 8, 0);
        retry.Click += async (_, _) =>
        {
            retry.IsEnabled = false;
            try { await WindowsShadowWorkspace.OpenAsync(this, session.User, session.Sid, session.Target, session.Control, session.NoConsent); }
            catch (Exception error) { session.Error = error.Message; }
            finally { if (_pages.TryGetValue(session, out var current)) UpdateState(session, current); }
        };
        var nativeWindow = ActionButton(T("Окно Windows", "Windows window"), "#FFF3DA", "#805713", "#D9BD81");
        nativeWindow.Margin = new Thickness(0, 0, 8, 0);
        nativeWindow.ToolTip = T("Показать запрос согласия, ошибку или ещё не встроенное окно Windows.",
            "Show a Windows prompt, error, or the not-yet-hosted client window.");
        nativeWindow.Click += (_, _) =>
        {
            try
            {
                session.Presentation?.Reveal();
                if (session.Process is not null)
                    ShadowClientWindows.Activate(session.Process, ShadowClientWindows.Find(session.Process));
                WindowsShadowWorkspace.Audit(session, "native-window-requested", "presentation-released");
            }
            catch (Exception error) { session.Error = error.Message; }
        };
        var inputGuard = ActionButton(T("Блокировать ввод", "Block user input"), "#FFF3DA", "#805713", "#D9BD81");
        inputGuard.Margin = new Thickness(0, 0, 8, 0);
        inputGuard.ToolTip = T("Тестовый режим: ввод пользователя блокируется только для выбранного сеанса. Снятие: Ctrl+Shift+F12, смена вкладки или потеря связи. Максимум 5 минут.",
            "Experimental: block user input in the selected session only. Release: Ctrl+Shift+F12, tab change, or connection loss. Maximum 5 minutes.");
        inputGuard.Click += async (_, _) =>
        {
            inputGuard.IsEnabled = false;
            try
            {
                if (pageHost(session) is { } host) await WindowsShadowWorkspace.ToggleInputGuardAsync(this, session, host);
            }
            catch (Exception error) { session.Error = error.Message; }
            finally { if (_pages.TryGetValue(session, out var current)) UpdateState(session, current); }
        };
        var close = ActionButton(T("Закрыть вкладку", "Close tab"), "#FFF8F8", "#A3313D", "#D89CA2");
        close.Click += async (_, _) =>
        {
            close.IsEnabled = false;
            try { await WindowsShadowWorkspace.StopAsync(session, true); }
            catch (Exception error) { session.Error = error.Message; close.IsEnabled = true; }
        };
        actions.Children.Add(inputGuard); actions.Children.Add(nativeWindow); actions.Children.Add(retry); actions.Children.Add(close);
        DockPanel.SetDock(actions, Dock.Right); toolbar.Children.Add(actions);
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center,
            Foreground = Brush("#456576"), Margin = new Thickness(0, 0, 12, 0) };
        toolbar.Children.Add(status);
        var toolbarFrame = new Border { Background = session.Control ? Brush("#DDF3EE") : Brush("#E5F0FF"), Child = toolbar };
        surface.Children.Add(toolbarFrame);
        var screen = new Border { Background = Brush("#E4ECF1"), BorderBrush = Brush("#B9CFDB"), BorderThickness = new Thickness(1) };
        Grid.SetRow(screen, 1); surface.Children.Add(screen);
        var page = new Page { Tab = tab, Surface = surface, Screen = screen, Status = status, Retry = retry, NativeWindow = nativeWindow, InputGuard = inputGuard };
        _pages.Add(session, page); _tabs.Items.Add(tab); _screens.Children.Add(surface);
        RestartView(session);
        UpdateState(session, page); UpdateVisibility();
    }

    internal void Select(ShadowClientSession session)
    {
        if (_pages.TryGetValue(session, out var page)) _tabs.SelectedItem = page.Tab;
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
    }

    private ShadowClientHost? pageHost(ShadowClientSession session) => _pages.TryGetValue(session, out var page) ? page.Host : null;

    internal void EnsureView(ShadowClientSession session)
    {
        if (_pages.TryGetValue(session, out var page) && page.Host is null) RestartView(session);
    }

    internal void RestartView(ShadowClientSession session)
    {
        if (!_pages.TryGetValue(session, out var page)) return;
        page.Generation++;
        page.Host?.Dispose();
        page.Host = new ShadowClientHost();
        page.Host.GeometryChanging += () => InvalidateViewport(session, page);
        InvalidateViewport(session, page); page.SurfaceSignature = "";
        page.Screen.Child = page.Host;
        page.Attaching = false;
        page.WaitReported = false;
        page.WindowSignature = page.ReadySignature = page.ReadinessReason = page.PresentationReason = "";
        page.ReadySince = 0; page.ViewportSignature = "";
        UpdateState(session, page); UpdateVisibility();
    }

    internal void ReleaseView(ShadowClientSession session)
    {
        if (!_pages.TryGetValue(session, out var page)) return;
        page.Generation++; page.Attaching = false;
        if (ReferenceEquals(_tabs.SelectedItem, page.Tab)) _windowAspect.Clear();
        InvalidateViewport(session, page);
        page.ReadySignature = page.ReadinessReason = "";
        page.ReadySince = 0;
        page.Host?.Dispose(); page.Host = null;
        page.Screen.Child = new TextBlock
        {
            Text = T("Shadow отключён. Сеанс пользователя не завершался.", "Shadow disconnected. The user was not logged off."),
            TextWrapping = TextWrapping.Wrap, HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center, Foreground = Brush("#456576"), Margin = new Thickness(24)
        };
        UpdateState(session, page);
    }

    internal void Remove(ShadowClientSession session)
    {
        if (!_pages.TryGetValue(session, out var page)) return;
        page.Generation++; page.Host?.Dispose();
        _pages.Remove(session); _screens.Children.Remove(page.Surface); _tabs.Items.Remove(page.Tab);
        UpdateVisibility();
    }

    private void UpdateVisibility()
    {
        _windowAspect.Clear();
        foreach (var pair in _pages)
        {
            var selected = ReferenceEquals(_tabs.SelectedItem, pair.Value.Tab);
            // Keep native layout, but release exclusive input before hiding a tab.
            if (!selected) InvalidateViewport(pair.Key, pair.Value);
            pair.Value.Surface.Visibility = selected ? Visibility.Visible : Visibility.Hidden;
        }
        _empty.Visibility = _pages.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        TraceContexts("tab-selection-or-visibility");
        UpdateMode();
    }

    private void TraceContexts(string reason)
    {
        var hwnd = new System.Windows.Interop.WindowInteropHelper(this).Handle;
        foreach (var pair in _pages)
            pair.Key.Diagnostics?.UpdateContext(pair.Key.ClientWindow, pair.Value.Host?.DiagnosticContainer ?? IntPtr.Zero,
                hwnd, ReferenceEquals(_tabs.SelectedItem, pair.Value.Tab), pair.Value.Host?.IsVisible == true, reason);
    }

    private void UpdateMode()
    {
        _mode.Text = WindowsManagerSettingsStore.Current.ShadowParallelSessions
            ? T("Параллельные подключения. Показ и ввод только в выбранной вкладке.",
                "Parallel connections. Only the selected tab is visible and receives input.")
            : T("Одно подключение. При новом подключении прежний Shadow закрывается с подтверждением.",
                "One connection. Starting another Shadow closes the previous one after confirmation.");
    }

    private void UpdateState(ShadowClientSession session, Page page)
    {
        var running = session.IsRunning;
        page.Tab.Header = session.User + " | ID " + session.Target.WtsId + " | " +
            (session.Control ? T("Управление", "Control") : T("Просмотр", "View")) +
            (session.Preparing ? T(" | подключение", " | connecting") : running ? "" : T(" | отключён", " | closed"));
        page.Retry.IsEnabled = !running && !session.Preparing && !_closing;
        page.NativeWindow.Visibility = running && (page.Host?.IsAttached != true || !page.LayoutReady) ? Visibility.Visible : Visibility.Collapsed;
        page.NativeWindow.IsEnabled = !_closing;
        page.InputGuard.Content = session.InputGuard?.IsArmed == true ? T("Разблокировать ввод", "Release user input") : T("Блокировать ввод", "Block user input");
        page.InputGuard.IsEnabled = !_closing && !session.Preparing && session.Control && running &&
            page.Host?.IsAttached == true && page.LayoutReady && ReferenceEquals(_tabs.SelectedItem, page.Tab);
        page.Status.Foreground = Brush(session.Error.Length > 0 ? "#AE303B" :
            running && page.WaitReported && page.Host?.IsAttached != true ? "#805713" : "#31596D");
        page.Status.Text = session.Error.Length > 0 ? session.Error
            : session.Preparing ? T("Подготавливаем Shadow-подключение в этой вкладке...",
                "Preparing the Shadow connection in this tab...")
            : !running ? T("Подключение закрыто. Для возврата нажмите «Подключиться снова».",
                "Connection closed. Choose Reconnect to return.")
            : page.Host?.IsAttached == true && !page.LayoutReady
                ? T("Завершаем подгонку изображения Shadow...", "Settling the Shadow image layout...")
            : page.Host?.IsAttached == true
                ? T("Окно Shadow встроено во вкладку. Ввод получает только выбранная вкладка.",
                    "The Shadow window is hosted in this tab. Only the selected tab receives input.")
                : page.WaitReported
                    ? T("Клиент ещё открыт, но окно ещё не готово для встраивания. Проверьте запрос согласия или сообщение Windows. По времени ожидания подключение не закрывается.",
                        "The client is still open, but its window is not yet ready for hosting. Check for a consent request or Windows message. Waiting does not close the connection.")
                    : page.ReadySignature.Length > 0
                        ? T("Окно Shadow открыто. Ожидаем завершения настройки изображения...",
                            "The Shadow window is open. Waiting for desktop sizing to settle...")
                    : session.NoConsent
                        ? T("Ожидаем окно Shadow без запроса согласия...", "Waiting for the Shadow window without a consent prompt...")
                        : T("Ожидаем окно Shadow. Windows может запросить подтверждение пользователя.",
                            "Waiting for the Shadow window. Windows may request user confirmation.");
    }

    private static void InvalidateViewport(ShadowClientSession session, Page page)
    {
        session.InputGuard?.Dispose(); session.InputGuard = null;
        page.LayoutReady = false; page.LayoutStability.Reset();
    }

    private bool FitViewport(ShadowClientSession session, Page page, IntPtr viewer)
    {
        var host = page.Host;
        if (!ReferenceEquals(_tabs.SelectedItem, page.Tab) || !page.Screen.IsVisible ||
            WindowState == WindowState.Minimized || host is null || session.Process is not { } process ||
            !ShadowClientWindows.DesktopSize(process, viewer, out var desktopWidth, out var desktopHeight)) return false;
        var transform = PresentationSource.FromVisual(page.Screen)?.CompositionTarget?.TransformToDevice;
        if (transform is null) return false;
        var availableWidth = page.Screen.ActualWidth - page.Screen.BorderThickness.Left - page.Screen.BorderThickness.Right -
            page.Screen.Padding.Left - page.Screen.Padding.Right;
        var availableHeight = page.Screen.ActualHeight - page.Screen.BorderThickness.Top - page.Screen.BorderThickness.Bottom -
            page.Screen.Padding.Top - page.Screen.Padding.Bottom;
        if (!_windowAspect.TryFit(desktopWidth, desktopHeight, availableWidth, availableHeight,
            detail => WindowsShadowWorkspace.Audit(session, "window-aspect", detail))) return false;
        var fit = ShadowViewportLayout.Fit(availableWidth, availableHeight,
            desktopWidth, desktopHeight, transform.Value.M11, transform.Value.M22);
        if (fit is null) return false;
        var detail = FormattableString.Invariant(
            $"desktop={desktopWidth}x{desktopHeight};availableDip={availableWidth:0.###}x{availableHeight:0.###};hostPixels={fit.PixelWidth}x{fit.PixelHeight};dpi={transform.Value.M11:0.###}/{transform.Value.M22:0.###};proportional;no-session-resize");
        var resized = double.IsNaN(host.Width) || double.IsNaN(host.Height) ||
            Math.Abs(host.Width - fit.Width) > 0.001 || Math.Abs(host.Height - fit.Height) > 0.001;
        if (resized || page.ViewportSignature != detail) InvalidateViewport(session, page);
        if (resized)
        {
            host.HorizontalAlignment = HorizontalAlignment.Center;
            host.VerticalAlignment = VerticalAlignment.Center;
            host.UseLayoutRounding = true;
            host.Width = fit.Width; host.Height = fit.Height;
            page.Screen.UpdateLayout();
        }
        if (page.ViewportSignature != detail)
        {
            page.ViewportSignature = detail;
            WindowsShadowWorkspace.Audit(session, "viewport-fit", detail);
        }
        return true;
    }

    private void ConfirmAttachedLayout(ShadowClientSession session, Page page)
    {
        var signature = session.Process is { } process && page.Host is { } host
            ? ShadowClientWindows.HostedGeometry(process, session.ClientWindow, host.DiagnosticContainer, out _)
            : null;
        var ready = page.LayoutStability.Observe(signature, Environment.TickCount64);
        if (!ready) { session.InputGuard?.Dispose(); session.InputGuard = null; }
        page.LayoutReady = ready;
        var state = (ready ? "ready;" : "pending;") + (signature ?? "native-layout-not-confirmed");
        if (page.SurfaceSignature != state)
        {
            page.SurfaceSignature = state;
            WindowsShadowWorkspace.Audit(session, ready ? "viewport-ready" : "viewport-pending", state);
            TraceContexts(ready ? "viewport-ready" : "viewport-pending");
        }
        if (ready) { session.Presentation?.Complete(); page.WaitReported = false; }
        UpdateState(session, page);
    }

    private async void Poll(object? sender, EventArgs args)
    {
        if (_polling || _closing) return;
        _polling = true;
        try
        {
            _poll.Interval = TimeSpan.FromMilliseconds(_pages.Any(pair => pair.Key.Preparing ||
                pair.Key.IsRunning && pair.Value.Host?.IsAttached != true) ? 100 : 400);
            foreach (var pair in _pages.ToArray())
            {
                var session = pair.Key; var page = pair.Value;
                UpdateState(session, page);
                if (session.Preparing) continue;
                if (!session.IsRunning)
                {
                    if (page.Host is not null && !page.Attaching)
                    {
                        WindowsShadowWorkspace.Audit(session, "client-exited", "observer-only");
                        ReleaseView(session);
                    }
                    continue;
                }
                if (page.Attaching) continue;
                if (page.Host is { IsAttached: true } attached)
                {
                    if (ReferenceEquals(_tabs.SelectedItem, page.Tab))
                    {
                        if (!FitViewport(session, page, session.ClientWindow))
                        { InvalidateViewport(session, page); UpdateState(session, page); continue; }
                        if (attached.RefreshLayout(session.Process!))
                        {
                            WindowsShadowWorkspace.Audit(session, "viewport-repair", "owned-viewer-bounds;no-session-resize");
                        }
                        ConfirmAttachedLayout(session, page);
                    }
                    continue;
                }
                if (!ReferenceEquals(_tabs.SelectedItem, page.Tab) || !page.Screen.IsVisible ||
                    WindowState == WindowState.Minimized || page.Host is not { } host) continue;
                var process = session.Process!;
                var windows = ShadowClientWindows.Inspect(process);
                var signature = string.Join("|", windows.Select(window => window.Diagnostic));
                if (signature != page.WindowSignature)
                {
                    page.WindowSignature = signature;
                    if (windows.Count == 0) WindowsShadowWorkspace.Audit(session, "window-scan", "no-top-level-window");
                    foreach (var window in windows)
                        WindowsShadowWorkspace.Audit(session, "window-scan", window.Diagnostic);
                }
                var hwnd = ShadowClientWindows.Find(windows);
                var presentation = session.Presentation?.Prepare(windows, hwnd) ?? "native";
                if (presentation != page.PresentationReason)
                {
                    page.PresentationReason = presentation;
                    WindowsShadowWorkspace.Audit(session, "viewer-presentation", presentation);
                }
                var reason = "viewer-or-host-pending";
                var geometry = host.IsReady && hwnd != IntPtr.Zero && FitViewport(session, page, hwnd)
                    ? ShadowClientWindows.ReadyGeometry(process, hwnd, host.DiagnosticContainer, out reason) : null;
                if (geometry is null)
                {
                    page.ReadySignature = "";
                    page.ReadySince = 0;
                    if (page.ReadinessReason != reason)
                    {
                        page.ReadinessReason = reason;
                        WindowsShadowWorkspace.Audit(session, "viewer-pending", reason);
                    }
                    if (!page.WaitReported && DateTime.UtcNow - session.StartedAt >= TimeSpan.FromSeconds(60))
                    {
                        page.WaitReported = true;
                        WindowsShadowWorkspace.Audit(session, "window-wait",
                            "client-kept-open;hostReady=" + host.IsReady + ";noConsent=" + session.NoConsent + ";reason=" + reason);
                        UpdateState(session, page);
                    }
                    continue;
                }
                var now = Environment.TickCount64;
                if (page.ReadySignature != geometry)
                {
                    page.ReadySignature = geometry;
                    page.ReadinessReason = reason;
                    page.ReadySince = now;
                    WindowsShadowWorkspace.Audit(session, "viewer-settling", geometry);
                    UpdateState(session, page);
                    continue;
                }
                // Preserve the stability guard even with faster initial window discovery.
                if (now - page.ReadySince < 1200) continue;
                WindowsShadowWorkspace.Audit(session, "viewer-ready",
                    "stableMs=" + (now - page.ReadySince) + ";" + geometry);
                var generation = page.Generation;
                page.Attaching = true;
                try
                {
                    session.ClientWindow = hwnd;
                    WindowsShadowWorkspace.Audit(session, "attach-requested", "hwnd=0x" + hwnd.ToInt64().ToString("X"));
                    await host.AttachAsync(process, hwnd);
                    if (page.Generation == generation && ReferenceEquals(session.Process, process))
                    {
                        await Dispatcher.InvokeAsync(page.Screen.UpdateLayout, DispatcherPriority.Loaded);
                        if (page.Generation != generation || !ReferenceEquals(page.Host, host) ||
                            !ReferenceEquals(session.Process, process)) continue;
                        FitViewport(session, page, hwnd); host.RefreshLayout(process);
                        ConfirmAttachedLayout(session, page);
                        WindowsShadowWorkspace.Audit(session, "attached", "hwnd=0x" + hwnd.ToInt64().ToString("X"));
                        TraceContexts("viewer-attached");
                        UpdateState(session, page);
                    }
                }
                catch (Exception error)
                {
                    if (page.Generation == generation && ReferenceEquals(session.Process, process))
                    {
                        session.Error = T("Не удалось встроить окно Shadow: ", "Could not host the Shadow window: ") + error.Message;
                        WindowsShadowWorkspace.Audit(session, "attach-failed",
                            "hwnd=0x" + hwnd.ToInt64().ToString("X") + ";win32=" +
                            (error is Win32Exception native ? native.NativeErrorCode.ToString() : "n/a"), error);
                        // A failed native reparent may leave partially changed styles. Close only
                        // this owned observer, unlike a harmless wait for consent/window creation.
                        try { await WindowsShadowWorkspace.StopAsync(session, false); }
                        catch (Exception stopError) { session.Error += "\n" + stopError.Message; }
                    }
                }
                finally { if (page.Generation == generation) page.Attaching = false; }
            }
        }
        finally { _polling = false; }
    }

    private async void ClosingWindow(object? sender, CancelEventArgs args)
    {
        if (_allowClose) return;
        args.Cancel = true;
        if (_closing) return;
        if (await CloseConnectionsAsync(this))
            Dispatcher.BeginInvoke(DispatcherPriority.Normal, new Action(Close));
    }

    internal async void OwnerClosing(object? sender, CancelEventArgs args)
    {
        if (args.Cancel || _allowClose || sender is not Window owner) return;
        args.Cancel = true;
        if (_closing) return;
        if (await CloseConnectionsAsync(owner))
            owner.Dispatcher.BeginInvoke(DispatcherPriority.Normal, new Action(owner.Close));
    }

    private async Task<bool> CloseConnectionsAsync(Window owner)
    {
        if (WindowsShadowWorkspace.HasOpenConnections && !WindowsShadowWorkspace.Confirm(owner, T(
            "Закрыть все Shadow-подключения диспетчера? Сеансы Windows пользователей продолжат работать.",
            "Close all workspace Shadow connections? Users' Windows sessions will keep running."))) return false;
        _closing = true;
        try
        {
            WindowsManagerAudit.Write("session.shadow.workspace-closing", "observer-only");
            await WindowsShadowWorkspace.StopAllAsync(true);
            _allowClose = true;
            return true;
        }
        catch (Exception error) { _closing = false; _footer.Text = error.Message; return false; }
    }

    private Button ActionButton(string title, string background, string foreground, string border) => new()
    {
        Content = title, Style = (Style)FindResource("SecondaryButton"), Background = Brush(background),
        Foreground = Brush(foreground), BorderBrush = Brush(border), Padding = new Thickness(14, 9, 14, 9)
    };
}
