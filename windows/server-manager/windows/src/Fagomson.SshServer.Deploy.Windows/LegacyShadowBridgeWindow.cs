using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Fagomson.SshServer.Deploy.Windows.Controls;
using Fagomson.SshServer.Deploy.Windows.Services;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class LegacyShadowBridgeWindow : Window
{
    private readonly bool _useDispatcher, _parallel;
    private readonly TabControl _tabs = new() { Background = Brushes.Transparent, BorderThickness = new Thickness(0),
        Margin = new Thickness(16, 12, 16, 0) };
    private readonly Grid _surfaces = new() { Margin = new Thickness(16, 0, 16, 6) };
    private readonly List<LegacyShadowBridgeView> _views = new();
    private readonly SemaphoreSlim _operations = new(1, 1);
    private readonly HashSet<LegacyShadowBridgeView> _activationPending = new();
    private readonly TextBlock _empty = new() { TextWrapping = TextWrapping.Wrap, MaxWidth = 560,
        FontSize = 18, Margin = new Thickness(24), Foreground = Brush("#456576"),
        HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
    private readonly ShadowWindowAspectController _windowAspect;
    private LegacyShadowBridgeView? _selected;
    private Task? _closeTask;
    private int _requestGeneration, _requests;
    private bool _changingSelection, _closing, _closed, _allowClose, _allowOwnerClose, _switching;
    internal bool UseDispatcher => _useDispatcher;
    internal bool Parallel => _parallel;
    internal bool HasOpenConnection => _requests > 0 || _views.Any(view => view.Running);
    internal bool IsShuttingDown => _closing || _closed;
    private static string T(string ru, string en) => WindowsLegacyShadowBridge.T(ru, en);
    private static SolidColorBrush Brush(string value) => (SolidColorBrush)new BrushConverter().ConvertFromString(value)!;

    internal LegacyShadowBridgeWindow(bool dispatcher, bool parallel)
    {
        _useDispatcher = dispatcher; _parallel = parallel;
        Title = dispatcher ? T("Диспетчер Shadow-сеансов", "Shadow session dispatcher") : T("Shadow Windows 7", "Windows 7 Shadow");
        Width = Math.Min(1280, SystemParameters.WorkArea.Width - 32);
        Height = Math.Min(820, SystemParameters.WorkArea.Height - 32);
        MinWidth = 800; MinHeight = 540; WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Background = Brush("#EDF4F8"); FontFamily = new FontFamily("Trebuchet MS"); FontSize = 13;
        ManagerDialogStyles.Apply(this);
        var root = new DockPanel();
        var heading = new DockPanel { Margin = new Thickness(22, 16, 22, 16) };
        var settings = Button(T("Настройки", "Settings"), "#E6F1FC", "#164F91", "#ADC9E5");
        settings.Click += (_, _) =>
        {
            try { new ProgramSettingsWindow(true) { Owner = this }.ShowDialog(); }
            catch (Exception error) { ShowError(error); }
        };
        DockPanel.SetDock(settings, Dock.Right); heading.Children.Add(settings);
        var connect = WindowsShadowCommands.CreateConnectButton(this);
        DockPanel.SetDock(connect, Dock.Right); heading.Children.Add(connect);
        var recordings = WindowsShadowCommands.CreateRecordingButton(this);
        DockPanel.SetDock(recordings, Dock.Right); heading.Children.Add(recordings);
        var titles = new StackPanel();
        titles.Children.Add(new TextBlock { Text = Title, FontSize = 25, FontWeight = FontWeights.Bold, Foreground = Brushes.White });
        titles.Children.Add(new TextBlock {
            Text = parallel
                ? T("Параллельные подключения W7. Показ и ввод только в выбранной вкладке.",
                    "Parallel W7 connections. Display and input only in the selected tab.")
                : T("Одно подключение. При переключении прежний Shadow отключается.",
                    "One connection. Switching disconnects the previous Shadow."),
            Foreground = Brush("#D5EAF2"), Margin = new Thickness(0, 6, 18, 0), TextWrapping = TextWrapping.Wrap });
        heading.Children.Add(titles);
        var header = new Border { Background = Brush("#15536F"), Child = heading };
        DockPanel.SetDock(header, Dock.Top); root.Children.Add(header);
        var footer = new TextBlock { Margin = new Thickness(22, 12, 22, 12), TextWrapping = TextWrapping.Wrap,
            Foreground = Brush("#456576"), Text = T(
                "Возврат из Shadow: Ctrl+Shift+F12. Закрытие вкладки отключает только её Shadow; сеанс пользователя сохраняется.",
                "Return from Shadow: Ctrl+Shift+F12. Closing a tab disconnects only its Shadow; the user's session stays open.") };
        DockPanel.SetDock(footer, Dock.Bottom); root.Children.Add(footer);
        if (dispatcher) { DockPanel.SetDock(_tabs, Dock.Top); root.Children.Add(_tabs); }
        _empty.Text = T("Выберите пользователя в панели администратора и откройте его сеанс.",
            "Select a user in the administrator panel and open their session.");
        _surfaces.Children.Add(_empty); root.Children.Add(_surfaces); Content = root;
        _tabs.SelectionChanged += (_, e) =>
        {
            if (_changingSelection || e.Source != _tabs || e.AddedItems.Count == 0) return;
            if ((_tabs.SelectedItem as TabItem)?.Tag is LegacyShadowBridgeView view)
            {
                SelectView(view);
                RequestActivation(view);
            }
        };
        _windowAspect = new ShadowWindowAspectController(this, () =>
        {
            foreach (var view in _views) view.ReleaseViewportInput();
        });
        ShadowViewportWindowTracking.Attach(this, () =>
        {
            foreach (var view in _views) view.ReleaseViewportInput();
        });
        Closing += async (_, e) =>
        {
            if (_allowClose) return;
            e.Cancel = true;
            try { await CloseWorkspaceAsync(); }
            catch (Exception error) { ShowError(error); }
        };
        Closed += (_, _) =>
        {
            _closed = true; _requestGeneration++;
            foreach (var view in _views) view.DisposeView();
        };
    }

    private Button Button(string text, string background, string foreground, string border)
    {
        var button = new Button { Content = text, Style = (Style)FindResource("SecondaryButton"),
            Background = Brush(background), Foreground = Brush(foreground), BorderBrush = Brush(border),
            Padding = new Thickness(14, 9, 14, 9) };
        return button;
    }

    private void ShowError(Exception error)
    {
        if (_closed) return;
        if (_selected is { } view) view.ShowError(error);
        else { _empty.Text = error.Message; _empty.Visibility = Visibility.Visible; }
        WindowsManagerAudit.Write("session.shadow.bridge.workspace", "failed", null, null, null, error.GetType().Name);
    }

    internal void RestorePreparation()
    {
        if (IsShuttingDown) return;
        if (!IsVisible) Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
    }

    internal void RequestTarget(WindowsLegacyShadowBridge.Job job)
    {
        if (IsShuttingDown) throw new InvalidOperationException(T("Диспетчер закрывается.", "The dispatcher is closing."));
        var view = _views.FirstOrDefault(item => item.Matches(job));
        if (view is null)
        {
            view = new LegacyShadowBridgeView(this, job, _useDispatcher);
            view.Tab.Tag = view; view.Tab.Padding = new Thickness(14, 8, 14, 8);
            _views.Add(view); _surfaces.Children.Add(view);
            _changingSelection = true;
            try { _tabs.Items.Add(view.Tab); }
            finally { _changingSelection = false; }
            view.SetTabState(T("отключён", "disconnected"));
            _empty.Visibility = Visibility.Collapsed;
        }
        else view.RequestedJob = job;
        RequestActivation(view);
    }

    internal async Task<bool> RequestViewOnlyAsync(WindowsLegacyShadowBridge.Job job)
    {
        if (job.Control) throw new ArgumentException("Observation requires a view-only Shadow job.");
        RequestTarget(job);
        // RequestTarget queues activation synchronously. Wait behind that operation,
        // including any older activation already preparing the same target.
        await _operations.WaitAsync();
        try
        {
            if (IsShuttingDown) return false;
            var view = _views.SingleOrDefault(item => item.Matches(job));
            if (view is null) return false;
            if (view.RequiresRestart)
            {
                await view.StopAsync();
                if (IsShuttingDown) return false;
                SelectView(view); RestorePreparation();
                view.Start();
                await view.WaitForPreparationAsync();
            }
            if (!view.ReadOnlyReady)
                throw new InvalidOperationException(T(
                    "Просмотр без управления не готов. Запись не запускалась. Проверьте состояние вкладки Shadow.",
                    "View-only Shadow is not ready. Recording was not started. Check the Shadow tab."), view.Failure);
            return true;
        }
        finally { _operations.Release(); }
    }

    private void SelectView(LegacyShadowBridgeView view)
    {
        _windowAspect.Clear();
        _selected = view;
        _changingSelection = true;
        try { _tabs.SelectedItem = view.Tab; }
        finally { _changingSelection = false; }
        foreach (var item in _views) item.SetSelected(ReferenceEquals(item, view));
    }

    internal void RequestActivation(LegacyShadowBridgeView view)
    {
        if (IsShuttingDown || !_views.Contains(view) || !_activationPending.Add(view)) return;
        var generation = _requestGeneration; _requests++;
        _ = ActivateTargetAsync(view, generation);
    }

    private async Task ActivateTargetAsync(LegacyShadowBridgeView view, int generation)
    {
        await _operations.WaitAsync();
        try
        {
            if (IsShuttingDown || generation != _requestGeneration || !_views.Contains(view)) return;
            _switching = true;
            try
            {
                foreach (var previous in _views.Where(item => item.Running &&
                    (!_parallel && !ReferenceEquals(item, view) || ReferenceEquals(item, view) && item.RequiresRestart)).ToArray())
                    await previous.StopAsync();
            }
            finally { _switching = false; }
            if (IsShuttingDown || generation != _requestGeneration || !_views.Contains(view)) return;
            SelectView(view);
            if (!view.Running)
            {
                RestorePreparation(); _tabs.IsEnabled = false; view.Start();
                await view.WaitForPreparationAsync();
            }
            else view.FocusReadyViewer();
        }
        catch (Exception error) { view.ShowError(error); }
        finally
        {
            _activationPending.Remove(view);
            if (!IsShuttingDown) _tabs.IsEnabled = true;
            _operations.Release(); _requests--;
        }
    }

    internal async Task CloseViewAsync(LegacyShadowBridgeView view)
    {
        if (IsShuttingDown || !_views.Contains(view)) return;
        _requestGeneration++; _requests++;
        LegacyShadowBridgeView? next = null;
        view.RequestStop();
        await _operations.WaitAsync();
        try
        {
            _switching = true;
            try { await view.StopAsync(); }
            finally { _switching = false; }
            _views.Remove(view); _surfaces.Children.Remove(view);
            _changingSelection = true;
            try { _tabs.Items.Remove(view.Tab); }
            finally { _changingSelection = false; }
            view.DisposeView();
            if (ReferenceEquals(_selected, view))
            {
                _selected = null; next = _views.FirstOrDefault();
                if (next is not null) SelectView(next);
            }
            if (_views.Count == 0) { _empty.Visibility = Visibility.Visible; RestorePreparation(); }
            if (!_useDispatcher && _views.Count == 0)
                Dispatcher.BeginInvoke(new Action(() => { _ = CloseWorkspaceAsync(); }));
        }
        catch (Exception error) { view.ShowError(error); }
        finally { _operations.Release(); _requests--; }
        if (next is not null && !IsShuttingDown) RequestActivation(next);
    }

    internal bool FitWindow(LegacyShadowBridgeView view, int desktopWidth, int desktopHeight,
        double availableWidth, double availableHeight, Action<string> audit) =>
        !IsShuttingDown && ReferenceEquals(_selected, view) && view.IsSelected &&
        _windowAspect.TryFit(desktopWidth, desktopHeight, availableWidth, availableHeight, audit);

    internal void SessionEnded(LegacyShadowBridgeView view)
    {
        if (ReferenceEquals(_selected, view)) _windowAspect.Clear();
        if (!IsShuttingDown && !_switching && ReferenceEquals(_selected, view))
            RestorePreparation();
    }

    internal Task CloseWorkspaceAsync() => _closeTask ??= CloseWorkspaceCoreAsync();

    private async Task CloseWorkspaceCoreAsync()
    {
        _closing = true; _requestGeneration++;
        foreach (var view in _views) view.RequestStop();
        await _operations.WaitAsync();
        try
        {
            foreach (var view in _views) await view.StopAsync();
            await Dispatcher.InvokeAsync(() => { _allowClose = true; Close(); });
        }
        catch { _closing = false; _closeTask = null; throw; }
        finally { _operations.Release(); }
    }

    internal async void OwnerClosing(object? sender, CancelEventArgs args)
    {
        if (args.Cancel || _allowOwnerClose || _closed || sender is not Window owner) return;
        args.Cancel = true;
        try
        {
            await CloseWorkspaceAsync();
            owner.Dispatcher.BeginInvoke(new Action(() => { _allowOwnerClose = true; owner.Close(); }));
        }
        catch (Exception error) { ShowError(error); }
    }
}

internal sealed class LegacyShadowBridgeView : UserControl
{
    private readonly LegacyShadowBridgeWindow _workspace;
    private bool _useDispatcher;
    private CancellationTokenSource _cancel = new();
    private readonly DispatcherTimer _poll = new(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(150) };
    private readonly TextBlock _status = new() { TextWrapping = TextWrapping.Wrap,
        VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 12, 0) };
    private readonly Button _close = new(), _showLogin = new(), _retry = new(), _inputGuard = new();
    private ShadowClientSession? _inputSession;
    private bool _guardBusy;
    private TaskCompletionSource<bool> _prepared = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Border _screen = new(), _toolbarFrame = new();
    private ShadowClientHost _host = new();
    private WindowsLegacyShadowBridge.Job _job;
    private Process? _viewer;
    private IntPtr _viewerWindow;
    private ShadowViewerPresentation? _presentation;
    private ShadowTaskbarController? _taskbar;
    private Task? _runTask;
    private bool _running, _attached, _manualLogin, _shadowReady, _stopping, _disposed;
    private int _displayGeneration;
    private bool _viewInputGuardArmed;
    private string? _lastViewportFit;
    internal bool Running => _running;
    internal bool IsSelected { get; private set; }
    internal WindowsLegacyShadowBridge.Job RequestedJob { get; set; }
    internal TabItem Tab { get; } = new();
    internal Exception? Failure { get; private set; }
    internal bool RequiresRestart => _job.Control != RequestedJob.Control || _job.NoConsent != RequestedJob.NoConsent;
    internal bool ReadOnlyReady => Running && !_stopping && !_disposed && !RequiresRestart &&
        !_job.Control && _shadowReady && _attached && _viewInputGuardArmed;
    private static string T(string ru, string en) => WindowsLegacyShadowBridge.T(ru, en);
    private static SolidColorBrush Brush(string color) => (SolidColorBrush)new BrushConverter().ConvertFromString(color)!;
    private WindowState WindowState { get => _workspace.WindowState; set => _workspace.WindowState = value; }

    internal LegacyShadowBridgeView(LegacyShadowBridgeWindow workspace, WindowsLegacyShadowBridge.Job job, bool dispatcher)
    {
        _workspace = workspace; _job = RequestedJob = job;
        // Viewing always keeps the owned native client inside our input-gated
        // frame, even when the preference asks for a separate Shadow window.
        _useDispatcher = dispatcher || !job.Control;
        Visibility = Visibility.Hidden;
        var surface = new Grid();
        surface.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        surface.RowDefinitions.Add(new RowDefinition());
        var toolbar = new DockPanel { Margin = new Thickness(12, 10, 12, 10) };
        var buttons = new StackPanel { Orientation = Orientation.Horizontal };
        ConfigureButton(_showLogin, T("Окно Windows", "Windows window"), "#FFF3DA", "#805713", "#D9BD81");
        _showLogin.Margin = new Thickness(0, 0, 8, 0);
        _showLogin.ToolTip = T("Показать окно входа, согласия или сообщение Windows.", "Show the Windows logon, consent prompt, or message.");
        _showLogin.Click += (_, _) => ShowLogon();
        ConfigureButton(_retry, T("Подключиться снова", "Reconnect"), "#E5F0FF", "#164F91", "#AAC8E9");
        _retry.Margin = new Thickness(0, 0, 8, 0);
        _retry.Click += async (_, _) =>
        {
            try { await StopAsync(); _workspace.RequestActivation(this); }
            catch (Exception error) { ShowError(error); }
        };
        ConfigureButton(_inputGuard, T("Блокировать ввод", "Block user input"), "#FFF3DA", "#805713", "#D9BD81");
        _inputGuard.Margin = new Thickness(0, 0, 8, 0); _inputGuard.IsEnabled = false;
        _inputGuard.Click += async (_, _) => await ToggleInputGuardAsync();
        ConfigureButton(_close, dispatcher ? T("Закрыть вкладку", "Close tab") : T("Закрыть Shadow", "Close Shadow"),
            "#FFF8F8", "#A3313D", "#D89CA2");
        _close.Click += async (_, _) =>
        {
            try { await _workspace.CloseViewAsync(this); }
            catch (Exception error) { ShowError(error); }
        };
        buttons.Children.Add(_showLogin); buttons.Children.Add(_inputGuard); buttons.Children.Add(_retry); buttons.Children.Add(_close);
        DockPanel.SetDock(buttons, Dock.Right); toolbar.Children.Add(buttons);
        _status.Foreground = Brush("#456576"); toolbar.Children.Add(_status);
        _toolbarFrame.Background = Brush(job.Control ? "#DDF3EE" : "#E6F0FB"); _toolbarFrame.Child = toolbar;
        surface.Children.Add(_toolbarFrame);
        _host.GeometryChanging += ReleaseInputGuard;
        _screen.Background = Brush("#E4ECF1"); _screen.BorderBrush = Brush("#B9CFDB"); _screen.BorderThickness = new Thickness(1);
        Grid.SetRow(_screen, 1); surface.Children.Add(_screen); Content = surface;
        ShowDisconnectedPage();
        _poll.Tick += (_, _) =>
        {
            try { PollViewer(); }
            catch (Exception error)
            {
                _poll.Stop(); _presentation?.Dispose(); _presentation = null; _manualLogin = true;
                ReleaseTaskbarController(restoreNative: true);
                _status.Text = T("Окно Windows можно открыть вручную.", "The Windows window can be opened manually.");
                Audit("staging-fallback", error.GetType().Name);
            }
        };
    }

    private void ConfigureButton(Button button, string text, string background, string foreground, string border)
    {
        button.Content = text; button.Style = (Style)_workspace.FindResource("SecondaryButton");
        button.Background = Brush(background); button.Foreground = Brush(foreground);
        button.BorderBrush = Brush(border); button.Padding = new Thickness(14, 9, 14, 9);
    }

    internal bool Matches(WindowsLegacyShadowBridge.Job job) =>
        RequestedJob.TargetSid == job.TargetSid && RequestedJob.Target.Id == job.Target.Id &&
        RequestedJob.Target.WtsId == job.Target.WtsId && RequestedJob.Target.LogonTime == job.Target.LogonTime;

    internal void SetTabState(string state) =>
        Tab.Header = RequestedJob.UserName + " | ID " + RequestedJob.Target.WtsId + " | " +
            (RequestedJob.Control ? T("Управление", "Control") : T("Просмотр", "View")) +
            (state.Length == 0 ? "" : " | " + state);

    internal void SetSelected(bool selected)
    {
        ++_displayGeneration;
        IsSelected = selected;
        if (!selected) ReleaseInputGuard();
        Visibility = selected ? Visibility.Visible : Visibility.Hidden;
        _host.IsEnabled = selected && (_job.Control || !_viewInputGuardArmed);
        if (_attached && _viewer is not null && ShadowClientWindows.BelongsTo(_viewerWindow, _viewer))
        {
            NativeEnableWindow(_viewerWindow, selected);
            if (!selected) ShadowClientWindows.ShowWindowAsync(_viewerWindow, 0);
            else QueueDisplayRefresh();
        }
    }

    internal void ReleaseViewportInput() => ReleaseInputGuard();

    private bool FitLegacyViewport(IntPtr viewer)
    {
        if (_viewer is null || !ReferenceEquals(_screen.Child, _host) ||
            !ShadowClientWindows.LegacyDesktopSize(_viewer, viewer, out var desktopWidth, out var desktopHeight)) return false;
        var transform = PresentationSource.FromVisual(_screen)?.CompositionTarget?.TransformToDevice;
        if (transform is null) return false;
        var availableWidth = _screen.ActualWidth - _screen.BorderThickness.Left - _screen.BorderThickness.Right -
            _screen.Padding.Left - _screen.Padding.Right;
        var availableHeight = _screen.ActualHeight - _screen.BorderThickness.Top - _screen.BorderThickness.Bottom -
            _screen.Padding.Top - _screen.Padding.Bottom;
        if (!_workspace.FitWindow(this, desktopWidth, desktopHeight, availableWidth, availableHeight,
            detail => Audit("window-aspect", detail))) return false;
        var fit = ShadowViewportLayout.Fit(availableWidth, availableHeight,
            desktopWidth, desktopHeight, transform.Value.M11, transform.Value.M22);
        if (fit is null) return false;
        var detail = FormattableString.Invariant(
            $"desktop={desktopWidth}x{desktopHeight};availableDip={availableWidth:0.###}x{availableHeight:0.###};hostPixels={fit.PixelWidth}x{fit.PixelHeight};dpiScale={transform.Value.M11:0.###}/{transform.Value.M22:0.###};no-session-resize");
        var resized = double.IsNaN(_host.Width) || double.IsNaN(_host.Height) ||
            Math.Abs(_host.Width - fit.Width) > 0.001 || Math.Abs(_host.Height - fit.Height) > 0.001;
        if (resized || detail != _lastViewportFit) ReleaseInputGuard();
        if (resized)
        {
            _host.HorizontalAlignment = HorizontalAlignment.Center;
            _host.VerticalAlignment = VerticalAlignment.Center;
            _host.UseLayoutRounding = true;
            _host.Width = fit.Width; _host.Height = fit.Height;
        }
        if (detail != _lastViewportFit) { _lastViewportFit = detail; Audit("viewport-fit", detail); }
        return true;
    }

    private void QueueDisplayRefresh()
    {
        if (!_attached || !_shadowReady || !IsSelected || !_running || _stopping || _disposed) return;
        var generation = ++_displayGeneration;
        _ = RefreshSelectedDisplayAsync(generation);
    }

    private async Task RefreshSelectedDisplayAsync(int generation)
    {
        try
        {
            // Let WPF finish showing this host before queuing native geometry
            // and paint work. This is a layout boundary, not a blind sleep.
            await Dispatcher.InvokeAsync(UpdateLayout, DispatcherPriority.Loaded);
            if (generation != _displayGeneration || !IsSelected || !_running || _stopping || _disposed ||
                _viewer is null || !ShadowClientWindows.BelongsTo(_viewerWindow, _viewer)) return;
            NativeEnableWindow(_viewerWindow, true);
            var shown = await RevealLegacyEmbeddedAsync(_viewerWindow, generation);
            if (generation != _displayGeneration || !IsSelected || !_running || _stopping || _disposed) return;
            _taskbar?.RequestRefresh();
            Audit("selected-display", shown ? "native-layout-ready;pixels-not-measured" : "native-layout-pending");
        }
        catch (OperationCanceledException) { }
        catch (Exception error)
        {
            if (generation == _displayGeneration && !_disposed)
                Audit("selected-display-error", error.GetType().Name + ";hresult=" + error.HResult);
        }
    }

    private async Task WaitSelectedAsync()
    {
        while (!IsSelected)
        {
            _cancel.Token.ThrowIfCancellationRequested();
            await Task.Delay(150, _cancel.Token);
        }
        _cancel.Token.ThrowIfCancellationRequested();
        UpdateLayout();
    }

    private void Activate()
    {
        if (IsSelected && !_workspace.IsShuttingDown) _workspace.Activate();
    }

    internal void FocusReadyViewer()
    {
        if (_shadowReady && !_attached && _viewer is not null && ShadowClientWindows.BelongsTo(_viewerWindow, _viewer))
            ShadowClientWindows.Activate(_viewer, _viewerWindow);
        else { RestorePreparation(); Activate(); QueueDisplayRefresh(); }
    }

    internal void ShowError(Exception error)
    {
        Failure = error;
        _status.Text = error.Message; _status.Foreground = Brush("#A3313D");
        Audit("workspace-failure", error.GetType().Name);
    }

    private void ShowDisconnectedPage()
    {
        _screen.Child = new TextBlock {
            Text = T("Shadow отключён. Сеанс пользователя не завершался.", "Shadow disconnected. The user's session was not ended."),
            Foreground = Brush("#456576"), TextWrapping = TextWrapping.Wrap,
            HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(24) };
        _status.Text = Failure?.Message ?? T("Shadow отключён.", "Shadow disconnected.");
        _status.Foreground = Brush(Failure is null ? "#456576" : "#A3313D");
        _showLogin.Visibility = Visibility.Collapsed; _showLogin.IsEnabled = false;
        _retry.IsEnabled = _close.IsEnabled = true;
        SetTabState(T("отключён", "disconnected"));
    }

    internal void Start()
    {
        if (_running || _disposed || _workspace.IsShuttingDown) return;
        _job = RequestedJob;
        // Mode changes must not retain an input-enabled separate-window transport.
        _useDispatcher = _workspace.UseDispatcher || !_job.Control;
        _prepared = new(TaskCreationOptions.RunContinuationsAsynchronously);
        _runTask = RunAsync();
    }

    internal async Task WaitForPreparationAsync()
    {
        try { await _prepared.Task.WaitAsync(TimeSpan.FromSeconds(45)); }
        catch (TimeoutException)
        {
            Audit("preparation-queue-timeout", "native-prompt-or-layout-pending;transport-preserved");
        }
    }

    private void ReleaseInputGuard()
    {
        _inputSession?.InputGuard?.Dispose();
        if (_inputSession is not null) _inputSession.InputGuard = null;
    }

    private void UpdateInputGuardButton()
    {
        var armed = _inputSession?.InputGuard?.IsArmed == true;
        _inputGuard.Content = armed ? T("Разблокировать ввод", "Release user input") : T("Блокировать ввод", "Block user input");
        _inputGuard.IsEnabled = !_guardBusy && _job.Control && _shadowReady && _attached && IsSelected &&
            _running && !_stopping && !_disposed && !_workspace.IsShuttingDown;
    }

    private async Task ToggleInputGuardAsync()
    {
        if (_guardBusy) return;
        _guardBusy = true; UpdateInputGuardButton();
        var attempt = Guid.NewGuid().ToString("N");
        var phase = "view-state";
        Audit("input-guard-request", "attempt=" + attempt + ";selected=" + IsSelected +
            ";attached=" + _attached + ";shadowReady=" + _shadowReady + ";control=" + _job.Control);
        try
        {
            if (_inputSession?.InputGuard?.IsArmed == true)
            {
                ReleaseInputGuard();
                Audit("input-guard-release", "attempt=" + attempt + ";explicit-user-request");
                return;
            }
            if (!_job.Control || !_shadowReady || !_attached || !IsSelected || _viewer is null)
                throw new InvalidOperationException(T("Выберите активную встроенную вкладку управления.", "Select an active embedded control tab."));
            phase = "confirmation";
            if (!WindowsShadowWorkspace.Confirm(_workspace, T(
                "Блокировать клавиатуру и мышь пользователя? Администратор сохраняет управление. Смена вкладки, разрыв связи и Ctrl+Shift+F12 снимают блокировку. Максимум 5 минут.",
                "Block the user's keyboard and mouse? The administrator keeps control. Changing tabs, disconnecting, or Ctrl+Shift+F12 releases the block. Maximum 5 minutes.")))
            {
                Audit("input-guard-cancelled", "attempt=" + attempt);
                return;
            }
            phase = "target-validation";
            await Task.Run(() => WindowsSessionShadowService.ValidateTarget(_job.UserName, _job.TargetSid, _job.Target, true, _job.NoConsent));
            ReleaseInputGuard();
            phase = "viewport-layout";
            if (!FitLegacyViewport(_viewerWindow) || !await RevealLegacyEmbeddedAsync(_viewerWindow))
                throw new InvalidOperationException(T(
                    "Дождитесь готовности пропорционального изображения Shadow и повторите блокировку.",
                    "Wait for the proportional Shadow viewport to become ready, then retry input blocking."));
            if (!IsSelected || !_running || !_attached || _workspace.IsShuttingDown)
                throw new InvalidOperationException(T("Вкладка Shadow больше не активна.", "The Shadow tab is no longer active."));
            _inputSession = new ShadowClientSession(_job.UserName, _job.TargetSid, _job.Target, true, _job.NoConsent)
                { Process = _viewer, ClientWindow = _viewerWindow, StartedAt = DateTime.UtcNow };
            phase = "guard-start";
            var guard = await WindowsShadowInputGuard.StartAsync(_inputSession, _host, _workspace, attempt);
            if (!IsSelected || !_running || !_attached || _workspace.IsShuttingDown)
            {
                guard.Dispose();
                Audit("input-guard-cancelled", "attempt=" + attempt + ";view-changed-during-setup");
                return;
            }
            _inputSession.InputGuard = guard;
            Audit("input-guard-armed", "attempt=" + attempt + ";target-session-agent;maxSeconds=300;leaseSeconds=5");
        }
        catch (Exception error)
        {
            Audit("input-guard-failed", "attempt=" + attempt + ";phase=" + phase +
                ";type=" + error.GetType().Name + ";hresult=0x" + error.HResult.ToString("X8"));
            ShowError(error);
            _status.Text += T(" Код диагностики: ", " Diagnostic ID: ") + attempt;
        }
        finally { _guardBusy = false; UpdateInputGuardButton(); }
    }

    internal void RequestStop()
    {
        ReleaseInputGuard();
        if (!_running || _cancel.IsCancellationRequested) return;
        ++_displayGeneration;
        _host.Visibility = Visibility.Hidden; _poll.Stop();
        _retry.IsEnabled = _showLogin.IsEnabled = _close.IsEnabled = false;
        _status.Text = T("Отключаем Shadow...", "Disconnecting Shadow...");
        _cancel.Cancel();
    }

    internal async Task StopAsync()
    {
        RequestStop();
        if (_runTask is { } run) await run;
    }

    internal void DisposeView()
    {
        if (_disposed) return;
        ReleaseInputGuard();
        _disposed = true; ++_displayGeneration; _poll.Stop(); _host.Dispose(); _cancel.Dispose();
    }

    private void ArmViewInputGuard()
    {
        if (_job.Control) return;
        _viewInputGuardArmed = true;
        _host.IsEnabled = false;
        if (_viewer is null)
            throw new InvalidOperationException("The viewing transport is not available.");
        var window = ShadowClientWindows.BelongsTo(_viewerWindow, _viewer)
            ? _viewerWindow : ShadowClientWindows.Find(_viewer);
        if (!ShadowClientWindows.BelongsTo(window, _viewer))
            throw new InvalidOperationException("The owned viewing window could not be identified.");
        _viewerWindow = window;
        NativeEnableWindow(window, false);
        if (NativeWindowAcceptsInput(window))
            throw new InvalidOperationException("Administrator input could not be disabled for viewing.");
        Audit("view-input", "blocked;user-input-unchanged;clipboard-redirect-disabled;hwnd=0x" +
            window.ToInt64().ToString("X"));
    }

    private bool IsInputRestrictedViewer(IntPtr window) =>
        !_job.Control && _viewInputGuardArmed && _viewer is not null &&
        window == _viewerWindow && ShadowClientWindows.BelongsTo(window, _viewer) &&
        !NativeWindowAcceptsInput(window);

    private bool NativeEnableWindow(IntPtr window, bool enabled) =>
        NativeSetWindowEnabled(window, enabled && (!_viewInputGuardArmed || _job.Control));

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", EntryPoint = "EnableWindow", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool NativeSetWindowEnabled(IntPtr window, [MarshalAs(UnmanagedType.Bool)] bool enabled);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", EntryPoint = "IsWindowEnabled", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool NativeWindowAcceptsInput(IntPtr window);

    private void ViewerStarted(Process viewer, bool automatic)
    {
        _viewer = viewer; _showLogin.IsEnabled = true;
        _manualLogin = !automatic;
        if (automatic) _presentation = new ShadowViewerPresentation(viewer,
            hideFromTaskbarWhileStaged: true, inputRestrictedViewer: IsInputRestrictedViewer);
        EnsureTaskbarController();
        _poll.Start();
        PollViewer();
    }

    private void EnsureTaskbarController()
    {
        if (!_useDispatcher || _manualLogin || _viewer is null || _taskbar is not null) return;
        try
        {
            _taskbar = new ShadowTaskbarController(_viewer, _workspace,
                window => _presentation?.IsLegacyProgressForTaskbar(window) == true,
                detail => Audit("taskbar", detail));
        }
        catch (Exception error) { Audit("taskbar-error", error.GetType().Name + ";hresult=" + error.HResult); }
    }

    private void ReleaseTaskbarController(bool restoreNative)
    {
        _taskbar?.Stop(restoreNative);
        _taskbar = null;
    }

    private void PollViewer()
    {
        if (_attached && _shadowReady && IsSelected && !_stopping && !_disposed && !_cancel.IsCancellationRequested)
        {
            FitLegacyViewport(_viewerWindow);
            if (_viewer is not null && _host.RefreshLayout(_viewer)) Audit("viewport-repair", "owned-viewer-bounds;no-session-resize");
        }
        UpdateInputGuardButton();
        if (_viewer is null || _attached || _shadowReady || _manualLogin || _cancel.IsCancellationRequested) return;
        var windows = ShadowClientWindows.Inspect(_viewer);
        var viewer = ShadowClientWindows.Find(windows);
        if (ShadowClientWindows.BelongsTo(viewer, _viewer))
        {
            _viewerWindow = viewer;
            _taskbar?.BindViewer(viewer);
        }
        _presentation?.Prepare(windows, viewer);
        _taskbar?.RequestRefresh();
    }

    private void TransitReady()
    {
        ArmViewInputGuard();
        if (_viewer is null || _attached || _shadowReady || _cancel.IsCancellationRequested) return;
        // A manual logon remains visible until the owned transit session is verified.
        _manualLogin = false;
        EnsureTaskbarController();
        _presentation ??= new ShadowViewerPresentation(_viewer,
            hideFromTaskbarWhileStaged: true, inputRestrictedViewer: IsInputRestrictedViewer);
        _poll.Start();
        PollViewer();
    }

    private void ShowLogon()
    {
        if (_viewInputGuardArmed)
        {
            _status.Text = T("Просмотр: ввод администратора отключён. Пользователь продолжает работать.",
                "Viewing: administrator input is disabled. The user keeps working.");
            return;
        }
        if (_viewer is null || _cancel.IsCancellationRequested) return;
        if (_attached) { Activate(); return; }
        _manualLogin = true;
        _presentation?.Dispose(); _presentation = null;
        ReleaseTaskbarController(restoreNative: true);
        var windows = ShadowClientWindows.Inspect(_viewer);
        var viewer = ShadowClientWindows.Find(windows);
        if (ShadowClientWindows.BelongsTo(viewer, _viewer)) _viewerWindow = viewer;
        if (!ShadowClientWindows.BelongsTo(_viewerWindow, _viewer))
        {
            _viewer.Refresh();
            _viewerWindow = _viewer.MainWindowHandle;
        }
        if (ShadowClientWindows.BelongsTo(_viewerWindow, _viewer))
            ShadowClientWindows.Activate(_viewer, _viewerWindow);
        Audit("manual-logon", "visible-until-transit-verified");
    }

    private async Task ShowShadowAsync()
    {
        try { await ShowShadowCoreAsync(); }
        finally { _prepared.TrySetResult(true); }
    }

    private async Task ShowShadowCoreAsync()
    {
        if (_viewer is null) throw new InvalidOperationException(T("Окно транзитного RDP не найдено.", "The transit RDP window was not found."));
        ArmViewInputGuard();
        _manualLogin = false;
        _presentation ??= new ShadowViewerPresentation(_viewer,
            hideFromTaskbarWhileStaged: true, inputRestrictedViewer: IsInputRestrictedViewer);
        _showLogin.Visibility = Visibility.Collapsed;
        _status.Text = T("Подключаем Shadow...", "Connecting Shadow...");
        if (!_useDispatcher) { ShowSeparate(); return; }
        SetTabState(T("готов", "ready"));
        await WaitSelectedAsync();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        var watch = Stopwatch.StartNew();
        string? previous = null, previousReason = null;
        while (watch.Elapsed < TimeSpan.FromSeconds(20))
        {
            _cancel.Token.ThrowIfCancellationRequested();
            if (!IsSelected)
            {
                watch.Stop();
                await WaitSelectedAsync();
                watch.Start();
            }
            if (_viewer.HasExited) throw new InvalidOperationException(T("Окно Shadow закрылось.", "The Shadow window closed."));
            var windows = ShadowClientWindows.Inspect(_viewer);
            var viewer = ShadowClientWindows.Find(windows);
            _presentation.Prepare(windows, viewer);
            FitLegacyViewport(viewer);
            UpdateLayout();
            var geometry = ReadyLegacyGeometry(viewer, out var reason);
            if (reason != previousReason)
            {
                Audit("layout-wait", "reason=" + reason + ";elapsedMs=" + watch.ElapsedMilliseconds);
                previousReason = reason;
            }
            if (geometry is not null && geometry == previous)
            {
                // Windows 7 cannot host a WS_EX_LAYERED child. Stop staging,
                // hide the still top-level viewer, then restore its native styles.
                if (!await PrepareLegacyEmbeddingAsync(viewer)) { ShowSeparate(); return; }
                await WaitSelectedAsync();
                await _host.AttachAsync(_viewer, viewer, hideFromTaskbar: true);
                _viewerWindow = viewer; _attached = true;
                _taskbar?.BindViewer(viewer);
                NativeEnableWindow(viewer, IsSelected);
                var visible = await RevealLegacyEmbeddedAsync(viewer);
                _shadowReady = true;
                _status.Text = _job.Control
                    ? T("Окно Shadow встроено во вкладку. Ввод получает только выбранная вкладка.",
                        "The Shadow window is hosted in the tab. Only the selected tab receives input.")
                    : T("Просмотр: мышь и клавиатура администратора не передаются. Пользователь продолжает работать.",
                        "Viewing: administrator mouse and keyboard input is not forwarded. The user keeps working.");
                SetTabState("");
                _poll.Start();
                _taskbar?.RequestRefresh();
                Activate();
                if (visible) Audit("embedded", "verified-shadow;native-visibility-and-bounds-confirmed;independent-tab;" + NativeSnapshot(viewer));
                else
                {
                    _status.Visibility = Visibility.Visible;
                    _status.Text = T("Shadow активен, но показ встроенного окна не подтверждён. Состояние записано в журнал.",
                        "Shadow is active, but the embedded window's display is not confirmed. Its state was recorded in the log.");
                    Audit("embedded-pending", "verified-shadow;display-not-confirmed;" + NativeSnapshot(viewer));
                }
                return;
            }
            previous = geometry;
            await Task.Delay(150, _cancel.Token);
        }
        // A presentation failure must not tear down a working Shadow connection.
        Audit("separate-fallback", "layout-timeout;reason=" + previousReason);
        ShowSeparate();
    }

    private async Task<bool> PrepareLegacyEmbeddingAsync(IntPtr viewer)
    {
        if (_viewer is null || !ShadowClientWindows.BelongsTo(viewer, _viewer))
            throw new InvalidOperationException("The owned legacy viewer changed before embedding.");
        _poll.Stop();
        _viewerWindow = viewer;
        _presentation!.PauseLegacyStaging();
        Audit("embedding-transition", "before-hide;" + NativeSnapshot(viewer));
        ShadowClientWindows.ShowWindowAsync(viewer, 0);
        var watch = Stopwatch.StartNew();
        while (NativeIsWindowVisible(viewer) && watch.Elapsed < TimeSpan.FromSeconds(2))
        {
            _cancel.Token.ThrowIfCancellationRequested();
            if (!ShadowClientWindows.BelongsTo(viewer, _viewer))
                throw new InvalidOperationException("The owned legacy viewer closed during hiding.");
            await Task.Delay(100, _cancel.Token);
        }
        // Complete while hidden and still top-level, not after SetParent.
        _presentation.CompleteLegacyStaging();
        var safe = ShadowClientWindows.BelongsTo(viewer, _viewer) &&
            NativeGetAncestor(viewer, 2) == viewer && !NativeIsWindowVisible(viewer) &&
            (NativeWindowStyle(viewer, -20) & 0x00080000L) == 0;
        Audit("embedding-transition", (safe ? "hidden-native-style-restored;" : "native-style-restore-fallback;") + NativeSnapshot(viewer));
        if (!safe) Audit("separate-fallback", "legacy-pre-embed-visibility-or-style");
        return safe;
    }

    private async Task<bool> RevealLegacyEmbeddedAsync(IntPtr viewer, int? displayGeneration = null)
    {
        var watch = Stopwatch.StartNew();
        var stable = 0;
        string? previousGeometry = null;
        var lastReason = "";
        AuditNativeLayout(viewer, "begin");
        while (watch.Elapsed < TimeSpan.FromSeconds(5))
        {
            if (displayGeneration.HasValue && (displayGeneration.Value != _displayGeneration ||
                !IsSelected || !_running || _stopping || _disposed)) return false;
            _cancel.Token.ThrowIfCancellationRequested();
            if (_viewer is null || !ShadowClientWindows.BelongsTo(viewer, _viewer))
                throw new InvalidOperationException("The owned legacy viewer closed during reveal.");
            if (!IsSelected)
            {
                watch.Stop();
                await WaitSelectedAsync();
                watch.Start();
            }
            FitLegacyViewport(viewer);
            UpdateLayout();
            var container = _host.DiagnosticContainer;
            if (!_host.IsVisible || !_host.IsReady || NativeGetParent(viewer) != container)
            {
                Audit("embedding-display-wait", "host-or-parent-not-ready;" + NativeSnapshot(viewer));
                stable = 0;
            }
            else
            {
                // This runs only for W7. Queue geometry/show work on mstsc's
                // thread, with no foreground activation or synchronous painting.
                if (!ShadowClientWindows.GetClientRect(container, out var bounds))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (!ShadowClientWindows.SetWindowPos(viewer, IntPtr.Zero, 0, 0,
                    Math.Max(1, bounds.Right - bounds.Left), Math.Max(1, bounds.Bottom - bounds.Top),
                    0x4000 | 0x0010 | 0x0020 | 0x0040))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                NativeRedrawWindow(viewer, IntPtr.Zero, IntPtr.Zero, 0x0001 | 0x0004 | 0x0080 | 0x0400);
                var shown = NativeIsWindowVisible(container) && NativeIsWindowVisible(viewer) &&
                    (NativeWindowStyle(viewer, -16) & 0x40000000L) != 0 &&
                    (NativeWindowStyle(viewer, -20) & 0x00080000L) == 0 &&
                    ShadowClientWindows.GetWindowRect(container, out var parentRect) &&
                    ShadowClientWindows.GetWindowRect(viewer, out var viewerRect) &&
                    Math.Abs(parentRect.Left - viewerRect.Left) <= 2 &&
                    Math.Abs(parentRect.Top - viewerRect.Top) <= 2 &&
                    Math.Abs((parentRect.Right - parentRect.Left) - (viewerRect.Right - viewerRect.Left)) <= 2 &&
                    Math.Abs((parentRect.Bottom - parentRect.Top) - (viewerRect.Bottom - viewerRect.Top)) <= 2;
                var geometry = ReadyLegacyGeometry(viewer, out var reason);
                if (geometry is not null && ShadowClientWindows.DesktopSize(_viewer, viewer, out _, out _) &&
                    ShadowClientWindows.HostedGeometry(_viewer, viewer, container, out var hostedReason) is null)
                { geometry = null; reason = hostedReason; }
                if (reason != lastReason)
                {
                    AuditNativeLayout(viewer, reason);
                    lastReason = reason;
                }
                stable = shown && geometry is not null && geometry == previousGeometry ? stable + 1 : 0;
                previousGeometry = geometry;
                if (stable >= 2)
                {
                    AuditNativeLayout(viewer, "ready");
                    Audit("embedding-display-ready", "native-visible;rdp-layout-confirmed;desktop-pixels-not-measured");
                    return true;
                }
            }
            await Task.Delay(150, _cancel.Token);
        }
        AuditNativeLayout(viewer, "timeout");
        return false;
    }

    private void AuditNativeLayout(IntPtr viewer, string reason)
    {
        if (_viewer is null || !ShadowClientWindows.BelongsTo(viewer, _viewer)) return;
        var container = _host.DiagnosticContainer;
        Audit("native-layout", "reason=" + reason + ";selected=" + IsSelected +
            ";visible=" + NativeIsWindowVisible(viewer) + ";hostVisible=" + NativeIsWindowVisible(container) +
            ";parentOk=" + (NativeGetParent(viewer) == container));
        Audit("native-style", "viewer=0x" + viewer.ToInt64().ToString("X") +
            ";host=0x" + container.ToInt64().ToString("X") +
            ";style=0x" + NativeWindowStyle(viewer, -16).ToString("X") +
            ";ex=0x" + NativeWindowStyle(viewer, -20).ToString("X"));
        foreach (var surface in ShadowClientWindows.SurfaceDiagnostics(_viewer, viewer))
            Audit("rdp-surface", surface);
    }

    private string NativeSnapshot(IntPtr viewer)
    {
        var container = _host.DiagnosticContainer;
        if (_viewer is null || !ShadowClientWindows.BelongsTo(viewer, _viewer))
            return "viewer-unavailable";
        ShadowClientWindows.GetWindowRect(viewer, out var window);
        ShadowClientWindows.GetWindowRect(container, out var host);
        return "viewer=0x" + viewer.ToInt64().ToString("X") +
            ";parent=0x" + NativeGetParent(viewer).ToInt64().ToString("X") +
            ";container=0x" + container.ToInt64().ToString("X") +
            ";nativeVisible=" + NativeIsWindowVisible(viewer) +
            ";hostNativeVisible=" + NativeIsWindowVisible(container) +
            ";hostWpfVisible=" + _host.IsVisible +
            ";style=0x" + NativeWindowStyle(viewer, -16).ToString("X") +
            ";exStyle=0x" + NativeWindowStyle(viewer, -20).ToString("X") +
            ";viewerRect=" + window.Left + "," + window.Top + "," + window.Right + "," + window.Bottom +
            ";hostRect=" + host.Left + "," + host.Top + "," + host.Right + "," + host.Bottom;
    }

    private static long NativeWindowStyle(IntPtr window, int index)
    {
        NativeClearLastError(0);
        var value = IntPtr.Size == 8 ? NativeGetWindowLongPtr(window, index).ToInt64()
            : NativeGetWindowLong(window, index);
        var error = Marshal.GetLastWin32Error();
        if (value == 0 && error != 0) throw new Win32Exception(error);
        return value;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", EntryPoint = "IsWindowVisible", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool NativeIsWindowVisible(IntPtr window);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", EntryPoint = "GetParent", ExactSpelling = true)]
    private static extern IntPtr NativeGetParent(IntPtr window);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", EntryPoint = "GetAncestor", ExactSpelling = true)]
    private static extern IntPtr NativeGetAncestor(IntPtr window, uint flags);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW", ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr NativeGetWindowLongPtr(IntPtr window, int index);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", EntryPoint = "GetWindowLongW", ExactSpelling = true, SetLastError = true)]
    private static extern int NativeGetWindowLong(IntPtr window, int index);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", EntryPoint = "RedrawWindow", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool NativeRedrawWindow(IntPtr window, IntPtr rectangle, IntPtr region, uint flags);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", EntryPoint = "SetLastError", ExactSpelling = true)]
    private static extern void NativeClearLastError(uint error);

    private string? ReadyLegacyGeometry(IntPtr viewer, out string reason)
    {
        reason = "host-pending";
        if (_viewer is null || !_host.IsReady) return null;
        var geometry = ShadowClientWindows.ReadyGeometry(_viewer, viewer, _host.DiagnosticContainer, out reason);
        if (geometry is not null) return geometry;
        // Older mstsc builds may not expose both modern input/render class names.
        // This path is reached only after the helper confirms active Shadow.
        // Never bypass a reported input/render size mismatch.
        if (reason is not ("rdp-control-pending:IHWindowClass" or "rdp-control-pending:OPWindowClass") ||
            !ShadowClientWindows.InputRect(_viewer, viewer, out var input) ||
            input.Right - input.Left <= 200 || input.Bottom - input.Top <= 200 ||
            !ShadowClientWindows.GetWindowRect(viewer, out var outer) ||
            !ShadowClientWindows.GetWindowRect(_host.DiagnosticContainer, out var host)) return null;
        reason = "legacy-layout-settling";
        return string.Join(",", new[] { outer.Left, outer.Top, outer.Right, outer.Bottom,
            input.Left, input.Top, input.Right, input.Bottom, host.Left, host.Top, host.Right, host.Bottom });
    }

    private void ShowSeparate()
    {
        if (!_job.Control)
            throw new InvalidOperationException(T(
                "Не удалось безопасно показать просмотр. Окно с разрешённым вводом не открыто; подключитесь снова.",
                "The viewing frame could not be shown safely. No input-enabled window was opened; reconnect."));
        if (_viewer is null) return;
        var viewer = ShadowClientWindows.Find(_viewer);
        if (ShadowClientWindows.BelongsTo(viewer, _viewer)) _viewerWindow = viewer;
        if (!ShadowClientWindows.BelongsTo(_viewerWindow, _viewer))
            throw new InvalidOperationException(T("Готовое окно Shadow не найдено.", "The ready Shadow window was not found."));
        _shadowReady = true; _poll.Stop();
        _presentation?.CompleteLegacyStaging();
        ReleaseTaskbarController(restoreNative: true);
        SetTabState("");
        // Separate windows retain independent transports. Only the selected
        // preparation view may change the workspace's visibility.
        ConcealPreparation();
        ShadowClientWindows.Activate(_viewer, _viewerWindow);
        Audit("separate", "verified-shadow;native-viewer-visible");
    }

    private void StopViewer()
    {
        if (_stopping) return;
        _stopping = true; _poll.Stop(); _showLogin.IsEnabled = false;
        if (_viewer is not null)
        {
            var viewer = ShadowClientWindows.BelongsTo(_viewerWindow, _viewer)
                ? _viewerWindow : ShadowClientWindows.Find(_viewer);
            if (ShadowClientWindows.BelongsTo(viewer, _viewer))
                ShadowClientWindows.PostMessage(viewer, 0x0010, IntPtr.Zero, IntPtr.Zero);
            else
            {
                try { if (!_viewer.HasExited) _viewer.CloseMainWindow(); } catch { }
            }
        }
        _presentation?.CloseLegacyStaging(); _presentation = null;
        ReleaseTaskbarController(restoreNative: false);
    }

    private void Audit(string state, string detail)
    {
        if (_disposed) return;
        WindowsManagerAudit.Write("session.shadow.bridge.presentation",
            "state=" + state + ";targetSession=" + _job.Target.WtsId + ";" + detail,
            _job.UserName, _job.TargetSid, _job.ParentPid);
    }

    private void ConcealPreparation()
    {
        if (IsSelected && !_useDispatcher) _workspace.Hide();
    }

    private void RestorePreparation()
    {
        if (_disposed || _workspace.IsShuttingDown || !IsSelected) return;
        _workspace.RestorePreparation();
    }


    private async Task RunAsync()
    {
        _running = true;
        _cancel.Dispose(); _cancel = new CancellationTokenSource();
        Failure = null; _attached = _manualLogin = _shadowReady = _stopping = false;
        _viewer = null; _viewerWindow = IntPtr.Zero; _lastViewportFit = null;
        try
        {
            _viewInputGuardArmed = false;
            _host.Dispose(); _host = new ShadowClientHost { IsEnabled = IsSelected };
        _host.GeometryChanging += ReleaseInputGuard; _screen.Child = _host;
            _retry.IsEnabled = false; _close.IsEnabled = true; _showLogin.IsEnabled = false;
            _showLogin.Visibility = _status.Visibility = Visibility.Visible;
            _status.Foreground = Brush("#456576"); _status.Text = T("Подготавливаем подключение...", "Preparing the connection...");
            _toolbarFrame.Background = Brush(_job.Control ? "#DDF3EE" : "#E6F0FB");
            SetTabState(T("подключение", "connecting")); RestorePreparation();
            var expected = _job;
            var validated = await Task.Run(() =>
            {
                var target = WindowsSessionShadowService.ValidateTarget(expected.UserName, expected.TargetSid,
                    expected.Target, expected.Control, expected.NoConsent);
                return WindowsLegacyShadowBridge.CreateJob(expected.UserName, expected.TargetSid, target, expected.Control, expected.NoConsent);
            });
            _cancel.Token.ThrowIfCancellationRequested(); _job = validated;
            var presentation = new WindowsLegacyShadowBridge.ViewerPresentation(ViewerStarted, PollViewer, TransitReady, ShowShadowAsync, StopViewer);
            await WindowsLegacyShadowBridge.RunAsync(_job, text =>
            {
                if (!_shadowReady && !_cancel.IsCancellationRequested) _status.Text = text;
            }, _cancel.Token, presentation: presentation);
        }
        catch (OperationCanceledException) when (_cancel.IsCancellationRequested) { }
        catch (Exception error) { Failure = error; }
        finally
        {
            ++_displayGeneration;
            ReleaseInputGuard(); _prepared.TrySetResult(false);
            _poll.Stop();
            try { ReleaseTaskbarController(restoreNative: false); } catch (Exception error) { Failure ??= error; }
            try { _host.Dispose(); } catch (Exception error) { Failure ??= error; }
            _viewer = null; _viewerWindow = IntPtr.Zero; _attached = false;
            _cancel.Dispose(); _running = false;
            ShowDisconnectedPage();
            Audit("disconnected-page", Failure is null ? "target-logon-preserved" : Failure.GetType().Name);
            _workspace.SessionEnded(this);
        }
    }
}

internal static class WindowsLegacyShadowWorkspace
{
    private static LegacyShadowBridgeWindow? _window;
    internal static bool HasOpenConnection => _window?.HasOpenConnection == true;

    internal static void Show(Window owner)
    {
        if (WindowsLegacyShadowService.CallerIsRdp())
            throw new InvalidOperationException(WindowsLegacyShadowBridge.T(
                "Вкладки W7 доступны из консоли. Из RDP используется переключение текущего сеанса.",
                "W7 tabs are available from the console. From RDP, the current session is switched."));
        var window = Ensure(owner, true);
        window.RestorePreparation(); window.Activate();
    }

    internal static void Open(Window? owner, WindowsLegacyShadowBridge.Job job)
    {
        var window = Ensure(owner, WindowsManagerSettingsStore.Current.ShadowUseDispatcher);
        window.RequestTarget(job);
    }

    internal static Task<bool> OpenObservationAsync(Window owner, WindowsLegacyShadowBridge.Job job)
    {
        if (WindowsLegacyShadowService.CallerIsRdp())
            throw new InvalidOperationException(WindowsLegacyShadowBridge.T(
                "На Windows 7 наблюдение без управления запускается из консоли VMware или локальной консоли. Запись не запускалась.",
                "On Windows 7, view-only observation must start from the VMware or local console. Recording was not started."));
        return Ensure(owner, WindowsManagerSettingsStore.Current.ShadowUseDispatcher).RequestViewOnlyAsync(job);
    }

    private static LegacyShadowBridgeWindow Ensure(Window? owner, bool dispatcher)
    {
        var application = Application.Current ?? throw new InvalidOperationException("An interactive manager window is required.");
        application.Dispatcher.VerifyAccess();
        var parallel = WindowsManagerSettingsStore.Current.ShadowParallelSessions;
        if (_window?.IsShuttingDown == true)
            throw new InvalidOperationException(WindowsLegacyShadowBridge.T("Диспетчер закрывается.", "The dispatcher is closing."));
        if (_window is { } previous && (previous.UseDispatcher != dispatcher || previous.Parallel != parallel))
        {
            if (previous.HasOpenConnection)
                throw new InvalidOperationException(WindowsLegacyShadowBridge.T(
                    "Сначала закройте текущие Shadow перед сменой режима.",
                    "Close the current Shadow connections before changing mode."));
            previous.Close();
            if (ReferenceEquals(_window, previous))
                throw new InvalidOperationException(WindowsLegacyShadowBridge.T(
                    "Дождитесь закрытия прежнего диспетчера и повторите подключение.",
                    "Wait for the previous workspace to close, then try again."));
        }
        if (_window is null)
        {
            var window = new LegacyShadowBridgeWindow(dispatcher, parallel);
            if (owner is not null) { window.Owner = owner; owner.Closing += window.OwnerClosing; }
            window.Closed += (_, _) =>
            {
                if (owner is not null) owner.Closing -= window.OwnerClosing;
                if (ReferenceEquals(_window, window)) _window = null;
            };
            _window = window; window.Show();
        }
        return _window;
    }

    internal static async Task StopAllAsync()
    {
        if (_window is { } window) await window.CloseWorkspaceAsync();
    }
}
