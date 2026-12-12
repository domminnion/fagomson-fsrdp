using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;

namespace Fagomson.RdpOverSsh.Services;

internal static partial class ClientDiagnostics
{
    private static readonly ConditionalWeakTable<Window, object> ObservedWindows = new ConditionalWeakTable<Window, object>();
    private static readonly List<WeakReference<Window>> ObservedWindowReferences = new List<WeakReference<Window>>();
    private static System.Threading.Timer? _pulseTimer;
    private static bool _runtimeAttached;
    private static bool _uiClassHandlersRegistered;
    [ThreadStatic] private static bool _observingException;

    private static void AttachRuntimeObservers()
    {
        if (!Enabled || _runtimeAttached) return;
        _runtimeAttached = true;
        try
        {
            AppDomain.CurrentDomain.FirstChanceException += OnFirstChanceException;
            AppDomain.CurrentDomain.AssemblyLoad += OnAssemblyLoad;
            foreach (var assembly in AppDomain.CurrentDomain.GetAssemblies()) RecordAssembly(assembly, "present");
            UpdateUiObservers();
            StartUiResponseMonitoring();
            _pulseTimer = new System.Threading.Timer(OnPulse, null, TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(15));
            Event("diagnostics.coverage", "first_chance", true, "ui_metadata", true,
                "input_capture", false, "profile_serialization", false, "heartbeat_seconds", 15,
                "ui_response_probe", true, "ui_response_warning_ms", UiResponseWarningMilliseconds,
                "disconnect_steps", true);
        }
        catch (Exception ex) { Failure("diagnostics.attach", ex); }
    }

    private static void DetachRuntimeObservers()
    {
        _runtimeAttached = false;
        try
        {
            AppDomain.CurrentDomain.FirstChanceException -= OnFirstChanceException;
            AppDomain.CurrentDomain.AssemblyLoad -= OnAssemblyLoad;
            Interlocked.Exchange(ref _pulseTimer, null)?.Dispose();
            StopUiResponseMonitoring();
            UpdateUiObservers();
        }
        catch { }
    }

    private static void OnFirstChanceException(object? sender, FirstChanceExceptionEventArgs e)
    {
        if (!Enabled || _emitting || _observingException) return;
        _observingException = true;
        try
        {
            // This means "thrown", not "unhandled". Messages here may contain arbitrary
            // parsed user data; only explicit operation failures include scrubbed messages.
            Failure("runtime.first-chance", e.Exception, includeMessage: false);
        }
        finally { _observingException = false; }
    }

    private static void RecordAssembly(Assembly assembly, string phase)
    {
        if (!Enabled) return;
        try
        {
            var name = assembly.GetName();
            Event("runtime.assembly", "phase", phase, "name", name.Name, "version", name.Version, "dynamic", assembly.IsDynamic);
        }
        catch { }
    }

    private static void OnAssemblyLoad(object? sender, AssemblyLoadEventArgs e) => RecordAssembly(e.LoadedAssembly, "loaded");

    private static void OnPulse(object? state)
    {
        if (!Enabled) return;
        try
        {
            ThreadPool.GetAvailableThreads(out var workers, out var io);
            Event("runtime.heartbeat", "managed_bytes", GC.GetTotalMemory(false), "worker_threads_available", workers,
                "io_threads_available", io, "gc0", GC.CollectionCount(0), "gc1", GC.CollectionCount(1), "gc2", GC.CollectionCount(2));
            PulseUiResponseMonitoring();
        }
        catch { }
    }

    private static void OnWindowLoaded(object sender, RoutedEventArgs e)
    {
        if (!Enabled || !(sender is Window window) || !ReferenceEquals(e.OriginalSource, window)) return;
        ObserveWindow(window, "loaded");
    }

    private static void UpdateUiObservers()
    {
        try
        {
            var application = Application.Current;
            if (application == null || application.Dispatcher.HasShutdownStarted || application.Dispatcher.HasShutdownFinished) return;
            if (!application.Dispatcher.CheckAccess())
            {
                // Never wait for the UI while holding the file-writer lock.
                // Read the latest switch value when the queued callback runs.
                application.Dispatcher.BeginInvoke(new Action(UpdateUiObservers));
                return;
            }
            if (!Enabled)
            {
                foreach (var reference in ObservedWindowReferences.ToArray())
                    if (reference.TryGetTarget(out var window)) UnobserveWindow(window);
                ObservedWindowReferences.Clear();
                return;
            }
            if (!_uiClassHandlersRegistered)
            {
                // WPF class handlers cannot be unregistered. Install once; all handlers
                // short-circuit while disabled. Per-window subscriptions are removable.
                _uiClassHandlersRegistered = true;
                EventManager.RegisterClassHandler(typeof(Window), FrameworkElement.LoadedEvent,
                    new RoutedEventHandler(OnWindowLoaded), true);
                EventManager.RegisterClassHandler(typeof(ButtonBase), ButtonBase.ClickEvent,
                    new RoutedEventHandler(OnControlAction), true);
                EventManager.RegisterClassHandler(typeof(MenuItem), MenuItem.ClickEvent,
                    new RoutedEventHandler(OnControlAction), true);
                EventManager.RegisterClassHandler(typeof(ToggleButton), ToggleButton.CheckedEvent,
                    new RoutedEventHandler(OnControlAction), true);
                EventManager.RegisterClassHandler(typeof(ToggleButton), ToggleButton.UncheckedEvent,
                    new RoutedEventHandler(OnControlAction), true);
                EventManager.RegisterClassHandler(typeof(Selector), Selector.SelectionChangedEvent,
                    new SelectionChangedEventHandler(OnSelectionChanged), true);
                EventManager.RegisterClassHandler(typeof(Window), CommandManager.PreviewExecutedEvent,
                    new ExecutedRoutedEventHandler(OnCommandExecuted), true);
                EventManager.RegisterClassHandler(typeof(Window), Validation.ErrorEvent,
                    new EventHandler<ValidationErrorEventArgs>(OnValidationError), true);
            }
            foreach (Window window in application.Windows)
                if (window.IsLoaded) ObserveWindow(window, "logging-enabled");
        }
        catch (Exception ex) { Failure("diagnostics.ui-observers", ex); }
    }

    private static void ObserveWindow(Window window, string reason)
    {
        if (!Enabled) return;
        try
        {
            if (ObservedWindows.TryGetValue(window, out _)) return;
            ObservedWindows.Add(window, new object());
            ObservedWindowReferences.Add(new WeakReference<Window>(window));
            RecordWindow(window, reason);
            window.Closed += OnWindowClosed;
            window.Activated += OnWindowActivated;
            window.Deactivated += OnWindowDeactivated;
            window.StateChanged += OnWindowStateChanged;
            window.IsVisibleChanged += OnWindowVisibilityChanged;
        }
        catch (Exception ex) { Failure("diagnostics.window", ex); }
    }

    private static void RecordWindow(Window window, string action)
    {
        if (!Enabled) return;
        Event("ui.window." + action, "window", window.GetType().Name, "window_id", RuntimeHelpers.GetHashCode(window),
            "state", window.WindowState, "visible", window.IsVisible, "active", window.IsActive);
    }

    private static void OnWindowClosed(object? sender, EventArgs e)
    {
        if (!(sender is Window window)) return;
        RecordWindow(window, "closed");
        UnobserveWindow(window);
    }

    private static void UnobserveWindow(Window window)
    {
        window.Closed -= OnWindowClosed;
        window.Activated -= OnWindowActivated;
        window.Deactivated -= OnWindowDeactivated;
        window.StateChanged -= OnWindowStateChanged;
        window.IsVisibleChanged -= OnWindowVisibilityChanged;
        ObservedWindows.Remove(window);
        ObservedWindowReferences.RemoveAll(reference => !reference.TryGetTarget(out var target) || ReferenceEquals(target, window));
    }

    private static void OnWindowActivated(object? sender, EventArgs e) { if (sender is Window window) RecordWindow(window, "activated"); }
    private static void OnWindowDeactivated(object? sender, EventArgs e) { if (sender is Window window) RecordWindow(window, "deactivated"); }
    private static void OnWindowStateChanged(object? sender, EventArgs e) { if (sender is Window window) RecordWindow(window, "state"); }
    private static void OnWindowVisibilityChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (sender is Window window) RecordWindow(window, "visibility");
    }

    private static void OnControlAction(object sender, RoutedEventArgs e)
    {
        if (!Enabled) return;
        if (sender is FrameworkElement control)
            RecordControl(control, e.RoutedEvent.Name);
    }

    private static void RecordControl(FrameworkElement control, string action)
    {
        if (!Enabled) return;
        try
        {
            var window = Window.GetWindow(control);
            // Never read Content, Text, Password, SelectedItem, DataContext or command parameters.
            Event("ui.control." + action, "control", control.GetType().Name, "name", control.Name,
                "automation_id", AutomationProperties.GetAutomationId(control),
                "window", window?.GetType().Name, "window_id", window == null ? 0 : RuntimeHelpers.GetHashCode(window));
        }
        catch { }
    }

    private static void OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!Enabled) return;
        if (sender is FrameworkElement control && ReferenceEquals(e.Source, sender))
            RecordControl(control, "selection-changed");
    }

    private static void OnCommandExecuted(object sender, ExecutedRoutedEventArgs e)
    {
        if (!Enabled) return;
        Event("ui.command", "window", sender.GetType().Name, "command_type", e.Command?.GetType().FullName,
            "command_name", (e.Command as RoutedCommand)?.Name);
    }

    private static void OnValidationError(object? sender, ValidationErrorEventArgs e)
    {
        if (!Enabled) return;
        Event("ui.validation", "window", sender?.GetType().Name, "action", e.Action,
            "rule_type", e.Error.RuleInError?.GetType().FullName);
    }
}
