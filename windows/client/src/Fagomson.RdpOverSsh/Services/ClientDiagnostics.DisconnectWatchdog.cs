using System.Collections.Concurrent;
using System.Diagnostics;
using System.Windows;
using System.Windows.Threading;

namespace Fagomson.RdpOverSsh.Services;

internal static partial class ClientDiagnostics
{
    private const long UiResponseWarningMilliseconds = 30000;
    private const long UiResponseRepeatMilliseconds = 60000;
    private static readonly ConcurrentDictionary<long, DisconnectDiagnosticOperation> DisconnectDiagnosticOperations =
        new ConcurrentDictionary<long, DisconnectDiagnosticOperation>();
    private static long _disconnectDiagnosticSequence;
    private static long _uiResponseProbeSequence;
    private static UiResponseMonitor? _uiResponseMonitor;

    // Observe only: never move, cancel, retry or time out the application operation.
    internal static void ObserveDisconnectStep(string area, Action operation, params object?[] fields)
    {
        if (!Enabled)
        {
            operation();
            return;
        }

        DisconnectDiagnosticOperation? pending = null;
        Scope? trace = null;
        try
        {
            pending = new DisconnectDiagnosticOperation(Interlocked.Increment(ref _disconnectDiagnosticSequence), area, fields);
            DisconnectDiagnosticOperations.TryAdd(pending.Id, pending);
            var traceFields = new object?[fields.Length + 2];
            traceFields[0] = "operation_id";
            traceFields[1] = pending.Id;
            Array.Copy(fields, 0, traceFields, 2, fields.Length);
            trace = Begin(area, traceFields);
        }
        catch { }

        try { operation(); }
        catch (Exception ex)
        {
            Event(area + ".failed", "operation_id", pending?.Id, "type", ex.GetType().FullName);
            Failure(area, ex, includeMessage: false);
            throw;
        }
        finally
        {
            // Diagnostic bookkeeping must not mask an application exception.
            try
            {
                trace?.Dispose();
                if (pending != null) DisconnectDiagnosticOperations.TryRemove(pending.Id, out _);
            }
            catch { }
        }
    }

    private static void StartUiResponseMonitoring()
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher == null || dispatcher.HasShutdownStarted || dispatcher.HasShutdownFinished) return;
        var monitor = new UiResponseMonitor(dispatcher);
        if (dispatcher.CheckAccess()) monitor.UiThreadId = Thread.CurrentThread.ManagedThreadId;
        Interlocked.Exchange(ref _uiResponseMonitor, monitor);
    }

    private static void StopUiResponseMonitoring() => Interlocked.Exchange(ref _uiResponseMonitor, null);

    private static void PulseUiResponseMonitoring()
    {
        if (!Enabled) return;
        var monitor = Volatile.Read(ref _uiResponseMonitor);
        if (monitor == null)
        {
            StartUiResponseMonitoring();
            monitor = Volatile.Read(ref _uiResponseMonitor);
        }
        if (monitor == null || Interlocked.CompareExchange(ref monitor.PulseActive, 1, 0) != 0) return;
        try
        {
            if (!Enabled || !ReferenceEquals(Volatile.Read(ref _uiResponseMonitor), monitor)) return;
            if (monitor.Dispatcher.HasShutdownStarted || monitor.Dispatcher.HasShutdownFinished) return;

            var pending = Volatile.Read(ref monitor.Pending);
            if (pending != null)
            {
                var elapsed = pending.Clock.ElapsedMilliseconds;
                if (elapsed >= UiResponseWarningMilliseconds &&
                    (pending.WarningCount == 0 || elapsed - pending.LastWarningMilliseconds >= UiResponseRepeatMilliseconds))
                {
                    pending.LastWarningMilliseconds = elapsed;
                    Interlocked.Increment(ref pending.WarningCount);
                    Event("runtime.ui.response-delayed", "probe", pending.Id, "waiting_ms", elapsed,
                        "ui_thread", Volatile.Read(ref monitor.UiThreadId), "warning_count", pending.WarningCount);
                    RecordPendingDisconnectOperations(monitor, pending);
                }
                return;
            }

            // Keep at most one callback queued while the UI is stalled.
            var probe = new UiResponseProbe(Interlocked.Increment(ref _uiResponseProbeSequence));
            if (Interlocked.CompareExchange(ref monitor.Pending, probe, null) != null) return;
            try
            {
                monitor.Dispatcher.BeginInvoke(DispatcherPriority.Normal, new Action(() =>
                {
                    if (!Enabled || !ReferenceEquals(Volatile.Read(ref _uiResponseMonitor), monitor)) return;
                    if (!ReferenceEquals(Interlocked.CompareExchange(ref monitor.Pending, null, probe), probe)) return;
                    Volatile.Write(ref monitor.UiThreadId, Thread.CurrentThread.ManagedThreadId);
                    var elapsed = probe.Clock.ElapsedMilliseconds;
                    var warnings = Volatile.Read(ref probe.WarningCount);
                    Event("runtime.ui.heartbeat", "probe", probe.Id, "response_ms", elapsed, "delay_warnings", warnings);
                    if (warnings > 0 || elapsed >= UiResponseWarningMilliseconds)
                        Event("runtime.ui.response-recovered", "probe", probe.Id, "response_ms", elapsed, "delay_warnings", warnings);
                }));
            }
            catch (Exception ex)
            {
                Interlocked.CompareExchange(ref monitor.Pending, null, probe);
                Failure("runtime.ui.probe-post", ex, includeMessage: false);
            }
        }
        finally { Volatile.Write(ref monitor.PulseActive, 0); }
    }

    private static void RecordPendingDisconnectOperations(UiResponseMonitor monitor, UiResponseProbe probe)
    {
        var uiThread = Volatile.Read(ref monitor.UiThreadId);
        var pending = DisconnectDiagnosticOperations.Values
            .Where(operation => uiThread == 0 || operation.ThreadId == uiThread)
            .OrderBy(operation => operation.Id).ToArray();
        Event("runtime.ui.pending-operations", "probe", probe.Id, "count", pending.Length, "recorded", Math.Min(pending.Length, 16));
        foreach (var operation in pending.Take(16))
        {
            var fields = new object?[operation.Fields.Length + 10];
            fields[0] = "probe"; fields[1] = probe.Id;
            fields[2] = "operation_id"; fields[3] = operation.Id;
            fields[4] = "area"; fields[5] = operation.Area;
            fields[6] = "operation_thread"; fields[7] = operation.ThreadId;
            fields[8] = "elapsed_ms"; fields[9] = operation.Clock.ElapsedMilliseconds;
            Array.Copy(operation.Fields, 0, fields, 10, operation.Fields.Length);
            Event("runtime.ui.pending-operation", fields);
        }
    }

    private sealed class DisconnectDiagnosticOperation
    {
        internal readonly long Id;
        internal readonly string Area;
        internal readonly object?[] Fields;
        internal readonly int ThreadId = Thread.CurrentThread.ManagedThreadId;
        internal readonly Stopwatch Clock = Stopwatch.StartNew();
        internal DisconnectDiagnosticOperation(long id, string area, object?[] fields)
        {
            Id = id; Area = area; Fields = fields;
        }
    }

    private sealed class UiResponseMonitor
    {
        internal readonly Dispatcher Dispatcher;
        internal UiResponseProbe? Pending;
        internal int UiThreadId;
        internal int PulseActive;
        internal UiResponseMonitor(Dispatcher dispatcher) { Dispatcher = dispatcher; }
    }

    private sealed class UiResponseProbe
    {
        internal readonly long Id;
        internal readonly Stopwatch Clock = Stopwatch.StartNew();
        internal int WarningCount;
        internal long LastWarningMilliseconds;
        internal UiResponseProbe(long id) { Id = id; }
    }
}
