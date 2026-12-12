using System.Diagnostics;
using System.Runtime.ExceptionServices;
using System.Text;
using System.Windows.Input;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

// Observation only: no terminal mode, parser, scrolling or SSH command changes.
public partial class TerminalWindow
{
#if FSRDP_MIKROTIK_DIAGNOSTICS
    private static bool TerminalTraceBuildEnabled => true;
    private static string TerminalTraceTitle => " [Debug MikroTik 6]";
#else
    private static bool TerminalTraceBuildEnabled => false;
    private static string TerminalTraceTitle => "";
#endif
    private bool TerminalTraceEnabled => TerminalTraceBuildEnabled && ClientDiagnostics.Enabled && !_traceClosed;
    private readonly string _traceId = Guid.NewGuid().ToString("N");
    private readonly ControlSynopsis _traceReceiveControls = new ControlSynopsis();
    private readonly ControlSynopsis _traceParseControls = new ControlSynopsis();
    private readonly ControlSynopsis _traceSendControls = new ControlSynopsis();
    private readonly Stopwatch _traceRateClock = Stopwatch.StartNew();
    private bool _traceClosed, _traceAnnounced, _traceWriting, _traceParsing;
    private string _traceHost = "", _traceParseSynopsis = "", _traceLastRender = "";
    private long _traceBlock, _traceSlice;
    private int _traceParserThread, _traceRateCount, _traceDropped;

    private void InstallTerminalTrace(string host)
    {
        if (!TerminalTraceBuildEnabled) return;
        _traceHost = host;
        AppDomain.CurrentDomain.FirstChanceException += TerminalTraceFirstChance;
        TraceTerminalState("opened", "configured_pty", "xterm-256color",
            "configured_initial_grid", "100x30", "configured_initial_pixels", "900x600");
    }

    private void CloseTerminalTrace()
    {
        if (!TerminalTraceBuildEnabled) return;
        TraceTerminalState("closed", "rate_dropped_pending", _traceDropped);
        _traceClosed = true;
        AppDomain.CurrentDomain.FirstChanceException -= TerminalTraceFirstChance;
    }

    private void TraceTerminalEvent(string action, params object?[] fields)
    {
        if (!TerminalTraceEnabled || _traceWriting) return;
        _traceWriting = true;
        try
        {
            if (!_traceAnnounced)
            {
                _traceAnnounced = true;
                ClientDiagnostics.Event("terminal.trace.session", "terminal_id", _traceId,
                    "build_label", "0.26.0 Debug MikroTik 6", "host", _traceHost,
                    "terminal_library", typeof(VtNetCore.XTermParser.DataConsumer).Assembly.GetName().Version,
                    "text_capture", false, "input_capture", false, "control_payload_capture", false,
                    "control_limit_per_block", 64, "render_row_limit", 128, "event_limit_per_second", 300);
            }
            if (_traceRateClock.ElapsedMilliseconds >= 1000)
            {
                if (_traceDropped > 0)
                    ClientDiagnostics.Event("terminal.trace.rate-limit", "terminal_id", _traceId,
                        "omitted_events", _traceDropped);
                _traceDropped = 0; _traceRateCount = 0; _traceRateClock.Restart();
            }
            if (++_traceRateCount > 300 && action != "parse.exception" && action != "closed" && action != "channel.closed")
            {
                _traceDropped++;
                return;
            }
            var values = new object?[fields.Length + 6];
            values[0] = "terminal_id"; values[1] = _traceId;
            values[2] = "receive_block"; values[3] = _traceBlock;
            values[4] = "parse_slice"; values[5] = _traceSlice;
            Array.Copy(fields, 0, values, 6, fields.Length);
            ClientDiagnostics.Event("terminal.trace." + action, values);
        }
        catch { /* Diagnostics must not interrupt the existing terminal pipeline. */ }
        finally { _traceWriting = false; }
    }

    private void TraceTerminalState(string action, params object?[] extra)
    {
        if (!TerminalTraceEnabled) return;
        try
        {
            var cursor = _terminal.ViewPort.CursorPosition;
            var state = new object?[] {
                "columns", _columns, "rows", _rows, "viewport_top", _terminal.ViewPort.TopRow,
                "buffer_bottom", _terminal.BottomRow, "maximum_top", MaximumTopRow(),
                "cursor_row", cursor.Row, "cursor_column", cursor.Column,
                "change_count", _terminal.ChangeCount, "carry_bytes", _terminalInputCarry.Count,
                "queued_blocks", _pendingOutput.Count, "bracketed_paste", _bracketedPasteMode,
                "selection_active", _selectionInProgress,
                "scroll_top", _terminal.ScrollTop, "scroll_bottom", _terminal.ScrollBottom,
                "shell_ended", _shellEnded, "channel_closed_notified", _channelClosedNotified
            };
            var fields = new object?[state.Length + extra.Length];
            Array.Copy(state, fields, state.Length);
            Array.Copy(extra, 0, fields, state.Length, extra.Length);
            TraceTerminalEvent(action, fields);
        }
        catch { }
    }

    private void TraceTerminalReceive(byte[] data)
    {
        if (!TerminalTraceEnabled) return;
        try
        {
            _traceBlock++;
            TraceTerminalState("receive", "bytes", data.Length,
                "controls", _traceReceiveControls.Describe(data));
        }
        catch { }
    }

    private void PushTerminalSliceWithTrace(byte[] slice)
    {
        if (!TerminalTraceEnabled) { _consumer.Push(slice); return; }
        try
        {
            _traceSlice++;
            _traceParseSynopsis = _traceParseControls.Describe(slice);
            TraceTerminalState("parse.before", "bytes", slice.Length, "controls", _traceParseSynopsis);
        }
        catch { _traceParseSynopsis = "[diagnostic unavailable]"; }
        var started = Stopwatch.GetTimestamp();
        _traceParserThread = Thread.CurrentThread.ManagedThreadId;
        _traceParsing = true;
        try { _consumer.Push(slice); }
        finally
        {
            _traceParsing = false;
            TraceTerminalState("parse.after", "duration_us",
                (Stopwatch.GetTimestamp() - started) * 1000000.0 / Stopwatch.Frequency);
        }
    }

    private void TerminalTraceFirstChance(object? sender, FirstChanceExceptionEventArgs e)
    {
        if (!_traceParsing || _traceWriting || !TerminalTraceEnabled ||
            Thread.CurrentThread.ManagedThreadId != _traceParserThread) return;
        try
        {
            // Exception messages can contain user output. Only structural context is recorded.
            TraceTerminalState("parse.exception", "type", e.Exception.GetType().FullName,
                "hresult", e.Exception.HResult, "throw_type", e.Exception.TargetSite?.DeclaringType?.FullName,
                "throw_method", e.Exception.TargetSite?.Name, "stack", e.Exception.StackTrace,
                "candidate_controls", _traceParseSynopsis,
                "fault_sequence_exact", false, "message_policy", "omitted");
        }
        catch { }
    }

    private void TraceTerminalFailure(string phase, Exception ex)
    {
        TraceTerminalEvent("failure", "phase", phase, "type", ex.GetType().FullName,
            "hresult", ex.HResult, "throw_type", ex.TargetSite?.DeclaringType?.FullName,
            "throw_method", ex.TargetSite?.Name, "stack", ex.StackTrace, "message_policy", "omitted");
    }

    private void TraceTerminalTransmit(byte[] data, string origin)
    {
        if (!TerminalTraceEnabled) return;
        try { TraceTerminalState("send", "origin", origin, "bytes", data.Length,
            "controls", _traceSendControls.Describe(data)); }
        catch { }
    }

    private void TraceTerminalKey(KeyEventArgs e)
    {
        if (!TerminalTraceEnabled) return;
        var key = e.Key == Key.System ? e.SystemKey : e.Key;
        var control = (Keyboard.Modifiers & ModifierKeys.Control) != 0;
        // Never record letters/digits, clipboard contents, or printable key names.
        if (!(key == Key.Enter || key == Key.Return || key == Key.Tab || key == Key.Back ||
            key == Key.Delete || key == Key.Escape || key == Key.Home || key == Key.End ||
            key == Key.Up || key == Key.Down || key == Key.Left || key == Key.Right ||
            key == Key.PageUp || key == Key.PageDown || (control && key == Key.C))) return;
        TraceTerminalState("key", "key_name", control && key == Key.C ? "Ctrl+C" : key.ToString(),
            "control", control, "shift", (Keyboard.Modifiers & ModifierKeys.Shift) != 0,
            "selection_present", _selectionHasRange);
    }

    private void TraceTerminalRender(string layout, double width, double height)
    {
        if (!TerminalTraceEnabled) return;
        try
        {
            var cursor = _terminal.ViewPort.CursorPosition;
            var signature = _terminal.ChangeCount + "/" + _terminal.ViewPort.TopRow + "/" +
                cursor.Row + "/" + cursor.Column + "/" + _columns + "/" + _rows + "/" + layout;
            if (signature == _traceLastRender) return; // Skip idle cursor-blink redraws.
            _traceLastRender = signature;
            TraceTerminalState("render", "pixel_width", width, "pixel_height", height,
                "row_layout", layout, "layout_format", "row:span-count/non-whitespace-char-count",
                "cell_width", _cellWidth, "cell_height", _cellHeight);
        }
        catch { }
    }

    // Streaming, bounded, seven-bit escape synopsis. Printable text and all OSC/DCS/APC
    // payloads are discarded, including strings split across SSH reads. CSI parameters,
    // ESC functions and C0 controls are retained; UTF-8 continuation bytes are not C1.
    private sealed class ControlSynopsis
    {
        private int _state;
        private bool _allowBell;
        private readonly StringBuilder _sequence = new StringBuilder();
        internal string Describe(byte[] data)
        {
            var result = new StringBuilder();
            var controls = 0;
            var omitted = 0;
            var printable = 0;
            void Emit(string value)
            {
                if (++controls <= 64) result.Append(value).Append(' ');
                else omitted++;
            }
            foreach (var b in data)
            {
                if (_state == 4 || _state == 5)
                {
                    if ((_state == 5 && b == 0x5c) || (_allowBell && b == 7))
                    { Emit("STRING_END"); _state = 0; }
                    else _state = b == 0x1b ? 5 : 4;
                    continue;
                }
                if (_state == 1)
                {
                    _sequence.Clear();
                    if (b == 0x5b) { _state = 2; continue; }
                    if (b == 0x5d || b == 0x50 || b == 0x58 || b == 0x5e || b == 0x5f)
                    {
                        _allowBell = b == 0x5d; _state = 4;
                        Emit("ESC_" + (char)b + "[payload-omitted]"); continue;
                    }
                    if (b >= 0x20 && b <= 0x2f) { _sequence.Append((char)b); _state = 3; continue; }
                    if (b == 0x1b) { Emit("ESC_RESTART"); continue; }
                    Emit(b >= 0x30 && b <= 0x7e ? "ESC_" + (char)b : "ESC_INVALID");
                    _state = 0; continue;
                }
                if (_state == 2)
                {
                    if (b >= 0x40 && b <= 0x7e)
                    { Emit("CSI_" + _sequence + (char)b); _sequence.Clear(); _state = 0; continue; }
                    if (b >= 0x20 && b <= 0x3f)
                    { if (_sequence.Length < 96) _sequence.Append((char)b); continue; }
                    Emit("CSI_INTERRUPTED"); _sequence.Clear();
                    _state = b == 0x1b ? 1 : 0; continue;
                }
                if (_state == 3)
                {
                    if (b >= 0x20 && b <= 0x2f)
                    { if (_sequence.Length < 16) _sequence.Append((char)b); continue; }
                    Emit(b >= 0x30 && b <= 0x7e ? "ESC_" + _sequence + (char)b : "ESC_INTERMEDIATE_INVALID");
                    _sequence.Clear(); _state = b == 0x1b ? 1 : 0; continue;
                }
                if (b == 0x1b) { _state = 1; continue; }
                if (b < 0x20 || b == 0x7f)
                {
                    Emit(b == 13 ? "CR" : b == 10 ? "LF" : b == 9 ? "TAB" :
                        b == 8 ? "BS" : b == 7 ? "BEL" : b == 3 ? "CTRL_C" :
                        b == 127 ? "DEL" : "C0_" + b.ToString("X2"));
                }
                else printable++;
            }
            result.Append("printable_bytes_omitted=").Append(printable);
            if (omitted > 0) result.Append(" controls_omitted=").Append(omitted);
            if (_state != 0) result.Append(" pending_state=").Append(_state);
            return result.ToString();
        }
    }
}
