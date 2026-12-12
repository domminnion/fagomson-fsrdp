using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows;

namespace Fagomson.RdpOverSsh.Services;

// RDP receives mouse messages in another process. Observe completed clicks
// without consuming them, and keep the hook off the owner/UI thread.
internal sealed class TopEdgeClickObserver : IDisposable
{
    private const int MouseHook=14;
    private const int MaxDiagnosticBacklog = 32;
    private const uint QuitMessage=0x0012;
    private readonly IntPtr _owner;
    private readonly HookProcedure _procedure;
    private Hotspot _hotspot;
    private IntPtr _hook;
    private int _threadId;
    private int _stopped;
    private bool _pressedAtEdge;
    private long _clickStarted;
    private long _lastCompletedClick;
    private int _completedClicks;
    private readonly int _requiredClicks;
    private readonly ConcurrentQueue<(string Outcome, int Count, long Timestamp)> _diagnostics = new();
    private int _diagnosticCount;

    internal TopEdgeClickObserver(IntPtr owner,Rect hotspot,int requiredClicks=1)
    {
        _owner=owner;
        _requiredClicks=Math.Max(1,Math.Min(3,requiredClicks));
        _hotspot=new Hotspot(hotspot);
        _procedure=ObserveMouse;
        if (owner == IntPtr.Zero) return;
        new Thread(Run)
        {
            IsBackground=true,
            Name="FSRDP toolbar edge clicks"
        }.Start();
    }

    internal long ClickStarted=>Interlocked.Read(ref _clickStarted);

    // The UI thread does not receive the isolated RDP worker's mouse messages.
    // Its queued GetKeyState snapshot (Forms.Control.MouseButtons) can remain
    // pressed after release. Read only the current down bit, never the latch.
    internal static bool IsAnyMouseButtonDown=>GetAsyncKeyState(1)<0
        ||GetAsyncKeyState(2)<0||GetAsyncKeyState(4)<0
        ||GetAsyncKeyState(5)<0||GetAsyncKeyState(6)<0;

    internal void UpdateHotspot(Rect hotspot)
    {
        if(Volatile.Read(ref _hotspot).Bounds!=hotspot)
            Volatile.Write(ref _hotspot,new Hotspot(hotspot));
    }

    internal void ResetClick(string? reason = null)
    {
        var armed = Interlocked.Exchange(ref _clickStarted, 0);
        ResetClickSequence();
        if (armed != 0 && reason != null) RecordDiagnostic(reason, _requiredClicks);
    }

    private void ResetClickSequence()
    {
        Interlocked.Exchange(ref _lastCompletedClick, 0);
        Interlocked.Exchange(ref _completedClicks, 0);
    }

    private void RecordDiagnostic(string outcome, int count = 0)
    {
        if (!ClientDiagnostics.Enabled) return;
        // Keep file I/O off the mouse hook. Bound the backlog if the UI stalls.
        if (Interlocked.Increment(ref _diagnosticCount) <= MaxDiagnosticBacklog)
            _diagnostics.Enqueue((outcome, count, Stopwatch.GetTimestamp()));
        else
            Interlocked.Decrement(ref _diagnosticCount);
    }

    internal void FlushDiagnostics(string window)
    {
        for (var index = 0; index < MaxDiagnosticBacklog && _diagnostics.TryDequeue(out var click); index++)
        {
            Interlocked.Decrement(ref _diagnosticCount);
            ClientDiagnostics.Event("ui.fullscreen.toolbar.click",
                "window", window, "outcome", click.Outcome, "click_count", click.Count,
                "required_clicks", _requiredClicks,
                "log_lag_ms", (Stopwatch.GetTimestamp() - click.Timestamp) * 1000 / Stopwatch.Frequency);
        }
    }

    private void Run()
    {
        try
        {
            // Create the message queue before publishing its thread ID so a
            // simultaneous Dispose can always wake GetMessage with WM_QUIT.
            PeekMessage(out _,IntPtr.Zero,0,0,0);
            Volatile.Write(ref _threadId,unchecked((int)GetCurrentThreadId()));
            if(Volatile.Read(ref _stopped)!=0)return;
            _hook=SetWindowsHookEx(MouseHook,_procedure,GetModuleHandle(null),0);
            if(_hook==IntPtr.Zero)
            {
                ClientDiagnostics.Event("ui.fullscreen.toolbar.click-observer.failed",
                    "win32_error",Marshal.GetLastWin32Error());
                return;
            }
            RecordDiagnostic("observer-ready");
            NativeMessage message;
            while(Volatile.Read(ref _stopped)==0
                &&GetMessage(out message,IntPtr.Zero,0,0)>0)
            {
                // Hook callbacks are delivered by the message loop itself.
            }
        }
        catch(Exception error)
        {
            ClientDiagnostics.Event("ui.fullscreen.toolbar.click-observer.failed",
                "exception",error.GetType().FullName,"hresult",error.HResult);
        }
        finally
        {
            if(_hook!=IntPtr.Zero)UnhookWindowsHookEx(_hook);
            Volatile.Write(ref _threadId,0);
        }
    }

    private IntPtr ObserveMouse(int code,IntPtr message,IntPtr data)
    {
        try
        {
            if(code>=0&&Volatile.Read(ref _stopped)==0)
            {
                var kind=message.ToInt64();
                if(kind==0x0200||kind==0x0201||kind==0x0202)
                {
                    // POINT is the first field of MSLLHOOKSTRUCT. Do not
                    // retain mouse coordinates or record unrelated input.
                    var point=new Point(Marshal.ReadInt32(data),Marshal.ReadInt32(data,4));
                    var hotspot = Volatile.Read(ref _hotspot).Bounds;
                    var atEdge = hotspot.Contains(point);
                    // The second band is for diagnostics only. It never activates the toolbar.
                    var nearEdge = kind == 0x0201 && ClientDiagnostics.Enabled &&
                        new Rect(hotspot.Left, hotspot.Top, hotspot.Width, hotspot.Height + 8).Contains(point);
                    ObserveInput(kind, atEdge, kind == 0x0200 || OwnerIsForeground(), nearEdge);
                }
            }
        }
        catch(Exception)
        {
            // This observer must never interfere with native input delivery.
            _pressedAtEdge=false;
            ResetClick("observer-error");
        }
        return CallNextHookEx(_hook,code,message,data);
    }

    private void ObserveInput(long kind, bool atEdge, bool ownerForeground, bool nearEdge)
    {
        // The completed click is a pending reveal until the UI consumes or cancels it.
        if (ClickStarted != 0) return;
        if(kind==0x0201)
        {
            _pressedAtEdge=atEdge&&ownerForeground;
            if (_pressedAtEdge) RecordDiagnostic("edge-press");
            else
            {
                if (nearEdge && ownerForeground) RecordDiagnostic("press-below-click-area");
                ResetClickSequence();
            }
        }
        else if(kind==0x0202)
        {
            var wasPressedAtEdge = _pressedAtEdge;
            var clicked=wasPressedAtEdge&&atEdge&&ownerForeground;
            _pressedAtEdge=false;
            // A double click or a burst keeps the first completed click's
            // deadline. A concurrent UI reset cannot be overwritten by a
            // read/check/write of an older timestamp.
            if(clicked)
            {
                var now=Stopwatch.GetTimestamp();var last=Interlocked.Exchange(ref _lastCompletedClick,now);
                int count;
                if(last!=0&&(now-last)*1000.0/Stopwatch.Frequency<=System.Windows.Forms.SystemInformation.DoubleClickTime)
                    count=Interlocked.Increment(ref _completedClicks);
                else {Interlocked.Exchange(ref _completedClicks,1);count=1;}
                if (count >= _requiredClicks)
                {
                    Interlocked.CompareExchange(ref _clickStarted, now, 0);
                    RecordDiagnostic("reveal-requested", count);
                }
                else RecordDiagnostic("more-clicks-required", count);
            }
            else
            {
                if (wasPressedAtEdge) RecordDiagnostic(ownerForeground ? "release-outside-click-area" : "focus-lost-before-release");
                ResetClickSequence();
            }
        }
        else if(!atEdge)
        {
            if (_pressedAtEdge) RecordDiagnostic("left-click-area-before-release");
            _pressedAtEdge=false;
            ResetClickSequence();
        }
    }

    private bool OwnerIsForeground()
    {
        var foreground=GetForegroundWindow();
        return _owner!=IntPtr.Zero
            &&(foreground==_owner||IsChild(_owner,foreground));
    }

    public void Dispose()
    {
        if(Interlocked.Exchange(ref _stopped,1)!=0)return;
        ResetClick();
        var threadId=Volatile.Read(ref _threadId);
        if(threadId!=0)PostThreadMessage(unchecked((uint)threadId),QuitMessage,UIntPtr.Zero,IntPtr.Zero);
    }

    private sealed class Hotspot
    {
        internal readonly Rect Bounds;
        internal Hotspot(Rect bounds)=>Bounds=bounds;
    }

    private delegate IntPtr HookProcedure(int code,IntPtr message,IntPtr data);

    [StructLayout(LayoutKind.Sequential)]
    private struct NativePoint { public int X;public int Y; }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeMessage
    {
        public IntPtr Window;
        public uint Message;
        public UIntPtr WParam;
        public IntPtr LParam;
        public uint Time;
        public NativePoint Point;
        public uint Private;
    }

    [DllImport("user32.dll",EntryPoint="SetWindowsHookExW",SetLastError=true)]
    private static extern IntPtr SetWindowsHookEx(int hook,HookProcedure procedure,IntPtr module,uint threadId);
    [DllImport("user32.dll")]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool UnhookWindowsHookEx(IntPtr hook);
    [DllImport("user32.dll")]
    private static extern IntPtr CallNextHookEx(IntPtr hook,int code,IntPtr message,IntPtr data);
    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")]
    private static extern short GetAsyncKeyState(int key);
    [DllImport("user32.dll")]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsChild(IntPtr parent,IntPtr child);
    [DllImport("user32.dll",EntryPoint="PeekMessageW")]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool PeekMessage(out NativeMessage message,IntPtr window,uint minimum,uint maximum,uint remove);
    [DllImport("user32.dll",EntryPoint="GetMessageW")]
    private static extern int GetMessage(out NativeMessage message,IntPtr window,uint minimum,uint maximum);
    [DllImport("user32.dll",EntryPoint="PostThreadMessageW")]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool PostThreadMessage(uint threadId,uint message,UIntPtr wParam,IntPtr lParam);
    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();
    [DllImport("kernel32.dll",EntryPoint="GetModuleHandleW",CharSet=CharSet.Unicode)]
    private static extern IntPtr GetModuleHandle(string? moduleName);
}
