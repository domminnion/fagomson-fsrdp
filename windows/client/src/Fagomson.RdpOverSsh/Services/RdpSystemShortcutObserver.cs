using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;

namespace Fagomson.RdpOverSsh.Services;

// Only the two fixed RDP shortcuts are observed, only while keyboard focus is
// inside this worker. No keyboard content is retained, logged or injected globally.
internal sealed class RdpSystemShortcutObserver : IDisposable
{
    private readonly IntPtr _window;
    private readonly Action<RdpSystemCommand> _send;
    private readonly Hook _callback;
    private readonly HashSet<int> _swallowed=new HashSet<int>();
    private int _thread,_disposed,_enabled;
    internal bool Enabled {set=>Volatile.Write(ref _enabled,value?1:0);}
    internal RdpSystemShortcutObserver(IntPtr window,Action<RdpSystemCommand> send)
    {
        _window=window;_send=send;_callback=Observe;
        new Thread(Run){IsBackground=true,Name="FSRDP remote system shortcuts"}.Start();
    }
    private void Run()
    {
        IntPtr hook=IntPtr.Zero;
        try
        {
            PeekMessage(out _,IntPtr.Zero,0,0,0);Volatile.Write(ref _thread,unchecked((int)GetCurrentThreadId()));
            if(Volatile.Read(ref _disposed)!=0)return;
            hook=SetWindowsHookEx(13,_callback,GetModuleHandle(null),0);
            if(hook==IntPtr.Zero){ClientDiagnostics.Event("rdp.shortcuts.hook-failed","win32_error",Marshal.GetLastWin32Error());return;}
            while(Volatile.Read(ref _disposed)==0&&GetMessage(out _,IntPtr.Zero,0,0)>0){}
        }
        catch(Exception error){ClientDiagnostics.Event("rdp.shortcuts.hook-failed","type",error.GetType().FullName);}
        finally{if(hook!=IntPtr.Zero)UnhookWindowsHookEx(hook);Volatile.Write(ref _thread,0);}
    }
    internal static RdpSystemCommand? Match(int key,bool control,bool shift,bool alt)
        =>control&&shift&&!alt&&key==0x1b?RdpSystemCommand.TaskManager:
            control&&alt&&!shift&&key==0x23?RdpSystemCommand.SecurityScreen:(RdpSystemCommand?)null;
    private IntPtr Observe(int code,IntPtr message,IntPtr data)
    {
        try
        {
            if(code>=0&&Volatile.Read(ref _disposed)==0)
            {
                var kind=message.ToInt64();var key=Marshal.ReadInt32(data);
                if(kind==0x101||kind==0x105){if(_swallowed.Remove(key))return new IntPtr(1);}
                else if(kind==0x100||kind==0x104)
                {
                    if(_swallowed.Contains(key))return new IntPtr(1);
                    if(Volatile.Read(ref _enabled)!=0&&FocusIsInside())
                    {
                        var command=Match(key,GetAsyncKeyState(0x11)<0,GetAsyncKeyState(0x10)<0,GetAsyncKeyState(0x12)<0);
                        if(command.HasValue){_swallowed.Add(key);_send(command.Value);return new IntPtr(1);}
                    }
                }
            }
        }
        catch(Exception error){ClientDiagnostics.Event("rdp.shortcuts.callback-failed","type",error.GetType().FullName);}
        return CallNextHookEx(IntPtr.Zero,code,message,data);
    }
    private bool FocusIsInside()
    {
        var info=new GuiInfo{Size=Marshal.SizeOf(typeof(GuiInfo))};
        return _window!=IntPtr.Zero&&GetGUIThreadInfo(0,ref info)&&
            (info.Focus==_window||IsChild(_window,info.Focus));
    }
    public void Dispose()
    {
        if(Interlocked.Exchange(ref _disposed,1)!=0)return;
        var thread=Volatile.Read(ref _thread);if(thread!=0)PostThreadMessage(unchecked((uint)thread),0x12,UIntPtr.Zero,IntPtr.Zero);
    }
    private delegate IntPtr Hook(int code,IntPtr message,IntPtr data);
    [StructLayout(LayoutKind.Sequential)]private struct GuiInfo
    {public int Size,Flags;public IntPtr Active,Focus,Capture,MenuOwner,MoveSize,Caret;public int Left,Top,Right,Bottom;}
    [StructLayout(LayoutKind.Sequential)]private struct Msg
    {public IntPtr Window;public uint Message;public UIntPtr WParam;public IntPtr LParam;public uint Time;public int X,Y;public uint Private;}
    [DllImport("user32.dll",EntryPoint="SetWindowsHookExW",SetLastError=true)]private static extern IntPtr SetWindowsHookEx(int type,Hook callback,IntPtr module,uint thread);
    [DllImport("user32.dll")]private static extern bool UnhookWindowsHookEx(IntPtr hook);
    [DllImport("user32.dll")]private static extern IntPtr CallNextHookEx(IntPtr hook,int code,IntPtr message,IntPtr data);
    [DllImport("user32.dll")]private static extern short GetAsyncKeyState(int key);
    [DllImport("user32.dll")]private static extern bool GetGUIThreadInfo(uint thread,ref GuiInfo info);
    [DllImport("user32.dll")]private static extern bool IsChild(IntPtr parent,IntPtr child);
    [DllImport("user32.dll",EntryPoint="PeekMessageW")]private static extern bool PeekMessage(out Msg message,IntPtr window,uint min,uint max,uint remove);
    [DllImport("user32.dll",EntryPoint="GetMessageW")]private static extern int GetMessage(out Msg message,IntPtr window,uint min,uint max);
    [DllImport("user32.dll",EntryPoint="PostThreadMessageW")]private static extern bool PostThreadMessage(uint thread,uint message,UIntPtr wParam,IntPtr lParam);
    [DllImport("kernel32.dll")]private static extern uint GetCurrentThreadId();
    [DllImport("kernel32.dll",EntryPoint="GetModuleHandleW",CharSet=CharSet.Unicode)]private static extern IntPtr GetModuleHandle(string? name);
}
