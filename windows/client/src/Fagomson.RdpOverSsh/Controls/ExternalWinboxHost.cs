using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Input;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh.Controls;

internal sealed class ExternalWinboxHost : HwndHost
{
    private readonly Func<IntPtr,bool> _owns;
    private IntPtr _container,_target,_attached,_lastFocus;
    private long _style,_extended;
    private WinboxNative.Rect _bounds;
    private bool _inputHook;
    private int _forwardedKeys;
    private string _focusSignature="";
    private string _nativeInteractionSignature="";
    internal event Action<Exception>? AttachFailed;

    internal ExternalWinboxHost(Func<IntPtr,bool> owns)
    {
        _owns=owns;Focusable=true;
        Loaded+=delegate
        {
            if(_inputHook)return;
            ComponentDispatcher.ThreadFilterMessage+=FilterKeyboardMessage;
            _inputHook=true;
        };
        Unloaded+=delegate
        {
            if(!_inputHook)return;
            ComponentDispatcher.ThreadFilterMessage-=FilterKeyboardMessage;
            _inputHook=false;
        };
    }

    internal bool IsAttached=>_attached!=IntPtr.Zero&&_owns(_attached)&&
        WinboxNative.GetAncestor(_attached,1)==_container;

    internal bool Display(IntPtr target)
    {
        if(target==_target&&IsAttached)return true;
        if(!Detach(false))return false;
        _target=target;
        return _container==IntPtr.Zero||Attach();
    }

    protected override HandleRef BuildWindowCore(HandleRef parent)
    {
        _container=WinboxNative.CreateWindowEx(0,"STATIC","",0x46000000,0,0,1,1,parent.Handle,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero);
        if(_container==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());
        Attach();return new HandleRef(this,_container);
    }

    protected override void DestroyWindowCore(HandleRef hwnd)
    {
        var target=_target;
        if(!Detach(false)&&_attached!=IntPtr.Zero&&WinboxNative.GetAncestor(_attached,1)==hwnd.Handle)
        {
            // Never destroy a container while a foreign window is still its child.
            WinboxNative.SetParent(hwnd.Handle,IntPtr.Zero);
            WinboxNative.SetStyle(hwnd.Handle,-16,0x10CF0000L);
            WinboxNative.ShowWindow(hwnd.Handle,5);
            ClientDiagnostics.Event("winbox.embed.container-retained","hwnd",hwnd.Handle.ToInt64());
            return;
        }
        _target=target;WinboxNative.DestroyWindow(hwnd.Handle);_container=IntPtr.Zero;
    }

    private bool Attach()
    {
        if(IsAttached)return true;
        if(_target==IntPtr.Zero||!_owns(_target)||_container==IntPtr.Zero)return true;
        try
        {
            _attached=_target;_style=WinboxNative.GetStyle(_attached,-16);
            _extended=WinboxNative.GetStyle(_attached,-20);
            WinboxNative.GetWindowRect(_attached,out _bounds);
            SetEmbeddedStyles();
            SetParentChecked(_attached,_container);
            if(WinboxNative.GetAncestor(_attached,1)!=_container)
                throw new InvalidOperationException("Winbox не принял окно-контейнер.");
            Fit();WinboxNative.ShowWindow(_attached,5);
            WinboxNative.PostMessage(_attached,0x0128,new IntPtr(3),IntPtr.Zero);
            ClientDiagnostics.Event("winbox.embed.attached","hwnd",_attached.ToInt64(),"container",_container.ToInt64(),
                "original_style",_style.ToString("X8"),"original_exstyle",_extended.ToString("X8"));
            return true;
        }
        catch(Exception ex)
        {
            Detach(true);AttachFailed?.Invoke(ex);return false;
        }
    }

    private void SetEmbeddedStyles()
    {
        var style=(_style&~(0x80000000L|0x00C00000L|0x00040000L|0x00030000L|0x21000000L))|0x40000000L;
        WinboxNative.SetStyle(_attached,-16,style);
        WinboxNative.SetStyle(_attached,-20,_extended&~0x00040000L);
    }

    private static void SetParentChecked(IntPtr window,IntPtr parent)
    {
        WinboxNative.SetLastError(0);
        var previous=WinboxNative.SetParent(window,parent);
        var error=Marshal.GetLastWin32Error();
        if(previous==IntPtr.Zero&&error!=0)throw new Win32Exception(error);
    }

    internal bool Detach(bool show)
    {
        var window=_attached;
        if(window==IntPtr.Zero||!_owns(window))
        {
            _attached=IntPtr.Zero;_target=IntPtr.Zero;_lastFocus=IntPtr.Zero;return true;
        }
        try
        {
            ClientDiagnostics.Event("winbox.embed.detach.begin","hwnd",window.ToInt64(),
                "parent",WinboxNative.GetAncestor(window,1).ToInt64(),"style",WinboxNative.GetStyle(window,-16).ToString("X8"));
            SetParentChecked(window,IntPtr.Zero);
            // SetParent(NULL) can leave a WS_CHILD window parented to the desktop.
            // Restore top-level styles BEFORE checking the parent; GetParent also
            // reports owners, so use GA_PARENT instead.
            WinboxNative.SetStyle(window,-16,_style&~0x40000000L);
            WinboxNative.SetStyle(window,-20,_extended);
            var parent=WinboxNative.GetAncestor(window,1);
            if(parent!=IntPtr.Zero&&parent!=WinboxNative.GetDesktopWindow())
                throw new InvalidOperationException("Не удалось отделить окно Winbox от контейнера.");
            WinboxNative.SetWindowPos(window,IntPtr.Zero,_bounds.Left,_bounds.Top,
                Math.Max(500,_bounds.Right-_bounds.Left),Math.Max(350,_bounds.Bottom-_bounds.Top),0x0034);
            WinboxNative.PostMessage(window,0x0128,new IntPtr(3),IntPtr.Zero);
            WinboxNative.ShowWindow(window,show?9:0);
            ClientDiagnostics.Event("winbox.embed.detached","hwnd",window.ToInt64(),"visible",show,
                "parent",parent.ToInt64(),"style",WinboxNative.GetStyle(window,-16).ToString("X8"));
            _attached=IntPtr.Zero;_target=IntPtr.Zero;_lastFocus=IntPtr.Zero;
            return true;
        }
        catch(Exception ex)
        {
            ClientDiagnostics.Failure("winbox.embed.detach",ex);
            // Keep the original snapshot and return to the last usable mode.
            try
            {
                if(_container!=IntPtr.Zero&&WinboxNative.IsWindow(_container)&&_owns(window))
                {
                    SetEmbeddedStyles();SetParentChecked(window,_container);Fit();
                    WinboxNative.ShowWindow(window,5);
                    ClientDiagnostics.Event("winbox.embed.detach.rollback","hwnd",window.ToInt64(),"attached",IsAttached);
                }
            }
            catch(Exception rollback){ClientDiagnostics.Failure("winbox.embed.detach.rollback",rollback);}
            return false;
        }
    }

    private void Fit()
    {
        if(!IsAttached||_container==IntPtr.Zero)return;
        WinboxNative.GetClientRect(_container,out var bounds);
        WinboxNative.SetWindowPos(_attached,IntPtr.Zero,0,0,Math.Max(1,bounds.Right),Math.Max(1,bounds.Bottom),0x0034);
    }

    private bool IsInputTarget(IntPtr hwnd)=>hwnd!=IntPtr.Zero&&_owns(hwnd)&&
        (hwnd==_attached||WinboxNative.IsChild(_attached,hwnd))&&
        WinboxNative.IsWindowVisible(hwnd)&&WinboxNative.IsWindowEnabled(hwnd);

    private bool NativeInteractionOwnsInput(WinboxNative.GuiThreadInfo info)
    {
        // Native menus, combo drop-downs and mouse capture must keep their
        // input loop. Moving focus to WPF here can dismiss them immediately.
        const uint interactionFlags=0x0000001E;
        var activeOutside=info.Active!=IntPtr.Zero&&_owns(info.Active)&&
            info.Active!=_attached&&!WinboxNative.IsChild(_attached,info.Active);
        var focusOutside=info.Focus!=IntPtr.Zero&&_owns(info.Focus)&&!IsInputTarget(info.Focus);
        var busy=(info.Flags&interactionFlags)!=0||info.MenuOwner!=IntPtr.Zero||
            info.Capture!=IntPtr.Zero||info.MoveSize!=IntPtr.Zero||activeOutside||focusOutside;
        var signature=busy?(info.Flags&interactionFlags)+":"+info.MenuOwner+":"+info.Capture+
            ":"+info.MoveSize+":"+info.Active+":"+info.Focus:"";
        if(signature!=_nativeInteractionSignature)
        {
            _nativeInteractionSignature=signature;
            // Handles and mode flags only; never menu text or typed input.
            ClientDiagnostics.Event("winbox.input.native-interaction","suspended",busy,
                "flags",info.Flags&interactionFlags,"menu_owner",info.MenuOwner.ToInt64(),
                "capture",info.Capture.ToInt64(),"move_size",info.MoveSize.ToInt64(),
                "active",info.Active.ToInt64(),"focus",info.Focus.ToInt64());
        }
        return busy;
    }

    private IntPtr ResolveInputTarget()
    {
        if(!IsAttached)return IntPtr.Zero;
        var thread=WinboxNative.GetWindowThreadProcessId(_attached,out _);
        var info=new WinboxNative.GuiThreadInfo { Size=Marshal.SizeOf(typeof(WinboxNative.GuiThreadInfo)) };
        // Unknown native state is not permission to force focus.
        if(!WinboxNative.GetGUIThreadInfo(thread,ref info)||NativeInteractionOwnsInput(info))
            return IntPtr.Zero;
        if(IsInputTarget(info.Focus)){_lastFocus=info.Focus;return info.Focus;}
        return IsInputTarget(_lastFocus)?_lastFocus:_attached;
    }

    internal void RefreshInputState()
    {
        if(!IsAttached||!IsVisible)return;
        var thread=WinboxNative.GetWindowThreadProcessId(_attached,out _);
        var info=new WinboxNative.GuiThreadInfo { Size=Marshal.SizeOf(typeof(WinboxNative.GuiThreadInfo)) };
        if(!WinboxNative.GetGUIThreadInfo(thread,ref info))return;
        var nativeInteraction=NativeInteractionOwnsInput(info);
        var inside=IsInputTarget(info.Focus);
        if(inside&&!nativeInteraction)_lastFocus=info.Focus;
        var signature=info.Focus+":"+info.Active+":"+info.Caret+":"+IsKeyboardFocusWithin+
            ":"+(info.Flags&0x1E)+":"+info.MenuOwner+":"+info.Capture+":"+info.MoveSize;
        if(signature==_focusSignature)return;
        _focusSignature=signature;
        ClientDiagnostics.Event("winbox.input.focus","hwnd",_attached.ToInt64(),"thread",thread,
            "focus",info.Focus.ToInt64(),"active",info.Active.ToInt64(),"caret",info.Caret.ToInt64(),
            "inside",inside,"wpf_focus",IsKeyboardFocusWithin,"native_interaction",nativeInteraction,
            "flags",info.Flags&0x1E,"menu_owner",info.MenuOwner.ToInt64(),"capture",info.Capture.ToInt64(),
            "focus_class",inside?WinboxNative.WindowClass(info.Focus):"outside");
    }

    internal bool FocusInput()
    {
        if(!IsVisible||!IsAttached)return false;
        var target=ResolveInputTarget();if(!IsInputTarget(target))return false;
        WinboxNative.SetFocus(target);
        RefreshInputState();return true;
    }

    private void FilterKeyboardMessage(ref MSG message,ref bool handled)
    {
        if(handled||!IsVisible||!IsAttached||!IsKeyboardFocusWithin)return;
        var kind=message.message;
        if(kind!=0x0100&&kind!=0x0101&&kind!=0x0102&&kind!=0x0104&&kind!=0x0105&&kind!=0x0106)return;
        // Messages already destined for Winbox must not be duplicated.
        if(_owns(message.hwnd))return;
        if(WinboxNative.GetForegroundWindow()!=WinboxNative.GetAncestor(_container,2))return;
        var target=ResolveInputTarget();if(!IsInputTarget(target))return;
        if(!WinboxNative.PostMessage(target,(uint)kind,message.wParam,message.lParam))return;
        handled=true;
        var count=++_forwardedKeys;
        // No virtual-key values, characters, command text or passwords are logged.
        if(count==1||(count&(count-1))==0)
            ClientDiagnostics.Event("winbox.input.forwarded","target",target.ToInt64(),"messages",count);
    }

    protected override IntPtr WndProc(IntPtr hwnd,int message,IntPtr wParam,IntPtr lParam,ref bool handled)
    {
        if(message==0x0021&&IsAttached)
        {
            // Do not reactivate the host during a native popup/capture loop.
            // MA_NOACTIVATE preserves the click without stealing activation.
            if(!IsInputTarget(ResolveInputTarget()))
            {
                handled=true;return new IntPtr(3);
            }
            // The click can open a menu before this queued callback runs.
            // Recheck BEFORE Keyboard.Focus: a later SetFocus guard is too late.
            Dispatcher.BeginInvoke(new Action(()=>
            {
                if(!IsAttached||!IsVisible||
                    WinboxNative.GetForegroundWindow()!=WinboxNative.GetAncestor(_container,2)||
                    !IsInputTarget(ResolveInputTarget()))return;
                Keyboard.Focus(this);FocusInput();
            }),System.Windows.Threading.DispatcherPriority.Input);
            handled=true;return new IntPtr(1);
        }
        return base.WndProc(hwnd,message,wParam,lParam,ref handled);
    }

    protected override void OnGotKeyboardFocus(KeyboardFocusChangedEventArgs e)
    {
        base.OnGotKeyboardFocus(e);FocusInput();
    }
    protected override void OnWindowPositionChanged(Rect bounds){base.OnWindowPositionChanged(bounds);Fit();}
    protected override bool TabIntoCore(TraversalRequest request)=>FocusInput();
}
