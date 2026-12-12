using System;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace Fagomson.RdpOverSsh.Services;

internal static class WindowActivation
{
    internal static void AllowForegroundActivation(int processId)
        => AllowSetForegroundWindow((uint)processId);

    internal static bool RestoreMinimized(Window window)
    {
        var handle = new WindowInteropHelper(window).Handle;
        if (handle == IntPtr.Zero || !IsIconic(handle) || !IsWindowEnabled(handle)) return false;
        ShowWindow(handle, 9); // SW_RESTORE uses the window's previous placement.
        return true;
    }

    internal static void RestoreAndActivate(Window window)
    {
        Restore(window);
        var handle=new WindowInteropHelper(window).Handle;
        if(handle!=IntPtr.Zero&&!IsWindowEnabled(handle))
        {
            var dialog=FindEnabledDialog(window);
            if(dialog!=null)
            {
                window=dialog;
                Restore(window);
            }
            else
            {
                var popup=handle;
                for(var depth=0;depth<16;depth++)
                {
                    var next=GetLastActivePopup(popup);
                    if(next==IntPtr.Zero||next==popup)break;
                    popup=next;
                    if(IsWindowVisible(popup)&&IsWindowEnabled(popup))
                    {
                        if(IsIconic(popup))ShowWindow(popup,9);
                        SetForegroundWindow(popup);
                        return;
                    }
                }
            }
        }

        window.Activate();
        var wasTopmost=window.Topmost;
        window.Topmost=true;
        window.Topmost=wasTopmost;
        window.Focus();
    }

    private static void Restore(Window window)
    {
        if(!window.IsVisible)window.Show();
        if(window.WindowState==WindowState.Minimized)window.WindowState=WindowState.Normal;
    }

    private static Window? FindEnabledDialog(Window owner)
    {
        foreach(var child in owner.OwnedWindows.Cast<Window>().Reverse())
        {
            var nested=FindEnabledDialog(child);
            if(nested!=null)return nested;
            var handle=new WindowInteropHelper(child).Handle;
            if(child.IsVisible&&child.IsEnabled&&handle!=IntPtr.Zero&&IsWindowEnabled(handle))return child;
        }
        return null;
    }

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowEnabled(IntPtr window);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowVisible(IntPtr window);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsIconic(IntPtr window);

    [DllImport("user32.dll")]
    private static extern IntPtr GetLastActivePopup(IntPtr window);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ShowWindow(IntPtr window,int command);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(IntPtr window);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AllowSetForegroundWindow(uint processId);
}
