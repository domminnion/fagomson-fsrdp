using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace Fagomson.RdpOverSsh.Services;

// An unnamed job tracks ONLY this launch and its descendants. No kill-on-close,
// global process-name search, password argument or elevation is used.
internal sealed class WinboxProcess : IDisposable
{
    private IntPtr _job;
    internal int RootPid { get; private set; }
    internal bool EmbeddingSupported { get; private set; }

    internal static WinboxProcess Start(string path,string address)
    {
        var owner=new WinboxProcess();
        owner.EmbeddingSupported=FileVersionInfo.GetVersionInfo(path).FileMajorPart==3;
        owner._job=WinboxNative.CreateJobObject(IntPtr.Zero,null);
        if(owner._job==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());
        var startup=new WinboxNative.StartupInfo { Size=Marshal.SizeOf(typeof(WinboxNative.StartupInfo)) };
        WinboxNative.ProcessInfo process=default;
        var resumed=false;
        try
        {
            // Assign the process before it can spawn a replacement connection window.
            if(!WinboxNative.CreateProcess(path,new StringBuilder("\""+path+"\" "+address),
                IntPtr.Zero,IntPtr.Zero,false,4,IntPtr.Zero,Path.GetDirectoryName(path),ref startup,out process))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if(!WinboxNative.AssignProcessToJobObject(owner._job,process.Process))
                throw new Win32Exception(Marshal.GetLastWin32Error(),"Не удалось изолировать экземпляр Winbox. Запуск остановлен до открытия программы.");
            if(WinboxNative.ResumeThread(process.Thread)==uint.MaxValue)
                throw new Win32Exception(Marshal.GetLastWin32Error());
            resumed=true;owner.RootPid=(int)process.ProcessId;
            ClientDiagnostics.Event("winbox.process.start","pid",owner.RootPid,"version3",owner.EmbeddingSupported,"endpoint",address);
            return owner;
        }
        catch
        {
            // Only a newly created, still suspended process may be terminated.
            if(!resumed&&process.Process!=IntPtr.Zero)WinboxNative.TerminateProcess(process.Process,1);
            owner.Dispose();throw;
        }
        finally
        {
            if(process.Thread!=IntPtr.Zero)WinboxNative.CloseHandle(process.Thread);
            if(process.Process!=IntPtr.Zero)WinboxNative.CloseHandle(process.Process);
        }
    }

    internal HashSet<uint> ProcessIds()
    {
        if(_job==IntPtr.Zero)return new HashSet<uint>();
        for(var capacity=16;capacity<=4096;capacity*=2)
        {
            var size=8+capacity*IntPtr.Size;var buffer=Marshal.AllocHGlobal(size);
            try
            {
                if(!WinboxNative.QueryInformationJobObject(_job,3,buffer,(uint)size,out _))
                {
                    var error=Marshal.GetLastWin32Error();
                    if(error==234)continue;
                    throw new Win32Exception(error);
                }
                var assigned=Marshal.ReadInt32(buffer);var count=Marshal.ReadInt32(buffer,4);
                if(assigned>capacity||count>capacity)continue;
                var ids=new HashSet<uint>();
                for(var i=0;i<count;i++)ids.Add(unchecked((uint)Marshal.ReadIntPtr(buffer,8+i*IntPtr.Size).ToInt64()));
                return ids;
            }
            finally{Marshal.FreeHGlobal(buffer);}
        }
        throw new InvalidOperationException("Превышен предел отслеживаемых процессов Winbox.");
    }

    internal bool IsWinboxProcess(uint pid)
    {
        var process=WinboxNative.OpenProcess(0x1000,false,pid);
        if(process==IntPtr.Zero)return false;
        try
        {
            if(_job==IntPtr.Zero||!WinboxNative.IsProcessInJob(process,_job,out var member)||!member)return false;
            var path=new StringBuilder(32768);var size=(uint)path.Capacity;
            if(!WinboxNative.QueryFullProcessImageName(process,0,path,ref size))return false;
            var name=Path.GetFileName(path.ToString());
            return name.Equals("winbox64.exe",StringComparison.OrdinalIgnoreCase)||name.Equals("winbox.exe",StringComparison.OrdinalIgnoreCase);
        }
        finally{WinboxNative.CloseHandle(process);}
    }
    internal bool OwnsWindow(IntPtr hwnd)
    {
        return hwnd!=IntPtr.Zero&&WinboxNative.IsWindow(hwnd)&&
            WinboxNative.GetWindowThreadProcessId(hwnd,out var pid)!=0&&IsWinboxProcess(pid);
    }
    internal List<IntPtr> Windows()
    {
        var ids=ProcessIds();var windows=new List<IntPtr>();
        WinboxNative.EnumWindows((hwnd,unused)=>
        {
            WinboxNative.GetWindowThreadProcessId(hwnd,out var pid);
            if(ids.Contains(pid)&&OwnsWindow(hwnd))windows.Add(hwnd);
            return true;
        },IntPtr.Zero);
        return windows;
    }
    internal bool HasProcesses()=>ProcessIds().Any(IsWinboxProcess);
    internal void RequestClose(IntPtr mainWindow=default)
    {
        foreach(var hwnd in Windows().Concat(new[]{mainWindow}).Distinct().Where(OwnsWindow))
            WinboxNative.PostMessage(hwnd,0x0010,IntPtr.Zero,IntPtr.Zero);
        ClientDiagnostics.Event("winbox.process.close-request","pid",RootPid);
    }
    public void Dispose()
    {
        var job=Interlocked.Exchange(ref _job,IntPtr.Zero);
        if(job!=IntPtr.Zero)WinboxNative.CloseHandle(job);
    }
}

internal static class WinboxNative
{
    [StructLayout(LayoutKind.Sequential)] internal struct Rect { public int Left,Top,Right,Bottom; }
    [StructLayout(LayoutKind.Sequential)] internal struct StartupInfo
    {
        public int Size;public IntPtr Reserved,Desktop,Title;
        public int X,Y,Width,Height,CountX,CountY,Fill,Flags;
        public short ShowWindow,ReservedSize;public IntPtr ReservedData,Input,Output,Error;
    }
    [StructLayout(LayoutKind.Sequential)] internal struct ProcessInfo { public IntPtr Process,Thread;public uint ProcessId,ThreadId; }
    internal delegate bool WindowCallback(IntPtr hwnd,IntPtr state);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] internal static extern IntPtr CreateJobObject(IntPtr attributes,string? name);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] internal static extern bool CreateProcess(string application,StringBuilder command,IntPtr processAttributes,IntPtr threadAttributes,bool inherit,uint flags,IntPtr environment,string? directory,ref StartupInfo startup,out ProcessInfo process);
    [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
    [DllImport("kernel32.dll",SetLastError=true)] internal static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll")] internal static extern bool TerminateProcess(IntPtr process,uint code);
    [DllImport("kernel32.dll")] internal static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool QueryInformationJobObject(IntPtr job,int kind,IntPtr buffer,uint size,out uint returned);
    [DllImport("kernel32.dll",SetLastError=true)] internal static extern IntPtr OpenProcess(uint access,bool inherit,uint pid);
    [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool IsProcessInJob(IntPtr process,IntPtr job,out bool member);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] internal static extern bool QueryFullProcessImageName(IntPtr process,uint flags,StringBuilder path,ref uint size);
    [DllImport("kernel32.dll")] internal static extern void SetLastError(uint error);
    [DllImport("user32.dll")] internal static extern bool EnumWindows(WindowCallback callback,IntPtr state);
    [DllImport("user32.dll")] internal static extern bool IsWindow(IntPtr hwnd);
    [DllImport("user32.dll")] internal static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] internal static extern uint GetWindowThreadProcessId(IntPtr hwnd,out uint pid);
    [DllImport("user32.dll")] internal static extern IntPtr GetWindow(IntPtr hwnd,uint command);
    [DllImport("user32.dll")] internal static extern IntPtr GetParent(IntPtr hwnd);
    [DllImport("user32.dll",SetLastError=true)] internal static extern IntPtr SetParent(IntPtr hwnd,IntPtr parent);
    [DllImport("user32.dll",EntryPoint="GetWindowLongW")] private static extern int GetLong32(IntPtr hwnd,int index);
    [DllImport("user32.dll",EntryPoint="GetWindowLongPtrW")] private static extern IntPtr GetLong64(IntPtr hwnd,int index);
    [DllImport("user32.dll",EntryPoint="SetWindowLongW",SetLastError=true)] private static extern int SetLong32(IntPtr hwnd,int index,int value);
    [DllImport("user32.dll",EntryPoint="SetWindowLongPtrW",SetLastError=true)] private static extern IntPtr SetLong64(IntPtr hwnd,int index,IntPtr value);
    internal static long GetStyle(IntPtr hwnd,int index)=>IntPtr.Size==8?GetLong64(hwnd,index).ToInt64():GetLong32(hwnd,index);
    internal static void SetStyle(IntPtr hwnd,int index,long value)
    {
        SetLastError(0);
        var previous=IntPtr.Size==8?SetLong64(hwnd,index,new IntPtr(value)).ToInt64():SetLong32(hwnd,index,unchecked((int)value));
        var error=Marshal.GetLastWin32Error();if(previous==0&&error!=0)throw new Win32Exception(error);
    }
    [DllImport("user32.dll",CharSet=CharSet.Unicode,SetLastError=true)] internal static extern IntPtr CreateWindowEx(uint ex,string className,string title,uint style,int x,int y,int width,int height,IntPtr parent,IntPtr menu,IntPtr instance,IntPtr data);
    [DllImport("user32.dll")] internal static extern bool DestroyWindow(IntPtr hwnd);
    [DllImport("user32.dll")] internal static extern bool GetWindowRect(IntPtr hwnd,out Rect rect);
    [DllImport("user32.dll")] internal static extern bool GetClientRect(IntPtr hwnd,out Rect rect);
    [DllImport("user32.dll")] internal static extern bool SetWindowPos(IntPtr hwnd,IntPtr after,int x,int y,int width,int height,uint flags);
    [DllImport("user32.dll")] internal static extern bool ShowWindow(IntPtr hwnd,int command);
    [DllImport("user32.dll")] internal static extern bool SetForegroundWindow(IntPtr hwnd);
    [DllImport("user32.dll")] internal static extern IntPtr SetFocus(IntPtr hwnd);
    [DllImport("user32.dll")] internal static extern bool PostMessage(IntPtr hwnd,uint message,IntPtr wParam,IntPtr lParam);

    [StructLayout(LayoutKind.Sequential)] internal struct GuiThreadInfo
    {
        public int Size;public uint Flags;
        public IntPtr Active,Focus,Capture,MenuOwner,MoveSize,Caret;
        public Rect CaretBounds;
    }
    [DllImport("user32.dll")] internal static extern IntPtr GetAncestor(IntPtr hwnd,uint flags);
    [DllImport("user32.dll")] internal static extern IntPtr GetDesktopWindow();
    [DllImport("user32.dll")] internal static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] internal static extern bool IsChild(IntPtr parent,IntPtr child);
    [DllImport("user32.dll")] internal static extern bool IsWindowEnabled(IntPtr hwnd);
    [DllImport("user32.dll",SetLastError=true)] internal static extern bool GetGUIThreadInfo(uint thread,ref GuiThreadInfo info);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] private static extern int GetClassName(IntPtr hwnd,StringBuilder name,int capacity);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] private static extern int GetWindowText(IntPtr hwnd,StringBuilder text,int capacity);
    internal static string WindowClass(IntPtr hwnd)
    {
        var text=new StringBuilder(128);GetClassName(hwnd,text,text.Capacity);return text.ToString();
    }
    internal static string WindowTitle(IntPtr hwnd)
    {
        var text=new StringBuilder(512);GetWindowText(hwnd,text,text.Capacity);return text.ToString();
    }
}
