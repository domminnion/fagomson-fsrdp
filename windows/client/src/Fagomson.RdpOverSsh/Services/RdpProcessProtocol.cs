using System;
using System.ComponentModel;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Interop;
using Newtonsoft.Json;

namespace Fagomson.RdpOverSsh.Services;

internal sealed class RdpProcessMessage
{
    public int Version { get; set; }=1;
    public string Kind { get; set; }="";
    public string Bootstrap { get; set; }="";
    public long ParentHandle { get; set; }
    public int Width { get; set; }
    public int Height { get; set; }
    public int ManagerReferenceWidth { get; set; }
    public int ManagerReferenceHeight { get; set; }
    public bool Visible { get; set; }
    public bool Expanded { get; set; }
    public bool Standalone { get; set; }
    public bool FullScreen { get; set; }
    public bool CaptureEscape { get; set; }
    public int Zoom { get; set; }
    public string RemoteOs { get; set; }="unknown";
    public string State { get; set; }="";
    public string Status { get; set; }="";
    public string Error { get; set; }="";
    public long UiAgeMilliseconds { get; set; }
    public bool ModalDialog { get; set; }
    public int Key { get; set; }
    public int Modifiers { get; set; }
    public bool CreateOnly { get; set; }
    public long WindowHandle { get; set; }
    public int Connected { get; set; }
}

internal sealed class RdpProcessChannel : IDisposable
{
    private const int MaximumFrame=1024*1024;
    private readonly PipeStream _pipe;
    private readonly SemaphoreSlim _writeGate=new SemaphoreSlim(1,1);
    private readonly CancellationTokenSource _stop=new CancellationTokenSource();
    internal RdpProcessChannel(PipeStream pipe){_pipe=pipe;}

    internal async Task SendAsync(RdpProcessMessage message)
    {
        var bytes=Encoding.UTF8.GetBytes(JsonConvert.SerializeObject(message,Formatting.None));
        if(bytes.Length>MaximumFrame)throw new InvalidDataException("RDP frame limit exceeded.");
        await _writeGate.WaitAsync(_stop.Token).ConfigureAwait(false);
        try
        {
            var length=BitConverter.GetBytes(bytes.Length);
            await _pipe.WriteAsync(length,0,length.Length,_stop.Token).ConfigureAwait(false);
            await _pipe.WriteAsync(bytes,0,bytes.Length,_stop.Token).ConfigureAwait(false);
            await _pipe.FlushAsync(_stop.Token).ConfigureAwait(false);
        }
        finally{_writeGate.Release();Array.Clear(bytes,0,bytes.Length);}
    }

    internal async Task<RdpProcessMessage?> ReadAsync()
    {
        var prefix=new byte[4];
        if(!await ReadExactlyAsync(prefix,true).ConfigureAwait(false))return null;
        var count=BitConverter.ToInt32(prefix,0);
        if(count<=0||count>MaximumFrame)throw new InvalidDataException("Invalid RDP frame size.");
        var bytes=new byte[count];
        try
        {
            await ReadExactlyAsync(bytes,false).ConfigureAwait(false);
            var message=JsonConvert.DeserializeObject<RdpProcessMessage>(Encoding.UTF8.GetString(bytes),
                new JsonSerializerSettings{TypeNameHandling=TypeNameHandling.None,MaxDepth=16});
            if(message==null||message.Version!=1)throw new InvalidDataException("RDP protocol mismatch.");
            return message;
        }
        finally{Array.Clear(bytes,0,bytes.Length);}
    }

    private async Task<bool> ReadExactlyAsync(byte[] bytes,bool allowEof)
    {
        var offset=0;
        while(offset<bytes.Length)
        {
            var count=await _pipe.ReadAsync(bytes,offset,bytes.Length-offset,_stop.Token).ConfigureAwait(false);
            if(count==0)
            {
                if(offset==0&&allowEof)return false;
                throw new EndOfStreamException("RDP channel ended inside a frame.");
            }
            offset+=count;
        }
        return true;
    }

    internal static string Protect(StandaloneRdpRequest request,string pipeName)
    {
        var bytes=Encoding.UTF8.GetBytes(JsonConvert.SerializeObject(request,Formatting.None));
        try{return Convert.ToBase64String(ProtectedData.Protect(bytes,Encoding.UTF8.GetBytes(pipeName),DataProtectionScope.CurrentUser));}
        finally{Array.Clear(bytes,0,bytes.Length);}
    }

    internal static StandaloneRdpRequest Unprotect(string encoded,string pipeName)
    {
        var bytes=ProtectedData.Unprotect(Convert.FromBase64String(encoded),Encoding.UTF8.GetBytes(pipeName),DataProtectionScope.CurrentUser);
        try
        {
            var request=JsonConvert.DeserializeObject<StandaloneRdpRequest>(Encoding.UTF8.GetString(bytes),
                new JsonSerializerSettings{TypeNameHandling=TypeNameHandling.None,MaxDepth=16});
            if(request==null||request.FormatVersion!=1||request.ExpiresUtc<DateTime.UtcNow
                ||request.ExpiresUtc>DateTime.UtcNow.AddMinutes(3)||request.Host.Length==0||request.Host.Length>1024
                ||request.Port<1||request.Port>65535||request.ProfileId.Length==0)
                throw new InvalidDataException("Invalid RDP bootstrap.");
            return request;
        }
        finally{Array.Clear(bytes,0,bytes.Length);}
    }

    public void Dispose(){_stop.Cancel();_pipe.Dispose();}
}

internal static class RdpProcessNative
{
    [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe,out uint pid);
    [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe,out uint pid);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window,out uint pid);
    [DllImport("user32.dll",SetLastError=true)] private static extern IntPtr SetParent(IntPtr child,IntPtr parent);
    [DllImport("user32.dll")] private static extern IntPtr GetParent(IntPtr child);
    [DllImport("user32.dll",EntryPoint="GetWindowLongW")] private static extern int GetWindowLong32(IntPtr window,int index);
    [DllImport("user32.dll",EntryPoint="SetWindowLongW")] private static extern int SetWindowLong32(IntPtr window,int index,int value);
    [DllImport("user32.dll",EntryPoint="GetWindowLongPtrW")] private static extern IntPtr GetWindowLong64(IntPtr window,int index);
    [DllImport("user32.dll",EntryPoint="SetWindowLongPtrW")] private static extern IntPtr SetWindowLong64(IntPtr window,int index,IntPtr value);
    [DllImport("user32.dll",SetLastError=true)] private static extern bool SetWindowPos(IntPtr window,IntPtr after,int x,int y,int width,int height,uint flags);
    [DllImport("user32.dll")] private static extern bool ShowWindow(IntPtr window,int command);
    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] private static extern IntPtr GetAncestor(IntPtr window,uint flags);
    [DllImport("user32.dll")] private static extern IntPtr GetLastActivePopup(IntPtr window);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] private static extern bool IsChild(IntPtr parent,IntPtr child);

    internal static void AttachWorkerWindow(IntPtr child,IntPtr parent,int expectedParent)
    {
        GetWindowThreadProcessId(parent,out var parentPid);
        GetWindowThreadProcessId(child,out var childPid);
        if(parentPid!=(uint)expectedParent||childPid!=(uint)System.Diagnostics.Process.GetCurrentProcess().Id)
            throw new InvalidOperationException("RDP window ownership mismatch.");
        var style=IntPtr.Size==8?GetWindowLong64(child,-16).ToInt64():GetWindowLong32(child,-16);
        style=(style&~0x80C40000L)|0x46000000L; // Child, clipped siblings/children; no popup/caption/frame.
        if(IntPtr.Size==8)SetWindowLong64(child,-16,new IntPtr(style));
        else SetWindowLong32(child,-16,unchecked((int)style));
        SetParent(child,parent);
        if(GetParent(child)!=parent)throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    // Called only by the worker on its own window. The manager never synchronously
    // sends a window message, a resize, or a COM call into a potentially stuck worker.
    internal static void PresentWorkerWindow(IntPtr window,RdpProcessMessage message)
    {
        if(!SetWindowPos(window,IntPtr.Zero,0,0,Math.Max(1,Math.Min(32768,message.Width)),
            Math.Max(1,Math.Min(32768,message.Height)),0x0034))throw new Win32Exception(Marshal.GetLastWin32Error());
        ShowWindow(window,message.Visible?4:0);
    }

    internal static bool HasModalDialog(IntPtr window)
    {
        if(window==IntPtr.Zero)return false;
        var popup=GetLastActivePopup(window);
        return popup!=IntPtr.Zero&&popup!=window&&IsWindowVisible(popup);
    }

    internal static bool IsOwnerActive(Window owner)
    {
        if(owner.IsActive)return true;
        var handle=new WindowInteropHelper(owner).Handle;
        var foreground=GetForegroundWindow();
        return handle!=IntPtr.Zero&&foreground!=IntPtr.Zero
            &&(foreground==handle||GetAncestor(foreground,2)==handle||IsChild(handle,foreground));
    }
}
