using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

public static class RdpLauncher
{
    private const int SwRestore=9;

    public static Process Start(int localPort, ConnectionProfile profile)
    {
        return Start("127.0.0.1",localPort,profile);
    }

    public static Process Start(string host,int port,ConnectionProfile profile)
    {
        // Keep the existing process contract for SSH tunnel/session ownership.
        // A known Windows 7 target retains its established system-client path.
        var serverHint=profile.DetectedServerType.Replace(" ","");
        if(serverHint.IndexOf("Windows7",StringComparison.OrdinalIgnoreCase)>=0
            ||serverHint.IndexOf("Win7",StringComparison.OrdinalIgnoreCase)>=0)
            return StartSystemClient(host,port,profile);
        try{return StandaloneRdpSession.Start(host,port,profile);}
        catch(Exception error)
        {
            ClientDiagnostics.Event("rdp.standalone.launch.fallback","profile_id",profile.Id,
                "type",error.GetType().FullName,"hresult",error.HResult,"backend","mstsc");
            return StartSystemClient(host,port,profile);
        }
    }

    private static Process StartSystemClient(string host,int port,ConnectionProfile profile)
    {
        var directory = Path.Combine(Path.GetTempPath(), ProductIdentity.Name, "RemoteDesktop"); Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "session-" + Guid.NewGuid().ToString("N") + ".rdp");
        var promptForCredentials=string.IsNullOrEmpty(profile.EffectiveRdpPassword);
        var lines = new List<string> { "full address:s:" + FormatEndpoint(host,port), "use redirection server name:i:1", "screen mode id:i:" + (profile.FullScreen ? 2 : 1), "redirectclipboard:i:" + (profile.RedirectClipboard ? 1 : 0), "redirectprinters:i:" + (profile.RedirectPrinters ? 1 : 0), "redirectsmartcards:i:" + (profile.RedirectSmartCards ? 1 : 0), "audiomode:i:" + Math.Max(0,Math.Min(2,profile.RdpAudioMode)), "autoreconnection enabled:i:" + (profile.AutoReconnectRdp ? 1 : 0), "authentication level:i:0", "enablecredsspsupport:i:1", "prompt for credentials:i:" + (promptForCredentials ? 1 : 0), "prompt for credentials on client:i:" + (promptForCredentials ? 1 : 0), "promptcredentialonce:i:0" };
        lines.Add("audiocapturemode:i:"+(profile.RedirectMicrophone?1:0));
        RdpDisplaySettings.AppendStandaloneSettings(lines,profile.FullScreen,profile.Id);
        ClientDiagnostics.Event("rdp.microphone.redirect","profile_id",profile.Id,"mode","external","requested",profile.RedirectMicrophone);
        var identity=RdpCredentialIdentity.Parse(profile.EffectiveRdpUsername);
        var mstscUserName=identity.Domain=="."?identity.UserName:identity.QualifiedName;
        var mstscDomain=identity.Domain=="."?"":identity.Domain;
        if(identity.HasValue)
        {
            lines.Add("username:s:"+mstscUserName);
            lines.Add("domain:s:"+mstscDomain);
        }
        RdpCredentialLease? credentialLease=null;
        if(!string.IsNullOrEmpty(profile.EffectiveRdpPassword)&&identity.HasValue)
        {
            try{credentialLease=RdpCredentialLease.Create(host,port,mstscUserName,profile.EffectiveRdpPassword);}
            catch(System.ComponentModel.Win32Exception)
            {
                lines.Add("password 51:b:"+CredentialProtector.ToRdpPasswordBlob(profile.EffectiveRdpPassword));
            }
        }
        else if(!string.IsNullOrEmpty(profile.EffectiveRdpPassword))
            lines.Add("password 51:b:"+CredentialProtector.ToRdpPasswordBlob(profile.EffectiveRdpPassword));
        File.WriteAllLines(path, lines.ToArray(),Encoding.Unicode);
        Process? process;
        try{process=Process.Start(new ProcessStartInfo { FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "mstsc.exe"), Arguments = "\"" + path + "\"", UseShellExecute = true });}
        catch{credentialLease?.Dispose();throw;}
        if(process==null)
        {
            credentialLease?.Dispose();
            throw new InvalidOperationException("Не удалось запустить удалённый рабочий стол.");
        }
        if(credentialLease!=null)_=ReleaseCredentialsAfterHandshakeAsync(credentialLease);
        process.EnableRaisingEvents = true; process.Exited += delegate { try { File.Delete(path); } catch { } };
        return process;
    }

    private static string FormatEndpoint(string host,int port)
    {
        var value=host.Trim();if(value.Contains(':')&&!value.StartsWith("[",StringComparison.Ordinal))value="["+value+"]";
        return value+":"+port;
    }

    public static void CleanupStaleFiles()
    {
        StandaloneRdpSession.CleanupStaleRequests();
        try
        {
            var directory=Path.Combine(Path.GetTempPath(),ProductIdentity.Name,"RemoteDesktop");
            if(!Directory.Exists(directory))return;
            foreach(var path in Directory.EnumerateFiles(directory,"session-*.rdp"))
            {
                try{if(File.GetLastWriteTimeUtc(path)<DateTime.UtcNow.AddHours(-24))File.Delete(path);}catch{}
            }
        }
        catch{}
    }

    private static async Task ReleaseCredentialsAfterHandshakeAsync(RdpCredentialLease credentialLease)
    {
        try{await Task.Delay(TimeSpan.FromSeconds(30));}
        finally{credentialLease.Dispose();}
    }

    public static async Task StopAsync(Process? process)
    {
        if (process == null) return;
        try
        {
            await StopOwnedProcessAsync(process);
        }
        catch { }
        finally { process.Dispose(); }
    }

    internal static async Task<bool> StopOwnedProcessAsync(Process process)
    {
        if (process.HasExited) return true;
        process.CloseMainWindow();
        if (await Task.Run(() => process.WaitForExit(1200))) return true;
        if (!process.HasExited) process.Kill();
        return await Task.Run(() => process.WaitForExit(1200));
    }

    public static void StopImmediately(Process? process)
    {
        if(process==null)return;
        try
        {
            if(!process.HasExited)process.Kill();
        }
        catch{}
        finally{try{process.Dispose();}catch{}}
    }

    internal static bool ShouldRetainWindowlessProcess(bool hasExited, bool hasWindow, TimeSpan age) =>
        !hasExited && (hasWindow || age < TimeSpan.FromSeconds(60));

    public static bool IsRunningOrStarting(Process? process)
    {
        if(process==null)return false;
        try
        {
            process.Refresh();
            return ShouldRetainWindowlessProcess(process.HasExited, process.MainWindowHandle!=IntPtr.Zero,
                DateTime.UtcNow-process.StartTime.ToUniversalTime());
        }
        catch{return false;}
    }

    public static bool Restore(Process? process)
    {
        if(process==null)return false;
        try
        {
            if(process.HasExited)return false;
            process.Refresh();
            var handle=process.MainWindowHandle;
            if(handle==IntPtr.Zero)return false;
            ShowWindowAsync(handle,SwRestore);
            SetForegroundWindow(handle);
            return true;
        }
        catch{return false;}
    }

    [DllImport("user32.dll")]
    private static extern bool ShowWindowAsync(IntPtr hWnd,int nCmdShow);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);
}
