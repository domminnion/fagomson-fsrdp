using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Fagomson.RdpOverSsh.Models;
using Newtonsoft.Json;

namespace Fagomson.RdpOverSsh.Services;

internal sealed class StandaloneRdpRequest
{
    public int FormatVersion { get; set; }=1;
    public string RequestId { get; set; }=Guid.NewGuid().ToString("N");
    public DateTime ExpiresUtc { get; set; }
    public int ParentProcessId { get; set; }
    public long ParentStartUtcTicks { get; set; }
    public string ProfileId { get; set; }="";
    public string ProfileName { get; set; }="";
    public string Host { get; set; }="";
    public int Port { get; set; }
    public string Username { get; set; }="";
    public string Password { get; set; }="";
    public bool FullScreen { get; set; }
    public bool RedirectClipboard { get; set; }
    public bool RedirectMicrophone { get; set; }
    public bool RedirectPrinters { get; set; }
    public bool RedirectSmartCards { get; set; }
    public int AudioMode { get; set; }
    public bool AutoReconnect { get; set; }
    public ConnectionTransportMode OriginalTransport { get; set; }

    internal ConnectionProfile CreateDesktopProfile()=>new ConnectionProfile
    {
        Id=ProfileId,
        Name=ProfileName,
        TransportMode=ConnectionTransportMode.DirectRdp,
        RdpUsername=Username,
        RdpPassword=Password,
        UseSshCredentialsForRdp=false,
        FullScreen=FullScreen,
        RedirectClipboard=RedirectClipboard,
        RedirectMicrophone=RedirectMicrophone,
        RedirectPrinters=RedirectPrinters,
        RedirectSmartCards=RedirectSmartCards,
        RdpAudioMode=Math.Max(0,Math.Min(2,AudioMode)),
        AutoReconnectRdp=AutoReconnect
    };
}

internal static class StandaloneRdpSession
{
    internal const string LaunchArgument="--standalone-rdp";
    private const int MaximumRequestBytes=1024*1024;
    private static readonly byte[] Entropy=Encoding.UTF8.GetBytes("FSRDP standalone RDP bootstrap v1");
    private static string RequestDirectory=>Path.Combine(Path.GetTempPath(),ProductIdentity.Name,"RemoteDesktop");

    internal static Process Start(string host,int port,ConnectionProfile profile)
    {
        using var parent=Process.GetCurrentProcess();
        var request=new StandaloneRdpRequest
        {
            ExpiresUtc=DateTime.UtcNow.AddMinutes(2),
            ParentProcessId=parent.Id,
            ParentStartUtcTicks=parent.StartTime.ToUniversalTime().Ticks,
            ProfileId=profile.Id,
            ProfileName=profile.Name,
            Host=host,
            Port=port,
            Username=profile.EffectiveRdpUsername,
            Password=profile.EffectiveRdpPassword,
            FullScreen=profile.FullScreen,
            RedirectClipboard=profile.RedirectClipboard,
            RedirectMicrophone=profile.RedirectMicrophone,
            RedirectPrinters=profile.RedirectPrinters,
            RedirectSmartCards=profile.RedirectSmartCards,
            AudioMode=profile.RdpAudioMode,
            AutoReconnect=profile.AutoReconnectRdp,
            OriginalTransport=profile.TransportMode
        };
        Directory.CreateDirectory(RequestDirectory);
        var path=Path.Combine(RequestDirectory,"standalone-"+request.RequestId+".bin");
        var plaintext=Encoding.UTF8.GetBytes(JsonConvert.SerializeObject(request,Formatting.None));
        try
        {
            var protectedBytes=ProtectedData.Protect(plaintext,Entropy,DataProtectionScope.CurrentUser);
            using(var stream=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                stream.Write(protectedBytes,0,protectedBytes.Length);
            var executable=typeof(StandaloneRdpSession).Assembly.Location;
            var process=Process.Start(new ProcessStartInfo
            {
                FileName=executable,
                Arguments=LaunchArgument+" \""+path+"\"",
                WorkingDirectory=AppDomain.CurrentDomain.BaseDirectory,
                UseShellExecute=false,
                CreateNoWindow=true
            });
            if(process==null)throw new InvalidOperationException("The standalone RDP process did not start.");
            process.EnableRaisingEvents=true;
            process.Exited+=delegate{DeleteRequest(path);};
            ClientDiagnostics.Event("rdp.standalone.launch","profile_id",profile.Id,
                "session_id",request.RequestId,"child_pid",process.Id,"backend","activex",
                "transport",profile.TransportMode,"full_screen",profile.FullScreen,
                "dynamic_resolution","controller","desktop_scale_requested",100,
                "credentials_on_command_line",false,"bootstrap_protected","DPAPI-current-user");
            return process;
        }
        catch
        {
            DeleteRequest(path);
            throw;
        }
        finally{Array.Clear(plaintext,0,plaintext.Length);}
    }

    internal static StandaloneRdpRequest ReadAndConsume(string argument)
    {
        var path=Path.GetFullPath(argument);
        if(!string.Equals(Path.GetDirectoryName(path),Path.GetFullPath(RequestDirectory),
                StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("The RDP bootstrap is outside its temporary directory.");
        var name=Path.GetFileName(path);
        if(!name.StartsWith("standalone-",StringComparison.OrdinalIgnoreCase)
            ||!name.EndsWith(".bin",StringComparison.OrdinalIgnoreCase)
            ||name.Length!=47
            ||!Guid.TryParseExact(name.Substring(11,32),"N",out var requestId))
            throw new ArgumentException("Invalid RDP bootstrap name.");

        byte[]? plaintext=null;
        try
        {
            byte[] protectedBytes;
            using(var stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.None))
            using(var reader=new BinaryReader(stream))
            {
                if(stream.Length<=0||stream.Length>MaximumRequestBytes)
                    throw new InvalidOperationException("Invalid RDP bootstrap size.");
                protectedBytes=reader.ReadBytes((int)stream.Length);
            }
            plaintext=ProtectedData.Unprotect(protectedBytes,Entropy,DataProtectionScope.CurrentUser);
            var request=JsonConvert.DeserializeObject<StandaloneRdpRequest>(
                Encoding.UTF8.GetString(plaintext),
                new JsonSerializerSettings{TypeNameHandling=TypeNameHandling.None,MaxDepth=16});
            if(request==null||request.FormatVersion!=1
                ||!string.Equals(request.RequestId,requestId.ToString("N"),StringComparison.OrdinalIgnoreCase)
                ||request.ExpiresUtc<DateTime.UtcNow||request.ExpiresUtc>DateTime.UtcNow.AddMinutes(3)
                ||request.ParentProcessId<=0||request.ParentStartUtcTicks<=0
                ||string.IsNullOrWhiteSpace(request.Host)||request.Host.Length>1024
                ||request.Port<1||request.Port>65535||string.IsNullOrWhiteSpace(request.ProfileId))
                throw new InvalidOperationException("Invalid or expired RDP bootstrap.");
            return request;
        }
        finally
        {
            if(plaintext!=null)Array.Clear(plaintext,0,plaintext.Length);
            DeleteRequest(path);
        }
    }

    internal static void CleanupStaleRequests()
    {
        try
        {
            if(!Directory.Exists(RequestDirectory))return;
            foreach(var path in Directory.EnumerateFiles(RequestDirectory,"standalone-*.bin"))
                if(File.GetLastWriteTimeUtc(path)<DateTime.UtcNow.AddMinutes(-3))DeleteRequest(path);
        }
        catch{}
    }

    private static void DeleteRequest(string path)
    {
        try{File.Delete(path);}catch{}
    }
}
