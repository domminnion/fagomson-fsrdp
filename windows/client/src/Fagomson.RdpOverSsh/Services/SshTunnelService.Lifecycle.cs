using System;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Renci.SshNet;

namespace Fagomson.RdpOverSsh.Services;

public sealed partial class SshTunnelService
{
    private readonly object _cleanupGate=new object();
    private readonly SemaphoreSlim _forwardGate=new SemaphoreSlim(1,1);
    private Task _stopTask=Task.CompletedTask;

    public bool IsRdpTunnelActive(int localPort)
    {
        var forwarded=_forwardedPort;
        try{return localPort>0&&IsConnected&&forwarded!=null&&forwarded.IsStarted&&forwarded.BoundPort==(uint)localPort;}
        catch(ObjectDisposedException){return false;}
    }

    public async Task<int> EnsureRdpTunnelAsync(Action<string> log,CancellationToken token)
    {
        await _forwardGate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            return await Task.Run(()=>
            {
                token.ThrowIfCancellationRequested();
                SshClient client;
                Models.ConnectionProfile profile;
                ForwardedPortLocal? stale;
                lock(_cleanupGate)
                {
                    client=_client??throw new InvalidOperationException("SSH-соединение закрыто.");
                    profile=_currentProfile??throw new InvalidOperationException("SSH-профиль недоступен.");
                    if(!client.IsConnected||!profile.RdpEnabled||IsRouterOs)
                        throw new InvalidOperationException("SSH-туннель RDP недоступен.");
                    if(_forwardedPort!=null&&_forwardedPort.IsStarted)return (int)_forwardedPort.BoundPort;
                    stale=_forwardedPort;_forwardedPort=null;
                }
                if(stale!=null)
                {
                    try{client.RemoveForwardedPort(stale);}catch{}
                    CleanupForwardedPort(stale);
                }
                // Bind port zero directly: the OS reserves and returns the actual port.
                var requestedPort=profile.LocalPort;
                if(requestedPort<0||requestedPort>65535)throw new InvalidOperationException("Некорректный локальный порт RDP.");
                var forwarded=new ForwardedPortLocal("127.0.0.1",(uint)requestedPort,
                    profile.DestinationHost,(uint)profile.DestinationPort);
                try
                {
                    client.AddForwardedPort(forwarded);forwarded.Start();token.ThrowIfCancellationRequested();
                    lock(_cleanupGate)
                    {
                        if(!ReferenceEquals(_client,client)||!client.IsConnected)
                            throw new OperationCanceledException("SSH connection changed while creating the tunnel.");
                        _forwardedPort=forwarded;
                    }
                    var port=(int)forwarded.BoundPort;
                    ClientDiagnostics.Event("ssh.forward.ready","profile_id",profile.Id,"local_port",port);
                    log(LocalizationService.IsEnglish?"RDP tunnel ready: 127.0.0.1:"+port:"RDP-туннель готов: 127.0.0.1:"+port);
                    return port;
                }
                catch
                {
                    try{client.RemoveForwardedPort(forwarded);}catch{}
                    CleanupForwardedPort(forwarded);
                    throw;
                }
            },token).ConfigureAwait(false);
        }
        finally{_forwardGate.Release();}
    }

    private static async Task StopTransportAsync(Task previous,SshClient? client,
        ForwardedPortLocal? forwarded,string? profileId,IPAddress? endpoint)
    {
        await previous.ConfigureAwait(false);
        await Task.Run(()=>ClientDiagnostics.ObserveDisconnectStep("ssh.stop",()=>
        {
            if(forwarded!=null)CleanupForwardedPort(forwarded);
            try
            {
                if(client!=null)ClientDiagnostics.ObserveDisconnectStep("ssh.stop.client-disconnect",()=>
                {
                    if(client.IsConnected)client.Disconnect();
                });
            }
            catch(Exception ex){ClientDiagnostics.Failure("ssh.stop.client-disconnect",ex);}
            try
            {
                if(client!=null)ClientDiagnostics.ObserveDisconnectStep("ssh.stop.client-dispose",()=>client.Dispose());
            }
            catch(Exception ex){ClientDiagnostics.Failure("ssh.stop.client-dispose",ex);}
        },"profile_id",profileId,"endpoint",endpoint)).ConfigureAwait(false);
    }

    private static void CleanupForwardedPort(ForwardedPortLocal forwarded)
    {
        try{ClientDiagnostics.ObserveDisconnectStep("ssh.stop.forwarded-stop",()=>{if(forwarded.IsStarted)forwarded.Stop();});}
        catch(Exception ex){ClientDiagnostics.Failure("ssh.stop.forwarded-stop",ex);}
        try{ClientDiagnostics.ObserveDisconnectStep("ssh.stop.forwarded-dispose",()=>forwarded.Dispose());}
        catch(Exception ex){ClientDiagnostics.Failure("ssh.stop.forwarded-dispose",ex);}
    }
}
