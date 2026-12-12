using System.Net.Sockets;
using Renci.SshNet;

namespace Fagomson.RdpOverSsh.Services;

public sealed class WinboxTunnelLease
{
    private readonly SshClient _client;
    private ForwardedPortLocal? _forward;
    internal WinboxTunnelLease(SshClient client, ForwardedPortLocal forward)
    {
        _client=client; _forward=forward; LocalPort=(int)forward.BoundPort;
    }
    public int LocalPort { get; }
    public string Address => "127.0.0.1:"+LocalPort;
    public Task CloseAsync()
    {
        var forward=Interlocked.Exchange(ref _forward,null);
        if(forward==null)return Task.CompletedTask;
        return Task.Run(()=>
        {
            try { if(forward.IsStarted)forward.Stop(); } catch(Exception ex){ClientDiagnostics.Failure("winbox.forward.stop",ex);}
            try { _client.RemoveForwardedPort(forward); } catch(Exception ex){ClientDiagnostics.Failure("winbox.forward.remove",ex);}
            try { forward.Dispose(); } catch(Exception ex){ClientDiagnostics.Failure("winbox.forward.dispose",ex);}
            ClientDiagnostics.Event("winbox.forward.closed","local_port",LocalPort);
        });
    }
}

public sealed partial class SshTunnelService
{
    public Task<WinboxTunnelLease> OpenWinboxForwardAsync(int localPort,int remotePort,CancellationToken token)
    {
        var client=_client;
        if(!IsRouterOs||client==null||!client.IsConnected)
            throw new InvalidOperationException("Сначала подключитесь по SSH к RouterOS.");
        if(localPort<0||localPort>65535||remotePort<1||remotePort>65535)
            throw new ArgumentOutOfRangeException(nameof(localPort));
        return Task.Run(()=>
        {
            for(var attempt=0;attempt<(localPort==0?5:1);attempt++)
            {
                token.ThrowIfCancellationRequested();
                var chosen=localPort==0?FindFreeTcpPort():localPort;
                var forward=new ForwardedPortLocal("127.0.0.1",(uint)chosen,"127.0.0.1",(uint)remotePort);
                try
                {
                    client.AddForwardedPort(forward);forward.Start();token.ThrowIfCancellationRequested();
                    if(!ReferenceEquals(client,_client)||!client.IsConnected)throw new OperationCanceledException();
                    ClientDiagnostics.Event("winbox.forward.open","local_port",forward.BoundPort,"remote_port",remotePort);
                    return new WinboxTunnelLease(client,forward);
                }
                catch(Exception ex)
                {
                    try{client.RemoveForwardedPort(forward);}catch{}
                    try{forward.Dispose();}catch{}
                    if(ex is SocketException && localPort==0 && attempt<4)continue;
                    if(ex is SocketException && localPort>0)
                        throw new InvalidOperationException("Локальный порт Winbox "+localPort+" занят. Закройте другую копию FSRDP или программу, использующую этот порт. Адрес не менялся автоматически.",ex);
                    throw;
                }
            }
            throw new InvalidOperationException("Не удалось открыть локальный порт Winbox.");
        });
    }
}
