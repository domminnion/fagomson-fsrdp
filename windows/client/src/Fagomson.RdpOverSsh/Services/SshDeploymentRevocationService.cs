using System.Net;
using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

public sealed class SshRevocationCredentials
{
    public string CurrentKeyPassphrase { get; set; } = "";
    public string FallbackPassword { get; set; } = "";
    public string FallbackKeyPassphrase { get; set; } = "";
}

public static class SshDeploymentRevocationService
{
    public static async Task RevokeAsync(ConnectionProfile profile,SshRevocationCredentials credentials,Action<string> log,CancellationToken token)
    {
        if(profile.ManagedSshAccess?.CanRollbackKey!=true)throw new InvalidOperationException("В профиле нет резервных данных для безопасного отзыва этого ключа.");
        profile.PrivateKeyPassphrase=credentials.CurrentKeyPassphrase;
        if(!string.IsNullOrEmpty(credentials.FallbackPassword))profile.SshPassword=credentials.FallbackPassword;
        var resolver=new EndpointResolver();var addresses=await resolver.ResolveAsync(profile.SshHost,token);
        var reachable=await resolver.ProbeAsync(addresses,profile.SshPort,TimeSpan.FromSeconds(profile.ProbeTimeoutSeconds),log,token);
        if(reachable.Count==0&&!IPAddress.TryParse(profile.SshHost,out _))
        {
            var fresh=await resolver.ResolveFreshAsync(profile.SshHost,token);reachable=await resolver.ProbeAsync(fresh.Except(addresses),profile.SshPort,TimeSpan.FromSeconds(profile.ProbeTimeoutSeconds),log,token);
        }
        if(reachable.Count==0)throw new InvalidOperationException("SSH-сервер недоступен.");
        var session=new LiveConnectionSession(profile);Exception? last=null;
        try
        {
            foreach(var endpoint in reachable)
            {
                try{var port=await session.Tunnel.ConnectAsync(profile,endpoint.Address,log,token);session.MarkConnected(endpoint.Address,port);last=null;break;}catch(Exception ex){last=ex;}
            }
            if(!session.IsConnected)throw new InvalidOperationException("Не удалось подключиться текущим ключом.",last);
            if(profile.ManagedSshAccess.PreviousAuthentication==AuthenticationMode.PrivateKeyFile)profile.PrivateKeyPassphrase=credentials.FallbackKeyPassphrase;
            var manager=new SshAccessManagerService(session,profile,log);await manager.RemoveManagedKeyAsync(token);
        }
        finally{await session.Tunnel.StopAsync();session.MarkDisconnected();}
    }
}
