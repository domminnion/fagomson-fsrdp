using System;
using System.ComponentModel;
using System.Linq;
using System.Threading.Tasks;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class ConnectionManagerWindow
{
    private bool _rdpCloseConfirmed;
    public bool IsRdpCleanupInProgress { get; private set; }

    protected override void OnClosing(CancelEventArgs e)
    {
        base.OnClosing(e);
        if(e.Cancel||_rdpCloseConfirmed)return;
        if(!_manager.Sessions.Any(session=>session.EmbeddedRdp!=null))return;
        e.Cancel=true;
        if(!IsRdpCleanupInProgress)
        {
            IsRdpCleanupInProgress=true;
            _=CloseHostedRdpAsync();
        }
    }

    private async Task CloseHostedRdpAsync()
    {
        await Task.Yield();
        try
        {
            foreach(var session in _manager.Sessions.ToArray())
            {
                if(!await session.CloseEmbeddedRdpAsync())return;
            }
            _rdpCloseConfirmed=true;
            Close();
        }
        catch(Exception ex){ClientDiagnostics.Failure("workspace.rdp-close",ex);}
        finally{IsRdpCleanupInProgress=false;}
    }
}
