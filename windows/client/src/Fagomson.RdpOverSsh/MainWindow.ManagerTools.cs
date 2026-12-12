using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using Fagomson.RdpOverSsh.Controls;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private Task OpenManagedTerminalAsync(LiveConnectionSession session)
    {
        try
        {
            var existing=session.Tools.LastOrDefault(tool=>tool.Kind==LiveToolKind.Terminal&&tool.Window is TerminalWindow terminal&&!terminal.IsChannelClosed);
            if(existing!=null)
            {
                WorkspaceLaunchCoordinator.RouteTool(existing);
                return Task.CompletedTask;
            }

            if(!session.IsConnected)throw new InvalidOperationException("SSH-сессия профиля уже не подключена.");
            string CurrentPlatform() => TerminalCommandLibrary.Family(session.IsRouterOs ? "RouterOS" :
                string.IsNullOrWhiteSpace(session.OperatingSystem?.ShortName) ? session.Profile.DetectedServerType : session.OperatingSystem!.ShortName);
            var window=new TerminalWindow(session.Tunnel.CreateTerminal(),session.Profile.SshHost,CurrentPlatform){Owner=this};
            window.ReopenAsync=()=>ReopenManagedToolAsync(session,LiveToolKind.Terminal);
            var tool=session.RegisterTool(window,LiveToolKind.Terminal);
            window.Closed+=delegate{session.UnregisterTool(tool);RefreshSessionsUi();};
            window.Show();RefreshSessionsUi();
        }
        catch(Exception ex)
        {
            MessageBox.Show(this,FriendlyError(ex),"SSH-терминал",MessageBoxButton.OK,MessageBoxImage.Warning);
        }
        return Task.CompletedTask;
    }

    private async Task OpenManagedSftpAsync(LiveConnectionSession session)
    {
        try
        {
            var existing=session.Tools.LastOrDefault(tool=>tool.Kind==LiveToolKind.Sftp&&tool.Window is SftpWindow files&&files.IsChannelConnected);
            if(existing!=null)
            {
                WorkspaceLaunchCoordinator.RouteTool(existing);
                return;
            }

            if(!session.IsConnected)throw new InvalidOperationException("SSH-сессия профиля уже не подключена.");
            var token=session.ConnectionCts==null?CancellationToken.None:session.ConnectionCts.Token;
            var client=await session.Tunnel.CreateSftpClientAsync(AppendLog,token);
            var window=new SftpWindow(client){Owner=this};
            window.ReopenAsync=()=>ReopenManagedToolAsync(session,LiveToolKind.Sftp);
            var tool=session.RegisterTool(window,LiveToolKind.Sftp);
            window.Closed+=delegate{session.UnregisterTool(tool);RefreshSessionsUi();};
            if (window.WorkspaceHost == null) window.Show();
            RefreshSessionsUi();
        }
        catch(Exception ex)
        {
            MessageBox.Show(this,FriendlyError(ex),"SFTP",MessageBoxButton.OK,MessageBoxImage.Warning);
        }
    }
}
