using System.Windows;
using Fagomson.RdpOverSsh.Controls;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private Task OpenManagedWinboxAsync(LiveConnectionSession session)
    {
        if(session.WinboxLaunchTask!=null&&!session.WinboxLaunchTask.IsCompleted)return session.WinboxLaunchTask;
        return session.WinboxLaunchTask=OpenManagedWinboxCoreAsync(session);
    }

    private async Task OpenManagedWinboxCoreAsync(LiveConnectionSession session)
    {
        // Yield once so the coalescing task is installed before a second click.
        await Task.Yield();
        RefreshWinboxUi(session);
        WinboxTunnelLease? lease=null;
        WinboxProcess? process=null;
        WinboxWindow? window=null;
        LiveToolSession? tool=null;
        var handedOff=false;
        try
        {
            if(!session.IsRouterOs||!session.CanOpenSshTools)
                throw new InvalidOperationException(MaintenanceText("Сначала подключитесь по SSH к MikroTik.","Connect to MikroTik through SSH first."));
            var existing=session.Tools.FirstOrDefault(item=>item.Kind==LiveToolKind.Winbox);
            if(existing?.Window is WinboxWindow activeWindow)
            {
                if(ParallelSessionsEnabled)PresentWinboxTab(existing,activeWindow);
                else activeWindow.ShowExternal();
                activeWindow.ActivateWinbox();return;
            }
            var executable=Path.Combine(PortableStorage.DataDirectory,"winbox64.exe");
            if(!File.Exists(executable))executable=Path.Combine(PortableStorage.DataDirectory,"WinBox.exe");
            if(!File.Exists(executable))
                throw new FileNotFoundException(MaintenanceText(
                    "Поместите Winbox 3 x64 (winbox64.exe) в папку Data рядом с FSRDP.exe, затем повторите запуск. Winbox не входит в сборку.",
                    "Place Winbox 3 x64 (winbox64.exe) in the Data folder next to FSRDP.exe, then try again. Winbox is not bundled."));
            var token=session.ConnectionCts?.Token??CancellationToken.None;
            if(!await CheckWinboxAvailabilityAsync(session,token))
            {
                if(!token.IsCancellationRequested)MessageBox.Show(ProfileDialogOwner,session.WinboxStatusText,"Winbox over SSH",MessageBoxButton.OK,MessageBoxImage.Information);
                return;
            }
            token.ThrowIfCancellationRequested();
            lease=await session.Tunnel.OpenWinboxForwardAsync(session.Profile.WinboxLocalPort,session.WinboxProbe!.Port,token);
            session.Profile.WinboxLocalPort=lease.LocalPort;
            var stored=_profiles.FirstOrDefault(item=>item.Id==session.ProfileId);
            if(stored!=null)stored.WinboxLocalPort=lease.LocalPort;
            await SaveProfilesAsync();
            token.ThrowIfCancellationRequested();
            process=WinboxProcess.Start(executable,lease.Address);
            window=new WinboxWindow(process,session.ProfileName,lease.Address,token);
            var ownedLease=lease;
            window.Closed+=async delegate
            {
                if(tool!=null)session.UnregisterTool(tool);
                await ownedLease.CloseAsync();
                AppendLog("["+session.ProfileName+"] "+MaintenanceText("Winbox закрыт. SSH, терминал и SFTP остаются подключены.",
                    "Winbox closed. SSH, terminal and SFTP remain connected."));
                RefreshWinboxUi(session);
            };
            tool=session.RegisterTool(window,LiveToolKind.Winbox);
            handedOff=true;
            if(ParallelSessionsEnabled)PresentWinboxTab(tool,window);
            else window.ShowExternal();
            AppendLog("["+session.ProfileName+"] "+MaintenanceText("Winbox запущен через SSH: ","Winbox launched through SSH: ")+lease.Address+
                MaintenanceText(". Вход выполняется в самом Winbox.",". Sign in inside Winbox."));
        }
        catch(OperationCanceledException){AppendLog(MaintenanceText("Запуск Winbox отменён.","Winbox launch cancelled."));}
        catch(Exception ex)
        {
            ClientDiagnostics.Failure("winbox.launch",ex);
            AppendLog("["+session.ProfileName+"] Winbox: "+FriendlyError(ex));
            MessageBox.Show(ProfileDialogOwner,FriendlyError(ex),"Winbox over SSH",MessageBoxButton.OK,MessageBoxImage.Warning);
        }
        finally
        {
            if(!handedOff)
            {
                if(window!=null){window.ReleaseForShutdown();window.Close();}
                else if(process!=null){try{process.RequestClose();}finally{process.Dispose();}}
                if(lease!=null)await lease.CloseAsync();
            }
            session.WinboxLaunchTask=null;
            RefreshWinboxUi(session);
        }
    }

    private void PresentWinboxTab(LiveToolSession tool,WinboxWindow window)
    {
        if(_connectionManagerWindow==null)ShowConnectionManager();
        if(_connectionManagerWindow==null){window.ShowExternal();return;}
        EmbeddedWindowPresenter.PrepareForEmbedding(tool);
        if(!_connectionManagerWindow.IsVisible)_connectionManagerWindow.Show();
        _connectionManagerWindow.WindowState=WindowState.Maximized;
        _connectionManagerWindow.SelectTool(tool);
        window.PrepareForWorkspace();
        _connectionManagerWindow.Activate();
    }

    private async void OpenWinboxButton_Click(object sender,RoutedEventArgs e)=>await ConnectProfileAsync();

    private void ReleaseWinboxWindows()
    {
        foreach(var session in _sessionManager.Sessions.ToArray())
            foreach(var window in session.ToolWindows.OfType<WinboxWindow>().ToArray())window.ReleaseForShutdown();
    }
}
