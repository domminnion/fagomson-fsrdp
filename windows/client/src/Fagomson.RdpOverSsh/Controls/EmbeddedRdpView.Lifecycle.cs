using System;
using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh.Controls;

public partial class EmbeddedRdpView
{
    private static readonly Guid RdpEventsId=new Guid("336D5562-EFA8-482E-8CB3-C5C0FC7A7DB6");
    private delegate void ConfirmCloseHandler([MarshalAs(UnmanagedType.VariantBool)] ref bool allowClose);
    private Task? _releaseTask;
    private Task<bool>? _closeTask;
    private bool _closeRequested;
    private bool _restartPending;
    private bool _disconnectingDesktop;
    internal int DesktopDisconnectRevision { get; private set; }
    internal bool DesktopStoppedByUser { get; private set; }
    internal bool CanDisconnectDesktop =>
        !IsClosing && !IsClosed && !_disconnectingDesktop && !_isolatedStarting && !_restartPending &&
        (State == EmbeddedRdpState.Connected || State == EmbeddedRdpState.Connecting || State == EmbeddedRdpState.Reconnecting);

    internal async Task DisconnectDesktopAsync()
    {
        if (!CanDisconnectDesktop) return;
        _disconnectingDesktop = true;
        DesktopDisconnectRevision++;
        _connectionGeneration++;
        _connectRequested = false;
        _pollTimer.Stop();
        _connectionStartTimer.Stop();
        try
        {
            await DisposeActiveXAsync(true);
            if (IsClosing || IsClosed || _transportDisconnected) return;
            DesktopStoppedByUser = true;
            FormsHost.Visibility = Visibility.Collapsed;
            ErrorTextBlock.Text = LocalizationService.Translate("Рабочий стол отключён пользователем.");
            ErrorPanel.Visibility = Visibility.Visible;
            ReconnectButton.Visibility = Visibility.Visible;
            SetState(EmbeddedRdpState.Disconnected, "RDP отключён");
        }
        catch (Exception ex) { if (!IsClosing && !IsClosed) ShowReleaseFailure(ex); }
        finally { _disconnectingDesktop = false; }
    }

    public Task<bool> CloseRdpAsync()
    {
        if(_disposed)return Task.FromResult(true);
        if(_closeTask!=null)return _closeTask;
        _closeRequested=true;
        _connectRequested=false;
        _pollTimer.Stop();_connectionStartTimer.Stop();++_connectionGeneration;
        return _closeTask=CloseRdpCoreAsync();
    }

    private async Task<bool> CloseRdpCoreAsync()
    {
        await Task.Yield();
        try
        {
            await DisposeActiveXAsync(true);
            _disposed=true;
            SetState(EmbeddedRdpState.Closed,"RDP закрыт");
            return true;
        }
        catch(Exception ex){ShowReleaseFailure(ex);return false;}
        finally{_closeRequested=false;_closeTask=null;}
    }

    private Task DisposeActiveXAsync(bool disconnect)
    {
        if(!RdpProcessWorker.IsWorkerProcess)return CloseIsolatedRdpAsync();
        if(_releaseTask!=null)return _releaseTask;
        StopDisplayAdaptation();
        var host=_activeXHost;var client=_client;
        if(host==null){_client=null;return Task.CompletedTask;}
        _activeXHost=null;_client=null;
        return _releaseTask=ReleaseActiveXAsync(host,client,disconnect);
    }

    private async Task ReleaseActiveXAsync(RdpAxHost host,object? client,bool disconnect)
    {
        // Return to the STA message loop before closing an ActiveX callback's owner.
        await Task.Yield();
        using var trace=ClientDiagnostics.Begin("rdp.activex.dispose","profile_id",_profile.Id,
            "rdp_port",_rdpPort,"disconnect",disconnect,"state",State);
        try
        {
            if(disconnect&&client!=null)
            {
                var closeAllowed=new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                Action<int> callback=reason=>
                {
                    ClientDiagnostics.Event("rdp.activex.disconnected","profile_id",_profile.Id,"reason",reason);
                    closeAllowed.TrySetResult(true);
                };
                ConfirmCloseHandler confirm=(ref bool allowClose)=>
                {
                    // Closing was explicitly requested by the container. Permit
                    // disposal, but never dispose the host inside a COM event.
                    allowClose=true;
                    ClientDiagnostics.Event("rdp.activex.close-confirmed","profile_id",_profile.Id);
                    closeAllowed.TrySetResult(true);
                };
                var subscribed=false;
                var confirmSubscribed=false;
                try
                {
                    try{ComEventsHelper.Combine(client,RdpEventsId,4,callback);subscribed=true;}
                    catch(Exception ex){ClientDiagnostics.Failure("rdp.activex.events",ex);}
                    try{ComEventsHelper.Combine(client,RdpEventsId,15,confirm);confirmSubscribed=true;}
                    catch(Exception ex){ClientDiagnostics.Failure("rdp.activex.confirm-events",ex);}
                    var disconnectRequested=false;
                    try
                    {
                        var closeStatus=-1;
                        ClientDiagnostics.ObserveDisconnectStep("rdp.activex.request-close",()=>
                        {
                            closeStatus=Convert.ToInt32(client.GetType().InvokeMember("RequestClose",
                                BindingFlags.InvokeMethod|BindingFlags.Instance|BindingFlags.Public|BindingFlags.IgnoreCase,
                                null,client,null,CultureInfo.InvariantCulture),CultureInfo.InvariantCulture);
                        },"profile_id",_profile.Id,"rdp_port",_rdpPort);
                        ClientDiagnostics.Event("rdp.activex.close-status","profile_id",_profile.Id,"status",closeStatus);
                        if(closeStatus==0)closeAllowed.TrySetResult(true);
                        else if(closeStatus!=1)throw new InvalidOperationException("Unexpected RDP close status: "+closeStatus);
                    }
                    catch(Exception ex)
                    {
                        ClientDiagnostics.Failure("rdp.activex.request-close",ex);
                        RequestDisconnect();
                    }
                    var elapsed=Stopwatch.StartNew();
                    int? previousState=null;
                    while(!closeAllowed.Task.IsCompleted)
                    {
                        var connected=ReadClosingConnectionState(client);
                        if(previousState!=connected)
                        {
                            ClientDiagnostics.Event("rdp.activex.close-wait","profile_id",_profile.Id,
                                "connected",connected,"elapsed_ms",elapsed.ElapsedMilliseconds);
                            previousState=connected;
                        }
                        if(connected==0)break;
                        if(elapsed.Elapsed>=TimeSpan.FromSeconds(10))
                            throw new TimeoutException(LocalizationService.IsEnglish
                                ?"RDP did not finish disconnecting. The tab was retained; retry closing it."
                                :"RDP не завершил отключение. Вкладка сохранена; повторите её закрытие.");
                        if(elapsed.Elapsed>=TimeSpan.FromSeconds(2))RequestDisconnect();
                        await Task.Delay(200);
                    }

                    void RequestDisconnect()
                    {
                        if(disconnectRequested||closeAllowed.Task.IsCompleted)return;
                        disconnectRequested=true;
                        try
                        {
                            ClientDiagnostics.ObserveDisconnectStep("rdp.activex.disconnect",
                                ()=>InvokeComMethod(client,"Disconnect"),"profile_id",_profile.Id,"rdp_port",_rdpPort);
                        }
                        catch(Exception ex){ClientDiagnostics.Failure("rdp.activex.disconnect",ex);}
                    }
                }
                finally
                {
                    if(confirmSubscribed)
                    {
                        try{ComEventsHelper.Remove(client,RdpEventsId,15,confirm);}
                        catch(Exception ex){ClientDiagnostics.Failure("rdp.activex.confirm-events-remove",ex);}
                    }
                    if(subscribed)
                    {
                        try{ComEventsHelper.Remove(client,RdpEventsId,4,callback);}
                        catch(Exception ex){ClientDiagnostics.Failure("rdp.activex.events-remove",ex);}
                    }
                }
            }
            // Keep the WinForms parent valid through OLE deactivation and disposal.
            // Never run COM cleanup on Task.Run or wait synchronously on this STA.
            await Task.Yield();
            ClientDiagnostics.ObserveDisconnectStep("rdp.activex.dispose-host",()=>host.Dispose(),
                "profile_id",_profile.Id,"rdp_port",_rdpPort);
            ClientDiagnostics.ObserveDisconnectStep("rdp.activex.detach-host",()=>
            {
                if(ReferenceEquals(FormsHost.Child,host))FormsHost.Child=null;
            },"profile_id",_profile.Id,"rdp_port",_rdpPort);
        }
        catch
        {
            if(!host.IsDisposed&&ReferenceEquals(FormsHost.Child,host))
            {
                _activeXHost=host;_client=client;
            }
            throw;
        }
        finally{_releaseTask=null;}
    }

    private int ReadClosingConnectionState(object client)
    {
        // Failure to query COM is not evidence that disconnection completed.
        return Convert.ToInt32(client.GetType().InvokeMember("Connected",
            BindingFlags.GetProperty|BindingFlags.Instance|BindingFlags.Public|BindingFlags.IgnoreCase,
            null,client,null,CultureInfo.InvariantCulture),CultureInfo.InvariantCulture);
    }

    private async Task ReleaseFailedClientAsync()
    {
        try{await DisposeActiveXAsync(true);}
        catch(Exception ex){ClientDiagnostics.Failure("rdp.activex.failure-cleanup",ex);}
    }

    private void ShowReleaseFailure(Exception ex)
    {
        ClientDiagnostics.Failure("rdp.activex.close-failed",ex);
        _connectRequested=false;
        FormsHost.Visibility=Visibility.Collapsed;
        ErrorTextBlock.Text=FriendlyMessage(ex);
        ErrorPanel.Visibility=Visibility.Visible;ReconnectButton.Visibility=Visibility.Visible;
        SetState(EmbeddedRdpState.Error,"Ошибка RDP");
    }
}
