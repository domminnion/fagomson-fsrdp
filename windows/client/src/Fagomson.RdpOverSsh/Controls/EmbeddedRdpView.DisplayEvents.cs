using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Threading;
using Fagomson.RdpOverSsh.Services;
using ComTypes=System.Runtime.InteropServices.ComTypes;

namespace Fagomson.RdpOverSsh.Controls;

public partial class EmbeddedRdpView
{
    private object? _displayEventClient;
    private readonly List<KeyValuePair<int,Delegate>> _displayEventSubscriptions=
        new List<KeyValuePair<int,Delegate>>();

    private void AttachDisplayEvents(object client)
    {
        _displayEventClient=client;
        IsVisibleChanged+=DisplayVisibilityChanged;
        var generation=_connectionGeneration;
        try
        {
            var eventType=GetDisplayEventTypeInfo(client);
            SubscribeDisplayEvent(eventType,"OnLoginComplete",
                new Action(()=>PostDisplayEvent(client,generation,
                    ()=>DisplayLoginCompleted("OnLoginComplete"))));
            SubscribeDisplayEvent(eventType,"OnRemoteDesktopSizeChange",
                new Action<int,int>((width,height)=>PostDisplayEvent(client,generation,
                    ()=>DisplayRemoteDesktopSizeChanged(width,height))));
            SubscribeDisplayEvent(eventType,"OnDisconnected",
                new Action<int>(reason=>PostDisplayEvent(client,generation,()=>
                {
                    SuspendDisplayAdaptation();
                    ClientDiagnostics.Event("rdp.display.logon-reset","profile_id",_profile.Id,
                        "view_id",_displayDiagnosticsId,"reason",reason);
                })));
            // Older controls need not expose this event. Reconnection remains
            // the existing control's responsibility, never the resize handler's.
            try
            {
                SubscribeDisplayEvent(eventType,"OnAutoReconnected",
                    new Action(()=>PostDisplayEvent(client,generation,
                        ()=>DisplayLoginCompleted("OnAutoReconnected"))));
            }
            catch(Exception error)
            {
                ClientDiagnostics.Event("rdp.display.events.optional-unavailable",
                    "profile_id",_profile.Id,"view_id",_displayDiagnosticsId,
                    "event_name","OnAutoReconnected","type",error.GetType().FullName);
            }
            ClientDiagnostics.Event("rdp.display.events.attached","profile_id",_profile.Id,
                "view_id",_displayDiagnosticsId,"connection_generation",generation,
                "subscriptions",_displayEventSubscriptions.Count);
        }
        catch(Exception error)
        {
            ClientDiagnostics.Failure("rdp.display.events.attach",error);
            DetachDisplayEvents();
            _displayUpdatesUnavailable=true;
            _displayUpdateFallbackReason="required-display-events-unavailable";
        }
    }

    private void SubscribeDisplayEvent(ComTypes.ITypeInfo eventType,string name,Delegate callback)
    {
        // Resolve names from the installed control's type library, avoiding
        // guessed DISPIDs and collisions with the existing graceful-close sink.
        var ids=new int[1];
        eventType.GetIDsOfNames(new[]{name},1,ids);
        var client=_displayEventClient??throw new InvalidOperationException("RDP event source is missing.");
        ComEventsHelper.Combine(client,RdpEventsId,ids[0],callback);
        _displayEventSubscriptions.Add(new KeyValuePair<int,Delegate>(ids[0],callback));
        ClientDiagnostics.Event("rdp.display.events.subscription","profile_id",_profile.Id,
            "view_id",_displayDiagnosticsId,"event_name",name,"dispid",ids[0]);
    }

    private static ComTypes.ITypeInfo GetDisplayEventTypeInfo(object client)
    {
        ((IRdpProvideClassInfo)client).GetClassInfo(out var classInfo);
        classInfo.GetTypeAttr(out var classAttribute);
        try
        {
            var description=Marshal.PtrToStructure<ComTypes.TYPEATTR>(classAttribute);
            for(var index=0;index<description.cImplTypes;++index)
            {
                classInfo.GetImplTypeFlags(index,out var flags);
                if((flags&ComTypes.IMPLTYPEFLAGS.IMPLTYPEFLAG_FSOURCE)==0)continue;
                classInfo.GetRefTypeOfImplType(index,out var reference);
                classInfo.GetRefTypeInfo(reference,out var eventType);
                eventType.GetTypeAttr(out var eventAttribute);
                try
                {
                    if(Marshal.PtrToStructure<ComTypes.TYPEATTR>(eventAttribute).guid==RdpEventsId)
                        return eventType;
                }
                finally{eventType.ReleaseTypeAttr(eventAttribute);}
            }
        }
        finally{classInfo.ReleaseTypeAttr(classAttribute);}
        throw new NotSupportedException("The RDP control does not expose IMsTscAxEvents type information.");
    }

    private void PostDisplayEvent(object client,int generation,Action callback)
    {
        if(Dispatcher.HasShutdownStarted||Dispatcher.HasShutdownFinished)return;
        try
        {
            Dispatcher.BeginInvoke(DispatcherPriority.Background,new Action(()=>
            {
                if(IsClosed||IsClosing||_transportDisconnected||generation!=_connectionGeneration
                    ||!ReferenceEquals(_client,client)||!ReferenceEquals(_displayEventClient,client))return;
                try{callback();}
                catch(Exception error)
                {
                    ClientDiagnostics.Failure("rdp.display.events.callback",error);
                    FinishLocalDisplaySizing("display-event-handler-failed",true);
                }
            }));
        }
        catch(Exception error){ClientDiagnostics.Failure("rdp.display.events.dispatch",error);}
    }

    private void DisplayLoginCompleted(string source)
    {
        _displayLoginComplete=true;
        _displayResizeTarget=System.Drawing.Size.Empty;
        _displayResizeCandidate=System.Drawing.Size.Empty;
        _displayResizeCompleted=false;
        _displayRequestAccepted=false;
        _displayUpdateAttempts=0;
        _displayUpdatesUnavailable=false;
        _displayUpdateFallbackReason="";
        ClientDiagnostics.Event("rdp.display.logon-complete","profile_id",_profile.Id,
            "view_id",_displayDiagnosticsId,"connection_generation",_connectionGeneration,
            "source",source,"remote_os",DisplayServerKind);
        QueueRemoteDisplayResize(DisplayResizeRetryLimit);
    }

    private void DisplayRemoteDesktopSizeChanged(int width,int height)
    {
        if(width<=0||height<=0)return;
        _displayEventDesktop=new System.Drawing.Size(width,height);
        ++_displayEventRevision;
        ClientDiagnostics.Event("rdp.display.remote-size","profile_id",_profile.Id,
            "view_id",_displayDiagnosticsId,"connection_generation",_connectionGeneration,
            "source","OnRemoteDesktopSizeChange","event_revision",_displayEventRevision,
            "desktop_width",width,"desktop_height",height,
            "target_width",_displayResizeTarget.Width,"target_height",_displayResizeTarget.Height,
            "resize_id",_displayResizeSequence,"request_accepted",_displayRequestAccepted);
        if(_displayResizeCompleted&&!_displayUpdatesUnavailable&&_displayEventDesktop!=_displayResizeTarget)
        {
            _displayResizeTarget=System.Drawing.Size.Empty;
            _displayResizeCompleted=false;
        }
        QueueRemoteDisplayResize(DisplayResizeRetryLimit);
    }

    private void DisplayVisibilityChanged(object sender,DependencyPropertyChangedEventArgs e)
    {
        if(IsVisible)QueueRemoteDisplayResize(DisplayResizeRetryLimit);
    }

    private void DetachDisplayEvents()
    {
        IsVisibleChanged-=DisplayVisibilityChanged;
        var client=_displayEventClient;
        _displayEventClient=null;
        if(client!=null)
        {
            foreach(var subscription in _displayEventSubscriptions)
            {
                try{ComEventsHelper.Remove(client,RdpEventsId,subscription.Key,subscription.Value);}
                catch(Exception error){ClientDiagnostics.Failure("rdp.display.events.detach",error);}
            }
        }
        _displayEventSubscriptions.Clear();
    }

    [ComImport]
    [Guid("B196B283-BAB4-101A-B69C-00AA00341D07")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IRdpProvideClassInfo
    {
        void GetClassInfo([MarshalAs(UnmanagedType.Interface)] out ComTypes.ITypeInfo typeInfo);
    }
}
