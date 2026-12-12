using System;
using System.Globalization;
using System.Reflection;
using System.Windows;
using System.Windows.Threading;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh.Controls;

public partial class EmbeddedRdpView
{
    private const int DisplayResizeDelayMilliseconds=350;
    private const int DisplayResizeRetryLimit=30;
    private const int DisplayUpdateAttemptLimit=12;
    private static readonly TimeSpan DisplayUpdateTimeout=TimeSpan.FromSeconds(8);
    private static readonly TimeSpan DisplayConfirmationDelay=TimeSpan.FromMilliseconds(1500);

    private readonly Func<RemoteServerInformation?>? _remoteServerInformation;
    private readonly string _displayDiagnosticsId=Guid.NewGuid().ToString("N");
    private DispatcherTimer? _displayResizeTimer;
    private int _displayResizeRetries;
    private int _lastDisplayWidth;
    private int _lastDisplayHeight;
    private int _displayResizeSequence;
    private int _lastObservedRdpConnected=-1;
    private string _lastDisplayResizeMode="initial";
    private DateTime? _lastDisplayResizeUtc;
    private DateTime _connectionLayoutStartedUtc;
    private System.Drawing.Size _connectionViewportCandidate;
    private bool _connectionLayoutWaitReported;
    private int _lastObservedDesktopWidth=-1;
    private int _lastObservedDesktopHeight=-1;
    private bool _displayLoginComplete;
    private bool _displayUpdatesUnavailable;
    private string _displayUpdateFallbackReason="";
    private System.Drawing.Size _initialDisplayDesktop;
    private System.Drawing.Size _displayResizeCandidate;
    private System.Drawing.Size _displayResizeTarget;
    private System.Drawing.Size _preservedManagerDesktop;
    private System.Drawing.Size _displayPresentationViewport;
    private System.Drawing.Size _displayEventDesktop;
    private bool _displayResizeCompleted;
    private bool _displayRequestAccepted;
    private int _displayUpdateAttempts;
    private int _displayEventRevision;
    private int _displayRequestEventRevision;
    private DateTime _displayResizeDeadlineUtc;
    private DateTime _displayRequestUtc;

    protected override void OnRenderSizeChanged(SizeChangedInfo sizeInfo)
    {
        base.OnRenderSizeChanged(sizeInfo);
        QueueRemoteDisplayResize(DisplayResizeRetryLimit);
    }

    private void ResetConnectionDisplayLayout()
    {
        _connectionLayoutStartedUtc=DateTime.UtcNow;
        _connectionViewportCandidate=System.Drawing.Size.Empty;
        _connectionLayoutWaitReported=false;
    }

    private bool TryReadDisplayViewport(out System.Drawing.Size viewport)
    {
        viewport=System.Drawing.Size.Empty;
        if(_activeXHost==null||!FormsHost.IsVisible
            ||FormsHost.ActualWidth<=0||FormsHost.ActualHeight<=0)return false;
        var source=PresentationSource.FromVisual(FormsHost);
        if(source?.CompositionTarget==null)return false;
        var transform=source.CompositionTarget.TransformToDevice;
        var expectedWidth=FormsHost.ActualWidth*transform.M11;
        var expectedHeight=FormsHost.ActualHeight*transform.M22;
        if(double.IsNaN(expectedWidth)||double.IsInfinity(expectedWidth)
            ||double.IsNaN(expectedHeight)||double.IsInfinity(expectedHeight)
            ||expectedWidth<200||expectedHeight<200)return false;
        var native=_activeXHost.ClientSize;
        if(native.Width<200||native.Height<200
            ||Math.Abs(native.Width-expectedWidth)>2
            ||Math.Abs(native.Height-expectedHeight)>2)return false;
        viewport=RdpDisplaySettings.CreateDesktop(native.Width,native.Height);
        return true;
    }

    private bool TryGetStableConnectionViewport(out System.Drawing.Size viewport)
    {
        if(!TryReadDisplayViewport(out viewport))
        {
            _connectionViewportCandidate=System.Drawing.Size.Empty;
            if(!_connectionLayoutWaitReported)
            {
                _connectionLayoutWaitReported=true;
                ClientDiagnostics.Event("rdp.display.layout.wait","profile_id",_profile.Id,
                    "view_id",_displayDiagnosticsId,"reason","native-viewport-not-ready",
                    "wpf_width",FormsHost.ActualWidth,"wpf_height",FormsHost.ActualHeight,
                    "native_width",_activeXHost?.ClientSize.Width??0,
                    "native_height",_activeXHost?.ClientSize.Height??0);
            }
            return false;
        }

        // Two layout turns must agree before connecting. Never substitute DIP
        // dimensions or a default desktop when the native host is still sizing.
        if(_connectionViewportCandidate!=viewport)
        {
            _connectionViewportCandidate=viewport;
            return false;
        }
        return true;
    }

    private void QueueRemoteDisplayResize(int retryCount)
    {
        if(!RdpProcessWorker.IsWorkerProcess)return;
        if(IsClosed||IsClosing||_transportDisconnected)
        {
            _displayResizeTimer?.Stop();
            return;
        }
        if(_displayResizeTimer==null)
        {
            _displayResizeTimer=new DispatcherTimer(DispatcherPriority.Background)
            {
                Interval=TimeSpan.FromMilliseconds(DisplayResizeDelayMilliseconds)
            };
            _displayResizeTimer.Tick+=DisplayResizeTimer_Tick;
        }

        _displayResizeRetries=Math.Max(_displayResizeRetries,retryCount);
        _displayResizeTimer.Stop();
        _displayResizeTimer.Start();
    }

    private void DisplayResizeTimer_Tick(object? sender,EventArgs e)
    {
        _displayResizeTimer?.Stop();
        if(IsClosed||IsClosing||_transportDisconnected)return;

        try
        {
            var result=ApplyRemoteDisplaySize();
            if(result==DisplayResizeResult.Waiting)
            {
                if(_displayResizeRetries-->0)_displayResizeTimer?.Start();
                else if(!_displayResizeTarget.IsEmpty&&!_displayResizeCompleted)
                    FinishLocalDisplaySizing("resize-wait-limit",true);
            }
        }
        catch(Exception error)
        {
            ClientDiagnostics.Failure("rdp.display.resize",error);
            FinishLocalDisplaySizing("resize-handler-failed",true);
        }
    }

    private string DisplayServerKind => _remoteServerInformation?.Invoke()?.ShortName??"unknown";

    // Standalone windows and expanded tabs retain Fix 6's adaptive resolution.
    // An ordinary manager tab instead keeps the last confirmed desktop size.
    private bool PreserveManagerDesktop => !_standalonePresentation
        &&!_expandedDisplayMode&&!_preservedManagerDesktop.IsEmpty;

    private System.Drawing.Size SelectRemoteDisplayDesktop(System.Drawing.Size viewport)
    {
        if(PreserveManagerDesktop)return _preservedManagerDesktop;
        // The first ordinary tab must keep its monitor-referenced initial
        // canvas until the server confirms it, rather than shrinking it again
        // immediately after logon. Expanded and standalone paths stay adaptive.
        return !_standalonePresentation&&!_expandedDisplayMode&&!_initialDisplayDesktop.IsEmpty
            ?_initialDisplayDesktop:viewport;
    }

    private DisplayResizeResult ApplyRemoteDisplaySize()
    {
        if(_client==null||!TryReadDisplayViewport(out var viewport))
            return DisplayResizeResult.Waiting;
        if(State==EmbeddedRdpState.Connecting||State==EmbeddedRdpState.Reconnecting)
            return DisplayResizeResult.Waiting;
        if(State!=EmbeddedRdpState.Connected)return DisplayResizeResult.Applied;
        if(ResizeGetComInt32(_client,"Connected")!=1)return DisplayResizeResult.Waiting;

        // Debounce the native viewport, not just the surrounding WPF control.
        if(_displayResizeCandidate!=viewport)
        {
            _displayResizeCandidate=viewport;
            return DisplayResizeResult.Waiting;
        }

        var legacy=string.Equals(DisplayServerKind,"Win 7",StringComparison.OrdinalIgnoreCase);
        if(!legacy&&!_displayUpdatesUnavailable&&!_displayLoginComplete)
            return DisplayResizeResult.Waiting;

        var desktop=SelectRemoteDisplayDesktop(viewport);
        var presentationViewportChanged=_displayPresentationViewport!=viewport;
        _displayPresentationViewport=viewport;

        if(_displayResizeTarget!=desktop)
        {
            _displayResizeTarget=desktop;
            _displayResizeCompleted=false;
            _displayRequestAccepted=false;
            _displayUpdateAttempts=0;
            _displayResizeDeadlineUtc=DateTime.UtcNow+DisplayUpdateTimeout;
            ++_displayResizeSequence;
            _lastDisplayResizeUtc=DateTime.UtcNow;
            _lastDisplayResizeMode="awaiting-display-update";
            PrepareDisplayPresentationResize();
            var smartSizing=ApplyDisplayPresentation();
            ClientDiagnostics.Event("rdp.display.resize.begin","profile_id",_profile.Id,
                "view_id",_displayDiagnosticsId,"connection_generation",_connectionGeneration,
                "resize_id",_displayResizeSequence,"remote_os",DisplayServerKind,
                "old_width",_lastDisplayWidth,"old_height",_lastDisplayHeight,
                "client_width",viewport.Width,"client_height",viewport.Height,
                "target_width",desktop.Width,"target_height",desktop.Height,
                "display_policy",PreserveManagerDesktop?"preserved-manager-desktop":"adaptive-resolution",
                "desktop_width",ResizeGetComInt32(_client,"DesktopWidth"),
                "desktop_height",ResizeGetComInt32(_client,"DesktopHeight"),
                "event_desktop_width",_displayEventDesktop.Width,
                "event_desktop_height",_displayEventDesktop.Height,
                "smart_sizing",smartSizing,"logon_complete",_displayLoginComplete,
                "desktop_scale_requested",RdpDisplaySettings.DesktopScalePercent,
                "device_scale_requested",100,"state",State);
            _lastDisplayWidth=desktop.Width;
            _lastDisplayHeight=desktop.Height;
        }
        if(_displayResizeCompleted)
        {
            if(PreserveManagerDesktop
                &&(presentationViewportChanged||_displayPresentationWaitsForResize))
            {
                var smartSizing=CompleteDisplayPresentationResize();
                _lastDisplayResizeMode="preserved-manager-desktop";
                ClientDiagnostics.Event("rdp.display.resize.preserved","profile_id",_profile.Id,
                    "view_id",_displayDiagnosticsId,"connection_generation",_connectionGeneration,
                    "resize_id",_displayResizeSequence,"client_width",viewport.Width,
                    "client_height",viewport.Height,"target_width",desktop.Width,
                    "target_height",desktop.Height,"event_desktop_width",_displayEventDesktop.Width,
                    "event_desktop_height",_displayEventDesktop.Height,
                    "resolution_confirmed",_displayEventDesktop==desktop,
                    "smart_sizing",smartSizing,"local_zoom_requested",RequestedDisplayZoomPercent,
                    "local_zoom_applied",_lastAppliedDisplayZoomPercent,
                    "remote_resolution_changed",false,"remote_dpi_changed",false,
                    "reconnect_requested",false);
            }
            else if(_displayPresentationWaitsForResize)CompleteDisplayPresentationResize();
            return DisplayResizeResult.Applied;
        }
        if(legacy)return FinishLocalDisplaySizing("legacy-windows7",false);
        if(_displayUpdatesUnavailable)return FinishLocalDisplaySizing(_displayUpdateFallbackReason,false);

        // A successful call is only a request. Confirm an update with a fresh
        // remote-size event; DesktopWidth/Height alone may describe initial size.
        if(_displayRequestAccepted)
        {
            if(_displayEventRevision>_displayRequestEventRevision&&_displayEventDesktop==desktop)
                return FinishAdaptiveDisplaySizing("OnRemoteDesktopSizeChange");
        }
        else if(_displayUpdateAttempts==0)
        {
            var reported=!_displayEventDesktop.IsEmpty?_displayEventDesktop:
                new System.Drawing.Size(Math.Max(0,ResizeGetComInt32(_client,"DesktopWidth")),
                    Math.Max(0,ResizeGetComInt32(_client,"DesktopHeight")));
            if(reported==desktop)
                return FinishAdaptiveDisplaySizing(_displayEventDesktop.IsEmpty
                    ?"initial-activex-properties":"OnRemoteDesktopSizeChange");
        }

        var now=DateTime.UtcNow;
        if(now>=_displayResizeDeadlineUtc)
            return FinishLocalDisplaySizing("remote-size-not-confirmed",true);
        if(_displayRequestAccepted&&now-_displayRequestUtc<DisplayConfirmationDelay)
            return DisplayResizeResult.Waiting;
        if(_displayUpdateAttempts>=DisplayUpdateAttemptLimit)
            return FinishLocalDisplaySizing("display-update-attempt-limit",true);

        ++_displayUpdateAttempts;
        _displayRequestUtc=now;
        // Keep the revision of the last accepted request across a transient
        // retry failure so a delayed server response can still confirm it.
        var revisionBeforeRequest=_displayEventRevision;
        var result=RdpDisplaySettings.TryUpdateEmbeddedDisplay(_client,desktop,
            _profile.Id,_displayDiagnosticsId,_displayResizeSequence,_displayUpdateAttempts);
        if(result==RdpDisplaySettings.DisplayUpdateResult.Accepted)
        {
            _displayRequestAccepted=true;
            _displayRequestEventRevision=revisionBeforeRequest;
            _lastDisplayResizeMode="awaiting-remote-size-confirmation";
        }
        else if(result==RdpDisplaySettings.DisplayUpdateResult.Unavailable)
            return FinishLocalDisplaySizing("display-update-api-unavailable",true);
        return DisplayResizeResult.Waiting;
    }

    private DisplayResizeResult FinishAdaptiveDisplaySizing(string confirmationSource)
    {
        _displayResizeCompleted=true;
        if(!_standalonePresentation)_preservedManagerDesktop=_displayResizeTarget;
        CompleteDisplayPresentationResize();
        _lastDisplayResizeMode=_displayUpdateAttempts>0?"adaptive-resolution":"reported-size-matches";
        ClientDiagnostics.Event("rdp.display.resize.applied","profile_id",_profile.Id,
            "view_id",_displayDiagnosticsId,"connection_generation",_connectionGeneration,
            "resize_id",_displayResizeSequence,"remote_os",DisplayServerKind,
            "mode",_lastDisplayResizeMode,"client_width",_activeXHost?.ClientSize.Width??0,
            "client_height",_activeXHost?.ClientSize.Height??0,
            "target_width",_displayResizeTarget.Width,"target_height",_displayResizeTarget.Height,
            "display_policy",PreserveManagerDesktop?"preserved-manager-desktop":"adaptive-resolution",
            "desktop_width",_client==null?-1:ResizeGetComInt32(_client,"DesktopWidth"),
            "desktop_height",_client==null?-1:ResizeGetComInt32(_client,"DesktopHeight"),
            "event_desktop_width",_displayEventDesktop.Width,
            "event_desktop_height",_displayEventDesktop.Height,
            "confirmation_source",confirmationSource,"attempts",_displayUpdateAttempts,
            "remote_resolution_changed",_displayUpdateAttempts>0,
            "desktop_scale_requested",RdpDisplaySettings.DesktopScalePercent,
            "device_scale_requested",100,"reconnect_requested",false,
            "local_zoom_requested",RequestedDisplayZoomPercent,
            "local_zoom_applied",_lastAppliedDisplayZoomPercent,"expanded_mode",_expandedDisplayMode);
        return DisplayResizeResult.Applied;
    }

    private DisplayResizeResult FinishLocalDisplaySizing(string reason,bool disableUpdates)
    {
        if(disableUpdates)
        {
            _displayUpdatesUnavailable=true;
            _displayUpdateFallbackReason=reason;
        }
        _displayResizeCompleted=true;
        _displayRequestAccepted=false;
        var smartSizing=CompleteDisplayPresentationResize();
        var legacy=string.Equals(DisplayServerKind,"Win 7",StringComparison.OrdinalIgnoreCase);
        _lastDisplayResizeMode=_lastAppliedDisplayZoomPercent>0
            ?(legacy?"w7-local-zoom":"local-zoom")
            :legacy?(smartSizing?"w7-smart-sizing":"w7-scrollbars")
            :(smartSizing?"local-smart-sizing":"local-scrollbars");
        ClientDiagnostics.Event("rdp.display.resize.fallback","profile_id",_profile.Id,
            "view_id",_displayDiagnosticsId,"connection_generation",_connectionGeneration,
            "resize_id",_displayResizeSequence,"remote_os",DisplayServerKind,"reason",reason,
            "mode",_lastDisplayResizeMode,"client_width",_displayResizeTarget.Width,
            "client_height",_displayResizeTarget.Height,
            "desktop_width",_client==null?-1:ResizeGetComInt32(_client,"DesktopWidth"),
            "desktop_height",_client==null?-1:ResizeGetComInt32(_client,"DesktopHeight"),
            "event_desktop_width",_displayEventDesktop.Width,
            "event_desktop_height",_displayEventDesktop.Height,
            "attempts",_displayUpdateAttempts,"resolution_confirmed",false,
            "updates_disabled",_displayUpdatesUnavailable,"reconnect_requested",false,
            "local_zoom_requested",RequestedDisplayZoomPercent,
            "local_zoom_applied",_lastAppliedDisplayZoomPercent,"expanded_mode",_expandedDisplayMode);
        return DisplayResizeResult.Applied;
    }

    private void SuspendDisplayAdaptation()
    {
        StopDisplayPresentation();
        _displayResizeTimer?.Stop();
        _displayLoginComplete=false;
        _displayResizeCandidate=System.Drawing.Size.Empty;
        _displayResizeTarget=System.Drawing.Size.Empty;
        _preservedManagerDesktop=System.Drawing.Size.Empty;
        _displayPresentationViewport=System.Drawing.Size.Empty;
        _displayEventDesktop=System.Drawing.Size.Empty;
        _displayResizeCompleted=false;
        _displayRequestAccepted=false;
        _displayUpdateAttempts=0;
    }

    private void StopDisplayAdaptation()
    {
        SuspendDisplayAdaptation();
        _displayResizeRetries=0;
        DetachDisplayEvents();
    }

    private void PrepareRemoteDisplayForConnection(System.Drawing.Size desktop)
    {
        var viewport=desktop;
        desktop=RdpManagerDesktopSizing.InitialDesktop(viewport,_managerDesktopReferenceArea,
            _standalonePresentation,_expandedDisplayMode);
        StopDisplayAdaptation();
        _lastObservedRdpConnected=-1;
        _lastObservedDesktopWidth=_lastObservedDesktopHeight=-1;
        _lastDisplayResizeMode="initial";
        _lastDisplayResizeUtc=null;
        _lastDisplayWidth=_lastDisplayHeight=0;
        var client=_client??throw new InvalidOperationException("RDP display is not initialized.");
        ResetDisplayPresentation();
        _initialDisplayDesktop=desktop;
        _displayUpdatesUnavailable=false;
        _displayUpdateFallbackReason="";
        _displayEventRevision=0;
        AttachDisplayEvents(client);

        // Desktop dimensions and the monitor reference are physical pixels.
        // Local client DPI is diagnostic only, never the remote desktop scale.
        RdpDisplaySettings.ApplyEmbeddedScale(client,_profile.Id,_displayDiagnosticsId);
        var smartSizing=ResizeEnableSmartSizing(client);
        var widthSet=ResizeSetComProperty(client,"DesktopWidth",desktop.Width);
        var heightSet=ResizeSetComProperty(client,"DesktopHeight",desktop.Height);
        if(!widthSet||!heightSet)
            throw new InvalidOperationException(LocalizationService.IsEnglish
                ?"The RDP control could not set the tab's initial desktop resolution."
                :"Не удалось задать начальное разрешение рабочего стола для вкладки RDP.");
        _lastDisplayWidth=desktop.Width;
        _lastDisplayHeight=desktop.Height;
        var source=PresentationSource.FromVisual(FormsHost);
        var transform=source?.CompositionTarget?.TransformToDevice;
        ClientDiagnostics.Event("rdp.display.initial","profile_id",_profile.Id,"mode","embedded",
            "view_id",_displayDiagnosticsId,"connection_generation",_connectionGeneration,
            "remote_os",DisplayServerKind,"client_width",viewport.Width,"client_height",viewport.Height,
            "desktop_width",desktop.Width,"desktop_height",desktop.Height,
            "manager_reference_width",_managerDesktopReferenceArea.Width,
            "manager_reference_height",_managerDesktopReferenceArea.Height,
            "initial_policy",desktop!=viewport?"monitor-referenced-manager":"viewport",
            "native_width",_activeXHost!.ClientSize.Width,"native_height",_activeXHost.ClientSize.Height,
            "wpf_width",FormsHost.ActualWidth,"wpf_height",FormsHost.ActualHeight,
            "wpf_dpi_x",96*(transform?.M11??1),"wpf_dpi_y",96*(transform?.M22??1),
            "layout_wait_ms",(long)(DateTime.UtcNow-_connectionLayoutStartedUtc).TotalMilliseconds,
            "smart_sizing",smartSizing,"width_set",widthSet,"height_set",heightSet,
            "desktop_scale_requested",RdpDisplaySettings.DesktopScalePercent,
            "device_scale_requested",100,
            "dynamic_resolution",!_displayUpdatesUnavailable
                &&!string.Equals(DisplayServerKind,"Win 7",StringComparison.OrdinalIgnoreCase),
            "local_zoom_requested",RequestedDisplayZoomPercent,"expanded_mode",_expandedDisplayMode,
            "fix",ProductVersion.Informational);
    }

    private void ObserveRdpConnectionState(int connected)
    {
        if(_lastObservedRdpConnected==1&&connected!=1)SuspendDisplayAdaptation();
        if(connected==1&&_client!=null)
        {
            var desktopWidth=ResizeGetComInt32(_client,"DesktopWidth");
            var desktopHeight=ResizeGetComInt32(_client,"DesktopHeight");
            if(_lastObservedDesktopWidth!=desktopWidth||_lastObservedDesktopHeight!=desktopHeight)
            {
                _lastObservedDesktopWidth=desktopWidth;
                _lastObservedDesktopHeight=desktopHeight;
                ClientDiagnostics.Event("rdp.display.observed","profile_id",_profile.Id,
                    "view_id",_displayDiagnosticsId,"connection_generation",_connectionGeneration,
                    "source","activex-properties","desktop_width",desktopWidth,
                    "desktop_height",desktopHeight,"initial_width",_initialDisplayDesktop.Width,
                    "initial_height",_initialDisplayDesktop.Height,
                    "client_width",_activeXHost?.ClientSize.Width??0,
                    "client_height",_activeXHost?.ClientSize.Height??0,
                    "desktop_scale_requested",RdpDisplaySettings.DesktopScalePercent,
                    "last_resize_id",_displayResizeSequence,"last_resize_mode",_lastDisplayResizeMode);
            }
        }
        if(_lastObservedRdpConnected==connected)return;
        var previous=_lastObservedRdpConnected;
        _lastObservedRdpConnected=connected;
        ClientDiagnostics.Event("rdp.activex.connection-state","profile_id",_profile.Id,
            "view_id",_displayDiagnosticsId,"connection_generation",_connectionGeneration,
            "previous",previous,"connected",connected,"state",State,
            "extended_reason",connected==0?ReadDisconnectReason():0,
            "last_resize_id",_displayResizeSequence,"last_resize_mode",_lastDisplayResizeMode,
            "milliseconds_since_resize",_lastDisplayResizeUtc.HasValue
                ?(long)(DateTime.UtcNow-_lastDisplayResizeUtc.Value).TotalMilliseconds:-1L);
    }

    private static bool ResizeEnableSmartSizing(object client)
    {
        object? advancedSettings=ResizeGetComProperty(client,"AdvancedSettings2")
                                 ??ResizeGetComProperty(client,"AdvancedSettings");
        return advancedSettings!=null&&ResizeSetComProperty(advancedSettings,"SmartSizing",true);
    }

    private static int ResizeGetComInt32(object target,string propertyName)
    {
        object? value=ResizeGetComProperty(target,propertyName);
        if(value==null)return -1;
        try{return Convert.ToInt32(value,CultureInfo.InvariantCulture);}
        catch{return -1;}
    }

    private static object? ResizeGetComProperty(object target,string propertyName)
    {
        try
        {
            return target.GetType().InvokeMember(
                propertyName,
                BindingFlags.GetProperty,
                null,
                target,
                null);
        }
        catch
        {
            return null;
        }
    }

    private static bool ResizeSetComProperty(object target,string propertyName,object value)
    {
        try
        {
            target.GetType().InvokeMember(
                propertyName,
                BindingFlags.SetProperty,
                null,
                target,
                new[]{value});
            return true;
        }
        catch
        {
            return false;
        }
    }

    private enum DisplayResizeResult
    {
        Applied,
        Waiting
    }
}
