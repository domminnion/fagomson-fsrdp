using System;
using System.Globalization;
using System.Windows.Controls;
using System.Windows.Threading;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh.Controls;

public partial class EmbeddedRdpView
{
    private const int DisplayPresentationAttemptLimit=6;
    private static readonly TimeSpan DisplayPresentationRetryDelay=TimeSpan.FromMilliseconds(400);
    private static readonly TimeSpan DisplayPresentationRetryTimeout=TimeSpan.FromSeconds(4);
    private uint _preferredDisplayZoomPercent=0;
    private bool _expandedDisplayMode;
    private bool _displayPresentationInitialized;
    private bool _displayZoomApplyFailed;
    private bool _displayPresentationWaitsForResize;
    private int _lastAppliedDisplayZoomPercent=-1;
    private int _displayPresentationAttempts;
    private int _displayPresentationRetryGeneration=-1;
    private DateTime _displayPresentationRetryDeadlineUtc;
    private DispatcherTimer? _displayPresentationRetryTimer;

    // Zero denotes fit-to-viewport, not a zero-percent zoom.
    private uint RequestedDisplayZoomPercent => _expandedDisplayMode?0:_preferredDisplayZoomPercent;

    public void SetExpandedDisplayMode(bool expanded)
    {
        if(!RdpProcessWorker.IsWorkerProcess)
        {
            _expandedDisplayMode=expanded;
            RefreshDisplayZoomControls();
            PublishIsolatedPresentation();
            return;
        }
        if(_expandedDisplayMode==expanded)return;
        _expandedDisplayMode=expanded;
        BeginDisplayPresentationRequest();
        // Keep full-screen fit immediate. On return, restore enlargement only
        // after the resolution controller confirms the final native viewport.
        _displayPresentationWaitsForResize=!expanded;
        RefreshDisplayZoomControls();
        ApplyDisplayPresentation(true);
        QueueRemoteDisplayResize(DisplayResizeRetryLimit);
    }

    private void DisplayZoom_SelectionChanged(object sender,SelectionChangedEventArgs e)
    {
        if(!(DisplayZoomSelector?.SelectedItem is ComboBoxItem item)
            ||!uint.TryParse(Convert.ToString(item.Tag,CultureInfo.InvariantCulture),
                NumberStyles.Integer,CultureInfo.InvariantCulture,out var percent))return;
        if(percent!=0&&(percent<100||percent>200))return;
        _preferredDisplayZoomPercent=percent;
        // Preserve the XAML default, but do not log or use runtime context
        // until all controls and constructor-owned timers have been created.
        if(!_displayPresentationInitialized)return;
        if(!RdpProcessWorker.IsWorkerProcess)
        {
            RefreshDisplayZoomControls();
            PublishIsolatedPresentation();
            return;
        }
        BeginDisplayPresentationRequest();
        RefreshDisplayZoomControls();
        ClientDiagnostics.Event("rdp.display.zoom.request","profile_id",_profile.Id,
            "view_id",_displayDiagnosticsId,"connection_generation",_connectionGeneration,
            "zoom_requested",percent,"expanded_mode",_expandedDisplayMode,"state",State,
            "remote_dpi_changed",false,"reconnect_requested",false);
        // Store choices made during logon, and apply live choices directly.
        // Neither path disconnects or changes remote DPI.
        ApplyDisplayPresentation(true);
    }

    private void InitializeDisplayPresentation()
    {
        _displayPresentationInitialized=true;
        ResetDisplayPresentation();
    }

    private void BeginDisplayPresentationRequest()
    {
        _displayPresentationRetryTimer?.Stop();
        _displayPresentationAttempts=0;
        _displayPresentationRetryDeadlineUtc=DateTime.MinValue;
        _displayZoomApplyFailed=false;
    }

    private void ResetDisplayPresentation()
    {
        BeginDisplayPresentationRequest();
        _lastAppliedDisplayZoomPercent=-1;
        _displayPresentationWaitsForResize=!_expandedDisplayMode;
        RefreshDisplayZoomControls();
    }

    private void PrepareDisplayPresentationResize()
    {
        BeginDisplayPresentationRequest();
        _displayPresentationWaitsForResize=!_expandedDisplayMode;
    }

    private bool CompleteDisplayPresentationResize()
    {
        _displayPresentationWaitsForResize=false;
        return ApplyDisplayPresentation(true);
    }

    private void StopDisplayPresentation()
    {
        _displayPresentationRetryTimer?.Stop();
        _displayPresentationRetryGeneration=-1;
        _displayPresentationWaitsForResize=!_expandedDisplayMode;
        _displayPresentationAttempts=0;
    }

    private void QueueDisplayPresentationRetry()
    {
        if(IsClosed||IsClosing||_transportDisconnected||_expandedDisplayMode
            ||RequestedDisplayZoomPercent==0||_displayPresentationWaitsForResize)return;
        if(_displayPresentationAttempts>=DisplayPresentationAttemptLimit
            ||DateTime.UtcNow>=_displayPresentationRetryDeadlineUtc)
        {
            ClientDiagnostics.Event("rdp.display.zoom.retry-exhausted","profile_id",_profile.Id,
                "view_id",_displayDiagnosticsId,"connection_generation",_connectionGeneration,
                "zoom_requested",RequestedDisplayZoomPercent,"attempts",_displayPresentationAttempts,
                "selection_enabled",true,"fallback","fit-to-viewport","reconnect_requested",false);
            return;
        }

        if(_displayPresentationRetryTimer==null)
        {
            _displayPresentationRetryTimer=new DispatcherTimer(DispatcherPriority.Background)
            {
                Interval=DisplayPresentationRetryDelay
            };
            _displayPresentationRetryTimer.Tick+=DisplayPresentationRetryTimer_Tick;
        }
        _displayPresentationRetryGeneration=_connectionGeneration;
        _displayPresentationRetryTimer.Stop();
        _displayPresentationRetryTimer.Start();
        ClientDiagnostics.Event("rdp.display.zoom.retry-scheduled","profile_id",_profile.Id,
            "view_id",_displayDiagnosticsId,"connection_generation",_connectionGeneration,
            "zoom_requested",RequestedDisplayZoomPercent,"next_attempt",_displayPresentationAttempts+1,
            "delay_ms",(int)DisplayPresentationRetryDelay.TotalMilliseconds,
            "reconnect_requested",false);
    }

    private void DisplayPresentationRetryTimer_Tick(object? sender,EventArgs e)
    {
        _displayPresentationRetryTimer?.Stop();
        if(IsClosed||IsClosing||_transportDisconnected||_expandedDisplayMode
            ||_displayPresentationWaitsForResize
            ||_displayPresentationRetryGeneration!=_connectionGeneration
            ||_displayPresentationAttempts>=DisplayPresentationAttemptLimit
            ||DateTime.UtcNow>=_displayPresentationRetryDeadlineUtc)return;
        try{ApplyDisplayPresentation(true);}
        catch(Exception error)
        {
            _displayZoomApplyFailed=true;
            ClientDiagnostics.Failure("rdp.display.zoom.retry",error);
            RefreshDisplayZoomControls();
        }
    }

    private bool ApplyDisplayPresentation(bool force=false)
    {
        if(IsClosed||IsClosing||_transportDisconnected||_client==null
            ||State!=EmbeddedRdpState.Connected||ResizeGetComInt32(_client,"Connected")!=1)return false;

        var requested=RequestedDisplayZoomPercent;
        if(requested>0&&!_displayPresentationWaitsForResize
            &&(!_displayResizeCompleted||!TryReadDisplayViewport(out var viewport)
                ||SelectRemoteDisplayDesktop(viewport)!=_displayResizeTarget))
        {
            _displayPresentationWaitsForResize=true;
            QueueRemoteDisplayResize(DisplayResizeRetryLimit);
        }
        var effective=_displayPresentationWaitsForResize?0u:requested;
        if(!force&&!_displayZoomApplyFailed
            &&_lastAppliedDisplayZoomPercent==(int)effective)return effective==0;

        var smartSizing=false;
        var zoomApplied=false;
        if(effective>0)
        {
            if(_displayPresentationAttempts++==0)
                _displayPresentationRetryDeadlineUtc=DateTime.UtcNow+DisplayPresentationRetryTimeout;
            var advanced=ResizeGetComProperty(_client,"AdvancedSettings2")
                         ??ResizeGetComProperty(_client,"AdvancedSettings");
            // ZoomLevel and SmartSizing are mutually exclusive.
            if(advanced!=null&&ResizeSetComProperty(advanced,"SmartSizing",false))
                zoomApplied=RdpDisplaySettings.TryApplyEmbeddedZoom(_client,effective,
                    _profile.Id,_displayDiagnosticsId);
            _displayZoomApplyFailed=!zoomApplied;
            if(zoomApplied)
            {
                _lastAppliedDisplayZoomPercent=(int)effective;
                _displayPresentationRetryTimer?.Stop();
            }
            else effective=0;
        }
        else if(requested==0)
        {
            _displayZoomApplyFailed=false;
            _displayPresentationRetryTimer?.Stop();
        }

        if(effective==0)
        {
            // Preserve the full-screen fit policy and keep a usable image
            // during resize or retry. Never permanently disable the selector.
            if(_lastAppliedDisplayZoomPercent>0||requested>0)
                RdpDisplaySettings.TryApplyEmbeddedZoom(_client,100,
                    _profile.Id,_displayDiagnosticsId);
            smartSizing=ResizeEnableSmartSizing(_client);
            _lastAppliedDisplayZoomPercent=smartSizing?0:-1;
        }

        if(_displayZoomApplyFailed&&!_displayPresentationWaitsForResize)
            QueueDisplayPresentationRetry();
        RefreshDisplayZoomControls();
        ClientDiagnostics.Event("rdp.display.presentation","profile_id",_profile.Id,
            "view_id",_displayDiagnosticsId,"connection_generation",_connectionGeneration,
            "mode",zoomApplied?"local-zoom":smartSizing?"fit-to-viewport":"unchanged",
            "zoom_requested",requested,"zoom_applied",_lastAppliedDisplayZoomPercent,
            "zoom_apply_failed",_displayZoomApplyFailed,"zoom_attempt",_displayPresentationAttempts,
            "zoom_retry_pending",_displayPresentationRetryTimer?.IsEnabled==true,
            "waiting_for_resize",_displayPresentationWaitsForResize,
            "expanded_mode",_expandedDisplayMode,"smart_sizing",smartSizing,
            "scrolling_allowed",zoomApplied,"native_width",_activeXHost?.ClientSize.Width??0,
            "native_height",_activeXHost?.ClientSize.Height??0,
            "desktop_width",ResizeGetComInt32(_client,"DesktopWidth"),
            "desktop_height",ResizeGetComInt32(_client,"DesktopHeight"),
            "event_desktop_width",_displayEventDesktop.Width,
            "event_desktop_height",_displayEventDesktop.Height,
            "display_policy",PreserveManagerDesktop?"preserved-manager-desktop":"adaptive-resolution",
            "target_width",_displayResizeTarget.Width,"target_height",_displayResizeTarget.Height,
            "remote_dpi_changed",false,"reconnect_requested",false);
        return smartSizing;
    }

    private void RefreshDisplayZoomControls()
    {
        // SelectionChanged can run while InitializeComponent is still building
        // the following controls. Do not access those generated fields early.
        if(DisplayZoomSelector==null||DisplayZoomLabel==null||DisplayZoomModeText==null)return;
        var english=LocalizationService.IsEnglish;
        DisplayZoomLabel.Text=english?"Zoom":"\u041c\u0430\u0441\u0448\u0442\u0430\u0431";
        if(DisplayZoomSelector.Items.Count>0
            &&DisplayZoomSelector.Items[0] is ComboBoxItem fit)
            fit.Content=english?"Fit":"\u041f\u043e\u0434\u043e\u0433\u043d\u0430\u0442\u044c";
        DisplayZoomSelector.IsEnabled=!_expandedDisplayMode&&!IsClosed&&!IsClosing;
        var waiting=_displayPresentationWaitsForResize&&_preferredDisplayZoomPercent>0;
        var retrying=_displayPresentationRetryTimer?.IsEnabled==true;
        DisplayZoomModeText.Text=_expandedDisplayMode
            ?(english?"Full screen: fit":"\u041f\u043e\u043b\u043d\u044b\u0439 \u044d\u043a\u0440\u0430\u043d: \u043f\u043e\u0434\u0433\u043e\u043d\u043a\u0430")
            :waiting
                ?(english?"Waiting for tab size":"\u041e\u0436\u0438\u0434\u0430\u043d\u0438\u0435 \u0440\u0430\u0437\u043c\u0435\u0440\u0430 \u0432\u043a\u043b\u0430\u0434\u043a\u0438")
                :_displayZoomApplyFailed
                    ?(retrying
                        ?(english?"Retrying zoom":"\u041f\u043e\u0432\u0442\u043e\u0440 \u043f\u0440\u0438\u043c\u0435\u043d\u0435\u043d\u0438\u044f")
                        :(english?"Zoom not applied":"\u0423\u0432\u0435\u043b\u0438\u0447\u0435\u043d\u0438\u0435 \u043d\u0435 \u043f\u0440\u0438\u043c\u0435\u043d\u0435\u043d\u043e"))
                    :_preferredDisplayZoomPercent==0
                        ?(english?"Fit to tab":"\u041f\u043e\u0434\u0433\u043e\u043d\u043a\u0430 \u043a \u0432\u043a\u043b\u0430\u0434\u043a\u0435")
                        :(english?"Local zoom":"\u041b\u043e\u043a\u0430\u043b\u044c\u043d\u043e");
        var explanation=english
            ?"Change local zoom during the active session without reconnecting. Use scrollbars if the desktop does not fit. Full screen keeps automatic fit; your choice is restored after the tab size is confirmed. A failed attempt does not lock this list."
            :"\u041c\u0430\u0441\u0448\u0442\u0430\u0431 \u043c\u043e\u0436\u043d\u043e \u043c\u0435\u043d\u044f\u0442\u044c \u0432 \u0430\u043a\u0442\u0438\u0432\u043d\u043e\u0439 \u0441\u0435\u0441\u0441\u0438\u0438 \u0431\u0435\u0437 \u043f\u0435\u0440\u0435\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0435\u043d\u0438\u044f. \u0415\u0441\u043b\u0438 \u0440\u0430\u0431\u043e\u0447\u0438\u0439 \u0441\u0442\u043e\u043b \u043d\u0435 \u043f\u043e\u043c\u0435\u0449\u0430\u0435\u0442\u0441\u044f, \u0438\u0441\u043f\u043e\u043b\u044c\u0437\u0443\u0439\u0442\u0435 \u043f\u0440\u043e\u043a\u0440\u0443\u0442\u043a\u0443. \u0412 \u043f\u043e\u043b\u043d\u043e\u043c \u044d\u043a\u0440\u0430\u043d\u0435 \u0441\u043e\u0445\u0440\u0430\u043d\u044f\u0435\u0442\u0441\u044f \u043f\u043e\u0434\u0433\u043e\u043d\u043a\u0430; \u0432\u044b\u0431\u0440\u0430\u043d\u043d\u044b\u0439 \u043c\u0430\u0441\u0448\u0442\u0430\u0431 \u0432\u043e\u0441\u0441\u0442\u0430\u043d\u0430\u0432\u043b\u0438\u0432\u0430\u0435\u0442\u0441\u044f \u043f\u043e\u0441\u043b\u0435 \u043f\u043e\u0434\u0442\u0432\u0435\u0440\u0436\u0434\u0435\u043d\u0438\u044f \u0440\u0430\u0437\u043c\u0435\u0440\u0430 \u0432\u043a\u043b\u0430\u0434\u043a\u0438. \u041e\u0448\u0438\u0431\u043a\u0430 \u043f\u0440\u0438\u043c\u0435\u043d\u0435\u043d\u0438\u044f \u043d\u0435 \u0431\u043b\u043e\u043a\u0438\u0440\u0443\u0435\u0442 \u044d\u0442\u043e\u0442 \u0441\u043f\u0438\u0441\u043e\u043a.";
        DisplayZoomSelector.ToolTip=explanation;
        DisplayZoomModeText.ToolTip=DisplayZoomModeText.Text;
    }
}
