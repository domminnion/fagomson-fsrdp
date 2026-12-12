using System;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

internal sealed class FullScreenToolbarAutoHide : IDisposable
{
    private ToolbarBehaviorSettings _behavior;
    private int ShowDelayMilliseconds=>_behavior.HoverDelayMilliseconds;
    private int ClickShowDelayMilliseconds=>_behavior.ClickDelayMilliseconds;
    private int HideDelayMilliseconds=>_behavior.HideDelayMilliseconds;
    private double HotspotHeightPixels=>_behavior.EdgeHeightPixels;
    private readonly Window _owner;
    private readonly Panel _dockParent;
    private readonly FrameworkElement _toolbar;
    private readonly RowDefinition _dockRow;
    private readonly double _dockHeight;
    private readonly double _originalHeight;
    private readonly double _originalWidth;
    private readonly Func<bool>? _keepOpen;
    private readonly Popup _popup;
    private readonly DispatcherTimer _timer;
    private TopEdgeClickObserver? _edgeClicks;
    private FrameworkElement? _companionToolbar;
    private StackPanel? _toolbarGroup;
    private bool _overlay;
    private bool _disposed;
    private long _hoverStarted;
    private long _awayStarted;

    internal FullScreenToolbarAutoHide(Window owner,Panel dockParent,
        FrameworkElement toolbar,RowDefinition dockRow,double dockHeight,
        Func<bool>? keepOpen=null)
    {
        _owner=owner;_dockParent=dockParent;_toolbar=toolbar;
        _behavior=AppSettingsStore.Load().ToolbarBehavior.Normalized();AppSettingsStore.Changed+=SettingsChanged;
        _dockRow=dockRow;_dockHeight=dockHeight;_keepOpen=keepOpen;
        _originalHeight=toolbar.Height;_originalWidth=toolbar.Width;
        // A separate HWND is required to appear above the native RDP host.
        // No transparent hit-test surface is placed over the remote desktop.
        _popup=new Popup
        {
            PlacementTarget=owner,
            Placement=PlacementMode.Relative,
            HorizontalOffset=0,
            VerticalOffset=0,
            StaysOpen=true,
            AllowsTransparency=false,
            PopupAnimation=PopupAnimation.None,
            Focusable=false
        };
        _timer=new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval=TimeSpan.FromMilliseconds(100)
        };
        _timer.Tick+=Timer_Tick;
        owner.SizeChanged+=Owner_SizeChanged;
        owner.LocationChanged+=Owner_LocationChanged;
        owner.Activated += Owner_Activated;
    }

    private void SettingsChanged()
    {
        if(_disposed||_owner.Dispatcher.HasShutdownStarted)return;
        _owner.Dispatcher.BeginInvoke(new Action(()=>
        {
            if(_disposed)return;
            var saved = AppSettingsStore.Load().ToolbarBehavior;
            if (_behavior.HasSameValues(saved)) return;
            _behavior = saved;
            _hoverStarted=_awayStarted=0;
            StopClickObserver("settings-changed");
            ClientDiagnostics.Event("ui.fullscreen.toolbar.settings","window",_owner.GetType().Name,
                "hover_ms",ShowDelayMilliseconds,"click_ms",ClickShowDelayMilliseconds,"hide_ms",HideDelayMilliseconds,
                "click_count",_behavior.ClickCount,"edge_px",HotspotHeightPixels,"click_enabled",_behavior.ClickRevealEnabled);
        }));
    }

    private void Owner_Activated(object? sender, EventArgs e) => SettingsChanged();

    internal void SetState(bool fullScreen,bool enabled)
    {
        if(_disposed)return;
        var overlay=fullScreen&&enabled;
        if(_overlay==overlay)return;
        _hoverStarted=_awayStarted=0;
        if(overlay)
        {
            _dockParent.Children.Remove(_toolbar);
            _toolbar.Height=_dockHeight;
            _toolbar.Width=Math.Max(1,_owner.ActualWidth);
            AttachPopupContent();
            // Reserve no row, even while the popup is visible. Showing/hiding
            // the toolbar cannot repeatedly resize the RDP desktop.
            _dockRow.Height=new GridLength(0);
            _overlay=true;
            _timer.Start();
        }
        else
        {
            _timer.Stop();
            StopClickObserver("auto-hide-disabled");
            _popup.IsOpen=false;
            ReleasePopupContent();
            _toolbar.Height=_originalHeight;
            _toolbar.Width=_originalWidth;
            _dockParent.Children.Add(_toolbar);
            _dockRow.Height=new GridLength(_dockHeight);
            _overlay=false;
        }
        ClientDiagnostics.Event("ui.fullscreen.toolbar.autohide",
            "window",_owner.GetType().Name,"enabled",overlay,
            "show_delay_ms",ShowDelayMilliseconds,
            "click_show_delay_ms",ClickShowDelayMilliseconds,
            "hide_delay_ms",HideDelayMilliseconds,
            "click_count",_behavior.ClickCount,"edge_px",HotspotHeightPixels,
            "click_enabled",_behavior.ClickRevealEnabled);
    }

    // The companion must already be detached from its owning view. Standalone
    // windows never set one and retain their original single-toolbar path.
    internal void SetCompanionToolbar(FrameworkElement? toolbar)
    {
        if(_disposed||ReferenceEquals(_companionToolbar,toolbar))return;
        var visible=_popup.IsOpen;
        if(_overlay)
        {
            _popup.IsOpen=false;
            ReleasePopupContent();
        }
        _companionToolbar=toolbar;
        if(_overlay)
        {
            AttachPopupContent();
            _popup.IsOpen=visible;
        }
    }

    private void AttachPopupContent()
    {
        if(_companionToolbar==null)
        {
            _popup.Child=_toolbar;
            return;
        }
        _toolbarGroup=new StackPanel{Width=_toolbar.Width};
        _toolbarGroup.Children.Add(_toolbar);
        _toolbarGroup.Children.Add(_companionToolbar);
        _popup.Child=_toolbarGroup;
    }

    private void ReleasePopupContent()
    {
        _popup.Child=null;
        _toolbarGroup?.Children.Clear();
        _toolbarGroup=null;
    }

    private void Timer_Tick(object? sender,EventArgs e)
    {
        if(!_overlay||_disposed)return;
        try
        {
            _edgeClicks?.FlushDiagnostics(_owner.GetType().Name);
            if(!_owner.IsVisible||_owner.WindowState==WindowState.Minimized
                ||PresentationSource.FromVisual(_owner)?.CompositionTarget==null)
            {
                HidePopup("window-hidden");
                return;
            }

            var keepOpen=_keepOpen?.Invoke()==true||Mouse.Captured!=null;
            if(!RdpProcessNative.IsOwnerActive(_owner)&&!keepOpen)
            {
                HidePopup("focus-lost");
                return;
            }
            var cursor=System.Windows.Forms.Cursor.Position;
            var point=new Point(cursor.X,cursor.Y);
            if(_popup.IsOpen)
            {
                if(keepOpen||ContainsScreenPoint(_popup.Child as FrameworkElement??_toolbar,point,6))
                {
                    _awayStarted=0;
                    return;
                }
                if(_awayStarted==0)_awayStarted=Stopwatch.GetTimestamp();
                if(ElapsedMilliseconds(_awayStarted)>=HideDelayMilliseconds)HidePopup();
                return;
            }

            var bounds=ScreenBounds(_owner);
            var hotspot=new Rect(bounds.Left,bounds.Top,bounds.Width,HotspotHeightPixels);
            if(_edgeClicks==null)
                _edgeClicks=new TopEdgeClickObserver(new WindowInteropHelper(_owner).Handle,hotspot,_behavior.ClickCount);
            else
                _edgeClicks.UpdateHotspot(hotspot);
            var atEdge = hotspot.Contains(point);
            // Wait for release if Windows is still reporting a mouse button down.
            if(TopEdgeClickObserver.IsAnyMouseButtonDown)
            {
                _hoverStarted=0;
                return;
            }
            if (!atEdge) _hoverStarted = 0;
            else if (_hoverStarted == 0) _hoverStarted = Stopwatch.GetTimestamp();
            var clickStarted=_edgeClicks.ClickStarted;
            var clicked=_behavior.ClickRevealEnabled&&clickStarted!=0
                &&ElapsedMilliseconds(clickStarted)>=ClickShowDelayMilliseconds;
            if (!clicked && (!atEdge || ElapsedMilliseconds(_hoverStarted) < ShowDelayMilliseconds)) return;
            var elapsed = ElapsedMilliseconds(clicked ? clickStarted : _hoverStarted);
            var scale = PresentationSource.FromVisual(_owner)?.CompositionTarget?.TransformToDevice.M22 ?? 1;
            _popup.VerticalOffset = HotspotHeightPixels / scale;
            _toolbar.Width=Math.Max(1,_owner.ActualWidth);
            if(_toolbarGroup!=null)_toolbarGroup.Width=_toolbar.Width;
            _popup.IsOpen=true;
            _hoverStarted=_awayStarted=0;
            _edgeClicks.ResetClick();
            ClientDiagnostics.Event("ui.fullscreen.toolbar.shown",
                "window",_owner.GetType().Name,
                "reason",clicked?"top-edge-click":"top-edge-dwell",
                "show_delay_ms",clicked?ClickShowDelayMilliseconds:ShowDelayMilliseconds,
                "elapsed_ms",Math.Round(elapsed),"cursor_at_edge",atEdge);
        }
        catch(InvalidOperationException)
        {
            // Layout or the popup's presentation source can disappear on close.
            HidePopup("window-layout-changed");
        }
    }

    private static Rect ScreenBounds(FrameworkElement element)
    {
        var origin=element.PointToScreen(new Point(0,0));
        var source=PresentationSource.FromVisual(element);
        var transform=source?.CompositionTarget?.TransformToDevice??Matrix.Identity;
        return new Rect(origin.X,origin.Y,
            Math.Max(0,element.ActualWidth*transform.M11),
            Math.Max(0,element.ActualHeight*transform.M22));
    }

    private static bool ContainsScreenPoint(FrameworkElement element,Point point,double margin)
    {
        if(!element.IsVisible||PresentationSource.FromVisual(element)==null)return false;
        var bounds=ScreenBounds(element);
        bounds.Inflate(margin,margin);
        return bounds.Contains(point);
    }

    private static double ElapsedMilliseconds(long start)
        =>(Stopwatch.GetTimestamp()-start)*1000.0/Stopwatch.Frequency;

    private void HidePopup(string? reason = null)
    {
        _hoverStarted=_awayStarted=0;
        _edgeClicks?.ResetClick(reason);
        if(!_popup.IsOpen)return;
        _popup.IsOpen=false;
        ClientDiagnostics.Event("ui.fullscreen.toolbar.hidden",
            "window",_owner.GetType().Name);
    }

    private void Owner_SizeChanged(object sender,SizeChangedEventArgs e)
    {
        if(_overlay)
        {
            _toolbar.Width=Math.Max(1,_owner.ActualWidth);
            if(_toolbarGroup!=null)_toolbarGroup.Width=_toolbar.Width;
        }
    }

    private void Owner_LocationChanged(object? sender,EventArgs e)
    {
        HidePopup("window-moved");
    }

    private void StopClickObserver(string reason)
    {
        if (_edgeClicks == null) return;
        _edgeClicks.ResetClick(reason);
        _edgeClicks.Dispose();
        _edgeClicks.FlushDiagnostics(_owner.GetType().Name);
        _edgeClicks = null;
    }

    public void Dispose()
    {
        if(_disposed)return;
        SetState(false,false);
        _timer.Stop();
        _timer.Tick-=Timer_Tick;
        _owner.SizeChanged-=Owner_SizeChanged;
        _owner.LocationChanged-=Owner_LocationChanged;
        _owner.Activated -= Owner_Activated;
        AppSettingsStore.Changed-=SettingsChanged;
        _disposed=true;
    }
}
