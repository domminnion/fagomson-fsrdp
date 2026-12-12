using System;
using System.Collections.Generic;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Drawing;
using System.Windows.Forms;

namespace Fagomson.RdpOverSsh.Services;

internal static class RdpDisplaySettings
{
    internal const uint DesktopScalePercent=100;

    internal static Size CreateDesktop(int width,int height)
    {
        // RDP dimensions are pixels, not WPF device-independent units.
        return new Size(Math.Max(200,Math.Min(8192,width))&~1,
                        Math.Max(200,Math.Min(8192,height))&~1);
    }

    internal static void AppendStandaloneSettings(List<string> lines,bool fullScreen,string profileId)
    {
        Rectangle bounds;
        try
        {
            var screen=Screen.FromPoint(Cursor.Position);
            bounds=fullScreen?screen.Bounds:screen.WorkingArea;
        }
        catch(Exception error)
        {
            bounds=new Rectangle(0,0,1280,720);
            ClientDiagnostics.Event("rdp.display.monitor-fallback","profile_id",profileId,
                "type",error.GetType().FullName);
        }

        var desktop=CreateDesktop(bounds.Width,bounds.Height);
        lines.Add("desktopwidth:i:"+desktop.Width.ToString(CultureInfo.InvariantCulture));
        lines.Add("desktopheight:i:"+desktop.Height.ToString(CultureInfo.InvariantCulture));
        lines.Add("smart sizing:i:1");
        lines.Add("dynamic resolution:i:0");
        lines.Add("use multimon:i:0");
        lines.Add("desktopscalefactor:i:"+DesktopScalePercent.ToString(CultureInfo.InvariantCulture));
        lines.Add("devicescalefactor:i:100");
        ClientDiagnostics.Event("rdp.display.initial","profile_id",profileId,"mode","external",
            "desktop_width",desktop.Width,"desktop_height",desktop.Height,
            "desktop_scale_requested",DesktopScalePercent,"device_scale_requested",100,
            "smart_sizing",true,"dynamic_resolution",false,"full_screen",fullScreen);
    }

    internal static void ApplyEmbeddedScale(object client,string profileId,string viewId)
    {
        var deviceSet=TrySetExtendedProperty(client,"DeviceScaleFactor",100u,profileId,viewId);
        var desktopSet=TrySetExtendedProperty(client,"DesktopScaleFactor",DesktopScalePercent,profileId,viewId);
        var zoomSet=TrySetExtendedProperty(client,"EnableZoom",true,profileId,viewId);
        ClientDiagnostics.Event("rdp.display.scale","profile_id",profileId,"view_id",viewId,
            "mode","embedded","desktop_scale_requested",DesktopScalePercent,
            "device_scale_requested",100,"desktop_scale_set",desktopSet,
            "device_scale_set",deviceSet,"enable_zoom_set",zoomSet);
    }

    internal enum DisplayUpdateResult
    {
        Accepted,
        RetryableFailure,
        Unavailable
    }

    internal static DisplayUpdateResult TryUpdateEmbeddedDisplay(object client,Size desktop,
        string profileId,string viewId,int resizeId,int attempt)
    {
        // A virtual 96-DPI display keeps remote desktop/device scale at 100%.
        var physicalWidth=(uint)Math.Max(10,Math.Min(10000,Math.Round(desktop.Width*25.4/96)));
        var physicalHeight=(uint)Math.Max(10,Math.Min(10000,Math.Round(desktop.Height*25.4/96)));
        try
        {
            var result=client.GetType().InvokeMember("UpdateSessionDisplaySettings",
                BindingFlags.InvokeMethod|BindingFlags.Instance|BindingFlags.Public|BindingFlags.IgnoreCase,
                null,client,new object[]{(uint)desktop.Width,(uint)desktop.Height,
                    physicalWidth,physicalHeight,0u,DesktopScalePercent,100u},CultureInfo.InvariantCulture);
            ClientDiagnostics.Event("rdp.display.api","profile_id",profileId,"view_id",viewId,
                "resize_id",resizeId,"attempt",attempt,"method","UpdateSessionDisplaySettings",
                "success",true,"result",result,"width",desktop.Width,"height",desktop.Height,
                "desktop_scale_requested",DesktopScalePercent,"device_scale_requested",100,
                "resolution_confirmed",false,"reconnect_requested",false);
            return DisplayUpdateResult.Accepted;
        }
        catch(Exception error)
        {
            while(error is TargetInvocationException&&error.InnerException!=null)error=error.InnerException;
            var hresult=unchecked((uint)error.HResult);
            // Early post-logon failures must not permanently disable adaptation.
            // All retries still share the controller's strict time/attempt budget.
            var retryable=error is COMException&&(hresult==0x8000FFFFu
                ||hresult==0x80004005u||hresult==0x8001010Au||hresult==0x8007139Fu);
            ClientDiagnostics.Event("rdp.display.api","profile_id",profileId,"view_id",viewId,
                "resize_id",resizeId,"attempt",attempt,"method","UpdateSessionDisplaySettings",
                "success",false,"retryable",retryable,"type",error.GetType().FullName,
                "hresult","0x"+hresult.ToString("X8",CultureInfo.InvariantCulture),
                "width",desktop.Width,"height",desktop.Height,
                "desktop_scale_requested",DesktopScalePercent,"device_scale_requested",100,
                "resolution_confirmed",false,"reconnect_requested",false);
            return retryable?DisplayUpdateResult.RetryableFailure:DisplayUpdateResult.Unavailable;
        }
    }

    internal static bool TryApplyEmbeddedZoom(object client,uint percent,string profileId,string viewId)
    {
        IRdpDisplayExtendedSettings settings;
        try
        {
            settings=(IRdpDisplayExtendedSettings)client;
            object value=percent;
            settings.SetProperty("ZoomLevel",ref value);
            ClientDiagnostics.Event("rdp.display.zoom.set","profile_id",profileId,"view_id",viewId,
                "requested",percent,"success",true,"setter_accepted",true,
                "readback_confirmed",false,"remote_dpi_changed",false,"reconnect_requested",false);
        }
        catch(Exception error)
        {
            while(error is TargetInvocationException&&error.InnerException!=null)error=error.InnerException;
            ClientDiagnostics.Event("rdp.display.zoom.set","profile_id",profileId,"view_id",viewId,
                "requested",percent,"success",false,"type",error.GetType().FullName,
                "hresult","0x"+error.HResult.ToString("X8",CultureInfo.InvariantCulture),
                "remote_dpi_changed",false,"reconnect_requested",false);
            ClientDiagnostics.Event("rdp.display.zoom.property","profile_id",profileId,"view_id",viewId,
                "requested",percent,"success",false,"failure_stage","set",
                "setter_accepted",false,"readback_confirmed",false,
                "type",error.GetType().FullName,
                "hresult","0x"+error.HResult.ToString("X8",CultureInfo.InvariantCulture),
                "remote_dpi_changed",false,"reconnect_requested",false);
            return false;
        }

        try
        {
            settings.GetProperty("ZoomLevel",out var applied);
            var actual=Convert.ToUInt32(applied,CultureInfo.InvariantCulture);
            var matches=actual==percent;
            ClientDiagnostics.Event("rdp.display.zoom.get","profile_id",profileId,"view_id",viewId,
                "requested",percent,"applied",actual,"success",true,"matches_request",matches);
            ClientDiagnostics.Event("rdp.display.zoom.property","profile_id",profileId,"view_id",viewId,
                "requested",percent,"applied",actual,"success",matches,
                "setter_accepted",true,"readback_confirmed",matches,"readback_available",true,
                "remote_dpi_changed",false,"reconnect_requested",false);
            return matches;
        }
        catch(Exception error)
        {
            while(error is TargetInvocationException&&error.InnerException!=null)error=error.InnerException;
            // The setter succeeded. A failed getter does not justify resetting
            // the accepted zoom to 100% or declaring the setter unsupported.
            ClientDiagnostics.Event("rdp.display.zoom.get","profile_id",profileId,"view_id",viewId,
                "requested",percent,"success",false,"type",error.GetType().FullName,
                "hresult","0x"+error.HResult.ToString("X8",CultureInfo.InvariantCulture));
            ClientDiagnostics.Event("rdp.display.zoom.property","profile_id",profileId,"view_id",viewId,
                "requested",percent,"success",true,"failure_stage","get",
                "setter_accepted",true,"readback_confirmed",false,"readback_available",false,
                "type",error.GetType().FullName,
                "hresult","0x"+error.HResult.ToString("X8",CultureInfo.InvariantCulture),
                "remote_dpi_changed",false,"reconnect_requested",false);
            return true;
        }
    }

    private static bool TrySetExtendedProperty(object client,string name,object value,
                                               string profileId,string viewId)
    {
        try
        {
            var settings=(IRdpDisplayExtendedSettings)client;
            settings.SetProperty(name,ref value);
            // EnableZoom is write-only: a successful setter is its API result.
            if(string.Equals(name,"EnableZoom",StringComparison.Ordinal))
            {
                ClientDiagnostics.Event("rdp.display.property","profile_id",profileId,"view_id",viewId,
                    "property",name,"requested",value,"success",true,"readback_supported",false);
                return true;
            }
            settings.GetProperty(name,out var applied);
            ClientDiagnostics.Event("rdp.display.property","profile_id",profileId,"view_id",viewId,
                "property",name,"requested",value,"applied",applied,"success",true);
            return true;
        }
        catch(Exception error)
        {
            // Older controls can still connect using ordinary SmartSizing.
            ClientDiagnostics.Event("rdp.display.property","profile_id",profileId,"view_id",viewId,
                "property",name,"requested",value,"success",false,
                "type",error.GetType().FullName,
                "hresult","0x"+error.HResult.ToString("X8",CultureInfo.InvariantCulture));
            return false;
        }
    }

    [ComImport]
    [Guid("302D8188-0052-4807-806A-362B628F9AC5")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IRdpDisplayExtendedSettings
    {
        void SetProperty([MarshalAs(UnmanagedType.BStr)] string name,
                         [In,MarshalAs(UnmanagedType.Struct)] ref object value);
        void GetProperty([MarshalAs(UnmanagedType.BStr)] string name,
                         [Out,MarshalAs(UnmanagedType.Struct)] out object value);
    }
}
