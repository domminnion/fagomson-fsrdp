using System;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Fagomson.RdpOverSsh.Controls;

public partial class EmbeddedRdpView
{
    private static void ConfigurePointerFeedback(object client)
    {
        // A/B escape hatch for clients whose server-generated pointer placement
        // is needed. This does not disable cursor shapes or local user input.
        var configured = Environment.GetEnvironmentVariable("FSRDP_IGNORE_SERVER_MOUSE_MOVES");
        if (string.Equals(configured, "0", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(configured, "false", StringComparison.OrdinalIgnoreCase)) return;
        try
        {
            var settings = client as IMsRdpExtendedSettings;
            if (settings is null)
            {
                Trace.WriteLine("RDP pointer feedback: extended settings unavailable.");
                return;
            }
            object ignore = true; // VT_BOOL, passed by reference as VARIANT*.
            var result = settings.SetProperty("IgnoreServerGeneratedMouseMoves", ref ignore);
            Trace.WriteLine(result >= 0
                ? "RDP pointer feedback: server-generated mouse moves ignored."
                : "RDP pointer feedback: property unsupported; hr=0x" + result.ToString("X8"));
        }
        catch (COMException)
        {
            Trace.WriteLine("RDP pointer feedback: native property unavailable; default behavior retained.");
        }
        catch (InvalidCastException)
        {
            Trace.WriteLine("RDP pointer feedback: interface unavailable; default behavior retained.");
        }
    }
}

[ComImport]
[Guid("302D8188-0052-4807-806A-362B628F9AC5")]
[InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IMsRdpExtendedSettings
{
    [PreserveSig]
    int SetProperty([MarshalAs(UnmanagedType.BStr)] string name,
        [In, MarshalAs(UnmanagedType.Struct)] ref object value);

    [PreserveSig]
    int GetProperty([MarshalAs(UnmanagedType.BStr)] string name,
        [Out, MarshalAs(UnmanagedType.Struct)] out object value);
}
