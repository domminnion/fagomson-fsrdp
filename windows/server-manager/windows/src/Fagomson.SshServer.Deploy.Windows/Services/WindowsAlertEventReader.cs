using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Xml.Linq;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record WindowsAlertEvent(long RecordId, DateTimeOffset Time, int EventId,
    string Provider, ulong Keywords, IReadOnlyDictionary<string, string> Data, string Message)
{
    public string Value(string name) => Data.TryGetValue(name, out var value) ? value : "";
    public bool AuditSuccess => (Keywords & 0x0020000000000000UL) != 0;
}

// Read-only Windows Event Log API; never enables an audit policy or modifies a channel.
internal static class WindowsAlertEventReader
{
    public static IReadOnlyList<WindowsAlertEvent> ReadNew(string channel, ref long? cursor, out bool reset)
    {
        reset = false;
        var latest = Read(channel, "*", reverse: true, maximum: 1).FirstOrDefault()?.RecordId ?? 0;
        if (cursor is null) { cursor = latest; return []; }
        if (latest < cursor.Value) { cursor = latest; reset = true; return []; }
        var events = Read(channel, "*[System[EventRecordID > " +
            cursor.Value.ToString(CultureInfo.InvariantCulture) +
            (channel == "Security" ? " and (EventID=4624 or EventID=4723)" : "") + "]]", reverse: false, maximum: 512);
        if (events.Count > 0) cursor = events[^1].RecordId;
        else cursor = latest;
        return events;
    }

    private static List<WindowsAlertEvent> Read(string channel, string queryText, bool reverse, int maximum)
    {
        var query = EvtQuery(IntPtr.Zero, channel, queryText, reverse ? 0x201 : 0x101);
        if (query == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        var result = new List<WindowsAlertEvent>();
        try
        {
            for (var i = 0; i < maximum; i++)
            {
                var handles = new IntPtr[1];
                if (!EvtNext(query, 1, handles, 100, 0, out var count))
                {
                    var error = Marshal.GetLastWin32Error();
                    if (error == 259) break;
                    throw new Win32Exception(error);
                }
                if (count != 1) break;
                try
                {
                    EvtRender(IntPtr.Zero, handles[0], 1, 0, IntPtr.Zero, out var size, out _);
                    if (size <= 0 || size > 1024 * 1024) throw new InvalidOperationException("Unsupported event size.");
                    var buffer = Marshal.AllocHGlobal(size);
                    try
                    {
                        if (!EvtRender(IntPtr.Zero, handles[0], 1, size, buffer, out _, out _))
                            throw new Win32Exception(Marshal.GetLastWin32Error());
                        var xml = XDocument.Parse(Marshal.PtrToStringUni(buffer) ?? "");
                        XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
                        var system = xml.Root?.Element(ns + "System") ?? throw new InvalidOperationException("Missing event system.");
                        var data = xml.Root?.Element(ns + "EventData")?.Elements(ns + "Data").ToArray() ?? [];
                        var keywordsText = ((string?)system.Element(ns + "Keywords") ?? "0").Replace("0x", "", StringComparison.OrdinalIgnoreCase);
                        ulong.TryParse(keywordsText, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var keywords);
                        result.Add(new(
                            long.Parse(system.Element(ns + "EventRecordID")!.Value, CultureInfo.InvariantCulture),
                            DateTimeOffset.Parse((string)system.Element(ns + "TimeCreated")!.Attribute("SystemTime")!,
                                CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal),
                            int.Parse(system.Element(ns + "EventID")!.Value, CultureInfo.InvariantCulture),
                            (string?)system.Element(ns + "Provider")?.Attribute("Name") ?? "", keywords,
                            data.Where(d => d.Attribute("Name") is not null).GroupBy(d => (string)d.Attribute("Name")!)
                                .ToDictionary(g => g.Key, g => g.First().Value),
                            string.Join(" ", data.Select(d => d.Value))));
                    }
                    finally { Marshal.FreeHGlobal(buffer); }
                }
                finally { EvtClose(handles[0]); }
            }
        }
        finally { EvtClose(query); }
        return result;
    }

    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr EvtQuery(IntPtr session, string path, string query, int flags);
    [DllImport("wevtapi.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EvtNext(IntPtr query, int count, [Out] IntPtr[] events, int timeout, int flags, out int returned);
    [DllImport("wevtapi.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EvtRender(IntPtr context, IntPtr handle, int flags, int size, IntPtr buffer, out int used, out int count);
    [DllImport("wevtapi.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool EvtClose(IntPtr handle);
}
