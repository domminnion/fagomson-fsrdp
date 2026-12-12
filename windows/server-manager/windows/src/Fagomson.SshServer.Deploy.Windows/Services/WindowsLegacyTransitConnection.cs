using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// W7 ordinary-shell logons do not carry WTSWorkingDirectory. Do not substitute
// a same-user or newest-session heuristic: prove the exact mstsc TCP transport.
internal static class WindowsLegacyTransitConnection
{
    internal sealed record Endpoint(uint Address, int Port);
    internal sealed record Flow(Endpoint Client, Endpoint Server);
    private const int AddressFamilyIpv4 = 2, WinStationRemoteAddress = 29;
    private const uint Established = 5, OwnerPidAll = 5, InsufficientBuffer = 122;
    private const int MaxTableBytes = 16 * 1024 * 1024;

    private static void RequireWindows7()
    {
        if (Environment.OSVersion.Version.Major != 6 || Environment.OSVersion.Version.Minor != 1)
            throw new InvalidOperationException("Legacy transit endpoint discovery is restricted to Windows 7.");
    }

    internal static IReadOnlyList<Flow> ReadViewerFlows(Process viewer, int listenerPort)
    {
        RequireWindows7();
        if (listenerPort is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(listenerPort));
        viewer.Refresh();
        if (viewer.HasExited) return Array.Empty<Flow>();
        using var caller = Process.GetCurrentProcess();
        var expected = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "mstsc.exe");
        if (viewer.SessionId != caller.SessionId ||
            !string.Equals(viewer.MainModule?.FileName, expected, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("The legacy transit viewer is not our local system RDP client.");

        var size = 0;
        var result = GetExtendedTcpTable(IntPtr.Zero, ref size, false, AddressFamilyIpv4, OwnerPidAll, 0);
        if (result is not (0 or InsufficientBuffer)) throw new Win32Exception(checked((int)result));
        for (var attempt = 0; attempt < 3; attempt++)
        {
            if (size is < 4 or > MaxTableBytes) throw new IOException("Invalid TCP owner table size.");
            var capacity = size;
            var buffer = Marshal.AllocHGlobal(capacity);
            try
            {
                result = GetExtendedTcpTable(buffer, ref size, false, AddressFamilyIpv4, OwnerPidAll, 0);
                if (result == InsufficientBuffer) continue;
                if (result != 0) throw new Win32Exception(checked((int)result));
                if (size < 4 || size > capacity) throw new IOException("Invalid returned TCP owner table size.");
                var count = Marshal.ReadInt32(buffer);
                var stride = Marshal.SizeOf<TcpRow>();
                if (count < 0 || count > (size - 4) / stride) throw new IOException("Incomplete TCP owner table.");
                var flows = new List<Flow>();
                for (var i = 0; i < count; i++)
                {
                    var row = Marshal.PtrToStructure<TcpRow>(IntPtr.Add(buffer, 4 + i * stride));
                    if (row.State != Established || row.Pid != (uint)viewer.Id ||
                        NetworkPort(row.RemotePort) != listenerPort ||
                        !new IPAddress(BitConverter.GetBytes(row.RemoteAddress)).Equals(IPAddress.Parse("127.0.0.2")) ||
                        !IPAddress.IsLoopback(new IPAddress(BitConverter.GetBytes(row.LocalAddress)))) continue;
                    var port = NetworkPort(row.LocalPort);
                    if (port > 0) flows.Add(new(new(row.LocalAddress, port), new(row.RemoteAddress, listenerPort)));
                }
                return flows.Distinct().ToArray();
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        throw new IOException("The TCP owner table kept changing; transit ownership was not inferred.");
    }

    internal static bool TryReadSessionEndpoint(int sessionId, out Endpoint? endpoint, out string reason)
    {
        RequireWindows7();
        endpoint = null;
        if (sessionId <= 0) { reason = "invalid-session"; return false; }
        try
        {
            var capacity = Marshal.SizeOf<RemoteAddress>();
            if (!WinStationQueryInformationW(IntPtr.Zero, (uint)sessionId, WinStationRemoteAddress,
                out var address, capacity, out var returned))
            {
                reason = "win32=" + Marshal.GetLastWin32Error();
                return false;
            }
            if (returned < 12 || returned > capacity || address.Family != AddressFamilyIpv4)
            {
                reason = "unsupported-endpoint-layout";
                return false;
            }
            var port = NetworkPort(address.Port);
            if (port == 0 || !IPAddress.IsLoopback(new IPAddress(BitConverter.GetBytes(address.Address))))
            {
                reason = "not-a-local-transit-endpoint";
                return false;
            }
            endpoint = new(address.Address, port);
            reason = "available";
            return true;
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException)
        {
            throw new PlatformNotSupportedException(WindowsLegacyShadowBridge.T(
                "Windows 7 не предоставляет данные для безопасной привязки транзитного RDP. Ручной Shadow остаётся доступен.",
                "Windows 7 does not provide safe transit RDP endpoint discovery. Manual Shadow remains available."), error);
        }
    }

    private static int NetworkPort(uint value) => (int)(((value & 0xFFu) << 8) | ((value >> 8) & 0xFFu));

    [StructLayout(LayoutKind.Sequential)]
    private struct TcpRow
    {
        public uint State, LocalAddress, LocalPort, RemoteAddress, RemotePort, Pid;
    }

    // MS-TSTS WINSTATIONREMOTEADDRESS: a USHORT family followed by a
    // four-byte-aligned IPv4/IPv6 union. Only the fixed IPv4 fields are read.
    [StructLayout(LayoutKind.Explicit, Size = 32)]
    private struct RemoteAddress
    {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(4)] public ushort Port;
        [FieldOffset(8)] public uint Address;
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size,
        [MarshalAs(UnmanagedType.Bool)] bool order, int family, uint tableClass, uint reserved);

    // Isolated legacy native entry point; no fallback to an unproven session ID.
    [DllImport("winsta.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool WinStationQueryInformationW(IntPtr server, uint sessionId,
        int infoClass, out RemoteAddress information, int size, out int returned);
}
