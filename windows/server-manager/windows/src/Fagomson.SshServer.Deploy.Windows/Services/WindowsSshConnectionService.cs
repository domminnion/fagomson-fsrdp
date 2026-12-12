using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// No process termination is used here. Only an explicitly selected IPv4 TCP tuple can be closed.
internal static class WindowsSshConnectionService
{
    internal sealed record Result(IReadOnlyList<WindowsSessionEntry> Sessions, string Warning);
    private sealed record ProcessIdentity(long Created, string Path);
    private sealed record Accepted(int Pid, string User, string Address, int Port, long Time);
    private sealed record Subsystem(int Pid, long Time, bool Open);
    private sealed record Ownership(string Sid, string Evidence, int Pid, long Created, string Path,
        long SftpTime, bool SftpOpen);
    private static readonly object OwnershipSync = new();
    private static readonly Dictionary<string, Ownership> Owners = new(StringComparer.Ordinal);
    [ThreadStatic] private static List<Subsystem>? _subsystems;
    private static readonly Regex AcceptedPattern = new(
        @"\bAccepted \S+ for (?<user>.+?) from (?<ip>\S+) port (?<port>\d+)\b",
        RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));

    public static Result Inspect(IReadOnlyList<WindowsProcessEntry> processes,
        IReadOnlyList<WindowsLocalAccount> accounts)
    {
        var graph = processes.ToDictionary(p => p.Id);
        var metadata = new Dictionary<int, ProcessIdentity>();
        ProcessIdentity Info(int id)
        {
            if (!metadata.TryGetValue(id, out var info))
            {
                info = ReadIdentity(id);
                metadata[id] = info;
            }
            return info;
        }
        bool Descendant(int child, int parent)
        {
            var visited = new HashSet<int>();
            while (visited.Count < 64 && visited.Add(child) && graph.TryGetValue(child, out var node))
            {
                if (child == parent) return true;
                var childInfo = Info(child);
                var parentInfo = Info(node.ParentId);
                if (childInfo.Created == 0 || parentInfo.Created == 0 ||
                    parentInfo.Created > childInfo.Created) return false;
                child = node.ParentId;
            }
            return false;
        }

        var tcp = ReadTcp();
        var sshProcesses = processes.Where(p => IsSshName(p.Name)).Select(p => p.Id).ToHashSet();
        var listeners = tcp.Where(t => t.State == 2 && sshProcesses.Contains(t.Pid)).ToArray();
        var candidates = tcp.Where(t => (t.State == 5 || t.State == 8) && sshProcesses.Contains(t.Pid) &&
            (listeners.Length == 0 || listeners.Any(l => l.LocalPort == t.LocalPort))).ToArray();
        if (candidates.Length == 0)
        {
            lock (OwnershipSync) Owners.Clear();
            return new Result(Array.Empty<WindowsSessionEntry>(), "");
        }
        var accepted = ReadAccepted(out var logWarning);
        var serviceSids = accounts.Where(a => a.ServiceAccount).Select(a => a.Sid).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var result = new List<WindowsSessionEntry>();
        var liveIdentities = new HashSet<string>(StringComparer.Ordinal);
        foreach (var transport in candidates)
        {
            var owner = Info(transport.Pid);
            var connection = transport with { ProcessCreated = owner.Created, ProcessPath = owner.Path };
            var cacheKey = connection.Id + "|" + owner.Path;
            liveIdentities.Add(cacheKey);
            var acceptedMatches = accepted.Where(a =>
                a.Port == DecodePort(connection.RemotePort) && SameAddress(a.Address, connection.RemoteIp) &&
                connection.Created > 0 && a.Time >= connection.Created - TimeSpan.FromSeconds(2).Ticks &&
                sshProcesses.Contains(a.Pid) && Info(a.Pid).Created > 0 &&
                a.Time >= Info(a.Pid).Created &&
                (Descendant(a.Pid, connection.Pid) || Descendant(connection.Pid, a.Pid)))
                .Select(a => new { Event = a, Sid = ResolveSid(a.User, accounts) })
                .Where(a => a.Sid.Length > 0).ToArray();

            string sid = "", evidence = "";
            int? authenticationPid = null;
            // Never guess a user from a shared listener's descendants.
            if (acceptedMatches.Select(a => a.Sid).Distinct(StringComparer.OrdinalIgnoreCase).Count() == 1)
            {
                var match = acceptedMatches.OrderByDescending(a => a.Event.Time).First();
                sid = match.Sid;
                authenticationPid = match.Event.Pid;
                evidence = DeployLanguage.Text("Вход подтверждён журналом OpenSSH: ", "OpenSSH accepted login: ") +
                    ShowTime(match.Event.Time) + $"; PID {match.Event.Pid}.";
            }
            else if (acceptedMatches.Length == 0 && !listeners.Any(l => l.Pid == connection.Pid) && listeners.Length > 0)
            {
                var branch = processes.Where(p => Descendant(p.Id, connection.Pid)).ToArray();
                var owners = branch.Select(p => p.Sid).Where(s => IsAccountSid(s) && !serviceSids.Contains(s))
                    .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                if (owners.Length == 1)
                {
                    sid = owners[0];
                    evidence = DeployLanguage.Text("Владелец определён по отдельной ветке процессов SSH.",
                        "Owner identified from a separate SSH process branch.");
                }
            }
            Ownership? cached;
            lock (OwnershipSync) Owners.TryGetValue(cacheKey, out cached);
            var cachedValid = cached is not null && connection.Created > 0 && owner.Created > 0 &&
                owner.Path.Length > 0 && Info(cached.Pid).Created == cached.Created &&
                Info(cached.Pid).Path.Equals(cached.Path, StringComparison.OrdinalIgnoreCase) &&
                (Descendant(cached.Pid, connection.Pid) || Descendant(connection.Pid, cached.Pid));
            if (sid.Length == 0 && acceptedMatches.Length == 0 && cachedValid)
            {
                sid = cached!.Sid; evidence = cached.Evidence; authenticationPid = cached.Pid;
            }
            if (sid.Length > 0 && authenticationPid is { } verifiedPid && Info(verifiedPid).Created > 0)
            {
                var auth = Info(verifiedPid);
                var subsystem = _subsystems?.Where(item => item.Pid == verifiedPid && item.Time >= auth.Created &&
                    item.Time >= connection.Created).OrderByDescending(item => item.Time).FirstOrDefault();
                var sftpTime = cachedValid ? cached!.SftpTime : 0;
                var sftpOpen = cachedValid && cached!.SftpOpen;
                if (subsystem is not null && subsystem.Time >= sftpTime)
                { sftpTime = subsystem.Time; sftpOpen = subsystem.Open; }
                // A shared listener PID is not proof of a subsystem for this TCP tuple.
                var uniqueAuthentication = verifiedPid != connection.Pid &&
                    !listeners.Any(listener => listener.Pid == verifiedPid) &&
                    !accepted.Any(item => item.Pid == verifiedPid &&
                        (item.Port != DecodePort(connection.RemotePort) || !SameAddress(item.Address, connection.RemoteIp)) &&
                        item.Time >= auth.Created);
                connection = connection with { AuthenticationPid = verifiedPid, AuthenticationCreated = auth.Created,
                    InternalSftpActive = uniqueAuthentication && sftpOpen };
                lock (OwnershipSync) Owners[cacheKey] = new Ownership(sid, evidence, verifiedPid,
                    auth.Created, auth.Path, sftpTime, uniqueAuthentication && sftpOpen);
            }
            else { lock (OwnershipSync) Owners.Remove(cacheKey); }
            if (sid.Length == 0)
                evidence = DeployLanguage.Text("Владелец не определён. TCP-соединение само по себе не подтверждает вход пользователя.",
                    "Owner unknown. A TCP connection alone does not confirm a user login.");

            using var current = Process.GetCurrentProcess();
            var hostsManager = !listeners.Any(l => l.Pid == connection.Pid) && Descendant(current.Id, connection.Pid);
            if (authenticationPid.HasValue && !listeners.Any(l => l.Pid == authenticationPid.Value))
                hostsManager |= Descendant(current.Id, authenticationPid.Value);
            var reason = hostsManager ? DeployLanguage.Text("В этой ветке запущен менеджер.", "The manager runs in this process branch.")
                : sid.Length == 0 ? DeployLanguage.Text("Завершение недоступно без привязки к пользователю.", "Ending requires a verified user association.")
                : connection.Family != 2 ? DeployLanguage.Text("IPv6: в этой сборке доступен только просмотр.", "IPv6: read-only in this build.")
                : connection.Created <= 0 || owner.Created <= 0 || owner.Path.Length == 0
                    ? DeployLanguage.Text("Не удалось подтвердить время создания соединения или процесса.", "Connection or process creation time is unavailable.")
                : connection.State != 5 ? DeployLanguage.Text("Соединение уже закрывается.", "The connection is already closing.") : "";
            result.Add(new WindowsSessionEntry
            {
                Id = connection.Id, Sid = sid, Kind = "SSH", Ssh = connection, Current = hostsManager,
                State = connection.State == 5 ? DeployLanguage.Text("TCP установлен", "TCP established")
                    : DeployLanguage.Text("Закрывается", "Closing"),
                Source = connection.RemoteEndpoint + " -> " + connection.LocalEndpoint + $"; PID {connection.Pid}",
                Evidence = DeployLanguage.Text("TCP создано: ", "TCP created: ") + ShowTime(connection.Created) +
                    Environment.NewLine + evidence,
                CanEnd = reason.Length == 0, BlockReason = reason
            });
        }
        lock (OwnershipSync)
            foreach (var stale in Owners.Keys.Where(key => !liveIdentities.Contains(key)).ToArray()) Owners.Remove(stale);
        return new Result(result, logWarning);
    }

    public static void CloseConnection(WindowsSshConnection selected)
    {
        if (selected.Family != 2 || selected.Created <= 0 || selected.ProcessCreated <= 0)
            throw new InvalidOperationException("Для этого соединения безопасное завершение недоступно.");
        var handle = OpenProcess(0x101000, false, selected.Pid);
        if (handle == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            // Holding this handle prevents PID reuse during the final identity/tuple check.
            var identity = ReadIdentity(handle);
            if (identity.Created != selected.ProcessCreated ||
                !identity.Path.Equals(selected.ProcessPath, StringComparison.OrdinalIgnoreCase) ||
                !IsSshName(Path.GetFileName(identity.Path)) || WaitForSingleObject(handle, 0) != 258)
                throw new InvalidOperationException("Процесс SSH изменился или завершён. Обновите список.");
            var current = ReadTcp().SingleOrDefault(c => c.Family == selected.Family &&
                c.LocalEndpoint == selected.LocalEndpoint && c.RemoteEndpoint == selected.RemoteEndpoint &&
                c.Pid == selected.Pid && c.Created == selected.Created && c.State == 5);
            if (current is null)
                throw new InvalidOperationException("Выбранное TCP-соединение изменилось или уже закрыто. Обновите список.");
            var row = new TcpRow { State = 12, LocalAddress = current.LocalAddress, LocalPort = current.LocalPort,
                RemoteAddress = current.RemoteAddress, RemotePort = current.RemotePort };
            var error = SetTcpEntry(ref row);
            if (error != 0) throw new Win32Exception((int)error, "Не удалось закрыть выбранное SSH-соединение");
        }
        finally { CloseHandle(handle); }
    }

    private static bool IsSshName(string name) => name.Equals("sshd.exe", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("sshd-session.exe", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("sshd-auth.exe", StringComparison.OrdinalIgnoreCase);
    private static bool IsAccountSid(string sid)
    {
        try { return new SecurityIdentifier(sid).IsAccountSid(); } catch { return false; }
    }
    private static string ResolveSid(string user, IReadOnlyList<WindowsLocalAccount> accounts)
    {
        var local = accounts.FirstOrDefault(a => a.Name.Equals(user, StringComparison.OrdinalIgnoreCase) ||
            (Environment.MachineName + "\\" + a.Name).Equals(user, StringComparison.OrdinalIgnoreCase));
        if (local is not null) return local.Sid;
        try
        {
            var account = user.Contains('\\') || user.Contains('@') ? new NTAccount(user)
                : new NTAccount(Environment.MachineName, user);
            return ((SecurityIdentifier)account.Translate(typeof(SecurityIdentifier))).Value;
        }
        catch (IdentityNotMappedException) { return ""; }
    }
    private static bool SameAddress(string first, string second) =>
        IPAddress.TryParse(first, out var a) && IPAddress.TryParse(second, out var b) &&
        (a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a).Equals(b.IsIPv4MappedToIPv6 ? b.MapToIPv4() : b);
    private static string ShowTime(long time)
    {
        try { return time > 0 ? DateTime.FromFileTimeUtc(time).ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss")
            : DeployLanguage.Text("не определено", "unknown"); }
        catch { return DeployLanguage.Text("не определено", "unknown"); }
    }
    private static int DecodePort(uint port) => (int)(((port & 255) << 8) | ((port >> 8) & 255));
    private static string Endpoint(IPAddress address, uint port) => new IPEndPoint(address, DecodePort(port)).ToString();
    private static uint Swap(uint value) => ((value & 255) << 24) | ((value & 0xff00) << 8) |
        ((value & 0xff0000) >> 8) | ((value >> 24) & 255);

    private static IReadOnlyList<WindowsSshConnection> ReadTcp()
    {
        var rows = new List<WindowsSshConnection>();
        ReadFamily(2, rows); ReadFamily(23, rows);
        return rows;
    }
    private static void ReadFamily(int family, List<WindowsSshConnection> rows)
    {
        int size = 0;
        var error = GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, 8, 0);
        if (error == 50 && family == 23) return;
        if (error != 122 && error != 0) throw new Win32Exception((int)error);
        for (var attempt = 0; attempt < 3; attempt++)
        {
            if (size < 4 || size > 64 * 1024 * 1024) throw new InvalidOperationException("Некорректный размер таблицы TCP.");
            var allocated = size;
            var buffer = Marshal.AllocHGlobal(allocated);
            try
            {
                error = GetExtendedTcpTable(buffer, ref size, false, family, 8, 0);
                if (error == 122) continue;
                if (error != 0) throw new Win32Exception((int)error);
                var count = Marshal.ReadInt32(buffer);
                var offset = family == 2 ? Marshal.OffsetOf<Tcp4Table>(nameof(Tcp4Table.First)).ToInt32()
                    : Marshal.OffsetOf<Tcp6Table>(nameof(Tcp6Table.First)).ToInt32();
                var stride = family == 2 ? Marshal.SizeOf<Tcp4>() : Marshal.SizeOf<Tcp6>();
                if (count < 0 || (long)offset + (long)count * stride > allocated)
                    throw new InvalidOperationException("Неполная таблица TCP.");
                for (var index = 0; index < count; index++)
                {
                    var pointer = IntPtr.Add(buffer, checked(offset + index * stride));
                    if (family == 2)
                    {
                        var row = Marshal.PtrToStructure<Tcp4>(pointer);
                        var local = new IPAddress(BitConverter.GetBytes(row.LocalAddress));
                        var remote = new IPAddress(BitConverter.GetBytes(row.RemoteAddress));
                        rows.Add(new WindowsSshConnection(family, row.LocalAddress, row.LocalPort, row.RemoteAddress,
                            row.RemotePort, Endpoint(local, row.LocalPort), Endpoint(remote, row.RemotePort),
                            remote.ToString(), (int)row.Pid, row.Created, 0, "", row.State));
                    }
                    else
                    {
                        var row = Marshal.PtrToStructure<Tcp6>(pointer);
                        var local = new IPAddress(row.LocalAddress, Swap(row.LocalScope));
                        var remote = new IPAddress(row.RemoteAddress, Swap(row.RemoteScope));
                        rows.Add(new WindowsSshConnection(family, 0, row.LocalPort, 0, row.RemotePort,
                            Endpoint(local, row.LocalPort), Endpoint(remote, row.RemotePort),
                            remote.ToString(), (int)row.Pid, row.Created, 0, "", row.State));
                    }
                }
                return;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        throw new InvalidOperationException("Таблица TCP меняется слишком быстро; повторите обновление.");
    }

    private static ProcessIdentity ReadIdentity(int id)
    {
        if (id <= 4) return new(0, "");
        var handle = OpenProcess(0x1000, false, id);
        if (handle == IntPtr.Zero) return new(0, "");
        try { return ReadIdentity(handle); } finally { CloseHandle(handle); }
    }
    private static ProcessIdentity ReadIdentity(IntPtr handle)
    {
        if (!GetProcessTimes(handle, out var created, out _, out _, out _)) return new(0, "");
        var path = new StringBuilder(32768);
        var length = path.Capacity;
        if (!QueryFullProcessImageName(handle, 0, path, ref length)) return new(created, "");
        return new(created, path.ToString());
    }

    private static IReadOnlyList<Accepted> ReadAccepted(out string warning)
    {
        warning = "";
        var entries = new List<Accepted>();
        _subsystems = new List<Subsystem>();
        var query = EvtQuery(IntPtr.Zero, "OpenSSH/Operational", "*", 0x201);
        if (query == IntPtr.Zero)
        {
            warning = DeployLanguage.Text("Журнал OpenSSH недоступен; привязка SSH возможна только по отдельной ветке процессов.",
                "OpenSSH event log is unavailable; SSH ownership needs a separate process branch.");
            return entries;
        }
        try
        {
            var timer = Stopwatch.StartNew();
            for (var index = 0; index < 4096 && timer.ElapsedMilliseconds < 500; index++)
            {
                var handles = new IntPtr[1];
                if (!EvtNext(query, 1, handles, 50, 0, out var returned) || returned != 1) break;
                var handle = handles[0];
                try
                {
                    EvtRender(IntPtr.Zero, handle, 1, 0, IntPtr.Zero, out var size, out _);
                    if (size <= 0 || size > 1024 * 1024) continue;
                    var buffer = Marshal.AllocHGlobal(size);
                    try
                    {
                        if (!EvtRender(IntPtr.Zero, handle, 1, size, buffer, out _, out _)) continue;
                        var xml = XDocument.Parse(Marshal.PtrToStringUni(buffer) ?? "");
                        XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
                        var system = xml.Root?.Element(ns + "System");
                        var provider = (string?)system?.Element(ns + "Provider")?.Attribute("Name");
                        if (!string.Equals(provider, "OpenSSH", StringComparison.OrdinalIgnoreCase)) continue;
                        if (!int.TryParse((string?)system?.Element(ns + "Execution")?.Attribute("ProcessID"), out var pid)) continue;
                        if (!DateTimeOffset.TryParse((string?)system?.Element(ns + "TimeCreated")?.Attribute("SystemTime"),
                            CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time)) continue;
                        var message = string.Join(" ", xml.Root?.Element(ns + "EventData")?.Elements(ns + "Data")
                            .Select(e => e.Value) ?? Enumerable.Empty<string>());
                        if (message.Contains("Starting session: subsystem", StringComparison.OrdinalIgnoreCase) &&
                            message.Contains("sftp", StringComparison.OrdinalIgnoreCase))
                            _subsystems.Add(new Subsystem(pid, time.UtcDateTime.ToFileTimeUtc(), true));
                        else if (message.Contains("Close session:", StringComparison.OrdinalIgnoreCase) ||
                            message.Contains("sftp", StringComparison.OrdinalIgnoreCase) &&
                            (message.Contains("closed", StringComparison.OrdinalIgnoreCase) || message.Contains("exit", StringComparison.OrdinalIgnoreCase)))
                            _subsystems.Add(new Subsystem(pid, time.UtcDateTime.ToFileTimeUtc(), false));
                        var match = AcceptedPattern.Match(message);
                        if (match.Success && int.TryParse(match.Groups["port"].Value, out var port))
                            entries.Add(new Accepted(pid, match.Groups["user"].Value, match.Groups["ip"].Value,
                                port, time.UtcDateTime.ToFileTimeUtc()));
                    }
                    finally { Marshal.FreeHGlobal(buffer); }
                }
                catch (Exception error) when (error is System.Xml.XmlException || error is RegexMatchTimeoutException || error is FormatException)
                { /* An unreadable event is not evidence of an authenticated session. */ }
                finally { EvtClose(handle); }
            }
        }
        finally { EvtClose(query); }
        return entries;
    }

    [StructLayout(LayoutKind.Sequential)] private struct TcpRow
    { public uint State, LocalAddress, LocalPort, RemoteAddress, RemotePort; }
    [StructLayout(LayoutKind.Sequential)] private struct Tcp4
    {
        public uint State, LocalAddress, LocalPort, RemoteAddress, RemotePort, Pid;
        public long Created;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public ulong[] Module;
    }
    [StructLayout(LayoutKind.Sequential)] private struct Tcp6
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] LocalAddress;
        public uint LocalScope, LocalPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] RemoteAddress;
        public uint RemoteScope, RemotePort, State, Pid;
        public long Created;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public ulong[] Module;
    }
    [StructLayout(LayoutKind.Sequential)] private struct Tcp4Table { public uint Count; public Tcp4 First; }
    [StructLayout(LayoutKind.Sequential)] private struct Tcp6Table { public uint Count; public Tcp6 First; }
    [DllImport("iphlpapi.dll")] private static extern uint GetExtendedTcpTable(IntPtr table, ref int size,
        [MarshalAs(UnmanagedType.Bool)] bool order, int family, int tableClass, uint reserved);
    [DllImport("iphlpapi.dll")] private static extern uint SetTcpEntry(ref TcpRow row);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access,
        [MarshalAs(UnmanagedType.Bool)] bool inherit, int id);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(IntPtr process, out long created, out long exit, out long kernel, out long user);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder path, ref int size);
    [DllImport("kernel32.dll")] private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr EvtQuery(IntPtr session, string path, string query, int flags);
    [DllImport("wevtapi.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EvtNext(IntPtr query, int count, [Out] IntPtr[] events, int timeout, int flags, out int returned);
    [DllImport("wevtapi.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EvtRender(IntPtr context, IntPtr handle, int flags, int size, IntPtr buffer, out int used, out int count);
    [DllImport("wevtapi.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool EvtClose(IntPtr handle);
}
