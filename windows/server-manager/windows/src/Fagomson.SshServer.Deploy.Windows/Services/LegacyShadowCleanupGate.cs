using System.Diagnostics;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static class LegacyShadowCleanupGate
{
    internal static bool Matches(int id, string sid, long logon, int actualId, string actualSid,
        long actualLogon, int state, int protocol) => id > 0 && logon > 0 && !string.IsNullOrWhiteSpace(sid) &&
        actualId == id && string.Equals(actualSid, sid, StringComparison.OrdinalIgnoreCase) && actualLogon == logon &&
        (protocol == 2 || state == 4 && protocol == 0);

    internal static T? WaitForMatch<T>(Func<T?> read, Func<T, bool> matches, TimeSpan timeout,
        Action? pause = null) where T : class
    {
        var watch = Stopwatch.StartNew();
        while (true)
        {
            var current = read();
            if (current is null || matches(current)) return current;
            if (watch.Elapsed >= timeout)
                throw new InvalidOperationException("Helper session identity did not settle; automatic logoff was blocked.");
            (pause ?? (() => Thread.Sleep(100)))();
        }
    }
}
