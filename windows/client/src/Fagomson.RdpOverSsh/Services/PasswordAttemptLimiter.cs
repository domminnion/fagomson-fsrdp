using System.Diagnostics;

namespace Fagomson.RdpOverSsh.Services;

internal readonly struct PasswordAttemptStatus
{
    internal PasswordAttemptStatus(int failures,int seconds)
    {
        Failures=failures;
        CooldownSeconds=seconds;
    }

    internal int Failures { get; }
    internal int AttemptsRemaining => Math.Max(0,3-Failures);
    internal int CooldownSeconds { get; }
}

// Process-local state deliberately outlives password and SSH-management windows.
// It contains no passwords and does not change server account policies.
internal static class PasswordAttemptLimiter
{
    private sealed class Entry
    {
        internal int Failures;
        internal long BlockedUntil;
    }

    private static readonly object Sync=new object();
    private static readonly Dictionary<string,Entry> Entries=new Dictionary<string,Entry>(StringComparer.Ordinal);

    internal static string ForSudo(string host,int port,string username) => ForCredential("sudo",host,port,username);

    internal static string ForSshPassword(string host,int port,string username) => ForCredential("ssh-password",host,port,username);

    private static string ForCredential(string purpose,string host,int port,string username)
    {
        host=(host??"").Trim().ToLowerInvariant();
        username=username??"";
        return purpose+":"+host.Length+":"+host+":"+port+":"+username.Length+":"+username;
    }

    internal static PasswordAttemptStatus GetStatus(string key)
    {
        lock(Sync)return GetStatusLocked(key,Stopwatch.GetTimestamp());
    }

    internal static PasswordAttemptStatus RecordFailure(string key)
    {
        lock(Sync)
        {
            var now=Stopwatch.GetTimestamp();
            var status=GetStatusLocked(key,now);
            if(status.CooldownSeconds>0)return status;
            if(!Entries.TryGetValue(key,out var entry))
            {
                entry=new Entry();
                Entries.Add(key,entry);
            }
            entry.Failures++;
            if(entry.Failures>=3)entry.BlockedUntil=now+60L*Stopwatch.Frequency;
            return GetStatusLocked(key,now);
        }
    }

    internal static void RecordSuccess(string key)
    {
        lock(Sync)Entries.Remove(key);
    }

    private static PasswordAttemptStatus GetStatusLocked(string key,long now)
    {
        if(!Entries.TryGetValue(key,out var entry))return new PasswordAttemptStatus(0,0);
        if(entry.BlockedUntil>0)
        {
            if(now>=entry.BlockedUntil)
            {
                Entries.Remove(key);
                return new PasswordAttemptStatus(0,0);
            }
            var seconds=(int)Math.Ceiling((entry.BlockedUntil-now)/(double)Stopwatch.Frequency);
            return new PasswordAttemptStatus(entry.Failures,seconds);
        }
        return new PasswordAttemptStatus(entry.Failures,0);
    }
}
