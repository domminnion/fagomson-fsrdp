using Renci.SshNet.Common;

namespace Fagomson.RdpOverSsh.Services;

internal enum SshPasswordRetryRecovery
{
    Unknown,
    Unchanged,
    Restored,
    Pending,
    Committed
}

// Marks an actual password-authentication rejection, not a key, sudo or network failure.
// A policy failure may wrap this exception; retry is safe only after confirmed recovery.
internal sealed class SshPasswordRejectedException : InvalidOperationException
{
    internal SshPasswordRejectedException(Exception inner)
        :base("SSH-сервер отклонил подключение с указанным паролем. Фактический вход не подтверждён.",inner)
    {
    }

    internal SshPasswordRetryRecovery Recovery { get; set; }
    internal bool CanRetry => Recovery==SshPasswordRetryRecovery.Unchanged||Recovery==SshPasswordRetryRecovery.Restored;

    internal static SshPasswordRejectedException? Find(Exception exception)
    {
        if(exception is OperationCanceledException)return null;
        for(Exception? current=exception;current!=null;current=current.InnerException)
            if(current is SshPasswordRejectedException rejected)return rejected;
        return null;
    }

    internal static bool IsAuthenticationRejection(Exception exception)
    {
        if(exception is OperationCanceledException)return false;
        for(Exception? current=exception;current!=null;current=current.InnerException)
            if(current is SshAuthenticationException)return true;
        return false;
    }
}
