namespace Fagomson.RdpOverSsh.Services;

public sealed partial class SshAccessManagerService
{
    internal const int MaximumResponseTimeoutSeconds = 120;
    internal const int DefaultResponseTimeoutSeconds = 10;

    internal bool UseAccessResponseTimeout { get; set; }

    private TimeSpan? AccessResponseTimeout => UseAccessResponseTimeout
        ? TimeSpan.FromSeconds(NormalizeAccessResponseTimeout(_profile.SshAccessResponseTimeoutSeconds) ??
            DefaultResponseTimeoutSeconds)
        : null;

    internal static int? NormalizeAccessResponseTimeout(int? seconds) =>
        seconds is >= 1 and <= MaximumResponseTimeoutSeconds ? seconds : null;

    private TimeSpan AccessCommandTimeout(TimeSpan timeout) =>
        AccessResponseTimeout is TimeSpan responseTimeout && responseTimeout > timeout ? responseTimeout : timeout;

    private Task<SshCommandExecutionResult> ExecuteAccessCommandAsync(string command, TimeSpan timeout,
        CancellationToken token, string? standardInput = null)
    {
        var tunnel = _session.Tunnel;
        if (AccessResponseTimeout is TimeSpan responseTimeout)
            return tunnel.ExecuteAccessCommandsAsync(responseTimeout,
                execute => execute(command, standardInput, AccessCommandTimeout(timeout), token), _log, token);

        return standardInput == null
            ? tunnel.ExecuteCommandAsync(command, timeout, token)
            : tunnel.ExecuteCommandAsync(command, standardInput, timeout, token);
    }
}
