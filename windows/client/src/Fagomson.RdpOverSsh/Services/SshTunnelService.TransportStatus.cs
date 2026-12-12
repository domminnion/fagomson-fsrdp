using System.Diagnostics;
using System.Net.Sockets;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace Fagomson.RdpOverSsh.Services;

public sealed partial class SshTunnelService
{
    private static readonly TimeSpan TransportCheckTimeout = TimeSpan.FromSeconds(8);
    private static readonly long TransportCheckInterval = 12 * Stopwatch.Frequency;
    private SshClient? _transportCheckClient;
    private Task _transportCheck = Task.CompletedTask;
    private long _nextTransportCheck;

    // Called by the connection monitor on the UI dispatcher. Use the existing
    // authenticated transport so an open port on a restarted server cannot pass.
    internal async Task<string?> DetectTransportLossAsync()
    {
        var client = _client;
        if (client == null || !IsConnected) return "transport-closed";

        var now = Stopwatch.GetTimestamp();
        if (!ReferenceEquals(_transportCheckClient, client))
        {
            _transportCheckClient = client;
            _transportCheck = Task.CompletedTask;
            _nextTransportCheck = now;
        }
        if (now < _nextTransportCheck || !_transportCheck.IsCompleted) return null;

        _nextTransportCheck = now + TransportCheckInterval;
        var response = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var command = IsRouterOs ? ":put \"FSRDP_HEALTH\"" : "echo FSRDP_HEALTH";
        _transportCheck = Task.Run(() => CheckTransportResponseAsync(client, command, response));
        var completed = await Task.WhenAny(response.Task, Task.Delay(TransportCheckTimeout));
        if (!ReferenceEquals(_client, client)) return null;
        return completed == response.Task ? await response.Task : "ssh-response-timeout";
    }

    private static async Task CheckTransportResponseAsync(SshClient client, string commandText,
        TaskCompletionSource<string?> response)
    {
        try
        {
            using var command = client.CreateCommand(commandText);
            command.CommandTimeout = TransportCheckTimeout;
            // SSH.NET returns the task only after the server replies to the exec
            // request. The account can reject the command and still be reachable.
            var execution = command.ExecuteAsync();
            response.TrySetResult(null);
            await execution.ConfigureAwait(false);
        }
        catch (SshException error) when (error.GetType() == typeof(SshException) &&
            error.Message.StartsWith("Failed to open a channel after ", StringComparison.Ordinal))
        {
            // An SSH channel-open refusal also proves the server answered.
            response.TrySetResult(null);
        }
        catch (Exception error) when (error is SshException or SocketException or InvalidOperationException)
        {
            response.TrySetResult(error is SshOperationTimeoutException ? "ssh-response-timeout" : "transport-closed");
        }
        catch (Exception error)
        {
            ClientDiagnostics.Failure("ssh.transport-check", error);
            response.TrySetResult("ssh-response-error");
        }
    }
}
