using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

// Retain the selected authentication method and the relevant endpoint failure.
// This context contains no password, private key, or key passphrase.
internal sealed class SshConnectionFailureException : InvalidOperationException
{
    internal SshConnectionFailureException(AuthenticationMode authentication, Exception cause,
        bool otherEndpointFailures = false)
        : base("SSH connection failed.", cause)
    {
        Authentication = authentication;
        OtherEndpointFailures = otherEndpointFailures;
    }

    internal AuthenticationMode Authentication { get; }
    internal bool OtherEndpointFailures { get; }
}
