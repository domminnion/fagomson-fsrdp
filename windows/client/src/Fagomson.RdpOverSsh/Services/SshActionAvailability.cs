namespace Fagomson.RdpOverSsh.Services;

internal static class SshActionAvailability
{
    internal static bool CanChangePasswordPolicy(bool busy, bool blocked, bool? enabled, bool requestedEnabled)
        => !busy && !blocked && enabled.HasValue && enabled.Value != requestedEnabled;
}

internal enum ServerProfilePresence
{
    Unknown,
    Present,
    Missing,
    Invalid
}
