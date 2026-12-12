namespace Fagomson.RdpOverSsh.Services;

internal sealed class ServerProbeResult
{
    internal ServerProbeResult(int addressCount, int respondingCount)
    {
        if (addressCount < 0) throw new ArgumentOutOfRangeException(nameof(addressCount));
        if (respondingCount < 0 || respondingCount > addressCount)
            throw new ArgumentOutOfRangeException(nameof(respondingCount));
        AddressCount = addressCount;
        RespondingCount = respondingCount;
    }

    internal int AddressCount { get; }
    internal int RespondingCount { get; }
    internal bool AllResponded => AddressCount > 0 && RespondingCount == AddressCount;
    internal bool PartiallyResponded => RespondingCount > 0 && RespondingCount < AddressCount;
}
