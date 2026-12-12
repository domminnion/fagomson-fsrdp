namespace Fagomson.RdpOverSsh.Services;

internal enum RdpSystemCommand { SecurityScreen,TaskManager }

internal static class RdpSystemCommandKeys
{
    // The desktop ActiveX control reads the scan code from the low byte and
    // bit 8 marks extended keys. Packing a WM_KEYDOWN lParam sends its repeat
    // count as a scan code. Supply releases in the parallel key-up array.
    internal static (bool[] Up,int[] Data) Sequence(RdpSystemCommand command)
    {
        const int control = 0x1d;
        const int extended = 0x100;
        var (modifier, key) = command switch
        {
            RdpSystemCommand.TaskManager => (0x2a, 0x01), // Shift, Esc
            RdpSystemCommand.SecurityScreen => (0x38, extended | 0x53), // Alt, Delete
            _ => throw new ArgumentOutOfRangeException(nameof(command))
        };
        return (new[] { false, false, false, true, true, true },
            new[] { control, modifier, key, key, modifier, control });
    }
}
