using System;
using Fagomson.RdpOverSsh.Services;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        var code = ClientCommandLine.Run(args);
        // This process owns its connection, including a platform call that ignores cancellation.
        Environment.Exit(code);
        return code;
    }
}
