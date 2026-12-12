using Fagomson.SshServer.Deploy.Windows.Services;
internal static class ShadowHost
{
    [STAThread]
    private static int Main(string[] args)
    {
        try
        {
            if (args.FirstOrDefault() == "--bootstrap" ||
                (args.Length == 0 && Environment.OSVersion.Version.Major == 6 && Environment.OSVersion.Version.Minor == 1))
            {
                WindowsLegacyShadowBridge.HelperProgress("host-bootstrap", args.Length);
                return LegacyShadowBootstrap.Run(args);
            }
            if (args.FirstOrDefault() is "--record-broker" or "--record-agent") return WindowsSessionRecorder.Run(args);
            if (args.FirstOrDefault() is "--input-broker" or "--input-agent") return WindowsShadowInputAgent.Run(args);
            return WindowsLegacyShadowBridge.RunHelperAsync(args).GetAwaiter().GetResult();
        }
        catch (Exception error) { WindowsLegacyShadowBridge.HelperFailure(error, "startup"); return 1; }
    }
}
