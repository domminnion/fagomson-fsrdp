using System.Reflection;

namespace Fagomson.SshServer.Deploy.Windows;

internal static class DeployBuildInfo
{
    public static string DisplayVersion { get; } = typeof(DeployBuildInfo).Assembly
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? typeof(DeployBuildInfo).Assembly.GetName().Version?.ToString() ?? "unknown";

    public static string WindowTitle => "Fagomson SSH Server Manager " + DisplayVersion;
}
