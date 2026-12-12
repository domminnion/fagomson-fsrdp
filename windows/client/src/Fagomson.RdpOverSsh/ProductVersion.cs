using System.Reflection;

namespace Fagomson.RdpOverSsh;

internal static class ProductVersion
{
    internal static string Informational { get; } =
        typeof(ProductVersion).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion
        ??typeof(ProductVersion).Assembly.GetName().Version?.ToString(3)
        ??"";

#if FSRDP_MIKROTIK_DIAGNOSTICS
    private const string BuildLabel = "Debug MikroTik 6";
#else
    private const string BuildLabel = "Stable";
#endif

    internal static string Display => Informational.Split('+')[0].Replace("-fix.", " Fix ") + " " + BuildLabel;

    internal static string AppendToTitle(string title) => title+" | "+Display;
}
