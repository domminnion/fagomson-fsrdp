namespace Fagomson.RdpOverSsh.Services;

internal static class LegacyStorageMigrationService
{
    private const string LegacyApplicationFolder = "IP-Line RDP";
    private const string InstalledApplicationFolder = "FSRDP";
    private const string CompletedMarkerName = ".migrated-from-ip-line.txt";
    private const string IncompleteMarkerName = ".ip-line-migration-incomplete";

    public static LegacyStorageMigrationResult Run()
    {
        var result = new LegacyStorageMigrationResult();
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData)) return result;

        var programsDirectory = Path.Combine(localAppData, "Programs");
        var installedDirectory = Path.Combine(programsDirectory, InstalledApplicationFolder);
        if (!PathsEqual(AppDomain.CurrentDomain.BaseDirectory, installedDirectory)) return result;

        var legacyDirectory = Path.Combine(programsDirectory, LegacyApplicationFolder);
        var legacyDataDirectory = Path.Combine(legacyDirectory, ProductIdentity.DataDirectoryName);
        var completedMarker = Path.Combine(PortableStorage.DataDirectory, CompletedMarkerName);
        var incompleteMarker = Path.Combine(PortableStorage.DataDirectory, IncompleteMarkerName);

        if (Directory.Exists(legacyDataDirectory) && !File.Exists(completedMarker))
        {
            try
            {
                Directory.CreateDirectory(PortableStorage.DataDirectory);
                File.WriteAllText(incompleteMarker, DateTime.UtcNow.ToString("O"));
                CopyDirectoryWithoutOverwriting(legacyDataDirectory, PortableStorage.DataDirectory);
                File.WriteAllText(completedMarker,
                    "FSRDP copied compatible data from:" + Environment.NewLine + legacyDataDirectory + Environment.NewLine +
                    "Completed UTC: " + DateTime.UtcNow.ToString("O"));
                TryDelete(incompleteMarker);
                result.DataMigrated = true;
            }
            catch (Exception ex)
            {
                result.Warning = ex.Message;
            }
        }

        try
        {
            result.ShortcutsMigrated = DesktopShortcutService.MigrateLegacyDesktopShortcuts(
                Path.Combine(legacyDirectory, "IP-Line_RDP.exe"));
        }
        catch (Exception ex)
        {
            if (string.IsNullOrWhiteSpace(result.Warning)) result.Warning = ex.Message;
        }

        return result;
    }

    private static void CopyDirectoryWithoutOverwriting(string sourceDirectory, string destinationDirectory)
    {
        Directory.CreateDirectory(destinationDirectory);
        foreach (var sourceFile in Directory.EnumerateFiles(sourceDirectory, "*", SearchOption.TopDirectoryOnly))
        {
            var destinationFile = Path.Combine(destinationDirectory, Path.GetFileName(sourceFile));
            if (!File.Exists(destinationFile)) File.Copy(sourceFile, destinationFile, false);
        }

        foreach (var sourceChild in Directory.EnumerateDirectories(sourceDirectory, "*", SearchOption.TopDirectoryOnly))
        {
            if ((File.GetAttributes(sourceChild) & FileAttributes.ReparsePoint) != 0) continue;
            CopyDirectoryWithoutOverwriting(sourceChild, Path.Combine(destinationDirectory, Path.GetFileName(sourceChild)));
        }
    }

    private static bool PathsEqual(string left, string right)
    {
        try
        {
            var separators = new[] { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar };
            return string.Equals(Path.GetFullPath(left).TrimEnd(separators), Path.GetFullPath(right).TrimEnd(separators), StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); }
        catch { }
    }
}

internal sealed class LegacyStorageMigrationResult
{
    public bool DataMigrated { get; set; }
    public int ShortcutsMigrated { get; set; }
    public string? Warning { get; set; }
}
