namespace Fagomson.RdpOverSsh.Services;

public static class PortableStorage
{
    public static string BaseDirectory => AppDomain.CurrentDomain.BaseDirectory;
    // CLI sets this before using storage services; the GUI retains its portable paths.
    internal static string? DataDirectoryOverride { get; set; }
    public static string DataDirectory => DataDirectoryOverride ?? Path.Combine(BaseDirectory, ProductIdentity.DataDirectoryName);
    public static string KeysDirectory => Path.Combine(DataDirectory, "Keys");
    public static string ProfilesPath => Path.Combine(DataDirectory, "profiles.json");
    public static string KnownHostsPath => Path.Combine(DataDirectory, "known-hosts.json");
    public static string UiSettingsPath => Path.Combine(DataDirectory, "ui-settings.json");
    public static string BitviseProfilesDirectory => Path.Combine(DataDirectory, "BitviseProfiles");
    public static string SshKeyCatalogPath => Path.Combine(DataDirectory, "ssh-key-catalog.json");

    public static string ResolvePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || Path.IsPathRooted(path)) return path;
        return Path.GetFullPath(Path.Combine(BaseDirectory, path));
    }

    public static string ImportKey(string sourcePath)
    {
        sourcePath = Path.GetFullPath(sourcePath);
        Directory.CreateDirectory(KeysDirectory);
        var name = Path.GetFileName(sourcePath);
        var destination = Path.Combine(KeysDirectory, name);
        if (string.Equals(sourcePath, destination, StringComparison.OrdinalIgnoreCase))
            return ToRelativePath(destination);
        // An identical import must not rewrite the private key OR its companion.
        // Do not trust the public sidecar as evidence of private-key identity.
        if (File.Exists(destination) && FilesEqual(sourcePath, destination))
            return ToRelativePath(destination);
        if (File.Exists(destination) || File.Exists(destination + ".pub"))
            destination = Path.Combine(KeysDirectory,
                Path.GetFileNameWithoutExtension(name) + "-" + Guid.NewGuid().ToString("N") + Path.GetExtension(name));
        File.Copy(sourcePath, destination, false);
        CopyPublicCompanion(sourcePath, destination);
        return ToRelativePath(destination);
    }

    private static void CopyPublicCompanion(string sourcePath, string destination)
    {
        if (sourcePath.EndsWith(".pub", StringComparison.OrdinalIgnoreCase)) return;
        var sourcePublic = sourcePath + ".pub";
        if (File.Exists(sourcePublic)) File.Copy(sourcePublic, destination + ".pub", false);
    }

    public static string ImportBitviseProfile(string sourcePath)
    {
        sourcePath = Path.GetFullPath(sourcePath);
        Directory.CreateDirectory(BitviseProfilesDirectory);
        var name = Path.GetFileName(sourcePath);
        var destination = Path.Combine(BitviseProfilesDirectory, name);
        if (!string.Equals(sourcePath, destination, StringComparison.OrdinalIgnoreCase))
        {
            if (File.Exists(destination) && !FilesEqual(sourcePath, destination))
            {
                destination = Path.Combine(BitviseProfilesDirectory,
                    Path.GetFileNameWithoutExtension(name) + "-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + Path.GetExtension(name));
            }
            File.Copy(sourcePath, destination, true);
        }
        return ToRelativePath(destination);
    }

    public static string ToRelativePath(string path)
    {
        if (DataDirectoryOverride != null) return Path.GetFullPath(path);
        var baseUri = new Uri(AppendSeparator(BaseDirectory));
        return Uri.UnescapeDataString(baseUri.MakeRelativeUri(new Uri(path)).ToString()).Replace('/', Path.DirectorySeparatorChar);
    }

    private static string AppendSeparator(string path) => path.EndsWith(Path.DirectorySeparatorChar.ToString()) ? path : path + Path.DirectorySeparatorChar;

    private static bool FilesEqual(string left, string right)
    {
        var a = new FileInfo(left); var b = new FileInfo(right);
        if (a.Length != b.Length) return false;
        using (var x = File.OpenRead(left)) using (var y = File.OpenRead(right))
        {
            int bx, by;
            do { bx = x.ReadByte(); by = y.ReadByte(); if (bx != by) return false; } while (bx >= 0);
            return true;
        }
    }
}
