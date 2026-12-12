namespace Fagomson.RdpOverSsh.Services;

internal static class SshKeygenLocator
{
    internal static string MissingMessage => LocalizationService.IsEnglish
        ? "ssh-keygen.exe was not found. Install OpenSSH Client or Win32-OpenSSH. System OpenSSH, Program Files\\OpenSSH, Git and PATH are searched."
        : "Не найден ssh-keygen.exe. Установите OpenSSH Client либо Win32-OpenSSH. Проверяются системный OpenSSH, Program Files\\OpenSSH, Git и PATH.";

    internal static string Find()
    {
        return SelectExisting(BuildCandidates(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetEnvironmentVariable("ProgramW6432") ?? "",
            Environment.GetEnvironmentVariable("ProgramFiles(x86)") ?? "",
            Environment.GetEnvironmentVariable("PATH") ?? "",
            Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess), File.Exists);
    }

    internal static string SelectExisting(IEnumerable<string> paths, Func<string, bool> exists)
        => paths.FirstOrDefault(exists) ?? "";

    internal static IReadOnlyList<string> BuildCandidates(string windows, string programFiles,
        string nativeProgramFiles, string x86ProgramFiles, string path, bool useSysnative)
    {
        var candidates = new List<string>();
        void Add(string root, params string[] parts)
        {
            if (string.IsNullOrWhiteSpace(root)) return;
            try
            {
                var full = root.Trim().Trim('"');
                if (!Path.IsPathRooted(full)) return;
                foreach (var part in parts) full = Path.Combine(full, part);
                candidates.Add(Path.GetFullPath(full));
            }
            catch (ArgumentException) { }
            catch (NotSupportedException) { }
            catch (PathTooLongException) { }
        }
        if (useSysnative) Add(windows, "Sysnative", "OpenSSH", "ssh-keygen.exe");
        Add(windows, "System32", "OpenSSH", "ssh-keygen.exe");
        foreach (var root in new[] { nativeProgramFiles, programFiles, x86ProgramFiles })
            Add(root, "OpenSSH", "ssh-keygen.exe");
        foreach (var root in new[] { nativeProgramFiles, programFiles, x86ProgramFiles })
            Add(root, "Git", "usr", "bin", "ssh-keygen.exe");
        foreach (var entry in path.Split(new[] { Path.PathSeparator }, StringSplitOptions.RemoveEmptyEntries))
            Add(entry, "ssh-keygen.exe");
        return candidates.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }
}
