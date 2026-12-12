using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed class WindowsOpenSshRepairPayload(string installation, string staged, string backup)
{
    internal const string Build = "Fagomson-OpenSSH-10.4p1-ci-189594";
    private static readonly string[] Files =
    [
        "libcrypto.dll", "scp.exe", "sftp-server.exe", "sftp.exe", "ssh-add.exe", "ssh-agent.exe",
        "ssh-keygen.exe", "ssh-keyscan.exe", "ssh-pkcs11-helper.exe", "ssh-shellhost.exe", "ssh-sk-helper.exe",
        "ssh.exe", "sshd-auth.exe", "sshd-session.exe", "sshd.exe"
    ];
    private readonly List<(string Name, bool HadOriginal)> _touched = [];

    internal static bool Supports(string executable) => string.Equals(executable, Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Build, "sshd.exe"),
        StringComparison.OrdinalIgnoreCase);

    internal static void ExtractVerified(Stream input, string destination, string expectedHash)
    {
        if (input.Length > 64 * 1024 * 1024 || expectedHash.Length != 64 ||
            !Convert.ToHexString(SHA256.HashData(input)).Equals(expectedHash, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("SHA-256 пакета OpenSSH не совпал с опубликованным на GitHub.");
        input.Position = 0;
        using var archive = new ZipArchive(input, ZipArchiveMode.Read, leaveOpen: true);
        var entries = Files.Select(name => archive.Entries.SingleOrDefault(entry => entry.FullName == "OpenSSH-Win64/" + name)
            ?? throw new InvalidDataException("В официальном пакете OpenSSH отсутствует файл: " + name)).ToArray();
        if (entries.Sum(entry => entry.Length) > 64 * 1024 * 1024)
            throw new InvalidDataException("Файлы пакета OpenSSH превышают допустимый размер.");
        foreach (var entry in entries)
            entry.ExtractToFile(Path.Combine(destination, entry.Name), overwrite: false);
    }

    internal void Apply()
    {
        // Complete the backup before changing the first binary.
        foreach (var name in Files)
        {
            var target = Path.Combine(installation, name);
            if (File.Exists(target)) File.Copy(target, Path.Combine(backup, name), overwrite: false);
        }
        foreach (var name in Files)
        {
            var source = Path.Combine(staged, name);
            var target = Path.Combine(installation, name);
            var hadOriginal = File.Exists(Path.Combine(backup, name));
            if (File.Exists(target) != hadOriginal ||
                hadOriginal && !SameFile(target, Path.Combine(backup, name)))
                throw new IOException("Файл OpenSSH изменился перед переустановкой: " + name);
            _touched.Add((name, hadOriginal));
            InstallFile(source, target, hadOriginal);
            if (!SameFile(source, target)) throw new IOException("Не удалось проверить восстановленный файл: " + name);
        }
    }

    internal IReadOnlyList<string> Restore()
    {
        var failures = new List<string>();
        foreach (var (name, hadOriginal) in Enumerable.Reverse(_touched))
        {
            var target = Path.Combine(installation, name);
            var previous = Path.Combine(backup, name);
            try
            {
                if (hadOriginal)
                {
                    if (!File.Exists(target) || !SameFile(previous, target))
                        InstallFile(previous, target, File.Exists(target));
                    if (!SameFile(previous, target)) throw new IOException("SHA-256 исходного файла не совпал.");
                }
                else if (File.Exists(target))
                {
                    if (!SameFile(target, Path.Combine(staged, name)))
                        throw new IOException("Файл изменён другой операцией.");
                    File.Delete(target);
                }
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                failures.Add(name + ": " + error.Message);
            }
        }
        return failures;
    }

    private static void InstallFile(string source, string target, bool exists)
    {
        var incoming = target + ".repair-" + Guid.NewGuid().ToString("N");
        try
        {
            File.Copy(source, incoming, overwrite: false);
            if (exists) File.Replace(incoming, target, null);
            else File.Move(incoming, target);
        }
        finally
        {
            if (File.Exists(incoming)) File.Delete(incoming);
        }
    }

    private static bool SameFile(string left, string right)
    {
        using var first = File.OpenRead(left);
        using var second = File.OpenRead(right);
        return first.Length == second.Length && SHA256.HashData(first).AsSpan().SequenceEqual(SHA256.HashData(second));
    }
}
