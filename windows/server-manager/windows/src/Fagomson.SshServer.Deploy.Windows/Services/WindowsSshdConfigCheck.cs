using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// Configuration checks only. Never start or restart a listening SSH daemon.
internal static class WindowsSshdConfigCheck
{
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static readonly Regex GroupFailure = new(
        @"ga_init[^\r\n]*unable to resolve user|unable to resolve group|unable to retrieve group info|" +
        @"(?:get_user_token|generate_s4u_user_token|CheckTokenMembership)[^\r\n]*(?:failed|unable)|" +
        @"Can't Match group because[^\r\n]*not in any group|Can't match group[^\r\n]*does not exist",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    internal static async Task<ProcessResult> RunAsync(string daemon, IEnumerable<string> arguments,
        TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        using var work = new CheckWorkspace();
        return await RunCoreAsync(daemon, arguments.ToArray(), timeout, cancellationToken, work);
    }

    internal static async Task<string> EffectiveAsync(string daemon, string config, string user,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(user) || user.IndexOfAny([',', '=', '\r', '\n']) >= 0)
            throw new ArgumentException("Unsupported SSH account name.");
        WindowsPackageStorage.RequirePlainPath(config);
        using var work = new CheckWorkspace();
        var text = ReadBounded(config);
        // Only an exactly redundant personal-key rule can be removed. Arbitrary
        // Match/Include policies remain intact and group failures remain fatal.
        var equivalent = WithoutRedundantPersonalGroup(text);
        var checkedConfig = config;
        if (!string.Equals(text, equivalent, StringComparison.Ordinal))
            checkedConfig = work.WriteSnapshot(equivalent);
        var result = await RunCoreAsync(daemon,
            ["-T", "-f", checkedConfig, "-C",
                "user=" + user.ToLowerInvariant() + ",host=localhost,addr=127.0.0.1"],
            TimeSpan.FromSeconds(30), cancellationToken, work);
        if (result.ExitCode != 0)
            throw new InvalidOperationException("SSH configuration check: " + result.CombinedOutput);
        return result.StandardOutput.Replace("\r", "", StringComparison.Ordinal).Trim();
    }

    internal static string WithoutRedundantPersonalGroup(string original)
    {
        var lines = original.TrimStart('\uFEFF').Split('\n').Select(line => line.TrimEnd('\r')).ToArray();
        static string Active(string line) => line.Split('#', 2)[0].Trim();
        var active = lines.Select((line, index) => (Text: Active(line), Index: index))
            .Where(line => line.Text.Length > 0).ToArray();
        if (active.Any(line => Regex.IsMatch(line.Text, @"^Include(?:\s|$)", RegexOptions.IgnoreCase)))
            return original;
        var matches = active.Where(line => Regex.IsMatch(line.Text, @"^Match(?:\s|$)", RegexOptions.IgnoreCase)).ToArray();
        if (matches.Length != 1 ||
            !Regex.IsMatch(matches[0].Text, @"^Match\s+Group\s+(?:administrators|S-1-5-32-544)$", RegexOptions.IgnoreCase))
            return original;
        var tail = active.Where(line => line.Index > matches[0].Index).ToArray();
        var globals = active.Where(line => line.Index < matches[0].Index &&
            Regex.IsMatch(line.Text, @"^AuthorizedKeysFile\s+", RegexOptions.IgnoreCase)).ToArray();
        if (tail.Length != 1 || globals.Length != 1) return original;
        var globalRule = Regex.Match(globals[0].Text, @"^AuthorizedKeysFile\s+(.+)$", RegexOptions.IgnoreCase);
        var groupRule = Regex.Match(tail[0].Text, @"^AuthorizedKeysFile\s+(.+)$", RegexOptions.IgnoreCase);
        if (!globalRule.Success || !groupRule.Success) return original;
        var globalPaths = globalRule.Groups[1].Value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        var groupPaths = groupRule.Groups[1].Value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (!globalPaths.Contains(".ssh/authorized_keys", StringComparer.Ordinal) ||
            globalPaths.Any(path => path is not (".ssh/authorized_keys" or ".ssh/authorized_keys2")) ||
            !globalPaths.SequenceEqual(groupPaths, StringComparer.Ordinal))
            return original;
        return string.Join("\n", lines.Take(matches[0].Index)) + "\n";
    }

    private static async Task<ProcessResult> RunCoreAsync(string daemon, string[] arguments,
        TimeSpan timeout, CancellationToken cancellationToken, CheckWorkspace work)
    {
        if ((arguments.Length != 3 && arguments.Length != 5) ||
            arguments[0] is not ("-t" or "-T") || arguments[1] != "-f" ||
            (arguments.Length == 5 && (arguments[0] != "-T" || arguments[3] != "-C")))
            throw new ArgumentException("Only sshd configuration checks are allowed.");
        WindowsPackageStorage.RequirePlainPath(arguments[2]);
        // Only this read-only probe runs as SYSTEM. The initiating panel actor
        // and all ownership/migration authorization checks remain unchanged.
        var result = await WindowsSshdSystemCheck.RunAsync(daemon, arguments, timeout,
            cancellationToken, work.LogPath);
        var diagnostics = string.Join(Environment.NewLine,
            new[] { result.StandardError, ReadBounded(work.LogPath) }.Where(value => !string.IsNullOrWhiteSpace(value)));
        if (GroupFailure.IsMatch(diagnostics))
            throw new InvalidOperationException(DeployLanguage.Text(
                "SSH: не удалось проверить группы пользователя. Результат конфигурации не подтверждён.",
                "SSH user groups could not be checked. The configuration result is not confirmed.") +
                Environment.NewLine + diagnostics + Environment.NewLine + "Diagnostic log: " + work.LogPath);
        work.Success = result.ExitCode == 0;
        if (!work.Success) diagnostics += Environment.NewLine + "Diagnostic log: " + work.LogPath;
        var output = work.Success && arguments[0] == "-T"
            ? NormalizeEffectiveOutput(result.StandardOutput) : result.StandardOutput;
        return new ProcessResult(result.ExitCode, output, diagnostics);
    }

    internal static string NormalizeEffectiveOutput(string output)
    {
        // OpenSSH releases differ in keyword capitalization and root-login alias.
        // Values such as commands, file paths and usernames are case-sensitive data here.
        return string.Join('\n', output.Split('\n').Select(line =>
        {
            line = line.TrimEnd('\r');
            var separator = line.AsSpan().IndexOfAny(' ', '\t');
            if (separator <= 0) return line;
            var keyword = line[..separator].ToLowerInvariant();
            var value = line[(separator + 1)..].TrimStart();
            if (keyword == "permitrootlogin" && value.TrimEnd().Equals("without-password", StringComparison.OrdinalIgnoreCase))
                value = "prohibit-password";
            return keyword + " " + value;
        }));
    }
    private static string ReadBounded(string path)
    {
        WindowsPackageStorage.RequirePlainPath(path);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        if (input.Length > 8 * 1024 * 1024) throw new InvalidDataException("SSH check metadata exceeds the size limit.");
        using var reader = new StreamReader(input, Utf8, detectEncodingFromByteOrderMarks: true);
        return reader.ReadToEnd();
    }

    private sealed class CheckWorkspace : IDisposable
    {
        private readonly string root;
        internal string LogPath { get; }
        internal bool Success { get; set; }

        internal CheckWorkspace()
        {
            root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Fagomson", "SSHServerManager", "SshdChecks", Guid.NewGuid().ToString("N"));
            WindowsPackageStorage.RequirePlainPath(root);
            if (Directory.Exists(root) || File.Exists(root)) throw new IOException("SSH check directory already exists.");
            WindowsPackageStorage.CreateProtectedDirectory(root);
            LogPath = Path.Combine(root, "sshd.log");
            using var log = WindowsProtectedStorage.CreateFile(LogPath);
            log.Flush(true);
        }

        internal string WriteSnapshot(string text)
        {
            var path = Path.Combine(root, "effective.config");
            using var output = WindowsProtectedStorage.CreateFile(path);
            output.Write(Utf8.GetBytes(text)); output.Flush(true);
            return path;
        }

        public void Dispose()
        {
            if (!Success) return; // Keep failed diagnostics under their protected ACL.
            try
            {
                WindowsPackageStorage.RequirePlainPath(root);
                foreach (var name in new[] { "sshd.log", "effective.config", "check-request.json", "check-result.json", "check-result.new", "check-cancel" })
                {
                    var path = Path.Combine(root, name);
                    WindowsPackageStorage.RequirePlainPath(path);
                    if (File.Exists(path)) File.Delete(path);
                }
                Directory.Delete(root, recursive: false);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
