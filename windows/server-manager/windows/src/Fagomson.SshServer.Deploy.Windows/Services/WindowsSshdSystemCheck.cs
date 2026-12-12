using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// This broker can only validate configuration. It cannot start a listening
// daemon, change services/accounts/keys, or invoke panel ownership operations.
internal static class WindowsSshdSystemCheck
{
    private const string Mode = "--internal-sshd-config-check";
    private const string CliName = "Fagomson.SSH.Server.Manager.Cli.exe";
    private const string SystemSid = "S-1-5-18";
    private const string AdminSid = "S-1-5-32-544";
    private const string InstallerSid = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    private const long MaximumBytes = 8 * 1024 * 1024;
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static string DataRoot => Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
    private static string CheckRoot => Path.Combine(DataRoot, "Fagomson", "SSHServerManager", "SshdChecks");
    private sealed record Request(string Id, string RequesterSid, string CliHash, string Daemon,
        string[] Arguments, int TimeoutMilliseconds);
    private sealed record Reply(string Id, string ActorSid, int ExitCode, string Output, string Error,
        string Failure, bool Cancelled, bool TimedOut);

    private static string Within(string path, string root)
    {
        WindowsPackageStorage.RequirePlainPath(path);
        var full = Path.GetFullPath(path);
        var anchor = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        if (!full.Equals(anchor, StringComparison.OrdinalIgnoreCase) &&
            !full.StartsWith(anchor + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("SSH checker path is outside its approved root.");
        return full;
    }

    private static bool Inside(string path, string root) => Path.GetFullPath(path).StartsWith(
        Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    private static void RequireTrustedFile(string path, string requesterSid)
    {
        WindowsPackageStorage.RequirePlainPath(path);
        var trusted = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { SystemSid, AdminSid, InstallerSid, new SecurityIdentifier(requesterSid).Value };
        const FileSystemRights fileRights = FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.ChangePermissions |
            FileSystemRights.TakeOwnership | FileSystemRights.DeleteSubdirectoriesAndFiles;
        const FileSystemRights ancestorRights = FileSystemRights.Delete | FileSystemRights.ChangePermissions |
            FileSystemRights.TakeOwnership | FileSystemRights.DeleteSubdirectoriesAndFiles;
        void Inspect(FileSystemSecurity security, FileSystemRights mask, string location)
        {
            var owner = security.GetOwner(typeof(SecurityIdentifier)).Value;
            if (!trusted.Contains(owner) || new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0).DiscretionaryAcl is null)
                throw new UnauthorizedAccessException("Untrusted SSH checker payload owner/ACL: " + location);
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                var rights = rule.FileSystemRights;
                if (((uint)rights & 0x10000000u) != 0) rights |= FileSystemRights.FullControl;
                if (((uint)rights & 0x40000000u) != 0) rights |= FileSystemRights.Write;
                if (rule.AccessControlType == AccessControlType.Allow && (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 &&
                    (rights & mask) != 0 && !trusted.Contains(rule.IdentityReference.Value))
                    throw new UnauthorizedAccessException("SSH checker payload is writable by an untrusted identity: " + location);
            }
        }
        var file = new FileInfo(Path.GetFullPath(path));
        if (!file.Exists || (file.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
            throw new IOException("SSH checker needs a regular existing file: " + path);
        Inspect(file.GetAccessControl(), fileRights, file.FullName);
        var immediate = true;
        for (var parent = file.Directory; parent is not null; parent = parent.Parent)
        {
            Inspect(parent.GetAccessControl(), immediate ? fileRights : ancestorRights, parent.FullName);
            immediate = false;
        }
    }

    private static void Validate(string daemon, string[] arguments, string requesterSid)
    {
        if ((arguments.Length != 3 && arguments.Length != 5) || arguments[0] is not ("-t" or "-T") ||
            arguments[1] != "-f" || arguments.Length == 5 && (arguments[0] != "-T" || arguments[3] != "-C"))
            throw new ArgumentException("Only sshd -t/-T configuration checks are allowed.");
        if (!Path.GetFileName(daemon).Equals("sshd.exe", StringComparison.OrdinalIgnoreCase) ||
            !(Inside(daemon, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)) ||
              Inside(daemon, Path.Combine(Environment.SystemDirectory, "OpenSSH")) ||
              Inside(daemon, Path.Combine(DataRoot, "Fagomson"))))
            throw new UnauthorizedAccessException("Unapproved SSH daemon path.");
        var config = Path.GetFullPath(arguments[2]);
        if (!(Inside(config, Path.Combine(DataRoot, "ssh")) || Inside(config, Path.Combine(DataRoot, "Fagomson"))))
            throw new UnauthorizedAccessException("Unapproved configuration-check path.");
        RequireTrustedFile(daemon, requesterSid);
        RequireTrustedFile(config, requesterSid);
        if (arguments.Length == 5)
        {
            const string prefix = "user=";
            const string suffix = ",host=localhost,addr=127.0.0.1";
            var context = arguments[4];
            if (!context.StartsWith(prefix, StringComparison.Ordinal) || !context.EndsWith(suffix, StringComparison.Ordinal))
                throw new ArgumentException("Unexpected SSH check connection context.");
            var user = context[prefix.Length..^suffix.Length];
            if (string.IsNullOrWhiteSpace(user) || user.Length > 256 || user.IndexOfAny([',', '=', '\r', '\n', '\0']) >= 0)
                throw new ArgumentException("Unsupported SSH check account name.");
        }
    }

    private static string Read(string path, string? dataRootActorSid = null)
    {
        using var input = WindowsProtectedStorage.OpenRead(path, dataRootActorSid: dataRootActorSid);
        if (input.Length > MaximumBytes) throw new InvalidDataException("SSH checker metadata exceeds its size limit.");
        using var reader = new StreamReader(input, Utf8, detectEncodingFromByteOrderMarks: true);
        return reader.ReadToEnd();
    }

    private static string Hash(Stream stream) => Convert.ToHexString(SHA256.HashData(stream));

    private static string PrepareRuntime(string requesterSid, out string hash)
    {
        var source = Path.Combine(AppContext.BaseDirectory, CliName);
        RequireTrustedFile(source, requesterSid);
        using var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read);
        hash = Hash(input);
        var cache = Within(Path.Combine(CheckRoot, "SystemChecker", hash), CheckRoot);
        WindowsProtectedStorage.EnsureDirectory(cache);
        var destination = Path.Combine(cache, CliName);
        if (!File.Exists(destination))
        {
            var temporary = Path.Combine(cache, "runtime-" + Guid.NewGuid().ToString("N") + ".new");
            try
            {
                input.Position = 0;
                using (var output = WindowsProtectedStorage.CreateFile(temporary)) { input.CopyTo(output); output.Flush(true); }
                try { File.Move(temporary, destination); }
                catch (IOException) when (File.Exists(destination)) { }
            }
            finally { if (File.Exists(temporary)) File.Delete(temporary); }
        }
        using var cached = WindowsProtectedStorage.OpenRead(destination);
        if (Hash(cached) != hash) throw new IOException("SSH checker runtime checksum mismatch.");
        return destination;
    }

    private static void SignalCancellation(string directory)
    {
        var path = Path.Combine(directory, "check-cancel");
        if (!File.Exists(path)) { using var marker = WindowsProtectedStorage.CreateFile(path); marker.Flush(true); }
    }

    private static void Release(object? value)
    {
        if (value is not null && Marshal.IsComObject(value)) Marshal.FinalReleaseComObject(value);
    }

    internal static async Task<ProcessResult> RunAsync(string daemon, string[] arguments, TimeSpan timeout,
        CancellationToken cancellationToken, string logPath)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) || identity.IsSystem)
            throw new UnauthorizedAccessException("An elevated panel actor must request the SYSTEM configuration check.");
        var requesterSid = identity.User?.Value ?? throw new UnauthorizedAccessException("SSH checker requester SID is unavailable.");
        Validate(daemon, arguments, requesterSid);
        if (timeout.TotalMilliseconds < 1 || timeout.TotalMilliseconds > 60000) throw new ArgumentOutOfRangeException(nameof(timeout));
        var directory = Within(Path.GetDirectoryName(logPath) ?? throw new IOException("SSH check directory missing."), CheckRoot);
        if (!Guid.TryParseExact(Path.GetFileName(directory), "N", out var job)) throw new IOException("Invalid SSH check job identifier.");
        if (!Path.GetFileName(logPath).Equals("sshd.log", StringComparison.Ordinal)) throw new IOException("Invalid SSH check log name.");
        WindowsProtectedStorage.RequireDirectory(directory);
        WindowsProtectedStorage.RequireFile(logPath);
        var runtime = PrepareRuntime(requesterSid, out var hash);
        var request = new Request(job.ToString("N"), requesterSid, hash, Path.GetFullPath(daemon), arguments, (int)timeout.TotalMilliseconds);
        var requestPath = Path.Combine(directory, "check-request.json");
        using (var output = WindowsProtectedStorage.CreateFile(requestPath)) { output.Write(Utf8.GetBytes(JsonSerializer.Serialize(request))); output.Flush(true); }
        var responsePath = Path.Combine(directory, "check-result.json");
        var taskName = "Fagomson.SshdCheck." + job.ToString("N");
        var objects = new List<object>();
        dynamic? registered = null;
        dynamic? folder = null;
        var created = false;
        object Keep(object value) { objects.Add(value); return value; }
        try
        {
            dynamic service = Keep(Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", throwOnError: true)!)
                ?? throw new IOException("Task Scheduler is unavailable."));
            service.Connect();
            folder = Keep(service.GetFolder("\\"));
            dynamic definition = Keep(service.NewTask(0));
            dynamic principal = Keep(definition.Principal);
            principal.UserId = "SYSTEM"; principal.LogonType = 5; principal.RunLevel = 1;
            dynamic settings = Keep(definition.Settings);
            settings.Hidden = true; settings.AllowDemandStart = true; settings.DisallowStartIfOnBatteries = false;
            settings.StopIfGoingOnBatteries = false; settings.RunOnlyIfIdle = false; settings.RunOnlyIfNetworkAvailable = false;
            settings.ExecutionTimeLimit = "PT" + ((int)Math.Ceiling(timeout.TotalSeconds) + 20) + "S";
            settings.MultipleInstances = 2; settings.Compatibility = 2;
            dynamic actions = Keep(definition.Actions);
            dynamic action = Keep(actions.Create(0));
            // Carry the authenticated elevated caller through the protected scheduler action,
            // so SYSTEM can verify the ProgramData ancestor before opening the request.
            action.Path = runtime; action.Arguments = Mode + " " + job.ToString("N") + " " + requesterSid;
            action.WorkingDirectory = directory;
            registered = Keep(folder.RegisterTaskDefinition(taskName, definition, 2, "SYSTEM", null, 5,
                "D:P(A;;FA;;;SY)(A;;FA;;;BA)"));
            created = true;
            Keep(registered.Run(null));
            WindowsManagerAudit.Write("sshd.check.system", "requested", sid: requesterSid);
            var deadline = Stopwatch.StartNew();
            while (!File.Exists(responsePath))
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (deadline.Elapsed > timeout + TimeSpan.FromSeconds(18))
                    throw new TimeoutException("SYSTEM SSH check did not return a result. Task: " + taskName + "; log: " + logPath +
                        "; scheduler result: " + Convert.ToString(registered.LastTaskResult));
                await Task.Delay(100, cancellationToken);
            }
            var reply = JsonSerializer.Deserialize<Reply>(Read(responsePath)) ?? throw new InvalidDataException("SSH checker result is empty.");
            if (reply.Id != request.Id || reply.ActorSid != SystemSid) throw new UnauthorizedAccessException("SSH checker result identity differs.");
            if (reply.Cancelled) throw new OperationCanceledException("SYSTEM SSH check was cancelled.", cancellationToken);
            if (reply.TimedOut) throw new TimeoutException("SSH configuration check timed out. Diagnostic log: " + logPath);
            if (reply.Failure.Length > 0) throw new InvalidOperationException("SYSTEM SSH checker failed: " + reply.Failure);
            WindowsManagerAudit.Write("sshd.check.system", "completed", sid: SystemSid);
            return new ProcessResult(reply.ExitCode, reply.Output, reply.Error);
        }
        finally
        {
            try
            {
                if (created)
                {
                    if (!File.Exists(responsePath))
                    {
                        SignalCancellation(directory);
                        var grace = Stopwatch.StartNew();
                        while (!File.Exists(responsePath) && grace.Elapsed < TimeSpan.FromSeconds(8)) await Task.Delay(100);
                    }
                    try { registered!.Stop(0); }
                    catch (COMException error) when (error.HResult == unchecked((int)0x8004130B)) { }
                    folder!.DeleteTask(taskName, 0);
                }
            }
            catch (Exception cleanup)
            {
                WindowsManagerAudit.Write("sshd.check.system.cleanup", "failed", errorType: cleanup.GetType().Name);
                throw new IOException("Failed to remove the exact one-time SSH checker task: " + taskName, cleanup);
            }
            finally { foreach (var item in objects.AsEnumerable().Reverse()) Release(item); }
        }
    }

    internal static bool TryRun(string[] arguments, out int code)
    {
        code = 0;
        if (arguments.Length == 0 || arguments[0] != Mode) return false;
        using var identity = WindowsIdentity.GetCurrent();
        if (!identity.IsSystem || identity.User?.Value != SystemSid) { code = 5; return true; }
        string? directory = null;
        string? id = null;
        string? requesterSid = null;
        try
        {
            if (arguments.Length != 3 || !Guid.TryParseExact(arguments[1], "N", out var job))
                throw new ArgumentException("Invalid SSH checker job.");
            requesterSid = new SecurityIdentifier(arguments[2]).Value;
            id = job.ToString("N"); directory = Within(Path.Combine(CheckRoot, id), CheckRoot);
            WindowsProtectedStorage.RequireDirectory(directory, requesterSid);
            var request = JsonSerializer.Deserialize<Request>(Read(Path.Combine(directory, "check-request.json"), requesterSid))
                ?? throw new InvalidDataException("SSH checker request is empty.");
            if (request.Id != id || request.RequesterSid != requesterSid ||
                request.CliHash.Length != 64 || request.CliHash.Any(value => !Uri.IsHexDigit(value)) ||
                request.TimeoutMilliseconds < 1 || request.TimeoutMilliseconds > 60000) throw new InvalidDataException("Invalid SSH checker request.");
            var expectedRuntime = Within(Path.Combine(CheckRoot, "SystemChecker", request.CliHash, CliName), CheckRoot);
            if (!string.Equals(Path.GetFullPath(Environment.ProcessPath ?? ""), expectedRuntime, StringComparison.OrdinalIgnoreCase))
                throw new UnauthorizedAccessException("SSH checker runtime location differs.");
            using (var runtime = WindowsProtectedStorage.OpenRead(expectedRuntime, dataRootActorSid: requesterSid))
                if (Hash(runtime) != request.CliHash) throw new IOException("SSH checker runtime was modified.");
            Validate(request.Daemon, request.Arguments, request.RequesterSid);
            var reply = ProbeAsync(request, directory).GetAwaiter().GetResult();
            PublishReply(directory, reply, requesterSid);
            code = reply.Cancelled ? 130 : reply.TimedOut || reply.Failure.Length > 0 ? 3 : reply.ExitCode;
        }
        catch (Exception error)
        {
            code = 3;
            if (directory is not null && id is not null && requesterSid is not null)
                try { PublishReply(directory, new Reply(id, SystemSid, -1, "", "", error.ToString(), false, false), requesterSid); }
                catch (Exception reporting) { Console.Error.WriteLine(reporting.GetType().FullName + ": " + reporting.Message); }
            Console.Error.WriteLine(error.GetType().FullName + ": " + error.Message);
        }
        return true;
    }

    private static void PublishReply(string directory, Reply reply, string requesterSid)
    {
        var temporary = Path.Combine(directory, "check-result.new");
        using (var output = WindowsProtectedStorage.CreateFile(temporary, dataRootActorSid: requesterSid))
        { output.Write(Utf8.GetBytes(JsonSerializer.Serialize(reply))); output.Flush(true); }
        File.Move(temporary, Path.Combine(directory, "check-result.json"));
    }

    private static async Task<Reply> ProbeAsync(Request request, string directory)
    {
        var log = Path.Combine(directory, "sshd.log");
        WindowsProtectedStorage.RequireFile(log, request.RequesterSid);
        using var process = new Process { StartInfo = new ProcessStartInfo {
            FileName = request.Daemon, UseShellExecute = false, CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(request.Daemon)!, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8 } };
        process.StartInfo.ArgumentList.Add("-E"); process.StartInfo.ArgumentList.Add(log);
        foreach (var argument in request.Arguments) process.StartInfo.ArgumentList.Add(argument);
        using var stop = new CancellationTokenSource();
        stop.CancelAfter(request.TimeoutMilliseconds);
        var cancel = Path.Combine(directory, "check-cancel");
        if (File.Exists(cancel)) return new Reply(request.Id, SystemSid, -1, "", "", "", true, false);
        if (!process.Start()) throw new IOException("SSH configuration checker could not start.");
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        using var watchStop = new CancellationTokenSource();
        var watcher = Task.Run(async () => {
            try { while (!watchStop.IsCancellationRequested) { if (File.Exists(cancel)) { stop.Cancel(); break; } await Task.Delay(100, watchStop.Token); } }
            catch (OperationCanceledException) { }
        });
        var cancelled = false;
        var timedOut = false;
        try { await process.WaitForExitAsync(stop.Token); }
        catch (OperationCanceledException) { cancelled = File.Exists(cancel); timedOut = !cancelled; }
        finally
        {
            if (!process.HasExited) { process.Kill(true); await process.WaitForExitAsync(); }
            watchStop.Cancel(); await watcher;
        }
        return new Reply(request.Id, SystemSid, process.ExitCode, await output, await error, "", cancelled, timedOut);
    }
}
