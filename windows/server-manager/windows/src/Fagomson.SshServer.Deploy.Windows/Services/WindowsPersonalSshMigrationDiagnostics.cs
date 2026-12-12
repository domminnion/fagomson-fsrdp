using System.ComponentModel;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// Observes migration only. No key bytes, credential material, permission writes,
// privilege changes or automatic migration retries are performed here.
internal sealed class WindowsPersonalSshMigrationDiagnostics : IDisposable
{
    private const string DetailsKey = "Fagomson.PersonalSsh.Details";
    private const string SummaryKey = "Fagomson.PersonalSsh.Summary";
    private const long MaximumBytes = 8L * 1024 * 1024;
    private static readonly AsyncLocal<WindowsPersonalSshMigrationDiagnostics?> Current = new();
    private static readonly object LogSync = new();
    private static DateTime _cleanupAt;
    private readonly WindowsPersonalSshMigrationDiagnostics? _previous;
    private readonly string _id = Guid.NewGuid().ToString("N");
    private readonly string _operation;
    private readonly object _actor;
    private string _stage = "start";
    private string? _path;
    private string? _secondary;
    private string? _failureDetails;
    private string? _failureSummary;
    private string[] _targets = [];

    private WindowsPersonalSshMigrationDiagnostics(string operation)
    {
        _operation = operation;
        _previous = Current.Value;
        Current.Value = this;
        _actor = Actor();
        Write("start");
    }

    internal static WindowsPersonalSshMigrationDiagnostics Begin(string operation) => new(operation);

    internal static void Mark(string stage, string? path = null, string? secondary = null)
    {
        if (Current.Value is not { } scope) return;
        scope._stage = Limit(stage, 160);
        scope._path = path is null ? null : Limit(path, 4096);
        scope._secondary = secondary is null ? null : Limit(secondary, 4096);
        scope.Write("stage");
    }

    internal static void Targets(IEnumerable<string> paths)
    {
        if (Current.Value is { } scope)
            scope._targets = paths.Distinct(StringComparer.OrdinalIgnoreCase).Take(12).ToArray();
    }

    internal static void RecordFailure(Exception error) => Current.Value?.Failure(error);

    internal void Success() => Write("success");

    internal void Failure(Exception error)
    {
        try
        {
            var exceptions = new List<object>();
            for (var item = error; item is not null && exceptions.Count < 8; item = item.InnerException)
                exceptions.Add(new { type = item.GetType().FullName, message = Limit(item.Message, 8192),
                    hresult = "0x" + item.HResult.ToString("X8"),
                    nativeError = item is Win32Exception native ? (int?)native.NativeErrorCode : null,
                    stack = Limit(item.StackTrace ?? "", 24576) });
            var metadata = new List<object>();
            foreach (var path in new[] { _path, _secondary }.Concat(_targets)
                         .Where(path => path is not null && Path.IsPathFullyQualified(path))
                         .Distinct(StringComparer.OrdinalIgnoreCase).Take(14))
            {
                metadata.Add(DescribePath(path!));
                var parent = Path.GetDirectoryName(path!);
                if (!string.IsNullOrWhiteSpace(parent)) metadata.Add(DescribePath(parent));
            }
            var details = "Fagomson SSH Server Manager " + DeployBuildInfo.DisplayVersion +
                Environment.NewLine + "Diagnostic ID: " + _id +
                Environment.NewLine + "Operation: " + _operation +
                Environment.NewLine + "Stage: " + _stage +
                Environment.NewLine + "Path: " + (_path ?? "(not a file operation)") +
                Environment.NewLine + "Secondary path: " + (_secondary ?? "") +
                Environment.NewLine + "HRESULT: 0x" + error.HResult.ToString("X8") +
                Environment.NewLine + "Log directory: " + WindowsManagerAudit.DirectoryPath +
                Environment.NewLine + Limit(error.ToString(), 49152) +
                Environment.NewLine + "Actor: " + JsonSerializer.Serialize(_actor) +
                Environment.NewLine + "Read-only path metadata: " + JsonSerializer.Serialize(metadata);
            _failureDetails ??= details;
            _failureSummary ??= "Diagnostic ID: " + _id + Environment.NewLine + "Stage: " + _stage +
                Environment.NewLine + "Path: " + (_path ?? "(not a file operation)") +
                Environment.NewLine + error.GetType().Name + " | HRESULT 0x" + error.HResult.ToString("X8");
            error.Data[DetailsKey] = _failureDetails;
            error.Data[SummaryKey] = _failureSummary;
            Write("failed", exceptions, metadata);
        }
        catch
        {
            // A diagnostic or filesystem inspection failure must never replace
            // the original migration exception or disrupt its rollback.
        }
    }

    internal static string Summary(Exception error) => error.Message + Environment.NewLine +
        (Find(error, SummaryKey) ?? error.GetType().Name + " | HRESULT 0x" + error.HResult.ToString("X8"));

    internal static string Details(Exception error)
    {
        var details = Find(error, DetailsKey);
        return details is null ? "Fagomson SSH Server Manager " + DeployBuildInfo.DisplayVersion +
            Environment.NewLine + error : details + Environment.NewLine + "Final exception:" + Environment.NewLine +
            Limit(error.ToString(), 49152);
    }

    private static string? Find(Exception error, string key)
    {
        for (var item = error; item is not null; item = item.InnerException)
            if (item.Data[key] is string text) return text;
        return null;
    }

    private static object Actor()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new { machine = Environment.MachineName, name = identity.Name, sid = identity.User?.Value,
                tokenOwnerSid = identity.Owner?.Value,
                elevatedAdministrator = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) };
        }
        catch (Exception error) { return new { identityReadError = error.GetType().FullName }; }
    }

    private static object DescribePath(string path)
    {
        try
        {
            var attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                return new { path, attributes = attributes.ToString(), security = "Reparse point not followed." };
            FileSystemSecurity security = (attributes & FileAttributes.Directory) != 0
                ? new DirectoryInfo(path).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)
                : new FileInfo(path).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
            return new { path, attributes = attributes.ToString(),
                ownerSid = security.GetOwner(typeof(SecurityIdentifier)).Value,
                descriptor = security.GetSecurityDescriptorSddlForm(AccessControlSections.Owner | AccessControlSections.Access) };
        }
        catch (Exception error) { return new { path, metadataError = error.GetType().FullName,
            hresult = "0x" + error.HResult.ToString("X8"), message = Limit(error.Message, 2048) }; }
    }

    private void Write(string outcome, object? exceptions = null, object? metadata = null)
    {
        if (!WindowsManagerSettingsStore.Current.LoggingEnabled) return;
        try
        {
            lock (LogSync)
            {
                var directory = WindowsManagerAudit.DirectoryPath;
                Directory.CreateDirectory(directory);
                var now = DateTime.UtcNow;
                var path = Path.Combine(directory, "personal-ssh-migration-" + now.ToString("yyyyMMdd") + ".jsonl");
                var text = JsonSerializer.Serialize(new { utc = DateTimeOffset.UtcNow,
                    version = DeployBuildInfo.DisplayVersion, diagnosticId = _id, operation = _operation,
                    outcome, stage = _stage, path = _path, secondaryPath = _secondary, actor = _actor,
                    exceptions, metadata }) + Environment.NewLine;
                if (File.Exists(path) && new FileInfo(path).Length + Encoding.UTF8.GetByteCount(text) > MaximumBytes)
                    File.Move(path, path + ".archive-" + now.ToString("yyyyMMdd-HHmmss-fff") + "-" + Guid.NewGuid().ToString("N") + ".bak");
                File.AppendAllText(path, text, new UTF8Encoding(false));
                if (now >= _cleanupAt)
                {
                    _cleanupAt = now.AddHours(1);
                    foreach (var candidate in Directory.EnumerateFiles(directory, "personal-ssh-migration-*.jsonl*"))
                    {
                        if (candidate.Equals(path, StringComparison.OrdinalIgnoreCase)) continue;
                        var file = new FileInfo(candidate);
                        if ((file.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        if (!(file.Name.EndsWith(".jsonl", StringComparison.OrdinalIgnoreCase) ||
                              file.Name.Contains(".jsonl.archive-", StringComparison.Ordinal) && file.Name.EndsWith(".bak", StringComparison.Ordinal))) continue;
                        if (file.LastWriteTimeUtc < now.AddDays(-7)) file.Delete();
                    }
                }
            }
        }
        catch { }
    }

    private static string Limit(string value, int maximum) => value.Length > maximum ? value[..maximum] : value;

    public void Dispose()
    {
        Write("end");
        Current.Value = _previous;
    }
}
