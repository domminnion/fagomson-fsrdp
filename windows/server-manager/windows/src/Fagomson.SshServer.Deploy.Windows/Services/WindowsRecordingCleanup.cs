using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal enum RecordingCleanupScope { Selected, User, All }
internal sealed record RecordingCleanupStamp(string Name, long Bytes, long Written,
    uint Volume, uint IndexHigh, uint IndexLow, string Digest);
internal sealed record RecordingCleanupItem(StoredRecordingSegment Segment,
    IReadOnlyList<RecordingCleanupStamp> Files);
internal sealed record RecordingCleanupJob(ObservationJob Job, IReadOnlyList<RecordingCleanupItem> Items);
internal sealed record RecordingCleanupPlan(RecordingCleanupScope Scope, string ActorSid, string? UserSid,
    DateTimeOffset PreparedAt, IReadOnlyList<RecordingCleanupJob> Jobs, int Active, int Open, int Unavailable)
{
    internal int Count => Jobs.Sum(job => job.Items.Count);
    internal int EmptyJobs => Jobs.Count(job => job.Items.Count == 0);
    internal long Bytes => Jobs.Sum(job => job.Items.Sum(item => item.Files.Sum(file => file.Bytes)));
}
internal sealed record RecordingCleanupResult(int Deleted, long Bytes, int Folders,
    int Active, int Open, int Changed, int Failed, string Stopped);

// Deletes only validated, explicitly confirmed recording triplets. No recursive
// removal, shell commands, path supplied by metadata, or changes to capture/SSH.
internal static class WindowsRecordingCleanup
{
    private static readonly JsonSerializerOptions Json = new() { PropertyNameCaseInsensitive = true, MaxDepth = 16 };
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);
    private static void Require(RecordingCleanupScope scope, string? sid)
    {
        WindowsRecordingArchive.RequireAdministrator();
        if (scope == RecordingCleanupScope.All) WindowsManagerOwnership.RequireOwner();
        if (scope == RecordingCleanupScope.User)
        {
            if (string.IsNullOrWhiteSpace(sid)) throw new ArgumentException("Select a recording account SID.");
            WindowsManagerOwnership.RequireAccountAccess(new SecurityIdentifier(sid).Value);
        }
    }

    internal static FileStream OpenPlaybackLease(StoredRecordingSegment segment)
    {
        WindowsRecordingArchive.RequireAdministrator();
        WindowsManagerOwnership.RequireAccountAccess(segment.Job.TargetSid);
        // Established before the first asynchronous player read, retained until
        // the window closes, even while paused or displaying a playback error.
        return WindowsProtectedStorage.OpenRead(segment.VideoPath);
    }

    internal static Task<RecordingCleanupPlan> PrepareAsync(RecordingCleanupScope scope,
        IReadOnlyList<StoredRecordingSegment> selected, string? userSid, CancellationToken cancellation) => Task.Run(() =>
    {
        Require(scope, userSid);
        using var actor = WindowsIdentity.GetCurrent();
        var jobs = new List<RecordingCleanupJob>();
        var active = 0; var open = 0; var unavailable = 0; var total = 0;
        var root = WindowsSessionRecording.Root;
        if (!Directory.Exists(root)) return new RecordingCleanupPlan(scope, actor.User!.Value, userSid,
            DateTimeOffset.UtcNow, jobs, 0, 0, 0);
        WindowsProtectedStorage.RequireDirectory(root);
        var requested = selected.DistinctBy(item => (item.Job.Id, item.File)).ToArray();
        if (scope == RecordingCleanupScope.Selected && requested.Length == 0)
            throw new ArgumentException("Select completed recording segments first.");
        var ids = scope == RecordingCleanupScope.Selected
            ? requested.Select(item => item.Job.Id).Distinct(StringComparer.Ordinal).ToArray()
            : Directory.EnumerateDirectories(root).Select(Path.GetFileName)
                .Where(id => Guid.TryParseExact(id, "N", out _)).Select(id => id!).Take(4097).ToArray();
        if (ids.Length > 4096) throw new IOException(T("Слишком много папок. Удаляйте выбранными группами.",
            "Too many folders. Delete selected batches instead."));
        foreach (var id in ids)
        {
            cancellation.ThrowIfCancellationRequested();
            try
            {
                var state = ReadStatus(id);
                if (scope == RecordingCleanupScope.User && state.Job.TargetSid != userSid) continue;
                WindowsManagerOwnership.RequireAccountAccess(state.Job.TargetSid);
                var directory = WindowsSessionRecording.DirectoryFor(id);
                var targets = scope == RecordingCleanupScope.Selected
                    ? requested.Where(item => item.Job.Id == id).Select(item => item.File).ToArray()
                    : Directory.EnumerateFiles(directory, "segment-*.json").Select(Path.GetFileName)
                        .Where(name => name is not null && WindowsRecordingArchive.IsSegment(name, ".json"))
                        .Select(name => Path.ChangeExtension(name!, ".avi")).Take(8193).ToArray();
                if (targets.Length > 8192 || (total += targets.Length) > 32768)
                    throw new InvalidOperationException(T("Слишком много фрагментов. Удаляйте выбранными группами.",
                        "Too many segments. Delete selected batches instead."));
                if (!Stopped(state)) { active += Math.Max(1, targets.Length); continue; }
                using var status = Hold(Path.Combine(directory, "status.json"));
                var locked = Status(status, id);
                if (locked.Job != state.Job || !Stopped(locked)) { active += Math.Max(1, targets.Length); continue; }
                var items = new List<RecordingCleanupItem>();
                foreach (var file in targets)
                {
                    cancellation.ThrowIfCancellationRequested();
                    var held = new List<FileStream>();
                    try
                    {
                        var segment = WindowsRecordingArchive.ReadSegment(id, file);
                        if (segment.Job != state.Job || scope == RecordingCleanupScope.Selected &&
                            !requested.Any(item => item == segment)) throw new IOException("Recording selection changed.");
                        foreach (var name in FileNames(segment)) held.Add(Hold(Path.Combine(directory, name)));
                        var names = FileNames(segment);
                        items.Add(new(segment, held.Select((stream, index) => Stamp(stream, names[index])).ToArray()));
                    }
                    catch (Win32Exception error) when (error.NativeErrorCode is 32 or 33) { open++; }
                    catch (Exception error) when (ReadError(error)) { unavailable++; }
                    finally { foreach (var stream in held) stream.Dispose(); }
                }
                // Empty terminal jobs can also be cleared, but never unknown or
                // incomplete files. The final non-recursive removal rechecks this.
                if (items.Count > 0 || scope != RecordingCleanupScope.Selected &&
                    Directory.EnumerateFileSystemEntries(directory).All(path => Path.GetFileName(path) == "status.json"))
                    jobs.Add(new(state.Job, items));
            }
            catch (Win32Exception error) when (error.NativeErrorCode is 32 or 33) { open++; }
            catch (Exception error) when (ReadError(error)) { unavailable++; }
        }
        return new RecordingCleanupPlan(scope, actor.User!.Value, userSid, DateTimeOffset.UtcNow,
            jobs.ToArray(), active, open, unavailable);
    }, cancellation);

    internal static Task<RecordingCleanupResult> ApplyAsync(RecordingCleanupPlan plan, CancellationToken cancellation) => Task.Run(() =>
    {
        Require(plan.Scope, plan.UserSid);
        using var actor = WindowsIdentity.GetCurrent();
        if (actor.User?.Value != plan.ActorSid || DateTimeOffset.UtcNow - plan.PreparedAt > TimeSpan.FromMinutes(5))
            throw new InvalidOperationException(T("Подтверждение устарело. Обновите план очистки.",
                "Confirmation expired. Prepare the cleanup again."));
        var deleted = 0; long bytes = 0; var folders = 0;
        var active = plan.Active; var open = plan.Open; var changed = 0; var failed = plan.Unavailable;
        var stopped = "";
        foreach (var job in plan.Jobs)
        {
            FileStream? status = null;
            try
            {
                cancellation.ThrowIfCancellationRequested();
                Require(plan.Scope, plan.UserSid);
                WindowsManagerOwnership.RequireAccountAccess(job.Job.TargetSid);
                var directory = WindowsSessionRecording.DirectoryFor(job.Job.Id);
                var current = ReadStatus(job.Job.Id);
                if (current.Job != job.Job) { changed += Math.Max(1, job.Items.Count); continue; }
                if (!Stopped(current)) { active += Math.Max(1, job.Items.Count); continue; }
                status = Hold(Path.Combine(directory, "status.json"));
                current = Status(status, job.Job.Id);
                if (current.Job != job.Job || !Stopped(current)) { active += Math.Max(1, job.Items.Count); continue; }
                foreach (var item in job.Items)
                {
                    cancellation.ThrowIfCancellationRequested();
                    Require(plan.Scope, plan.UserSid);
                    WindowsManagerOwnership.RequireAccountAccess(job.Job.TargetSid);
                    var held = new List<FileStream>();
                    try
                    {
                        if (WindowsRecordingArchive.ReadSegment(job.Job.Id, item.Segment.File) != item.Segment)
                        { changed++; continue; }
                        var names = FileNames(item.Segment);
                        if (!names.SequenceEqual(item.Files.Select(file => file.Name))) { changed++; continue; }
                        foreach (var name in names) held.Add(Hold(Path.Combine(directory, name)));
                        if (!held.Select((stream, index) => Stamp(stream, names[index])).SequenceEqual(item.Files))
                        { changed++; continue; }
                        // DELETE access with exclusive sharing fails if any player
                        // or recorder already has the file open. Holding ALL files
                        // also prevents a new player entering during this commit.
                        MarkGroupForDeletion(held);
                        deleted++; bytes += item.Files.Sum(file => file.Bytes);
                        WindowsManagerAudit.Write("observation.cleanup.segment",
                            "job=" + job.Job.Id + ";file=" + item.Segment.File + ";bytes=" + item.Files.Sum(file => file.Bytes),
                            job.Job.User, job.Job.TargetSid);
                    }
                    catch (Win32Exception error) when (error.NativeErrorCode is 32 or 33) { open++; }
                    catch (CleanupCommitException) { throw; }
                    catch (Exception error) when (ReadError(error)) { failed++; }
                    finally { foreach (var stream in held) stream.Dispose(); }
                }
                if (Directory.EnumerateFileSystemEntries(directory).All(path => Path.GetFileName(path) == "status.json"))
                {
                    Require(plan.Scope, plan.UserSid);
                    WindowsManagerOwnership.RequireAccountAccess(job.Job.TargetSid);
                    if (Stopped(Status(status, job.Job.Id)))
                    {
                        SetDisposition(status, true); status.Dispose(); status = null;
                        Directory.Delete(directory, false); folders++;
                    }
                }
            }
            catch (OperationCanceledException) { stopped = T("Очистка отменена; уже удалённые фрагменты не восстановлены.",
                "Cleanup cancelled; already deleted segments were not restored."); break; }
            catch (UnauthorizedAccessException error) { stopped = error.Message; break; }
            catch (CleanupCommitException error) { failed++; stopped = error.Message; break; }
            catch (Win32Exception error) when (error.NativeErrorCode is 32 or 33) { open += Math.Max(1, job.Items.Count); }
            catch (Exception error) when (ReadError(error)) { failed += Math.Max(1, job.Items.Count); }
            finally { status?.Dispose(); }
        }
        WindowsManagerAudit.Write("observation.cleanup.completed", "deleted=" + deleted + ";bytes=" + bytes +
            ";folders=" + folders + ";active=" + active + ";open=" + open + ";changed=" + changed +
            ";failed=" + failed + ";stopped=" + (stopped.Length > 0));
        return new RecordingCleanupResult(deleted, bytes, folders, active, open, changed, failed, stopped);
    });

    private static string[] FileNames(StoredRecordingSegment segment)
    {
        var stem = Path.GetFileNameWithoutExtension(segment.File);
        var names = new List<string> { segment.File, stem + ".json" };
        if (File.Exists(Path.Combine(WindowsSessionRecording.DirectoryFor(segment.Job.Id), stem + ".frames.jsonl")))
            names.Add(stem + ".frames.jsonl");
        return names.ToArray();
    }
    private static ObservationState ReadStatus(string id)
    {
        using var stream = WindowsProtectedStorage.OpenRead(
            Path.Combine(WindowsSessionRecording.DirectoryFor(id), "status.json"), allowAtomicReplacement: true);
        return Status(stream, id);
    }
    private static ObservationState Status(FileStream stream, string id)
    {
        if (stream.Length is < 1 or > 65536) throw new IOException("Invalid recording status size.");
        stream.Position = 0;
        var state = JsonSerializer.Deserialize<ObservationState>(stream, Json);
        if (state?.Job is null || state.Job.Id != id || state.Job.TargetSession <= 0 ||
            state.Job.TargetLogon <= 0 || state.Pid <= 0 || state.Started <= 0)
            throw new IOException("Invalid recording status identity.");
        _ = new SecurityIdentifier(state.Job.TargetSid);
        return state;
    }
    private static bool Stopped(ObservationState state) => state.State is "stopped" or "failed" &&
        !WindowsLegacyShadowBridge.IsAlive(state.Pid, state.Started);

    private static FileStream Hold(string path)
    {
        WindowsProtectedStorage.RequireFile(path);
        var handle = CreateFileW(path, 0x80000000u | 0x00010000u | 0x00020000u, 0,
            IntPtr.Zero, 3, 0x00200000u, IntPtr.Zero);
        if (handle.IsInvalid) { var error = Marshal.GetLastWin32Error(); handle.Dispose(); throw new Win32Exception(error); }
        try
        {
            if (!GetFileInformationByHandle(handle, out var info)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if ((info.Attributes & (0x10u | 0x400u)) != 0 || info.Links != 1)
                throw new IOException("Cleanup refuses directories, reparse points and hard links.");
            return new FileStream(handle, FileAccess.Read);
        }
        catch { handle.Dispose(); throw; }
    }
    private static RecordingCleanupStamp Stamp(FileStream stream, string name)
    {
        if (!GetFileInformationByHandle(stream.SafeFileHandle, out var info)) throw new Win32Exception(Marshal.GetLastWin32Error());
        var size = ((long)info.SizeHigh << 32) | info.SizeLow;
        var written = ((long)(uint)info.Written.dwHighDateTime << 32) | (uint)info.Written.dwLowDateTime;
        var digest = "";
        if (name.EndsWith(".json", StringComparison.Ordinal))
        {
            if (size is < 1 or > 65536) throw new IOException("Recording metadata size changed.");
            stream.Position = 0; digest = Convert.ToHexString(SHA256.HashData(stream)); stream.Position = 0;
        }
        return new(name, size, written, info.Volume, info.IndexHigh, info.IndexLow, digest);
    }
    private static void MarkGroupForDeletion(IReadOnlyList<FileStream> files)
    {
        var marked = new List<FileStream>();
        try { foreach (var stream in files) { SetDisposition(stream, true); marked.Add(stream); } }
        catch (Exception failure)
        {
            var rollbackFailed = false;
            foreach (var stream in marked) { try { SetDisposition(stream, false); } catch { rollbackFailed = true; } }
            if (rollbackFailed) throw new CleanupCommitException(T(
                "Не удалось полностью отменить удаление фрагмента. Очистка остановлена; проверьте журнал.",
                "Segment deletion could not be fully rolled back. Cleanup stopped; check the log."), failure);
            throw;
        }
    }
    private static void SetDisposition(FileStream stream, bool delete)
    {
        var info = new Disposition { Delete = delete };
        if (!SetFileInformationByHandle(stream.SafeFileHandle, 4, ref info, (uint)Marshal.SizeOf<Disposition>()))
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }
    private static bool ReadError(Exception error) => error is IOException or UnauthorizedAccessException or
        System.Security.SecurityException or JsonException or ArgumentException or Win32Exception or OverflowException;
    private sealed class CleanupCommitException(string message, Exception inner) : IOException(message, inner);
    [StructLayout(LayoutKind.Sequential)] private struct Disposition { [MarshalAs(UnmanagedType.Bool)] internal bool Delete; }
    [StructLayout(LayoutKind.Sequential)] private struct FileInformation
    {
        internal uint Attributes;
        internal System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
        internal uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string file, uint access, uint share, IntPtr security,
        uint creation, uint flags, IntPtr template);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation info);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int kind, ref Disposition info, uint bytes);
}
