using System.IO;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Windows.Media.Imaging;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record StoredRecordingSegment(ObservationJob Job, string File, DateTimeOffset StartUtc,
    DateTimeOffset EndUtc, int Frames, int Fps, long Bytes)
{
    internal string VideoPath => Path.Combine(WindowsSessionRecording.DirectoryFor(Job.Id), File);
    public string User => Job.User;
    public int Session => Job.TargetSession;
    public string StartText => StartUtc.ToLocalTime().ToString("g");
    public string DurationText => TimeSpan.FromSeconds((double)Frames / Fps).ToString(@"hh\:mm\:ss");
    public string SizeText => (Bytes / (1024d * 1024)).ToString("N1") + " MiB";
    public string FileText => File;
}

internal sealed record StoredRecordingCatalog(IReadOnlyList<StoredRecordingSegment> Segments,
    int Unavailable, bool Truncated);

internal sealed record StoredRecordingFolderFile(string Name, long Bytes, DateTimeOffset ModifiedUtc,
    bool CompletedVideo)
{
    public string NameText => Name;
    public string SizeText => (Bytes / (1024d * 1024)).ToString("N1") + " MiB";
    public string ModifiedText => ModifiedUtc.ToLocalTime().ToString("g");
}

internal sealed record StoredRecordingFolder(string Path, IReadOnlyList<StoredRecordingFolderFile> Files,
    int Unavailable, bool Truncated);

internal static class WindowsRecordingArchive
{
    private const int CatalogLimit = 2048;
    private static readonly JsonSerializerOptions JsonOptions = new()
        { PropertyNameCaseInsensitive = true, MaxDepth = 16 };
    private sealed record Metadata(ObservationJob? Job, string? File, DateTimeOffset StartUtc,
        DateTimeOffset EndUtc, int Frames, int Fps, string? Codec, bool Audio, string? Sha256);

    internal static void RequireAdministrator()
    {
        WindowsManagerOwnership.RequirePanelAccess();
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("Recording playback requires elevation.");
    }

    internal static Task<StoredRecordingCatalog> ReadAsync(CancellationToken cancellation) =>
        Task.Run(() => Read(cancellation), cancellation);

    private static StoredRecordingCatalog Read(CancellationToken cancellation)
    {
        RequireAdministrator();
        var entries = new List<StoredRecordingSegment>();
        var unavailable = 0;
        var truncated = false;
        var root = WindowsSessionRecording.Root;
        if (!Directory.Exists(root)) return new(entries, 0, false);
        WindowsProtectedStorage.RequireDirectory(root);
        var directories = Directory.EnumerateDirectories(root).Take(257).ToArray();
        if (directories.Length > 256) truncated = true;
        foreach (var directory in directories.Take(256))
        {
            cancellation.ThrowIfCancellationRequested();
            var id = Path.GetFileName(directory);
            if (!Guid.TryParseExact(id, "N", out _)) continue;
            try
            {
                WindowsProtectedStorage.RequireDirectory(directory);
                foreach (var metadata in Directory.EnumerateFiles(directory, "segment-*.json"))
                {
                    cancellation.ThrowIfCancellationRequested();
                    if (entries.Count + unavailable >= CatalogLimit) { truncated = true; break; }
                    try
                    {
                        if (!IsSegment(Path.GetFileName(metadata), ".json")) continue;
                        entries.Add(ReadSegment(id, Path.GetFileNameWithoutExtension(metadata) + ".avi"));
                    }
                    catch (Exception error) when (IsReadError(error))
                    {
                        unavailable++;
                        _ = new RecordingDiagnosticAttempt("archive-list").Fail(error);
                    }
                }
            }
            catch (Exception error) when (IsReadError(error))
            {
                unavailable++;
                _ = new RecordingDiagnosticAttempt("archive-list").Fail(error);
            }
            if (entries.Count + unavailable >= CatalogLimit) break;
        }
        return new(entries.OrderByDescending(item => item.StartUtc)
            .ThenBy(item => item.File, StringComparer.Ordinal).ToArray(), unavailable, truncated);
    }

    internal static Task<StoredRecordingFolder> ReadFolderAsync(string id, CancellationToken cancellation) =>
        Task.Run(() =>
        {
            RequireAdministrator();
            var directory = WindowsSessionRecording.DirectoryFor(id);
            WindowsProtectedStorage.RequireDirectory(directory);
            using (var statusFile = WindowsProtectedStorage.OpenRead(Path.Combine(directory, "status.json"), allowAtomicReplacement: true))
            {
                if (statusFile.Length is <= 0 or > 65536) throw new InvalidDataException("Invalid recording status size.");
                var state = JsonSerializer.Deserialize<ObservationState>(statusFile, JsonOptions);
                if (state is null || state.Job.Id != id) throw new InvalidDataException("Recording status identity changed.");
                WindowsManagerOwnership.RequireAccountAccess(state.Job.TargetSid);
            }
            var files = new List<StoredRecordingFolderFile>();
            var unavailable = 0;
            var names = Directory.EnumerateFiles(directory).Take(4097).ToArray();
            foreach (var path in names.Take(4096))
            {
                cancellation.ThrowIfCancellationRequested();
                var name = System.IO.Path.GetFileName(path);
                if (name != "status.json" && !IsSegment(name, ".avi") &&
                    !IsSegment(name, ".json") && !IsSegment(name, ".frames.jsonl")) continue;
                try
                {
                    WindowsProtectedStorage.RequireFile(path);
                    var info = new FileInfo(path);
                    var completed = IsSegment(name, ".avi") &&
                        File.Exists(System.IO.Path.ChangeExtension(path, ".json"));
                    files.Add(new(name, info.Length, new DateTimeOffset(info.LastWriteTimeUtc), completed));
                }
                catch (Exception error) when (IsReadError(error))
                {
                    unavailable++;
                    _ = new RecordingDiagnosticAttempt("archive-folder").Fail(error);
                }
            }
            return new StoredRecordingFolder(directory,
                files.OrderBy(item => item.Name, StringComparer.Ordinal).ToArray(),
                unavailable, names.Length > 4096);
        }, cancellation);

    internal static Task<StoredRecordingSegment> ReadSegmentAsync(string id, string file,
        CancellationToken cancellation) => Task.Run(() =>
        {
            RequireAdministrator();
            cancellation.ThrowIfCancellationRequested();
            return ReadSegment(id, file);
        }, cancellation);

    internal static bool IsSegment(string file, string extension)
    {
        if (file.Length != 14 + extension.Length ||
            !file.StartsWith("segment-", StringComparison.Ordinal) ||
            !file.EndsWith(extension, StringComparison.Ordinal)) return false;
        for (var i = 8; i < 14; i++) if (file[i] is < '0' or > '9') return false;
        return file.Substring(8, 6) != "000000";
    }

    internal static StoredRecordingSegment ReadSegment(string id, string file)
    {
        if (!IsSegment(file, ".avi")) throw new InvalidDataException("Invalid recording file name.");
        var directory = WindowsSessionRecording.DirectoryFor(id);
        var metadataPath = Path.Combine(directory, Path.ChangeExtension(file, ".json"));
        using var input = WindowsProtectedStorage.OpenRead(metadataPath);
        if (input.Length is <= 0 or > 65536) throw new InvalidDataException("Invalid recording metadata size.");
        var data = JsonSerializer.Deserialize<Metadata>(input, JsonOptions)
            ?? throw new InvalidDataException("Recording metadata is missing.");
        if (data.Job is null || data.Job.Id != id || data.File != file ||
            string.IsNullOrWhiteSpace(data.Job.User) || data.Job.User.Length > 256 ||
            data.Job.TargetSession <= 0 || data.Job.TargetLogon <= 0 ||
            data.Frames is < 1 or > WindowsRecordingPlayback.MaximumFrames || data.Fps != 5 ||
            data.Codec != "MJPG" || data.Audio ||
            data.StartUtc == default || data.EndUtc < data.StartUtc ||
            data.Sha256 is not { Length: 64 } || !data.Sha256.All(Uri.IsHexDigit))
            throw new InvalidDataException("Invalid completed recording metadata.");
        WindowsManagerOwnership.RequireAccountAccess(data.Job.TargetSid);
        var video = Path.Combine(directory, file);
        WindowsProtectedStorage.RequireFile(video);
        var bytes = new FileInfo(video).Length;
        if (bytes is < 256 or > WindowsRecordingPlayback.MaximumFileBytes)
            throw new InvalidDataException("Invalid recording video size.");
        return new(data.Job, file, data.StartUtc, data.EndUtc, data.Frames, data.Fps, bytes);
    }

    private static bool IsReadError(Exception error) => error is IOException or UnauthorizedAccessException
        or System.Security.SecurityException or JsonException or ArgumentException or OverflowException;
}

// Read only the bounded single-stream MJPEG format written by WindowsRecordingAvi.
// Never invoke a shell, external codec or untrusted metadata path.
internal sealed class WindowsRecordingPlayback : IDisposable
{
    internal const int MaximumFrames = 10000;
    internal const long MaximumFileBytes = 288L * 1024 * 1024;
    private const int MaximumJpegBytes = 32 * 1024 * 1024;
    private readonly FileStream _stream;
    private readonly List<(long Position, int Size)> _frames = new();
    private readonly object _sync = new();
    private bool _closed, _mainHeader, _streamHeader, _formatHeader, _movie;
    private int _width, _height;
    internal StoredRecordingSegment Segment { get; }
    internal int FrameCount => _frames.Count;
    internal int Fps => Segment.Fps;

    private WindowsRecordingPlayback(StoredRecordingSegment segment, FileStream stream,
        CancellationToken cancellation)
    {
        Segment = segment;
        _stream = stream;
        try
        {
            using var reader = new BinaryReader(stream, Encoding.ASCII, leaveOpen: true);
            if (Tag(reader) != "RIFF" || (long)reader.ReadUInt32() + 8 != stream.Length || Tag(reader) != "AVI ")
                throw new InvalidDataException("Unsupported recording container.");
            Scan(reader, stream.Length, "", 0, cancellation);
            if (!_mainHeader || !_streamHeader || !_formatHeader || !_movie ||
                _frames.Count != segment.Frames)
                throw new InvalidDataException("Recording headers or frame count do not match.");
        }
        catch { stream.Dispose(); throw; }
    }

    internal static Task<WindowsRecordingPlayback> OpenAsync(StoredRecordingSegment segment,
        CancellationToken cancellation) => Task.Run(() =>
    {
        WindowsRecordingArchive.RequireAdministrator();
        cancellation.ThrowIfCancellationRequested();
        var current = WindowsRecordingArchive.ReadSegment(segment.Job.Id, segment.File);
        if (current != segment) throw new InvalidDataException("Recording metadata changed.");
        var stream = WindowsProtectedStorage.OpenRead(current.VideoPath);
        return new WindowsRecordingPlayback(current, stream, cancellation);
    }, cancellation);

    private static string Tag(BinaryReader reader)
    {
        var bytes = reader.ReadBytes(4);
        if (bytes.Length != 4) throw new EndOfStreamException();
        return Encoding.ASCII.GetString(bytes);
    }

    private void Scan(BinaryReader reader, long end, string parent, int depth,
        CancellationToken cancellation)
    {
        if (depth > 3) throw new InvalidDataException("Recording nesting is too deep.");
        var chunks = 0;
        while (_stream.Position < end)
        {
            cancellation.ThrowIfCancellationRequested();
            if (++chunks > MaximumFrames + 32 || end - _stream.Position < 8)
                throw new InvalidDataException("Invalid recording chunk count or boundary.");
            var tag = Tag(reader);
            var size = reader.ReadUInt32();
            var start = _stream.Position;
            var next = checked(start + size + (size & 1u));
            if (next > end) throw new InvalidDataException("Recording chunk exceeds its container.");
            if (tag == "LIST")
            {
                if (size < 4) throw new InvalidDataException("Recording list is incomplete.");
                var kind = Tag(reader);
                if (!((parent == "" && kind is "hdrl" or "movi") || (parent == "hdrl" && kind == "strl")))
                    throw new InvalidDataException("Unsupported recording list.");
                if (kind == "movi")
                {
                    if (_movie) throw new InvalidDataException("Duplicate recording movie.");
                    _movie = true;
                }
                Scan(reader, start + size, kind, depth + 1, cancellation);
            }
            else if (tag == "avih" && parent == "hdrl")
            {
                if (_mainHeader || size != 56 || reader.ReadUInt32() != 1000000u / Segment.Fps)
                    throw new InvalidDataException("Invalid recording main header.");
                _stream.Position = start + 16;
                if (reader.ReadUInt32() != Segment.Frames) throw new InvalidDataException("Invalid recording frame count.");
                _stream.Position = start + 24;
                if (reader.ReadUInt32() != 1) throw new InvalidDataException("Unsupported recording stream count.");
                _stream.Position = start + 32;
                _width = checked((int)reader.ReadUInt32()); _height = checked((int)reader.ReadUInt32());
                if (_width is < 2 or > 1920 || _height is < 2 or > 1080)
                    throw new InvalidDataException("Invalid recording dimensions.");
                _mainHeader = true;
            }
            else if (tag == "strh" && parent == "strl")
            {
                if (_streamHeader || size != 56 || Tag(reader) != "vids" || Tag(reader) != "MJPG")
                    throw new InvalidDataException("Unsupported recording stream.");
                _stream.Position = start + 20;
                if (reader.ReadUInt32() != 1 || reader.ReadUInt32() != Segment.Fps ||
                    reader.ReadUInt32() != 0 || reader.ReadUInt32() != Segment.Frames)
                    throw new InvalidDataException("Invalid recording stream timing.");
                _streamHeader = true;
            }
            else if (tag == "strf" && parent == "strl")
            {
                if (_formatHeader || !_mainHeader || size != 40 || reader.ReadUInt32() != 40 ||
                    reader.ReadInt32() != _width || reader.ReadInt32() != _height ||
                    reader.ReadUInt16() != 1 || reader.ReadUInt16() != 24 || Tag(reader) != "MJPG")
                    throw new InvalidDataException("Invalid recording image format.");
                _formatHeader = true;
            }
            else if (tag == "00dc" && parent == "movi")
            {
                if (size is < 4 or > MaximumJpegBytes || _frames.Count >= MaximumFrames)
                    throw new InvalidDataException("Invalid recording frame size.");
                _frames.Add((start, checked((int)size)));
            }
            else if (tag == "idx1" && parent == "")
            {
                if (size != (long)Segment.Frames * 16)
                    throw new InvalidDataException("Invalid recording index size.");
            }
            else throw new InvalidDataException("Unsupported recording chunk.");
            _stream.Position = next;
        }
    }

    internal Task<BitmapSource> ReadFrameAsync(int frame, CancellationToken cancellation) =>
        Task.Run<BitmapSource>(() =>
        {
            lock (_sync)
            {
                ObjectDisposedException.ThrowIf(_closed, this);
                WindowsManagerOwnership.RequireAccountAccess(Segment.Job.TargetSid);
                cancellation.ThrowIfCancellationRequested();
                if (frame < 0 || frame >= _frames.Count) throw new ArgumentOutOfRangeException(nameof(frame));
                var entry = _frames[frame];
                _stream.Position = entry.Position;
                var bytes = new byte[entry.Size];
                _stream.ReadExactly(bytes);
                ValidateJpegDimensions(bytes);
                cancellation.ThrowIfCancellationRequested();
                using var input = new MemoryStream(bytes, writable: false);
                var decoder = BitmapDecoder.Create(input,
                    BitmapCreateOptions.PreservePixelFormat | BitmapCreateOptions.IgnoreColorProfile,
                    BitmapCacheOption.OnLoad);
                if (decoder.Frames.Count != 1 || decoder.Frames[0].PixelWidth != _width ||
                    decoder.Frames[0].PixelHeight != _height)
                    throw new InvalidDataException("Recording frame dimensions changed.");
                var image = decoder.Frames[0];
                image.Freeze();
                return image;
            }
        }, cancellation);

    private void ValidateJpegDimensions(byte[] bytes)
    {
        if (bytes.Length < 4 || bytes[0] != 0xff || bytes[1] != 0xd8)
            throw new InvalidDataException("Recording frame is not JPEG.");
        var position = 2;
        while (position < bytes.Length)
        {
            if (bytes[position++] != 0xff) break;
            while (position < bytes.Length && bytes[position] == 0xff) position++;
            if (position >= bytes.Length) break;
            var marker = bytes[position++];
            if (marker is 0xd8 or 0xd9 or 0xda or 0x00 || marker is >= 0xd0 and <= 0xd7) break;
            if (position + 2 > bytes.Length) break;
            var size = (bytes[position] << 8) | bytes[position + 1];
            if (size < 2 || size > bytes.Length - position) break;
            if (marker is 0xc0 or 0xc1 or 0xc2)
            {
                if (size < 8 || bytes[position + 2] != 8 ||
                    ((bytes[position + 3] << 8) | bytes[position + 4]) != _height ||
                    ((bytes[position + 5] << 8) | bytes[position + 6]) != _width)
                    throw new InvalidDataException("Invalid JPEG recording dimensions.");
                return;
            }
            position += size;
        }
        throw new InvalidDataException("Recording JPEG dimensions are unavailable.");
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_closed) return;
            _closed = true;
            _stream.Dispose();
        }
    }
}
