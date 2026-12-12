using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// Small Motion-JPEG RIFF segments avoid a codec installation dependency on W7.
// Header lengths are refreshed as frames arrive, so interrupted portions can be
// scanned by AVI readers even when the final optional index was not written.
internal sealed class WindowsRecordingAvi : IDisposable
{
    private readonly FileStream _stream;
    private readonly BinaryWriter _writer;
    private readonly List<(uint Offset, uint Size)> _index = new();
    private readonly long _mainFrames, _streamFrames, _mainFlags, _movie, _movieType;
    private bool _closed;
    internal int Frames => _index.Count;
    internal long Length => _stream.Length;
    internal WindowsRecordingAvi(string path, int width, int height, int fps)
    {
        _stream = WindowsProtectedStorage.CreateFile(path, FileOptions.None, 65536);
        _writer = new BinaryWriter(_stream, Encoding.ASCII, leaveOpen: true);
        Tag("RIFF"); _writer.Write(0u); Tag("AVI ");
        var header = BeginList("hdrl");
        Tag("avih"); _writer.Write(56u);
        _writer.Write((uint)(1000000 / fps)); _writer.Write(0u); _writer.Write(0u);
        _mainFlags = _stream.Position; _writer.Write(0u);
        _mainFrames = _stream.Position; _writer.Write(0u);
        _writer.Write(0u); _writer.Write(1u); _writer.Write((uint)(width * height * 4));
        _writer.Write((uint)width); _writer.Write((uint)height);
        for (var i = 0; i < 4; i++) _writer.Write(0u);
        var streamList = BeginList("strl");
        Tag("strh"); _writer.Write(56u); Tag("vids"); Tag("MJPG");
        _writer.Write(0u); _writer.Write((ushort)0); _writer.Write((ushort)0); _writer.Write(0u);
        _writer.Write(1u); _writer.Write((uint)fps); _writer.Write(0u);
        _streamFrames = _stream.Position; _writer.Write(0u);
        _writer.Write((uint)(width * height * 4)); _writer.Write(uint.MaxValue); _writer.Write(0u);
        _writer.Write((short)0); _writer.Write((short)0); _writer.Write((short)width); _writer.Write((short)height);
        Tag("strf"); _writer.Write(40u); _writer.Write(40u); _writer.Write(width); _writer.Write(height);
        _writer.Write((ushort)1); _writer.Write((ushort)24); Tag("MJPG");
        _writer.Write((uint)(width * height * 3));
        for (var i = 0; i < 4; i++) _writer.Write(0u);
        EndList(streamList); EndList(header);
        _movie = BeginList("movi"); _movieType = _movie + 8;
        RefreshHeader(false);
    }
    internal void Append(byte[] frame)
    {
        ObjectDisposedException.ThrowIf(_closed, this);
        var offset = checked((uint)(_stream.Position - _movieType));
        Tag("00dc"); _writer.Write((uint)frame.Length); _writer.Write(frame);
        if ((frame.Length & 1) != 0) _writer.Write((byte)0);
        _index.Add((offset, (uint)frame.Length));
        RefreshHeader(false);
        if (Frames % 5 == 0) _stream.Flush(true);
    }
    private void Tag(string value) => _writer.Write(Encoding.ASCII.GetBytes(value));
    private long BeginList(string type)
    {
        var position = _stream.Position; Tag("LIST"); _writer.Write(0u); Tag(type); return position;
    }
    private void EndList(long position) => Patch(position + 4, checked((uint)(_stream.Position - position - 8)));
    private void Patch(long position, uint value)
    {
        var end = _stream.Position; _stream.Position = position; _writer.Write(value); _stream.Position = end;
    }
    private void RefreshHeader(bool indexed)
    {
        Patch(4, checked((uint)(_stream.Position - 8)));
        Patch(_mainFrames, (uint)Frames); Patch(_streamFrames, (uint)Frames);
        Patch(_mainFlags, indexed ? 0x10u : 0u);
        if (!indexed) EndList(_movie);
    }
    public void Dispose()
    {
        if (_closed) return;
        _closed = true;
        try
        {
            EndList(_movie);
            Tag("idx1"); _writer.Write(checked((uint)(Frames * 16)));
            foreach (var item in _index) { Tag("00dc"); _writer.Write(0x10u); _writer.Write(item.Offset); _writer.Write(item.Size); }
            RefreshHeader(true); _stream.Flush(true);
        }
        finally { _writer.Dispose(); _stream.Dispose(); }
    }
}

internal sealed class DesktopRecordingCapture : IDisposable
{
    private readonly int _left, _top, _sourceWidth, _sourceHeight;
    private IntPtr _screen, _dc, _bitmap, _old, _bits;
    internal int Width { get; }
    internal int Height { get; }
    internal DesktopRecordingCapture()
    {
        if (!IsDefaultDesktop()) throw new UnauthorizedAccessException("The user desktop is not active.");
        _left = GetSystemMetrics(76); _top = GetSystemMetrics(77);
        _sourceWidth = GetSystemMetrics(78); _sourceHeight = GetSystemMetrics(79);
        if (_sourceWidth is <= 1 or > 16384 || _sourceHeight is <= 1 or > 16384)
            throw new IOException("Unsupported recording geometry.");
        var scale = Math.Min(1d, Math.Min(1920d / _sourceWidth, 1080d / _sourceHeight));
        Width = Math.Max(2, (int)(_sourceWidth * scale)); Height = Math.Max(2, (int)(_sourceHeight * scale));
        try
        {
            _screen = GetDC(IntPtr.Zero);
            if (_screen == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            _dc = CreateCompatibleDC(_screen);
            var info = new BitmapInfo { Size = 40, Width = Width, Height = -Height, Planes = 1, Bits = 32 };
            _bitmap = CreateDIBSection(_screen, ref info, 0, out _bits, IntPtr.Zero, 0);
            if (_dc == IntPtr.Zero || _bitmap == IntPtr.Zero || _bits == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error());
            _old = SelectObject(_dc, _bitmap);
            if (_old == IntPtr.Zero || _old == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error());
            SetStretchBltMode(_dc, 4);
        }
        catch { Dispose(); throw; }
    }
    internal bool GeometryUnchanged() => _left == GetSystemMetrics(76) && _top == GetSystemMetrics(77) &&
        _sourceWidth == GetSystemMetrics(78) && _sourceHeight == GetSystemMetrics(79);
    internal byte[] Frame()
    {
        if (!IsDefaultDesktop() || !GeometryUnchanged()) throw new IOException("Recording desktop changed.");
        if (!StretchBlt(_dc, 0, 0, Width, Height, _screen, _left, _top, _sourceWidth, _sourceHeight, 0x40CC0020))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        var cursor = new CursorInfo { Size = Marshal.SizeOf<CursorInfo>() };
        if (GetCursorInfo(ref cursor) && (cursor.Flags & 1) != 0 && GetIconInfo(cursor.Cursor, out var icon))
        {
            try
            {
                var x = (int)((cursor.Position.X - _left - icon.HotX) * (double)Width / _sourceWidth);
                var y = (int)((cursor.Position.Y - _top - icon.HotY) * (double)Height / _sourceHeight);
                DrawIconEx(_dc, x, y, cursor.Cursor, Math.Max(1, 32 * Width / _sourceWidth),
                    Math.Max(1, 32 * Height / _sourceHeight), 0, IntPtr.Zero, 3);
            }
            finally { if (icon.Mask != IntPtr.Zero) DeleteObject(icon.Mask); if (icon.Color != IntPtr.Zero) DeleteObject(icon.Color); }
        }
        var image = BitmapSource.Create(Width, Height, 96, 96, PixelFormats.Bgr32, null, _bits, Width * Height * 4, Width * 4);
        var encoder = new JpegBitmapEncoder { QualityLevel = 75 };
        encoder.Frames.Add(BitmapFrame.Create(image));
        using var output = new MemoryStream(); encoder.Save(output); return output.ToArray();
    }
    internal static uint IdleMilliseconds()
    {
        var input = new LastInput { Size = (uint)Marshal.SizeOf<LastInput>() };
        if (!GetLastInputInfo(ref input)) throw new Win32Exception(Marshal.GetLastWin32Error());
        return unchecked((uint)Environment.TickCount - input.Time);
    }
    internal static bool IsDefaultDesktop()
    {
        var desktop = OpenInputDesktop(0, false, 1);
        if (desktop == IntPtr.Zero) return false;
        try
        {
            var name = new StringBuilder(128);
            return GetUserObjectInformationW(desktop, 2, name, name.Capacity * 2, out _) &&
                name.ToString().Equals("Default", StringComparison.OrdinalIgnoreCase);
        }
        finally { CloseDesktop(desktop); }
    }
    public void Dispose()
    {
        if (_dc != IntPtr.Zero && _old != IntPtr.Zero && _old != new IntPtr(-1)) SelectObject(_dc, _old);
        if (_bitmap != IntPtr.Zero) DeleteObject(_bitmap);
        if (_dc != IntPtr.Zero) DeleteDC(_dc);
        if (_screen != IntPtr.Zero) ReleaseDC(IntPtr.Zero, _screen);
        _screen = _dc = _bitmap = _old = _bits = IntPtr.Zero;
    }
    [StructLayout(LayoutKind.Sequential)] private struct Point { public int X, Y; }
    [StructLayout(LayoutKind.Sequential)] private struct LastInput { public uint Size, Time; }
    [StructLayout(LayoutKind.Sequential)] private struct CursorInfo { public int Size; public uint Flags; public IntPtr Cursor; public Point Position; }
    [StructLayout(LayoutKind.Sequential)] private struct IconInfo { [MarshalAs(UnmanagedType.Bool)] public bool Icon; public uint HotX, HotY; public IntPtr Mask, Color; }
    [StructLayout(LayoutKind.Sequential)] private struct BitmapInfo
    {
        public uint Size; public int Width, Height; public ushort Planes, Bits;
        public uint Compression, ImageSize; public int X, Y; public uint Used, Important, Color;
    }
    [DllImport("user32.dll")] private static extern int GetSystemMetrics(int index);
    [DllImport("user32.dll")] private static extern IntPtr GetDC(IntPtr window);
    [DllImport("user32.dll")] private static extern int ReleaseDC(IntPtr window, IntPtr dc);
    [DllImport("gdi32.dll")] private static extern IntPtr CreateCompatibleDC(IntPtr dc);
    [DllImport("gdi32.dll")] private static extern bool DeleteDC(IntPtr dc);
    [DllImport("gdi32.dll")] private static extern bool DeleteObject(IntPtr value);
    [DllImport("gdi32.dll")] private static extern IntPtr SelectObject(IntPtr dc, IntPtr value);
    [DllImport("gdi32.dll", SetLastError = true)] private static extern IntPtr CreateDIBSection(IntPtr dc, ref BitmapInfo info, uint usage, out IntPtr bits, IntPtr section, uint offset);
    [DllImport("gdi32.dll")] private static extern int SetStretchBltMode(IntPtr dc, int mode);
    [DllImport("gdi32.dll", SetLastError = true)] private static extern bool StretchBlt(IntPtr dest, int x, int y, int width, int height, IntPtr source, int sx, int sy, int sw, int sh, uint operation);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool GetLastInputInfo(ref LastInput input);
    [DllImport("user32.dll")] private static extern bool GetCursorInfo(ref CursorInfo cursor);
    [DllImport("user32.dll")] private static extern bool GetIconInfo(IntPtr cursor, out IconInfo info);
    [DllImport("user32.dll")] private static extern bool DrawIconEx(IntPtr dc, int x, int y, IntPtr icon, int width, int height, uint step, IntPtr brush, uint flags);
    [DllImport("user32.dll")] private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
    [DllImport("user32.dll")] private static extern bool CloseDesktop(IntPtr desktop);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern bool GetUserObjectInformationW(IntPtr handle, int kind, StringBuilder name, int length, out int needed);
}
