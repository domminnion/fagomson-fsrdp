namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static class ShadowViewportLayout
{
    internal sealed record FitResult(double Width, double Height, int PixelWidth, int PixelHeight);
    internal readonly record struct PixelRect(int Left, int Top, int Right, int Bottom)
    {
        internal long Width => (long)Right - Left;
        internal long Height => (long)Bottom - Top;
        internal bool HasArea => Width > 1 && Height > 1 && Width <= int.MaxValue && Height <= int.MaxValue;
        public override string ToString() => $"{Left},{Top},{Right},{Bottom}";
    }

    internal static FitResult? Fit(double availableWidth, double availableHeight,
        int desktopWidth, int desktopHeight, double dpiX, double dpiY)
    {
        if (!double.IsFinite(availableWidth) || !double.IsFinite(availableHeight) ||
            !double.IsFinite(dpiX) || !double.IsFinite(dpiY) || dpiX <= 0 || dpiY <= 0 ||
            availableWidth <= 1 || availableHeight <= 1 || desktopWidth <= 1 || desktopHeight <= 1) return null;
        var pixelsWidth = Math.Floor(availableWidth * dpiX);
        var pixelsHeight = Math.Floor(availableHeight * dpiY);
        if (!double.IsFinite(pixelsWidth) || !double.IsFinite(pixelsHeight)) return null;
        // Shadow observes an existing desktop; never renegotiate it or stretch either axis.
        var scale = Math.Min(1d, Math.Min(pixelsWidth / desktopWidth, pixelsHeight / desktopHeight));
        var width = Math.Floor(desktopWidth * scale);
        var height = Math.Floor(desktopHeight * scale);
        if (width <= 1 || height <= 1) return null;
        return new(width / dpiX, height / dpiY, (int)width, (int)height);
    }

    internal static bool SameBounds(PixelRect expected, PixelRect actual, int tolerance = 2) =>
        tolerance >= 0 && expected.HasArea && actual.HasArea &&
        Math.Abs((long)expected.Left - actual.Left) <= tolerance &&
        Math.Abs((long)expected.Top - actual.Top) <= tolerance &&
        Math.Abs(expected.Width - actual.Width) <= tolerance &&
        Math.Abs(expected.Height - actual.Height) <= tolerance;

    internal static bool ImageMatches(PixelRect host, PixelRect image, int desktopWidth, int desktopHeight,
        int tolerance = 2)
    {
        if (tolerance < 0 || !host.HasArea || !image.HasArea ||
            image.Left < (long)host.Left - tolerance || image.Top < (long)host.Top - tolerance ||
            image.Right > (long)host.Right + tolerance || image.Bottom > (long)host.Bottom + tolerance) return false;
        var fit = Fit(host.Width, host.Height, desktopWidth, desktopHeight, 1, 1);
        return fit is not null && Math.Abs(image.Width - fit.PixelWidth) <= tolerance &&
            Math.Abs(image.Height - fit.PixelHeight) <= tolerance &&
            Math.Abs(((long)image.Left - host.Left) - (host.Width - image.Width) / 2d) <= tolerance &&
            Math.Abs(((long)image.Top - host.Top) - (host.Height - image.Height) / 2d) <= tolerance;
    }
}

// A layout boundary must be observed more than once; attachment alone is not readiness.
internal sealed class ShadowViewportStability
{
    private string? _signature;
    private long _since;
    internal void Reset() { _signature = null; _since = 0; }
    internal bool Observe(string? signature, long now)
    {
        if (string.IsNullOrEmpty(signature)) { Reset(); return false; }
        if (_signature != signature || now < _since)
        {
            _signature = signature; _since = now; return false;
        }
        return now - _since >= 150;
    }
}
