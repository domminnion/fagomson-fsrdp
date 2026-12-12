namespace Fagomson.SshServer.Deploy.Windows.Services;

// Physical pixels throughout. Only the observer's own outer window is fitted.
internal static class ShadowWindowAspectLayout
{
    internal sealed record Frame(double ChromeWidth, double ChromeHeight, double MinWidth,
        double MinHeight, int DesktopWidth, int DesktopHeight);
    internal sealed record Plan(ShadowViewportLayout.PixelRect Bounds, bool Proportional);

    private static (int Width, int Height, bool Proportional)? Size(
        double preferredWidth, double preferredHeight, ShadowViewportLayout.PixelRect work, Frame frame, bool fill)
    {
        if (!work.HasArea || !double.IsFinite(preferredWidth) || !double.IsFinite(preferredHeight) ||
            !double.IsFinite(frame.ChromeWidth) || !double.IsFinite(frame.ChromeHeight) ||
            !double.IsFinite(frame.MinWidth) || !double.IsFinite(frame.MinHeight) ||
            frame.ChromeWidth < 0 || frame.ChromeHeight < 0 || frame.MinWidth < 0 || frame.MinHeight < 0 ||
            frame.DesktopWidth <= 1 || frame.DesktopHeight <= 1 ||
            work.Width - frame.ChromeWidth <= 1 || work.Height - frame.ChromeHeight <= 1) return null;
        var ratio = (double)frame.DesktopWidth / frame.DesktopHeight;
        var minWidth = Math.Min(work.Width, Math.Max(2, Math.Ceiling(frame.MinWidth)));
        var minHeight = Math.Min(work.Height, Math.Max(2, Math.Ceiling(frame.MinHeight)));
        var lower = Math.Max(Math.Max(2, 2 * ratio),
            Math.Max(minWidth - frame.ChromeWidth, (minHeight - frame.ChromeHeight) * ratio));
        // Keep the existing no-upscaling policy of ShadowViewportLayout.Fit.
        var upper = Math.Min(frame.DesktopWidth,
            Math.Min(work.Width - frame.ChromeWidth, (work.Height - frame.ChromeHeight) * ratio));
        if (lower <= upper)
        {
            var width = fill ? upper : Math.Clamp(Math.Min(preferredWidth - frame.ChromeWidth,
                (preferredHeight - frame.ChromeHeight) * ratio), lower, upper);
            var outerWidth = (int)Math.Clamp(Math.Round(frame.ChromeWidth + width), minWidth, work.Width);
            var outerHeight = (int)Math.Clamp(Math.Round(frame.ChromeHeight + width / ratio), minHeight, work.Height);
            return (outerWidth, outerHeight, true);
        }
        // Incompatible minimum UI size / monitor / source resolution: retain the complete
        // proportional image inside the smallest practical frame, never crop or stretch it.
        return ((int)Math.Clamp(Math.Round(fill ? work.Width : preferredWidth), minWidth, work.Width),
            (int)Math.Clamp(Math.Round(fill ? work.Height : preferredHeight), minHeight, work.Height), false);
    }

    internal static Plan? Fit(ShadowViewportLayout.PixelRect current, ShadowViewportLayout.PixelRect work,
        Frame frame, bool fill = false)
    {
        if (!current.HasArea || Size(current.Width, current.Height, work, frame, fill) is not { } size) return null;
        var centre = fill ? work : current;
        var left = (int)Math.Clamp(Math.Round(centre.Left + centre.Width / 2d - size.Width / 2d),
            work.Left, (double)work.Right - size.Width);
        var top = (int)Math.Clamp(Math.Round(centre.Top + centre.Height / 2d - size.Height / 2d),
            work.Top, (double)work.Bottom - size.Height);
        return new(new(left, top, left + size.Width, top + size.Height), size.Proportional);
    }

    internal static Plan? Resize(ShadowViewportLayout.PixelRect proposed, ShadowViewportLayout.PixelRect previous,
        ShadowViewportLayout.PixelRect work, Frame frame, int edge)
    {
        if (!proposed.HasArea || !previous.HasArea || edge is < 1 or > 8 ||
            frame.DesktopWidth <= 1 || frame.DesktopHeight <= 1) return null;
        var ratio = (double)frame.DesktopWidth / frame.DesktopHeight;
        var widthDriven = edge is 1 or 2 || edge is not (3 or 6) &&
            Math.Abs(proposed.Width - previous.Width) >= Math.Abs(proposed.Height - previous.Height) * ratio;
        var preferredWidth = widthDriven ? proposed.Width : frame.ChromeWidth + (proposed.Height - frame.ChromeHeight) * ratio;
        var preferredHeight = widthDriven ? frame.ChromeHeight + (proposed.Width - frame.ChromeWidth) / ratio : proposed.Height;
        if (Size(preferredWidth, preferredHeight, work, frame, false) is not { } size) return null;
        var left = edge is 1 or 4 or 7 ? (long)proposed.Right - size.Width : proposed.Left;
        var top = edge is 3 or 4 or 5 ? (long)proposed.Bottom - size.Height : proposed.Top;
        var right = left + size.Width; var bottom = top + size.Height;
        if (left < int.MinValue || top < int.MinValue || right > int.MaxValue || bottom > int.MaxValue) return null;
        return new(new((int)left, (int)top, (int)right, (int)bottom), size.Proportional);
    }
}
