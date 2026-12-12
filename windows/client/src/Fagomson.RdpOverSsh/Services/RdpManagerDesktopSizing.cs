using System;
using System.Drawing;

namespace Fagomson.RdpOverSsh.Services;

internal static class RdpManagerDesktopSizing
{
    internal static Size InitialDesktop(Size viewport,Size referenceArea,bool standalone,bool expanded)
    {
        if(standalone||expanded||viewport.Width<200||viewport.Height<200
            ||referenceArea.Width<200||referenceArea.Height<200)return viewport;

        var area=RdpDisplaySettings.CreateDesktop(referenceArea.Width,referenceArea.Height);
        var factor=Math.Min(area.Width/(double)viewport.Width,area.Height/(double)viewport.Height);
        if(factor<=1)return viewport;

        // Use a monitor-sized canvas from the first connection without adding
        // a different aspect ratio or multiplying physical pixels by WPF DPI.
        // Existing RDP limits and even dimensions apply to the result as usual.
        return RdpDisplaySettings.CreateDesktop(
            Math.Max(viewport.Width,(int)Math.Round(viewport.Width*factor,MidpointRounding.AwayFromZero)),
            Math.Max(viewport.Height,(int)Math.Round(viewport.Height*factor,MidpointRounding.AwayFromZero)));
    }
}
