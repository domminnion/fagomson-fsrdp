namespace Fagomson.RdpOverSsh.Models;

public sealed class ToolbarBehaviorSettings
{
    public int HoverDelayMilliseconds { get; set; }=5000;
    public int ClickDelayMilliseconds { get; set; }
    public int HideDelayMilliseconds { get; set; }=2000;
    public int EdgeHeightPixels { get; set; }=8;
    public int ClickCount { get; set; }=1;
    public bool ClickRevealEnabled { get; set; }=true;
    internal bool HasSameValues(ToolbarBehaviorSettings other)
        => HoverDelayMilliseconds == other.HoverDelayMilliseconds
            && ClickDelayMilliseconds == other.ClickDelayMilliseconds
            && HideDelayMilliseconds == other.HideDelayMilliseconds
            && EdgeHeightPixels == other.EdgeHeightPixels
            && ClickCount == other.ClickCount
            && ClickRevealEnabled == other.ClickRevealEnabled;

    public ToolbarBehaviorSettings Normalized()=>new ToolbarBehaviorSettings
    {
        HoverDelayMilliseconds=Limit(HoverDelayMilliseconds,0,30000),
        ClickDelayMilliseconds=Limit(ClickDelayMilliseconds,0,5000),
        HideDelayMilliseconds=Limit(HideDelayMilliseconds,0,10000),
        EdgeHeightPixels=Limit(EdgeHeightPixels,1,20),ClickCount=Limit(ClickCount,1,3),ClickRevealEnabled=ClickRevealEnabled
    };
    private static int Limit(int value,int min,int max)=>Math.Max(min,Math.Min(max,value));
}
