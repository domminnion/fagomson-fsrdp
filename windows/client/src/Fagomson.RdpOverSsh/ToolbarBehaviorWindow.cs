using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

internal sealed class ToolbarBehaviorWindow : Window
{
    private readonly TextBox _hover=new TextBox(),_click=new TextBox(),_hide=new TextBox(),_edge=new TextBox();
    private readonly ComboBox _count=new ComboBox{ItemsSource=new[]{1,2,3},MinWidth=80};
    private readonly CheckBox _enabled=new CheckBox();
    private readonly TextBlock _error=new TextBlock{Foreground=Brushes.Firebrick,TextWrapping=TextWrapping.Wrap};
    private readonly Action<ToolbarBehaviorSettings>? _save;
    internal ToolbarBehaviorSettings Result {get;private set;}
    private static string T(string ru,string en)=>LocalizationService.IsEnglish?en:ru;

    internal static void EditSaved(Window owner)
    {
        var dialog = new ToolbarBehaviorWindow(AppSettingsStore.Load().ToolbarBehavior,
            behavior => AppSettingsStore.Update(settings => settings.ToolbarBehavior = behavior)) { Owner = owner };
        dialog.ShowDialog();
    }
    internal ToolbarBehaviorWindow(ToolbarBehaviorSettings current, Action<ToolbarBehaviorSettings>? persist = null)
    {
        _save = persist;
        Result=current.Normalized();Title=T("Поведение верхней панели","Top toolbar behavior")+" | "+ProductVersion.Display;
        Width=650;Height=590;MinWidth=550;MinHeight=470;WindowStartupLocation=WindowStartupLocation.CenterOwner;
        var root=new DockPanel{Margin=new Thickness(20)};
        var footer=new StackPanel{Orientation=Orientation.Horizontal,HorizontalAlignment=HorizontalAlignment.Right,Margin=new Thickness(0,16,0,0)};
        var save=new Button{Name="SaveToolbarBehavior",Content=T("Применить","Apply"),Padding=new Thickness(16,8,16,8)};
        save.Click+=(_,_)=>Apply();footer.Children.Add(save);
        var cancel=new Button{Content=T("Отмена","Cancel"),IsCancel=true,Padding=new Thickness(16,8,16,8),Margin=new Thickness(10,0,0,0)};cancel.Click+=(_,_)=>{DialogResult=false;};footer.Children.Add(cancel);
        DockPanel.SetDock(footer,Dock.Bottom);root.Children.Add(footer);
        var body=new StackPanel();body.Children.Add(new TextBlock{Text=T(
            "Общие параметры для диспетчера подключений и отдельного RDP-окна в полном экране. Автоскрытие включается галочкой в самой панели.",
            "Shared full-screen toolbar settings for the dispatcher and standalone RDP window. Enable auto-hide using the checkbox on the toolbar."),TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,0,0,14)});
        void Field(string label,Control control,string name){control.Name=name;control.Margin=new Thickness(0,5,0,12);body.Children.Add(new TextBlock{Text=label,TextWrapping=TextWrapping.Wrap});body.Children.Add(control);}
        Field(T("Появление при наведении, секунд (0–30)","Hover reveal delay, seconds (0–30)"),_hover,"ToolbarHoverSeconds");
        Field(T("Появление после клика, секунд (0–5)","Click reveal delay, seconds (0–5)"),_click,"ToolbarClickSeconds");
        Field(T("Скрытие после ухода мыши, секунд (0–10)","Hide delay after leaving, seconds (0–10)"),_hide,"ToolbarHideSeconds");
        Field(T("Высота области у верхнего края, пикселей (1–20)","Top-edge area height, pixels (1–20)"),_edge,"ToolbarEdgePixels");
        _enabled.Content=T("Ускоренный вызов кликом","Enable click reveal");_enabled.IsChecked=Result.ClickRevealEnabled;body.Children.Add(_enabled);
        Field(T("Количество последовательных кликов (интервал двойного щелчка Windows)","Consecutive clicks (Windows double-click interval)"),_count,"ToolbarClickCount");
        body.Children.Add(_error);
        var reset=new Button{Content=T("По умолчанию","Defaults"),Padding=new Thickness(12,6,12,6)};reset.Click+=(_,_)=>Load(new ToolbarBehaviorSettings());body.Children.Add(reset);
        root.Children.Add(new ScrollViewer{Content=body,VerticalScrollBarVisibility=ScrollBarVisibility.Auto});Content=root;Load(Result);
    }
    private void Load(ToolbarBehaviorSettings value)
    {
        _hover.Text=(value.HoverDelayMilliseconds/1000.0).ToString(CultureInfo.CurrentCulture);_click.Text=(value.ClickDelayMilliseconds/1000.0).ToString(CultureInfo.CurrentCulture);
        _hide.Text=(value.HideDelayMilliseconds/1000.0).ToString(CultureInfo.CurrentCulture);_edge.Text=value.EdgeHeightPixels.ToString();_count.SelectedItem=value.ClickCount;_enabled.IsChecked=value.ClickRevealEnabled;
    }
    private void Apply()
    {
        bool Seconds(TextBox box,int max,out int milliseconds)
        {
            milliseconds=0;
            if(!double.TryParse(box.Text.Trim().Replace(',','.'),NumberStyles.AllowDecimalPoint,CultureInfo.InvariantCulture,out var value)||double.IsNaN(value)||value<0||value>max)return false;
            milliseconds=(int)Math.Round(value*1000,MidpointRounding.AwayFromZero);return true;
        }
        if(!Seconds(_hover,30,out var hover)||!Seconds(_click,5,out var click)||!Seconds(_hide,10,out var hide)||
            !int.TryParse(_edge.Text,out var edge)||edge<1||edge>20||!(_count.SelectedItem is int count))
        {_error.Text=T("Проверьте диапазоны и числовые значения.","Check the ranges and numeric values.");return;}
        var result = new ToolbarBehaviorSettings
        {
            HoverDelayMilliseconds = hover,
            ClickDelayMilliseconds = click,
            HideDelayMilliseconds = hide,
            EdgeHeightPixels = edge,
            ClickCount = count,
            ClickRevealEnabled = _enabled.IsChecked == true
        };
        try { _save?.Invoke(result); }
        catch (Exception error)
        {
            _error.Text = T("Не удалось сохранить настройки панели. ", "Could not save toolbar settings. ") + error.Message;
            return;
        }
        Result = result;
        DialogResult = true;
    }
}
