using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

internal sealed class MaintenancePlanDialog : Window
{
    internal MaintenancePlanDialog(string title,string description,string plan,string action,bool requireRecovery)
    {
        Title=title;Width=720;Height=620;MinWidth=480;MinHeight=360;
        MaxHeight=Math.Max(360,SystemParameters.WorkArea.Height-50);
        MaxWidth=Math.Max(480,SystemParameters.WorkArea.Width-40);
        WindowStartupLocation=WindowStartupLocation.CenterOwner;
        Background=new SolidColorBrush(Color.FromRgb(244,248,251));
        var root=new Grid();
        root.RowDefinitions.Add(new RowDefinition{Height=GridLength.Auto});
        root.RowDefinitions.Add(new RowDefinition{Height=new GridLength(1,GridUnitType.Star)});
        root.RowDefinitions.Add(new RowDefinition{Height=GridLength.Auto});
        var heading=new Border{Padding=new Thickness(22,18,22,18),
            Background=new LinearGradientBrush(Color.FromRgb(18,61,105),Color.FromRgb(35,134,185),0)};
        heading.Child=new TextBlock{Text=title,Foreground=Brushes.White,FontSize=23,FontWeight=FontWeights.Bold,TextWrapping=TextWrapping.Wrap};
        root.Children.Add(heading);
        var content=new StackPanel{Margin=new Thickness(22)};
        content.Children.Add(new TextBlock{Text=description,TextWrapping=TextWrapping.Wrap,Foreground=new SolidColorBrush(Color.FromRgb(32,73,103)),Margin=new Thickness(0,0,0,14)});
        content.Children.Add(new TextBlock{Text=ServerMaintenanceService.Text("План операции","Operation plan"),FontWeight=FontWeights.Bold,Margin=new Thickness(0,0,0,8)});
        content.Children.Add(new TextBlock{Text=plan,FontFamily=new FontFamily("Consolas"),FontSize=12,TextWrapping=TextWrapping.Wrap,Foreground=Brushes.DarkSlateGray});
        var scroll=new ScrollViewer{Content=content,VerticalScrollBarVisibility=ScrollBarVisibility.Auto,HorizontalScrollBarVisibility=ScrollBarVisibility.Disabled};
        Grid.SetRow(scroll,1);root.Children.Add(scroll);
        var footer=new StackPanel{Margin=new Thickness(18,10,18,16)};
        var recovery=new CheckBox{Content=ServerMaintenanceService.Text("У меня есть резервный доступ через RDP или консоль.","I have alternative RDP or console access."),
            Margin=new Thickness(0,0,0,12),Visibility=requireRecovery?Visibility.Visible:Visibility.Collapsed};
        footer.Children.Add(recovery);
        var buttons=new WrapPanel{HorizontalAlignment=HorizontalAlignment.Right};
        var cancel=new Button{Content=ServerMaintenanceService.Text("Отмена","Cancel"),MinWidth=110,IsCancel=true,Margin=new Thickness(5)};
        cancel.SetResourceReference(StyleProperty,"NeutralButton");
        cancel.Click+=delegate{DialogResult=false;};
        var apply=new Button{Content=action,MinWidth=170,IsEnabled=!requireRecovery,Margin=new Thickness(5)};
        apply.SetResourceReference(StyleProperty,"PrimaryButton");
        apply.Click+=delegate{DialogResult=true;};
        recovery.Checked+=delegate{apply.IsEnabled=true;};
        recovery.Unchecked+=delegate{apply.IsEnabled=!requireRecovery;};
        buttons.Children.Add(cancel);buttons.Children.Add(apply);footer.Children.Add(buttons);
        Grid.SetRow(footer,2);root.Children.Add(footer);Content=root;
    }
}
