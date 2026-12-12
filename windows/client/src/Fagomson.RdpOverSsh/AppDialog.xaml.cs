using System.ComponentModel;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class AppDialog : Window
{
    private readonly MessageBoxButton _buttons;
    private MessageBoxResult _result=MessageBoxResult.None;

    internal AppDialog(string message,string title,MessageBoxButton buttons,MessageBoxImage image)
    {
        InitializeComponent();_buttons=buttons;Title=LocalizationService.Translate(string.IsNullOrWhiteSpace(title)?"FSRDP":title);HeadingText.Text=Title;MessageText.Text=LocalizationService.Translate(message);
        ConfigureIcon(image);CreateButtons(buttons,image);Closing+=AppDialog_Closing;
    }

    internal AppDialog(string message,string title,string confirmCaption,string cancelCaption,MessageBoxImage image)
    {
        InitializeComponent();_buttons=MessageBoxButton.OKCancel;Title=LocalizationService.Translate(string.IsNullOrWhiteSpace(title)?"FSRDP":title);HeadingText.Text=Title;MessageText.Text=LocalizationService.Translate(message);
        ConfigureIcon(image);AddButton(cancelCaption,MessageBoxResult.Cancel,"NeutralButton",false,true);AddButton(confirmCaption,MessageBoxResult.Yes,"PrimaryButton",true,false);Closing+=AppDialog_Closing;
    }

    internal AppDialog(string message,string title,string primaryCaption,string secondaryCaption,string cancelCaption)
    {
        InitializeComponent();_buttons=MessageBoxButton.YesNoCancel;Title=LocalizationService.Translate(string.IsNullOrWhiteSpace(title)?"FSRDP":title);HeadingText.Text=Title;MessageText.Text=LocalizationService.Translate(message);
        ConfigureIcon(MessageBoxImage.Question);
        AddButton(cancelCaption,MessageBoxResult.Cancel,"NeutralButton",false,true);
        AddButton(secondaryCaption,MessageBoxResult.No,"SoftButton",false,false);
        AddButton(primaryCaption,MessageBoxResult.Yes,"PrimaryButton",true,false);
        Closing+=AppDialog_Closing;
    }

    internal AppDialog(string message,bool connectionActive)
    {
        InitializeComponent();_buttons=MessageBoxButton.YesNoCancel;Title=LocalizationService.Translate("Закрытие FSRDP");HeadingText.Text=Title;MessageText.Text=LocalizationService.Translate(message);
        ConfigureIcon(MessageBoxImage.Question);
        AddCloseChoiceButton("Свернуть",AppCloseChoice.MinimizeToTray,"PrimaryButton",true,false);
        if(connectionActive)AddCloseChoiceButton("Отключиться",AppCloseChoice.Disconnect,"WarningButton",false,false);
        AddCloseChoiceButton("Закрыть",AppCloseChoice.Exit,"DangerButton",false,false);
        AddCloseChoiceButton("Отмена",AppCloseChoice.Cancel,"NeutralButton",false,true);
        Closing+=AppDialog_Closing;
    }

    internal MessageBoxResult Result=>_result;
    internal AppCloseChoice CloseChoice{get;private set;}=AppCloseChoice.Cancel;

    private void ConfigureIcon(MessageBoxImage image)
    {
        var color="#347FBD";var text="i";
        if(image==MessageBoxImage.Warning){color="#E0A52A";text="!";}
        else if(image==MessageBoxImage.Error){color="#C64D4D";text="×";}
        else if(image==MessageBoxImage.Question){color="#347FBD";text="?";}
        else if(image==MessageBoxImage.None){color="#15965F";text="i";}
        IconBorder.Background=(Brush)new BrushConverter().ConvertFromString(color)!;IconText.Text=text;
    }

    private void CreateButtons(MessageBoxButton buttons,MessageBoxImage image)
    {
        if(buttons==MessageBoxButton.OK){AddButton("ОК",MessageBoxResult.OK,"PrimaryButton",true,true);return;}
        if(buttons==MessageBoxButton.OKCancel){AddButton("Отмена",MessageBoxResult.Cancel,"NeutralButton",false,true);AddButton("ОК",MessageBoxResult.OK,"PrimaryButton",true,false);return;}
        if(buttons==MessageBoxButton.YesNo){AddButton("Нет",MessageBoxResult.No,"NeutralButton",false,true);AddButton("Да",MessageBoxResult.Yes,image==MessageBoxImage.Warning?"DangerButton":"PrimaryButton",true,false);return;}
        AddButton("Отмена",MessageBoxResult.Cancel,"NeutralButton",false,true);AddButton("Нет",MessageBoxResult.No,"NeutralButton",false,false);AddButton("Да",MessageBoxResult.Yes,image==MessageBoxImage.Warning?"DangerButton":"PrimaryButton",true,false);
    }

    private void AddButton(string caption,MessageBoxResult result,string styleKey,bool isDefault,bool isCancel)
    {
        var button=new Button{Content=LocalizationService.Translate(caption),MinWidth=105,IsDefault=isDefault,IsCancel=isCancel};AutomationProperties.SetAutomationId(button,"Dialog"+result+"Button");button.SetResourceReference(StyleProperty,styleKey);button.Click+=delegate{_result=result;Close();};ButtonPanel.Children.Add(button);
    }

    private void AddCloseChoiceButton(string caption,AppCloseChoice choice,string styleKey,bool isDefault,bool isCancel)
    {
        var button=new Button{Content=LocalizationService.Translate(caption),MinWidth=105,IsDefault=isDefault,IsCancel=isCancel};AutomationProperties.SetAutomationId(button,"Close"+choice+"Button");button.SetResourceReference(StyleProperty,styleKey);button.Click+=delegate{CloseChoice=choice;_result=MessageBoxResult.OK;Close();};ButtonPanel.Children.Add(button);
    }

    private void AppDialog_Closing(object? sender,CancelEventArgs e)
    {
        if(_result!=MessageBoxResult.None)return;
        _result=_buttons==MessageBoxButton.OK?MessageBoxResult.OK:_buttons==MessageBoxButton.YesNo?MessageBoxResult.No:MessageBoxResult.Cancel;
    }
}

// A namespace-level replacement keeps every existing dialog call consistent.
public static class MessageBox
{
    public static MessageBoxResult Show(Window owner,string message)=>Show(owner,message,"FSRDP",MessageBoxButton.OK,MessageBoxImage.Information);
    public static MessageBoxResult Show(Window owner,string message,string title)=>Show(owner,message,title,MessageBoxButton.OK,MessageBoxImage.Information);
    public static MessageBoxResult Show(Window owner,string message,string title,MessageBoxButton buttons)=>Show(owner,message,title,buttons,MessageBoxImage.Information);
    public static MessageBoxResult Show(Window owner,string message,string title,MessageBoxButton buttons,MessageBoxImage image)
    {
        var dialog=new AppDialog(message,title,buttons,image){Owner=owner};dialog.ShowDialog();return dialog.Result;
    }

    public static bool Confirm(Window owner,string message,string title,string confirmCaption,string cancelCaption="Отмена",MessageBoxImage image=MessageBoxImage.Question)
    {
        var dialog=new AppDialog(message,title,confirmCaption,cancelCaption,image){Owner=owner};dialog.ShowDialog();return dialog.Result==MessageBoxResult.Yes;
    }

    public static MessageBoxResult Choose(Window owner,string message,string title,string primaryCaption,string secondaryCaption,string cancelCaption="Отмена")
    {
        var dialog=new AppDialog(message,title,primaryCaption,secondaryCaption,cancelCaption){Owner=owner};dialog.ShowDialog();return dialog.Result;
    }

    public static AppCloseChoice ChooseCloseBehavior(Window owner,string message,bool connectionActive)
    {
        var dialog=new AppDialog(message,connectionActive){Owner=owner};
        dialog.ShowDialog();
        return dialog.CloseChoice;
    }
}

public enum AppCloseChoice
{
    Cancel,
    MinimizeToTray,
    Disconnect,
    Exit
}
