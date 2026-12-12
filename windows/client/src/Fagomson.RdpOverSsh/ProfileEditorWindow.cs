using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

// Hosts the existing form controls. Profile data, validation and tools stay in MainWindow.
internal sealed class ProfileEditorWindow : Window
{
    public static readonly DependencyProperty IsProfileInteractionEnabledProperty=DependencyProperty.Register(
        nameof(IsProfileInteractionEnabled),typeof(bool),typeof(ProfileEditorWindow),
        new PropertyMetadata(true,(sender,_)=>((ProfileEditorWindow)sender).UpdateEnabledState()));

    private readonly Grid _editorSurface=new Grid();
    private readonly ContentControl _nameHost=new ContentControl();
    private readonly ContentControl _settingsHost=new ContentControl();
    private readonly Button _saveButton=new Button();
    private readonly Button _connectButton=new Button();
    private bool _actionPending;
    private bool _operationBusy;
    private bool _closePending;
    private bool _allowClose;

    public ProfileEditorWindow(int scalePercent)
    {
        Title=Text("Редактирование профиля","Edit profile");
        WindowStartupLocation=WindowStartupLocation.CenterOwner;
        ShowInTaskbar=false;
        UseLayoutRounding=true;
        Background=(Brush)FindResource("WindowBackground");
        var scale=Math.Max(100,Math.Min(150,scalePercent))/100d;
        var area=SystemParameters.WorkArea;
        Width=Math.Min(area.Width*0.94,1000*scale);
        Height=Math.Min(area.Height*0.94,790*scale);
        MinWidth=Math.Min(760,Width);MinHeight=Math.Min(540,Height);
        var root=new Grid();
        if(scale!=1)root.LayoutTransform=new ScaleTransform(scale,scale);
        root.RowDefinitions.Add(new RowDefinition{Height=GridLength.Auto});
        root.RowDefinitions.Add(new RowDefinition{Height=new GridLength(1,GridUnitType.Star)});
        root.RowDefinitions.Add(new RowDefinition{Height=GridLength.Auto});
        Content=root;

        var heading=new StackPanel{Margin=new Thickness(24,17,24,17)};
        heading.Children.Add(new TextBlock{Text=Title,FontSize=24,FontWeight=FontWeights.Bold,Foreground=Brushes.White});
        heading.Children.Add(new TextBlock{
            Text=Text("Общие настройки профиля. Главное окно и диспетчер используют один редактор.",
                "Shared profile settings. The main window and dispatcher use the same editor."),
            Foreground=Brushes.White,Margin=new Thickness(0,5,0,0),TextWrapping=TextWrapping.Wrap});
        var header=new Border{Background=new SolidColorBrush(Color.FromRgb(23,80,108)),Child=heading};
        root.Children.Add(header);

        _editorSurface.Margin=new Thickness(18);
        _editorSurface.RowDefinitions.Add(new RowDefinition{Height=GridLength.Auto});
        _editorSurface.RowDefinitions.Add(new RowDefinition{Height=new GridLength(1,GridUnitType.Star)});
        Grid.SetRow(_editorSurface,1);root.Children.Add(_editorSurface);
        var profileHeading=new StackPanel();
        profileHeading.Children.Add(new TextBlock{Text=Text("ИМЯ ПРОФИЛЯ","PROFILE NAME"),
            Foreground=new SolidColorBrush(Color.FromRgb(76,112,132)),FontSize=11,FontWeight=FontWeights.Bold});
        profileHeading.Children.Add(_nameHost);
        profileHeading.Children.Add(new TextBlock{
            Text=Text("Сохранение не разрывает открытые подключения. Новые параметры применяются при следующем подключении.",
                "Saving does not disconnect open sessions. New settings apply to the next connection."),
            Margin=new Thickness(8,5,0,0),Foreground=new SolidColorBrush(Color.FromRgb(76,112,132)),
            TextWrapping=TextWrapping.Wrap});
        var nameFrame=new Border{Child=profileHeading,Background=Brushes.White,CornerRadius=new CornerRadius(13),
            Padding=new Thickness(14),Margin=new Thickness(0,0,0,12)};
        _editorSurface.Children.Add(nameFrame);
        Grid.SetRow(_settingsHost,1);_editorSurface.Children.Add(_settingsHost);

        var footer=new StackPanel{Orientation=Orientation.Horizontal,HorizontalAlignment=HorizontalAlignment.Right,
            Margin=new Thickness(18,0,18,18)};
        _saveButton.Content=Text("Сохранить","Save");
        _saveButton.Style=(Style)FindResource("PrimaryButton");
        _saveButton.MinWidth=120;_saveButton.Margin=new Thickness(4);
        _saveButton.Click+=Save_Click;footer.Children.Add(_saveButton);
        _connectButton.Style=(Style)FindResource("SoftButton");
        _connectButton.MinWidth=230;_connectButton.Margin=new Thickness(4);
        _connectButton.Click+=SaveAndConnect_Click;footer.Children.Add(_connectButton);
        var cancel=new Button{Content=Text("Отмена","Cancel"),Style=(Style)FindResource("NeutralButton"),
            MinWidth=105,Margin=new Thickness(4),IsCancel=true};
        cancel.Click+=(_,_)=>Close();footer.Children.Add(cancel);
        Grid.SetRow(footer,2);root.Children.Add(footer);
        SetConnected(false);
        Closing+=Editor_Closing;
    }

    public bool IsProfileInteractionEnabled
    {
        get=>(bool)GetValue(IsProfileInteractionEnabledProperty);
        set=>SetValue(IsProfileInteractionEnabledProperty,value);
    }
    internal Func<Task<bool>> SaveRequested { get; set; }=()=>Task.FromResult(false);
    internal Func<Task<bool>> SaveAndConnectRequested { get; set; }=()=>Task.FromResult(false);
    internal Func<Task<bool>> CloseRequested { get; set; }=()=>Task.FromResult(true);
    internal bool ConnectAfterClose { get; private set; }

    internal void AttachEditor(object? name,object? settings)
    {
        _nameHost.Content=name;_settingsHost.Content=settings;
    }
    internal void DetachEditor()
    {
        _nameHost.Content=null;_settingsHost.Content=null;
    }
    internal void SetConnected(bool connected)
    {
        _connectButton.Content=connected
            ?Text("Сохранить и переподключить","Save and reconnect")
            :Text("Сохранить и подключить","Save and connect");
    }
    internal void SetOperationBusy(bool busy){_operationBusy=busy;UpdateEnabledState();}

    private void UpdateEnabledState()
    {
        _editorSurface.IsEnabled=!_actionPending&&!_operationBusy;
        var enabled=IsProfileInteractionEnabled&&!_actionPending&&!_operationBusy;
        _saveButton.IsEnabled=enabled;_connectButton.IsEnabled=enabled;
    }

    private async void Save_Click(object sender,RoutedEventArgs e)
    {
        if(_actionPending||_operationBusy||!IsProfileInteractionEnabled)return;
        _actionPending=true;UpdateEnabledState();
        try
        {
            if (!await SaveRequested()) return;
            _allowClose = true;
            Close();
        }
        catch(Exception ex){ShowError(ex);}
        finally{_actionPending=false;UpdateEnabledState();}
    }

    private async void SaveAndConnect_Click(object sender,RoutedEventArgs e)
    {
        if(_actionPending||_operationBusy||!IsProfileInteractionEnabled)return;
        _actionPending=true;UpdateEnabledState();
        try
        {
            if(!await SaveAndConnectRequested())return;
            ConnectAfterClose=true;_allowClose=true;Close();
        }
        catch(Exception ex){ShowError(ex);}
        finally{_actionPending=false;UpdateEnabledState();}
    }

    private async void Editor_Closing(object? sender,CancelEventArgs e)
    {
        if(_allowClose)return;
        e.Cancel=true;
        if(_actionPending||_closePending)return;
        _closePending=true;
        try
        {
            if(!await CloseRequested())return;
            _allowClose=true;
            Dispatcher.BeginInvoke(new Action(Close));
        }
        catch(Exception ex){ShowError(ex);}
        finally{_closePending=false;}
    }

    private void ShowError(Exception ex)=>MessageBox.Show(this,ex.Message,
        Text("Редактирование профиля","Edit profile"),MessageBoxButton.OK,MessageBoxImage.Warning);
    private static string Text(string ru,string en)=>LocalizationService.IsEnglish?en:ru;
}
