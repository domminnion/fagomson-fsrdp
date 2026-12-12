using System.Windows;

namespace Fagomson.RdpOverSsh;

public partial class UiScaleDialog : Window
{
    public UiScaleDialog(int currentPercent){InitializeComponent();ScaleSlider.Value=Math.Max(100,Math.Min(150,currentPercent));UpdateText();}
    public int SelectedPercent=100;
    private void ScaleSlider_ValueChanged(object sender,RoutedPropertyChangedEventArgs<double> e){UpdateText();}
    private void UpdateText(){if(ScaleValueText!=null)ScaleValueText.Text=Math.Round(ScaleSlider.Value)+"%";}
    private void Apply_Click(object sender,RoutedEventArgs e){SelectedPercent=(int)Math.Round(ScaleSlider.Value/10)*10;DialogResult=true;}
    private void Reset_Click(object sender,RoutedEventArgs e){SelectedPercent=100;ScaleSlider.Value=100;DialogResult=true;}
}
