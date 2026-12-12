using Fagomson.SshServer.Deploy.Core.Localization;
using System.Windows;
using System.Windows.Media;

namespace Fagomson.SshServer.Deploy.Windows;

public partial class LanguageSelectionWindow : Window
{
    public LanguageSelectionWindow()
    {
        InitializeComponent();
        var russianRecommended = DeployLanguage.Recommended == DeployLanguageKind.Russian;
        RussianRecommendedBadge.Visibility = russianRecommended ? Visibility.Visible : Visibility.Collapsed;
        EnglishRecommendedBadge.Visibility = russianRecommended ? Visibility.Collapsed : Visibility.Visible;
        var recommendedButton = russianRecommended ? RussianButton : EnglishButton;
        recommendedButton.IsDefault = true;
        recommendedButton.BorderBrush = new SolidColorBrush(Color.FromRgb(22, 119, 168));
        recommendedButton.BorderThickness = new Thickness(2);
        Loaded += (_, _) => recommendedButton.Focus();
    }

    private void Russian_Click(object sender, RoutedEventArgs e) =>
        SelectLanguage(DeployLanguageKind.Russian);

    private void English_Click(object sender, RoutedEventArgs e) =>
        SelectLanguage(DeployLanguageKind.English);

    private void SelectLanguage(DeployLanguageKind language)
    {
        DeployLanguage.SetLanguage(language);
        DialogResult = true;
    }
}