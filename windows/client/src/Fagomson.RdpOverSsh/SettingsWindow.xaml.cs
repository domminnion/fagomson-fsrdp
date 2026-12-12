using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class SettingsWindow : Window
{
    private readonly List<ConnectionProfile> _profiles;

    public SettingsWindow(IEnumerable<ConnectionProfile>? profiles=null)
    {
        InitializeComponent();_profiles=(profiles??Enumerable.Empty<ConnectionProfile>()).ToList();
        SettingsContentScroll.MaxHeight=Math.Max(180,SystemParameters.WorkArea.Height-220);
        var settings=AppSettingsStore.Load();
        ToolbarBehavior=settings.ToolbarBehavior.Normalized();
        SelectedSessionMode=settings.SessionMode;
        SingleSessionRadio.IsChecked=SelectedSessionMode==ConnectionSessionMode.SingleSession;
        ParallelSessionsRadio.IsChecked=SelectedSessionMode==ConnectionSessionMode.ParallelSessions;
        SingleSessionRadio.Checked+=SessionMode_Checked;
        ParallelSessionsRadio.Checked+=SessionMode_Checked;
        UpdateSessionModeCards();
        AutoReconnectAfterNetworkChange=settings.AutoReconnectAfterNetworkChange;
        AutoReconnectCheck.IsChecked=AutoReconnectAfterNetworkChange;
        DiagnosticLoggingEnabled=settings.DiagnosticLoggingEnabled;
        DiagnosticLoggingCheck.IsChecked=DiagnosticLoggingEnabled;
        if(LocalizationService.IsEnglish)
        {
            ToolbarBehaviorButton.Content="Top toolbar behavior…";
            DiagnosticsTitle.Text="DIAGNOSTICS";
            DiagnosticLoggingCheck.Content="Enable detailed file logging";
            DiagnosticLoggingCheck.ToolTip="Does not affect the connection log displayed in the window.";
            DiagnosticsDescription.Text="For troubleshooting. May slow down the application; leave disabled during normal use. Applies after saving, without restarting.";
            DiagnosticsPrivacy.Text="Passwords and private keys are intentionally excluded. Logs may contain server addresses and paths.";
        }
        SelectedUiLanguage=settings.UiLanguage;
        UpdateLanguageSelector();
    }

    public ConnectionSessionMode SelectedSessionMode { get; private set; }
    public bool AutoReconnectAfterNetworkChange { get; private set; }
    public bool DiagnosticLoggingEnabled { get; private set; }
    public string SelectedUiLanguage { get; private set; } = LocalizationService.Russian;
    public bool KeysChanged { get; private set; }
    public bool Accepted { get; private set; }
    public ToolbarBehaviorSettings ToolbarBehavior {get;private set;}=new ToolbarBehaviorSettings();
    internal bool ToolbarBehaviorEdited { get; private set; }
    private void ToolbarBehavior_Click(object sender,RoutedEventArgs e)
    {
        var current = ToolbarBehaviorEdited ? ToolbarBehavior : AppSettingsStore.Load().ToolbarBehavior;
        var dialog = new ToolbarBehaviorWindow(current) { Owner = this };
        if (dialog.ShowDialog() != true) return;
        ToolbarBehavior = dialog.Result;
        ToolbarBehaviorEdited = true;
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        SelectedSessionMode=ParallelSessionsRadio.IsChecked==true?ConnectionSessionMode.ParallelSessions:ConnectionSessionMode.SingleSession;
        AutoReconnectAfterNetworkChange=AutoReconnectCheck.IsChecked==true;
        DiagnosticLoggingEnabled=DiagnosticLoggingCheck.IsChecked==true;
        Accepted=true;Close();
    }

    private void SingleModeCard_Click(object sender,System.Windows.Input.MouseButtonEventArgs e){SingleSessionRadio.IsChecked=true;}
    private void ParallelModeCard_Click(object sender,System.Windows.Input.MouseButtonEventArgs e){ParallelSessionsRadio.IsChecked=true;}
    private void SessionMode_Checked(object sender,RoutedEventArgs e)=>UpdateSessionModeCards();

    private void UpdateSessionModeCards()
    {
        var english=LocalizationService.IsEnglish;
        Apply(SingleModeCard,SingleModeBadge,SingleModeStatus,SingleSessionRadio.IsChecked==true,english);
        Apply(ParallelModeCard,ParallelModeBadge,ParallelModeStatus,ParallelSessionsRadio.IsChecked==true,english);
        SessionModeApplyHint.Text=english
            ? "The session mode changes after saving."
            : "Изменение режима применяется после сохранения.";

        static void Apply(Border card,Border badge,TextBlock status,bool selected,bool english)
        {
            card.Background=new SolidColorBrush(selected?Color.FromRgb(232,243,252):Color.FromRgb(244,247,249));
            card.BorderBrush=new SolidColorBrush(selected?Color.FromRgb(110,168,207):Color.FromRgb(191,210,225));
            badge.Background=new SolidColorBrush(selected?Color.FromRgb(22,96,76):Color.FromRgb(226,240,250));
            badge.BorderBrush=new SolidColorBrush(selected?Color.FromRgb(59,135,109):Color.FromRgb(156,196,223));
            status.Foreground=selected?Brushes.White:new SolidColorBrush(Color.FromRgb(24,89,131));
            status.Text=selected?(english?"SELECTED":"ВЫБРАН"):(english?"AVAILABLE":"ДОСТУПЕН");
        }
    }

    private void SshKeys_Click(object sender,RoutedEventArgs e)
    {
        if(Application.Current.MainWindow is MainWindow main)main.OpenStandaloneSshKeyCatalog();
    }

    private void Cancel_Click(object sender,RoutedEventArgs e)=>Close();

    private void LanguageSelectorButton_Click(object sender,RoutedEventArgs e){LanguagePopup.IsOpen=!LanguagePopup.IsOpen;}
    private void RussianLanguageOption_Click(object sender,MouseButtonEventArgs e){SelectLanguage(LocalizationService.Russian);}
    private void EnglishLanguageOption_Click(object sender,MouseButtonEventArgs e){SelectLanguage(LocalizationService.English);}

    private void SelectLanguage(string language)
    {
        SelectedUiLanguage=language;UpdateLanguageSelector();LanguagePopup.IsOpen=false;
    }

    private void UpdateLanguageSelector()
    {
        var english=string.Equals(SelectedUiLanguage,LocalizationService.English,StringComparison.OrdinalIgnoreCase);
        LanguageSelectionText.Text=english?"English":"Русский";
        RussianLanguageRadio.IsChecked=!english;EnglishLanguageRadio.IsChecked=english;
        var selectedBackground=new SolidColorBrush(Color.FromRgb(232,243,252));
        var selectedBorder=new SolidColorBrush(Color.FromRgb(110,168,207));
        var idleBorder=new SolidColorBrush(Color.FromRgb(213,225,236));
        RussianLanguageOption.Background=english?Brushes.Transparent:selectedBackground;
        EnglishLanguageOption.Background=english?selectedBackground:Brushes.Transparent;
        RussianLanguageOption.BorderBrush=english?idleBorder:selectedBorder;
        EnglishLanguageOption.BorderBrush=english?selectedBorder:idleBorder;
    }
}
