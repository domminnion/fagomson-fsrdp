using System.Windows;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private SettingsWindow? _settingsWindow;

    private async void SettingsButton_Click(object sender, RoutedEventArgs e)
    {
        if(TryActivateSshManagementWindow())return;
        if(_settingsWindow?.IsVisible==true){WindowActivation.RestoreAndActivate(_settingsWindow);return;}
        var dialog = new SettingsWindow(_profiles) { Owner = this };
        _settingsWindow=dialog;
        var completion=new TaskCompletionSource<bool>();
        dialog.Closed+=(_,_)=>{_settingsWindow=null;completion.TrySetResult(dialog.Accepted);};
        dialog.Show();
        var accepted=await completion.Task;
        if(dialog.KeysChanged){await SaveProfilesAsync();ProfilesList.Items.Refresh();}
        if(!accepted)return;
        var requestedMode=dialog.SelectedSessionMode;
        if(requestedMode==ConnectionSessionMode.SingleSession&&_sessionManager.Sessions.Count>1)
        {
            var keep=_activeSession??_sessionManager.Sessions.First();
            var closeCount=_sessionManager.Sessions.Count-1;
            var confirmed=MessageBox.Confirm(this,
                "Для возврата в одиночный режим будет сохранена сессия «"+keep.ProfileName+"», а остальные подключения ("+closeCount+") будут завершены.",
                "Переход в одиночный режим","Продолжить","Отмена",MessageBoxImage.Warning);
            if(!confirmed)return;
            foreach(var session in _sessionManager.Sessions.Where(item=>!ReferenceEquals(item,keep)).ToArray())
            {
                _activeSession=session;
                await DisconnectAsync("Сессия «"+session.ProfileName+"» завершена при переходе в одиночный режим.");
            }
            _activeSession=keep;
        }
        try
        {
            _appSettings = AppSettingsStore.Update(settings =>
            {
                settings.SessionMode = requestedMode;
                settings.AutoReconnectAfterNetworkChange = dialog.AutoReconnectAfterNetworkChange;
                settings.DiagnosticLoggingEnabled = dialog.DiagnosticLoggingEnabled;
                settings.UiLanguage = dialog.SelectedUiLanguage;
                if (dialog.ToolbarBehaviorEdited) settings.ToolbarBehavior = dialog.ToolbarBehavior;
            });
            LocalizationService.SetLanguage(_appSettings.UiLanguage);
            if(!ClientDiagnostics.Configure(_appSettings.DiagnosticLoggingEnabled))
            {
                MessageBox.Show(this,
                    LocalizationService.IsEnglish
                        ? "Settings were saved, but the diagnostic log file could not be opened. Check write permissions for the Data/Logs folder or your local application data folder."
                        : "Настройки сохранены, но файл диагностики открыть не удалось. Проверьте права записи в папку Data/Logs или локальную папку данных приложения.",
                    LocalizationService.IsEnglish ? "Diagnostic logging" : "Диагностический журнал",
                    MessageBoxButton.OK,MessageBoxImage.Warning);
            }
            ApplySessionModeUi();
            UpdateProfileContextUi();
        }
        catch(Exception ex)
        {
            MessageBox.Show(this,ex.Message,"Не удалось сохранить настройки",MessageBoxButton.OK,MessageBoxImage.Error);
        }
    }
}
