namespace Fagomson.RdpOverSsh;

using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows;

public partial class MainWindow
{
    private async Task ConnectDirectRdpAsync(ConnectionProfile profile,bool fromShortcut)
    {
        if(string.IsNullOrWhiteSpace(profile.DestinationHost))
        {
            MessageBox.Show(this,"Укажите адрес RDP-сервера.","Прямой RDP",MessageBoxButton.OK,MessageBoxImage.Information);
            return;
        }
        if(!ParallelSessionsEnabled&&_activeSession?.IsConnected==true&&!SameProfile(profile,_activeProfile))
        {
            var previousName=_activeProfile?.Name??"текущее подключение";
            var answer=MessageBox.Show(this,"Сейчас активно подключение «"+previousName+"». Завершить его и открыть «"+profile.Name+"»?","Переключение профиля",MessageBoxButton.YesNo,MessageBoxImage.Question);
            if(answer!=MessageBoxResult.Yes)return;
            await DisconnectAsync("Соединение профиля «"+previousName+"» завершено для переключения.");
        }

        ActivateSession(profile);
        var session=_activeSession??_sessionManager.GetOrCreate(profile);
        _activeSession=session;_activeProfile=profile;_activeAddress=null;_activeLocalPort=0;
        session.UpdateProfile(profile);session.MarkDirectConnected();profile.IsActive=true;
        UpdateSelectedProfile(profile);_draftProfileIds.Remove(profile.Id);await SaveProfilesAsync();UpdateProfileContextUi();
        AppendLog("Прямое RDP-подключение: "+profile.DestinationHost+":"+profile.DestinationPort+".");
        LaunchRdp(profile.DestinationHost,profile.DestinationPort,profile,fromShortcut);
    }

    private async Task ImportRdpProfileAsync(string path)
    {
        try
        {
            var result=RdpProfileImporter.Import(path);
            var profile=result.Profile;
            profile.Id=Guid.NewGuid().ToString("N");
            var existingNames=new HashSet<string>(_profiles.Select(item=>item.Name),StringComparer.OrdinalIgnoreCase);
            profile.Name=GetUniqueImportedProfileName(profile.Name,existingNames);
            var review=new RdpImportReviewWindow(profile,result.Notices){Owner=this};
            if(review.ShowDialog()!=true)return;
            profile=review.Profile;
            var duplicate=FindConnectionDuplicate(profile,"");
            if(duplicate!=null)
            {
                var choice=MessageBox.Choose(this,"Подключение из RDP-файла совпадает с профилем «"+duplicate.Name+"». Откройте существующий профиль либо добавьте отдельную копию только намеренно.","Похожий профиль уже существует","Открыть существующий","Добавить копию","Отмена");
                if(choice==MessageBoxResult.Cancel)return;
                if(choice==MessageBoxResult.Yes){ProfilesList.SelectedItem=duplicate;ProfilesList.ScrollIntoView(duplicate);UpdateEmptyState();return;}
            }
            _profiles.Add(profile);ProfilesList.SelectedItem=profile;UpdateEmptyState();await SaveProfilesAsync();
            AppendLog("Импортирован прямой RDP-профиль «"+profile.Name+"»: "+profile.DestinationHost+":"+profile.DestinationPort+".");
            MessageBox.Show(this,"Профиль «"+profile.Name+"» добавлен. Пароль RDP из файла не переносился.","RDP-профиль импортирован",MessageBoxButton.OK,MessageBoxImage.Information);
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or InvalidDataException or NotSupportedException)
        {
            MessageBox.Show(this,ex.Message,"Не удалось импортировать RDP-профиль",MessageBoxButton.OK,MessageBoxImage.Warning);
        }
    }
}
