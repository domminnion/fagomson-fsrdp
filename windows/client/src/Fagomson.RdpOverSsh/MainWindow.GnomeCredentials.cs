using System.Windows;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private async Task<bool> PrepareGnomeRemoteLoginForLaunchAsync(LiveConnectionSession session,CancellationToken token)
    {
        if(!ServerMaintenanceService.IsLocalGnomeRemoteLoginTarget(session.Profile)||session.IsRouterOs)return true;
        if(session.OperatingSystem?.ShortName.StartsWith("Win",StringComparison.OrdinalIgnoreCase)==true)return true;
        var cached=GnomeProfileCredentials.FindCached(session.Profile,_profiles);
        if(cached!=null)
        {
            if(session.Profile.UseSshCredentialsForRdp||GnomeProfileCredentials.Read(session.Profile)==null)
                await StoreGnomeRemoteLoginCredentialsAsync(session,cached);
            ClientDiagnostics.Event("gnome.credentials.cache","profile_id",session.ProfileId);
            return true;
        }
        var access=new SshAccessManagerService(session,session.Profile,AppendLog);
        var service=new ServerMaintenanceService(session,access,AppendLog);
        if(!await service.IsGnomeRemoteLoginActiveAsync(token))return true;
        // Explicit RDP credentials already work independently of the SSH user.
        // An active GNOME daemon alone does not prove that it owns this RDP port.
        var separate=GnomeProfileCredentials.Read(session.Profile);
        if(separate!=null)return true;
        var legacy=_profiles.FirstOrDefault(p=>p.Id!=session.ProfileId&&GnomeProfileCredentials.SameEndpoint(p,session.Profile)&&GnomeProfileCredentials.Read(p,true)!=null);
        if(legacy!=null&&MessageBox.Confirm(ProfileDialogOwner,MaintenanceText(
            "На сервере обнаружена активная служба GNOME Remote Login. Если вы подключаетесь к её приглашению входа, нужны отдельные технические данные RDP. Использовать сохранённые данные RDP из профиля «"+legacy.Name+"»? Данные SSH текущего пользователя не изменятся. Выберите «Оставить текущие», если этот порт обслуживает другой RDP-сервер.",
            "An active GNOME Remote Login service was detected. Its login prompt requires separate technical RDP credentials. Use the saved RDP sign-in from profile ‘"+legacy.Name+"’? SSH credentials will stay unchanged. Choose Keep current if this port belongs to another RDP server."),
            "GNOME Remote Login",MaintenanceText("Использовать","Use credentials"),MaintenanceText("Оставить текущие","Keep current")))
        {
            await StoreGnomeRemoteLoginCredentialsAsync(session,GnomeProfileCredentials.Read(legacy,true)!);
            ClientDiagnostics.Event("gnome.credentials.legacy-selected","profile_id",session.ProfileId,"source_profile_id",legacy.Id);
            return true;
        }
        var message=MaintenanceText(
            "GNOME Remote Login требует технические имя и пароль RDP, отдельно от SSH-пользователя. Укажите их во вкладке RDP либо выполните «Проверить снова» через профиль администратора, затем повторите подключение. Для использования уже сохранённых данных sudo не требуется.",
            "GNOME Remote Login needs a technical RDP username and password, separate from the SSH user. Enter them on the RDP tab or run Check again through an administrator profile, then reconnect. Reusing saved credentials does not require sudo.");
        AppendLog(message);
        return true;
    }
}
