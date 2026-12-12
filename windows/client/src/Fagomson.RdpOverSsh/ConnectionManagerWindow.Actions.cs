using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class ConnectionManagerWindow
{
    private ContextMenu BuildProfileActionsMenu(Button button,ConnectionProfile profile,LiveConnectionSession? session)
    {
        var menu=new ContextMenu{PlacementTarget=button,Placement=System.Windows.Controls.Primitives.PlacementMode.Bottom};
        menu.Items.Add(new MenuItem{Header=new TextBlock{Text=profile.Name,TextWrapping=TextWrapping.Wrap,
            MaxWidth=360,FontWeight=FontWeights.SemiBold},IsEnabled=false,Style=(Style)FindResource("FocusMenuItem")});
        menu.Items.Add(new Separator());
        if(session!=null)
        {
            menu.Items.Add(CreateProfileAction(session,session.RemoteToolTitle,session.CanRequestRemoteTool,OpenRdp_Click,session.IsRouterOs?session.HasWinbox:session.IsRdpOpen));
            if(!session.IsRouterOs && (session.IsDirectRdp || profile.RdpEnabled))
                menu.Items.Add(CreateProfileAction(session,"Отключить RDP",session.EmbeddedRdp?.CanDisconnectDesktop==true,DisconnectDesktop_Click));
            if(session.CanRetryRdp)menu.Items.Add(CreateProfileAction(session,"Проверить снова",true,RetryRdp_Click));
            menu.Items.Add(CreateProfileAction(session,"Терминал",session.CanRequestSshTools,OpenTerminal_Click,session.HasTerminal));
            menu.Items.Add(CreateProfileAction(session,"SFTP",session.CanRequestSshTools,OpenSftp_Click,session.HasSftp));
            if(_editProfile!=null)menu.Items.Add(CreateProfileAction(session,LocalizationService.IsEnglish?"Edit profile...":"Редактировать профиль…",
                !_profileLaunchPending&&session.State!=LiveSessionState.Connecting&&session.State!=LiveSessionState.Disconnecting,EditOpenProfile_Click));
        }
        else
        {
            var row=_availableProfileRows.FirstOrDefault(item=>item.Profile.Id==profile.Id)??new AvailableProfileRow(profile);
            row.Refresh(profile,null,_profileLaunchPending);
            var direct=profile.TransportMode==ConnectionTransportMode.DirectRdp;
            if(_connectProfileAction!=null)
            {
                if(direct||profile.RdpEnabled||profile.DetectedServerType=="RouterOS")
                    AddAvailableProfileAction(menu,row,direct?LocalizationService.Translate("RDP (напрямую)"):profile.DetectedServerType=="RouterOS"?"Winbox over SSH":"RDP over SSH",ProfileConnectionAction.Rdp);
                if(!direct){AddAvailableProfileAction(menu,row,LocalizationService.Translate("Терминал"),ProfileConnectionAction.Terminal);AddAvailableProfileAction(menu,row,"SFTP",ProfileConnectionAction.Sftp);}
            }
            else
            {
                var connect=new MenuItem{Header=row.ConnectActionText,Tag=row,IsEnabled=_connectProfile!=null&&row.CanConnect,Style=(Style)FindResource("FocusMenuItem")};
                connect.Click+=ConnectAvailableProfile_Click;menu.Items.Add(connect);
            }
            if(_editProfile!=null)
            {
                var edit=new MenuItem{Header=LocalizationService.IsEnglish?"Edit profile...":"Редактировать профиль…",Tag=profile,IsEnabled=!_profileLaunchPending,Style=(Style)FindResource("FocusMenuItem")};
                edit.Click+=EditSavedProfile_Click;menu.Items.Add(edit);
            }
        }
        menu.Items.Add(new Separator());
        var disconnect=session!=null?CreateProfileAction(session,session.DisconnectActionText,session.CanDisconnect,Disconnect_Click):
            new MenuItem{Header=LocalizationService.Translate("Завершить сессию"),IsEnabled=false,Style=(Style)FindResource("FocusMenuItem")};
        disconnect.Foreground=new SolidColorBrush(Color.FromRgb(168,59,59));
        disconnect.ToolTip=LocalizationService.Translate("Закрыть все вкладки профиля и остановить SSH-туннель");menu.Items.Add(disconnect);
        button.ContextMenu=menu;
        // Actions are snapshots for this exact session, never the active-tab selection.
        menu.Opened+=delegate{if(session!=null&&!_manager.Sessions.Contains(session))foreach(var item in menu.Items.OfType<MenuItem>())item.IsEnabled=false;};
        return menu;
    }
}
