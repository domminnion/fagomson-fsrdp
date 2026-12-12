using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh.Controls;

public partial class EmbeddedRdpView
{
    internal void UpdateRdpCredentials(Models.ConnectionProfile profile)
    {
        if(profile.Id!=_profile.Id)throw new ArgumentException("RDP profile identity mismatch.",nameof(profile));
        _profile.UseSshCredentialsForRdp=profile.UseSshCredentialsForRdp;
        _profile.RdpUsername=profile.RdpUsername;
        _profile.RdpPassword=profile.RdpPassword;_profile.RememberRdpPassword=profile.RememberRdpPassword;
        _profile.ProtectedRdpPassword=profile.ProtectedRdpPassword;
        _profile.PortableProtectedRdpPassword=profile.PortableProtectedRdpPassword;
        _profile.PortableCredentialKeyId=profile.PortableCredentialKeyId;
        _profile.GnomeRemoteLogin=profile.GnomeRemoteLogin;
    }

    internal void SendSystemCommand(RdpSystemCommand command)
    {
        if(State!=EmbeddedRdpState.Connected||IsClosed||IsClosing)return;
        if(!RdpProcessWorker.IsWorkerProcess&&_isolatedRdp!=null){_isolatedRdp.SendSystemCommand(command);return;}
        var sent=false;
        try
        {
            var target=_client as IMsRdpSystemKeys;
            if(target!=null)
            {
                var keys=RdpSystemCommandKeys.Sequence(command);
                Marshal.ThrowExceptionForHR(target.SendKeys(keys.Data.Length,keys.Up,keys.Data));sent=true;
            }
        }
        catch(Exception error){ClientDiagnostics.Event("rdp.system-command.failed","profile_id",_profile.Id,"rdp_action",command,"type",error.GetType().FullName,"hresult",error.HResult);}
        ClientDiagnostics.Event("rdp.system-command","profile_id",_profile.Id,"rdp_action",command,"sent",sent);
        if(!sent)StatusTextBlock.Text=LocalizationService.IsEnglish?"The remote command could not be sent.":"Не удалось отправить команду в удалённый сеанс.";
    }

    internal Button CreateSystemCommandButton()
    {
        var button=new Button{Name="RdpSystemCommands",Content=LocalizationService.IsEnglish?"Commands ▾":"Команды ▾",MinWidth=94,Height=28,Margin=new Thickness(4,0,4,0)};
        System.Windows.Automation.AutomationProperties.SetName(button,LocalizationService.IsEnglish?"Remote system commands":"Системные команды удалённого сеанса");
        button.ToolTip=LocalizationService.IsEnglish?"Send to this RDP session. Ctrl+Alt+End opens Windows security; physical Ctrl+Alt+Delete stays local.":
            "Команды этого RDP-сеанса. Ctrl+Alt+End открывает системный экран Windows; физическое Ctrl+Alt+Delete обрабатывает основной компьютер.";
        button.Click+=(_,_)=>
        {
            var menu=new ContextMenu{PlacementTarget=button};
            void Add(string title,RdpSystemCommand command)
            {
                var item=new MenuItem{Header=title,IsEnabled=State==EmbeddedRdpState.Connected&&!IsClosing};
                item.Click+=(_,_)=>SendSystemCommand(command);menu.Items.Add(item);
            }
            Add(LocalizationService.IsEnglish?"Windows security (Ctrl+Alt+Delete)":"Системный экран Windows (Ctrl+Alt+Delete)",RdpSystemCommand.SecurityScreen);
            Add(LocalizationService.IsEnglish?"Task Manager (Ctrl+Shift+Esc)":"Диспетчер задач (Ctrl+Shift+Esc)",RdpSystemCommand.TaskManager);
            menu.Items.Add(new Separator());
            var disconnect = new MenuItem { Header=LocalizationService.Translate("Отключить RDP"), IsEnabled=CanDisconnectDesktop };
            disconnect.Click += async (_, _) => await DisconnectDesktopAsync();
            menu.Items.Add(disconnect);
            button.ContextMenu=menu;menu.IsOpen=true;
        };
        return button;
    }
}

// Flattened IMsTscNonScriptable + IMsRdpClientNonScriptable vtable. SendKeys is
// slot 14 including IUnknown, verified against the installed mstscax type library.
[ComImport,Guid("2F079C4C-87B2-4AFD-97AB-20CDB43038AE"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IMsRdpSystemKeys
{
    [PreserveSig]int PutClearTextPassword([MarshalAs(UnmanagedType.BStr)]string value);
    [PreserveSig]int PutPortablePassword([MarshalAs(UnmanagedType.BStr)]string value);
    [PreserveSig]int GetPortablePassword([MarshalAs(UnmanagedType.BStr)]out string value);
    [PreserveSig]int PutPortableSalt([MarshalAs(UnmanagedType.BStr)]string value);
    [PreserveSig]int GetPortableSalt([MarshalAs(UnmanagedType.BStr)]out string value);
    [PreserveSig]int PutBinaryPassword([MarshalAs(UnmanagedType.BStr)]string value);
    [PreserveSig]int GetBinaryPassword([MarshalAs(UnmanagedType.BStr)]out string value);
    [PreserveSig]int PutBinarySalt([MarshalAs(UnmanagedType.BStr)]string value);
    [PreserveSig]int GetBinarySalt([MarshalAs(UnmanagedType.BStr)]out string value);
    [PreserveSig]int ResetPassword();
    [PreserveSig]int NotifyRedirectDeviceChange(UIntPtr wParam,IntPtr lParam);
    [PreserveSig]int SendKeys(int count,
        [In,MarshalAs(UnmanagedType.LPArray,ArraySubType=UnmanagedType.VariantBool,SizeParamIndex=0)]bool[] up,
        [In,MarshalAs(UnmanagedType.LPArray,SizeParamIndex=0)]int[] data);
}
