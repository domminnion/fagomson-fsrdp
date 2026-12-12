using System;
using System.Windows;
using System.Windows.Controls;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh.Controls;

public partial class EmbeddedRdpView
{
    private bool _standalonePresentation;
    private bool _standaloneWindowFullScreen;

    internal void UseStandalonePresentation(bool fullScreen)
    {
        _standalonePresentation=true;
        _standaloneWindowFullScreen=fullScreen;
        // Reuse the tested resolution controller unchanged. Standalone windows
        // always fit their viewport, rather than using Fix 3's local tab zoom.
        SetExpandedDisplayMode(true);
        if(Content is Grid grid&&grid.RowDefinitions.Count>0)
        {
            grid.RowDefinitions[0].Height=new GridLength(0);
            foreach(UIElement child in grid.Children)
                if(Grid.GetRow(child)==0)child.Visibility=Visibility.Collapsed;
        }
    }

    internal void SetStandaloneWindowFullScreen(bool fullScreen)
    {
        _standaloneWindowFullScreen=fullScreen;
        if(!_standalonePresentation||_client==null)return;
        var secured=TryGetComProperty(_client,"SecuredSettings2")??TryGetComProperty(_client,"SecuredSettings");
        if(secured!=null)TrySetComProperty(secured,"KeyboardHookMode",1);
    }

    private void ConfigureStandaloneClient(object client)
    {
        if(!_standalonePresentation)return;
        var names=new[]{"AdvancedSettings9","AdvancedSettings8","AdvancedSettings7",
            "AdvancedSettings6","AdvancedSettings5","AdvancedSettings4","AdvancedSettings3",
            "AdvancedSettings2","AdvancedSettings"};
        var printers=false;
        var smartCards=false;
        var autoReconnect=false;
        foreach(var name in names)
        {
            var advanced=TryGetComProperty(client,name);
            if(advanced==null)continue;
            printers|=TrySetComProperty(advanced,"RedirectPrinters",_profile.RedirectPrinters);
            smartCards|=TrySetComProperty(advanced,"RedirectSmartCards",_profile.RedirectSmartCards);
            autoReconnect|=TrySetComProperty(advanced,"EnableAutoReconnect",_profile.AutoReconnectRdp);
        }
        var secured=TryGetComProperty(client,"SecuredSettings2")??TryGetComProperty(client,"SecuredSettings");
        var audio=secured!=null&&TrySetComProperty(secured,"AudioRedirectionMode",
            Math.Max(0,Math.Min(2,_profile.RdpAudioMode)));
        if(secured!=null)TrySetComProperty(secured,"KeyboardHookMode",1);
        ClientDiagnostics.Event("rdp.standalone.settings","profile_id",_profile.Id,
            "printers_requested",_profile.RedirectPrinters,"printers_set",printers,
            "smartcards_requested",_profile.RedirectSmartCards,"smartcards_set",smartCards,
            "audio_mode",_profile.RdpAudioMode,"audio_set",audio,
            "auto_reconnect_requested",_profile.AutoReconnectRdp,"auto_reconnect_set",autoReconnect,
            "microphone_requested",_profile.RedirectMicrophone,
            "clipboard_requested",_profile.RedirectClipboard);
    }
}
