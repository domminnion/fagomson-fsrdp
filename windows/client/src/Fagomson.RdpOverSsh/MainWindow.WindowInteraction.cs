using System.Windows;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    public static readonly DependencyProperty IsProfileInteractionEnabledProperty=DependencyProperty.Register(
        nameof(IsProfileInteractionEnabled),typeof(bool),typeof(MainWindow),new PropertyMetadata(true));

    private SshAccessManagementWindow? _sshAccessManagementWindow;
    private LiveConnectionSession? _sshAccessManagedSession;
    private UIElement? _sshAccessManagerContent;
    private bool _sshAccessManagerContentWasEnabled;

    public bool IsProfileInteractionEnabled
    {
        get=>(bool)GetValue(IsProfileInteractionEnabledProperty);
        private set=>SetValue(IsProfileInteractionEnabledProperty,value);
    }

    private void BeginSshManagementInteraction(SshAccessManagementWindow window,LiveConnectionSession session)
    {
        _sshAccessManagementWindow=window;
        _sshAccessManagedSession=session;
        IsProfileInteractionEnabled=false;
        if(_connectionManagerWindow?.Content is UIElement content)
        {
            _sshAccessManagerContent=content;
            _sshAccessManagerContentWasEnabled=content.IsEnabled;
            content.SetCurrentValue(UIElement.IsEnabledProperty,false);
        }
    }

    private void EndSshManagementInteraction()
    {
        _sshAccessManagementWindow=null;
        _sshAccessManagedSession=null;
        if(_sshAccessManagerContent!=null)
        {
            _sshAccessManagerContent.SetCurrentValue(UIElement.IsEnabledProperty,_sshAccessManagerContentWasEnabled);
            _sshAccessManagerContent=null;
        }
        IsProfileInteractionEnabled=true;
    }

    private bool TryActivateSshManagementWindow()
    {
        if(IsProfileInteractionEnabled)return false;
        if(_knownInstallationsWindow?.IsVisible==true)WindowActivation.RestoreAndActivate(_knownInstallationsWindow);
        else if(_sshAccessManagementWindow?.IsVisible==true)WindowActivation.RestoreAndActivate(_sshAccessManagementWindow);
        else WindowActivation.RestoreAndActivate(ProfileDialogOwner);
        return true;
    }

    private bool? TryUseSshManagementSession()
    {
        if(IsProfileInteractionEnabled)return null;
        if(_knownInstallationsWindow!=null&&_activeSession?.CanOpenSshTools==true)return true;
        if(_sshAccessManagedSession?.Tunnel.IsConnected==true)
        {
            _activeSession=_sshAccessManagedSession;
            return true;
        }
        TryActivateSshManagementWindow();
        return false;
    }
}
