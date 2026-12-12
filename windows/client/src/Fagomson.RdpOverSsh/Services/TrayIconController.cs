using System.Reflection;
using System.Windows;

namespace Fagomson.RdpOverSsh.Services;

/// <summary>
/// Owns the Windows notification-area icon. NotifyIcon is used deliberately:
/// it is available on Windows 7 and does not add a modern runtime dependency.
/// </summary>
internal sealed class TrayIconController : IDisposable
{
    private readonly System.Windows.Forms.NotifyIcon _notifyIcon;
    private readonly System.Drawing.Icon _icon;
    private readonly System.Windows.Forms.ToolStripMenuItem _statusItem;
    private readonly System.Windows.Forms.ToolStripMenuItem _openConnectionManagerItem;
    private readonly System.Windows.Forms.ToolStripMenuItem _openRdpItem;
    private readonly System.Windows.Forms.ToolStripMenuItem _disconnectItem;
    private bool _disposed;

    private TrayIconController()
    {
        _icon=LoadApplicationIcon();
        _statusItem=new System.Windows.Forms.ToolStripMenuItem("Состояние: готово"){Enabled=false};
        var openItem=new System.Windows.Forms.ToolStripMenuItem("Открыть "+ProductIdentity.Name){Font=new System.Drawing.Font(System.Windows.Forms.Control.DefaultFont,System.Drawing.FontStyle.Bold)};
        _openConnectionManagerItem = new System.Windows.Forms.ToolStripMenuItem(LocalizationService.Translate("Диспетчер подключений"));
        _openRdpItem=new System.Windows.Forms.ToolStripMenuItem("Открыть RDP"){Enabled=false};
        var disconnectRdp=new System.Windows.Forms.ToolStripMenuItem { Enabled=false };
        disconnectRdp.Click+=(_,_) => (disconnectRdp.Tag as Action)?.Invoke();
        _disconnectItem=new System.Windows.Forms.ToolStripMenuItem("Завершить соединение"){Enabled=false};
        var exitItem=new System.Windows.Forms.ToolStripMenuItem("Закрыть "+ProductIdentity.Name);

        openItem.Click+=delegate{OpenRequested?.Invoke();};
        _openConnectionManagerItem.Click += (_, _) => OpenConnectionManagerRequested?.Invoke();
        _openRdpItem.Click+=delegate{OpenRdpRequested?.Invoke();};
        _disconnectItem.Click+=delegate{DisconnectRequested?.Invoke();};
        exitItem.Click+=delegate{ExitRequested?.Invoke();};

        var menu=new System.Windows.Forms.ContextMenuStrip();
        menu.Items.Add(_statusItem);
        menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
        menu.Items.Add(openItem);
        menu.Items.Add(_openConnectionManagerItem);
        menu.Items.Add(_openRdpItem);
        menu.Items.Add(disconnectRdp);
        menu.Items.Add(_disconnectItem);
        menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
        menu.Items.Add(exitItem);
        menu.Opening += (_, _) =>
        {
            _openConnectionManagerItem.Text = LocalizationService.Translate("Диспетчер подключений");
            disconnectRdp.Text = LocalizationService.Translate("Отключить RDP");
            disconnectRdp.Tag = GetRdpDisconnectAction?.Invoke();
            disconnectRdp.Enabled = disconnectRdp.Tag != null;
        };

        _notifyIcon=new System.Windows.Forms.NotifyIcon
        {
            Icon=_icon,
            Text=ProductIdentity.Name+" — RDP через SSH",
            ContextMenuStrip=menu,
            Visible=true
        };
        _notifyIcon.DoubleClick+=delegate{OpenRequested?.Invoke();};
    }

    internal event Action? OpenRequested;
    internal event Action? OpenConnectionManagerRequested;
    internal event Action? OpenRdpRequested;
    internal Func<Action?>? GetRdpDisconnectAction { get; set; }
    internal event Action? DisconnectRequested;
    internal event Action? ExitRequested;

    internal static TrayIconController? TryCreate()
    {
        try{return new TrayIconController();}
        catch{return null;}
    }

    internal void SetConnectionManagerAvailable(bool available)
        => _openConnectionManagerItem.Available = available;

    internal void Update(bool busy,bool connected,string profileName,string address,bool rdpOpen,bool rdpAvailable)
    {
        if(_disposed)return;
        var state=busy?"подключение…":connected
            ?"подключено"+(string.IsNullOrWhiteSpace(profileName)?"":" — "+profileName)+(string.IsNullOrWhiteSpace(address)?"":" ("+address+")")
            :"готово к подключению";
        _statusItem.Text="Состояние: "+state;
        _openRdpItem.Text=rdpOpen?"Показать RDP":"Открыть RDP";
        _openRdpItem.Enabled=connected&&rdpAvailable;
        _disconnectItem.Enabled=connected||busy;
    }

    internal void ShowBackgroundNotice(bool connectionActive)
    {
        if(_disposed)return;
        var message=connectionActive
            ?"Соединение продолжает работать. Откройте "+ProductIdentity.Name+" двойным щелчком по значку."
            :ProductIdentity.Name+" свёрнут. Откройте программу двойным щелчком по значку.";
        _notifyIcon.ShowBalloonTip(3000,ProductIdentity.Name+" работает в фоне",message,System.Windows.Forms.ToolTipIcon.Info);
    }

    public void Dispose()
    {
        if(_disposed)return;
        _disposed=true;
        _notifyIcon.Visible=false;
        var menu=_notifyIcon.ContextMenuStrip;
        _notifyIcon.ContextMenuStrip=null;
        _notifyIcon.Dispose();
        menu?.Dispose();
        _icon.Dispose();
    }

    private static System.Drawing.Icon LoadApplicationIcon()
    {
        try
        {
            var resource=Application.GetResourceStream(new Uri("pack://application:,,,/FSRDP;component/Assets/FSRDP.ico",UriKind.Absolute));
            if(resource!=null)
            {
                using(resource.Stream)
                using(var icon=new System.Drawing.Icon(resource.Stream))
                    return (System.Drawing.Icon)icon.Clone();
            }
        }
        catch{}

        var executable=Assembly.GetExecutingAssembly().Location;
        var extracted=System.Drawing.Icon.ExtractAssociatedIcon(executable);
        if(extracted!=null)return extracted;
        return (System.Drawing.Icon)System.Drawing.SystemIcons.Application.Clone();
    }
}
