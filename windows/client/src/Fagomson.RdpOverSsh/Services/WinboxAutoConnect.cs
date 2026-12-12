using System.Diagnostics;
using System.Windows;
using System.Windows.Automation;

namespace Fagomson.RdpOverSsh.Services;

// Only the launcher's Connect action is automated. Credential controls are never
// read or written. UIA runs off the UI thread; an unresponsive provider cannot
// freeze the dispatcher and no second worker is started while the first is busy.
internal sealed class WinboxAutoConnect : IDisposable
{
    private readonly WinboxProcess _process;
    private readonly string _address;
    private readonly CancellationTokenSource _cancel;
    private readonly Stopwatch _age=Stopwatch.StartNew();
    private int _busy,_done,_attempted;
    private long _lastScan;
    private string _lastReason="";
    internal WinboxAutoConnect(WinboxProcess process,string address,CancellationToken token)
    {
        _process=process;_address=address;
        _cancel=CancellationTokenSource.CreateLinkedTokenSource(token);
    }

    private bool IsLauncher(IntPtr window)
    {
        if(!_process.OwnsWindow(window)||!WinboxNative.IsWindowVisible(window)||
            !WinboxNative.IsWindowEnabled(window))return false;
        var title=WinboxNative.WindowTitle(window).Trim();
        return title.StartsWith("WinBox",StringComparison.OrdinalIgnoreCase)&&title.IndexOf('@')<0;
    }

    internal void Poll(IEnumerable<IntPtr> windows,IntPtr current)
    {
        if(Volatile.Read(ref _done)!=0||_cancel.IsCancellationRequested)return;
        if(_age.ElapsedMilliseconds>45000)
        {
            Interlocked.Exchange(ref _done,1);
            ClientDiagnostics.Event("winbox.autoconnect.manual","reason","launcher-not-ready","pid",_process.RootPid);
            return;
        }
        if(_age.ElapsedMilliseconds<1000||_age.ElapsedMilliseconds-_lastScan<1000||
            Volatile.Read(ref _busy)!=0)return;
        var launcher=windows.Concat(new[]{current}).Where(hwnd=>hwnd!=IntPtr.Zero).Distinct().FirstOrDefault(IsLauncher);
        if(launcher==IntPtr.Zero)return;
        if(Interlocked.CompareExchange(ref _busy,1,0)!=0)return;
        _lastScan=_age.ElapsedMilliseconds;
        _=Task.Run(()=>InspectAndConnect(launcher));
    }

    private void InspectAndConnect(IntPtr window)
    {
        try
        {
            var token=_cancel.Token;token.ThrowIfCancellationRequested();
            if(!IsLauncher(window))return;
            var root=AutomationElement.FromHandle(window);
            var buttons=root.FindAll(TreeScope.Descendants,new AndCondition(
                new PropertyCondition(AutomationElement.ControlTypeProperty,ControlType.Button),
                new PropertyCondition(AutomationElement.NameProperty,"Connect")));
            var connect=buttons.Cast<AutomationElement>().Where(button=>button.Current.IsEnabled&&!button.Current.IsOffscreen).ToArray();
            if(connect.Length!=1){Note("connect-button-not-unique");return;}

            var field=FindAddressField(root);
            if(field==null||!field.TryGetCurrentPattern(ValuePattern.Pattern,out var valuePattern))
            {
                Note("address-field-not-identified");return;
            }
            // Read only the positively identified Connect To field, never login/password.
            var value=((ValuePattern)valuePattern).Current.Value.Trim();
            if(!string.Equals(value,_address,StringComparison.Ordinal))
            {
                Interlocked.Exchange(ref _done,1);Note("address-changed-manual-mode");return;
            }
            if(!connect[0].TryGetCurrentPattern(InvokePattern.Pattern,out var invokePattern))
            {
                Note("connect-invoke-unavailable");return;
            }
            token.ThrowIfCancellationRequested();
            if(Volatile.Read(ref _done)!=0||!IsLauncher(window)||!connect[0].Current.IsEnabled)return;
            if(Interlocked.CompareExchange(ref _attempted,1,0)!=0)return;
            // Consume the attempt BEFORE invoking, including uncertain provider failures.
            Interlocked.Exchange(ref _done,1);
            ClientDiagnostics.Event("winbox.autoconnect.invoke","pid",_process.RootPid,"hwnd",window.ToInt64(),"endpoint",_address);
            ((InvokePattern)invokePattern).Invoke();
        }
        catch(OperationCanceledException){}
        catch(ElementNotAvailableException){Note("launcher-changed");}
        catch(Exception ex)
        {
            ClientDiagnostics.Failure("winbox.autoconnect",ex);
            if(Volatile.Read(ref _attempted)!=0)Interlocked.Exchange(ref _done,1);
        }
        finally{Interlocked.Exchange(ref _busy,0);}
    }

    private static bool IsAddressLabel(string? text)
    {
        var name=(text??"").Replace("&","").Trim().TrimEnd(':').Trim();
        return name.Equals("Connect To",StringComparison.OrdinalIgnoreCase)||
            name.Equals("Подключиться к",StringComparison.OrdinalIgnoreCase);
    }

    private static AutomationElement? FindAddressField(AutomationElement root)
    {
        var edits=root.FindAll(TreeScope.Descendants,
            new PropertyCondition(AutomationElement.ControlTypeProperty,ControlType.Edit))
            .Cast<AutomationElement>().Where(edit=>!edit.Current.IsPassword&&!edit.Current.IsOffscreen).ToArray();
        // Prefer an explicit accessible label.
        var labelled=edits.Where(edit=>
        {
            var label=edit.Current.LabeledBy;
            return label!=null&&IsAddressLabel(label.Current.Name);
        }).ToArray();
        if(labelled.Length==1)return labelled[0];
        if(labelled.Length>1)return null;

        // Classic Winbox exposes a static label next to the address edit.
        // Match geometry to that label; never probe the values of other edits.
        var labels=root.FindAll(TreeScope.Descendants,
            new PropertyCondition(AutomationElement.ControlTypeProperty,ControlType.Text))
            .Cast<AutomationElement>().Where(label=>!label.Current.IsOffscreen&&IsAddressLabel(label.Current.Name)).ToArray();
        if(labels.Length!=1)return null;
        var bounds=labels[0].Current.BoundingRectangle;
        if(bounds.IsEmpty)return null;
        var matching=edits.Where(edit=>
        {
            var rect=edit.Current.BoundingRectangle;
            return !rect.IsEmpty&&rect.Left>=bounds.Right-4&&
                Math.Abs((rect.Top+rect.Height/2)-(bounds.Top+bounds.Height/2))<=Math.Max(rect.Height,bounds.Height)/2;
        }).ToArray();
        return matching.Length==1?matching[0]:null;
    }

    private void Note(string reason)
    {
        if(reason==_lastReason)return;
        _lastReason=reason;
        ClientDiagnostics.Event("winbox.autoconnect.wait","reason",reason,"pid",_process.RootPid);
    }

    public void Dispose()
    {
        Interlocked.Exchange(ref _done,1);
        try{_cancel.Cancel();}catch(ObjectDisposedException){}
        // The in-flight UIA worker may still hold its token source. Do not
        // dispose that source underneath it or start retries after cancellation.
    }
}
