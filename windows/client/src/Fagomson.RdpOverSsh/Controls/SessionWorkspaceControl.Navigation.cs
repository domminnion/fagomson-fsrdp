using System.Collections.Generic;
using System.Linq;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh.Controls;

public partial class SessionWorkspaceControl
{
    public WorkspaceTab? ActiveTab=>WorkspaceTabs.SelectedItem as WorkspaceTab;
    public LiveConnectionSession? ActiveSession=>ActiveTab?.Session;
    public IList<WorkspaceTab> OpenTabs=>Tabs.ToList();

    public void SelectTab(WorkspaceTab tab)
    {
        if(tab!=null&&Tabs.Contains(tab))WorkspaceTabs.SelectedItem=tab;
    }

    public void SelectPreviousTab()=>SelectRelativeTab(-1);
    public void SelectNextTab()=>SelectRelativeTab(1);

    public void CloseActiveTab()
    {
        if(ActiveTab is ToolWorkspaceTab toolTab)toolTab.Tool.Close();
        else if(ActiveTab is RdpWorkspaceTab rdpTab)rdpTab.Session.CloseEmbeddedRdp();
    }

    private void SelectRelativeTab(int offset)
    {
        if(Tabs.Count==0)return;
        var current=WorkspaceTabs.SelectedIndex;
        if(current<0)current=0;
        var next=(current+offset+Tabs.Count)%Tabs.Count;
        WorkspaceTabs.SelectedIndex=next;
        WorkspaceTabs.UpdateLayout();
    }
}
