using System;
using System.Windows;
using System.Windows.Controls;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh.Controls;

public partial class EmbeddedRdpView
{
    private FrameworkElement? _managerToolbar;
    private Grid? _managerToolbarDock;
    private RowDefinition? _managerToolbarDockRow;
    private GridLength _managerToolbarRowHeight;
    private double _managerToolbarOriginalHeight;
    private int _managerToolbarDockIndex;

    internal FrameworkElement? DetachManagerToolbar()
    {
        if(_standalonePresentation||IsClosed)return null;
        if(_managerToolbar!=null)return _managerToolbar;
        if(!(Content is Grid grid)||grid.RowDefinitions.Count==0)return null;

        FrameworkElement? toolbar=null;
        foreach(UIElement child in grid.Children)
        {
            if(Grid.GetRow(child)==0&&child is FrameworkElement candidate)
            {
                toolbar=candidate;
                break;
            }
        }
        if(toolbar==null)return null;

        _managerToolbar=toolbar;
        _managerToolbarDock=grid;
        _managerToolbarDockRow=grid.RowDefinitions[0];
        _managerToolbarRowHeight=_managerToolbarDockRow.Height;
        _managerToolbarOriginalHeight=toolbar.Height;
        _managerToolbarDockIndex=grid.Children.IndexOf(toolbar);

        // Move only the existing controls, never the native RDP host. Reserve
        // no toolbar row for the entire auto-hide mode, including popup reveal.
        toolbar.Height=_managerToolbarRowHeight.IsAbsolute
            ?_managerToolbarRowHeight.Value:Math.Max(1,toolbar.ActualHeight);
        grid.Children.Remove(toolbar);
        _managerToolbarDockRow.Height=new GridLength(0);
        ClientDiagnostics.Event("rdp.toolbar.manager.overlay",
            "profile_id",_profile.Id,"enabled",true);
        return toolbar;
    }

    internal void RestoreManagerToolbar()
    {
        if(_managerToolbar==null||_managerToolbarDock==null||_managerToolbarDockRow==null)return;
        var toolbar=_managerToolbar;
        toolbar.Height=_managerToolbarOriginalHeight;
        _managerToolbarDock.Children.Insert(
            Math.Min(_managerToolbarDockIndex,_managerToolbarDock.Children.Count),toolbar);
        _managerToolbarDockRow.Height=_managerToolbarRowHeight;
        _managerToolbar=null;
        _managerToolbarDock=null;
        _managerToolbarDockRow=null;
        ClientDiagnostics.Event("rdp.toolbar.manager.overlay",
            "profile_id",_profile.Id,"enabled",false);
    }
}
