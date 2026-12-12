using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Diagnostics;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh.Controls
{
    public abstract class WorkspaceTab
    {
        protected WorkspaceTab(string key, string title, LiveConnectionSession session, Brush accentBrush)
        {
            Key = key;
            Title = title;
            Session = session;
            AccentBrush = accentBrush;
        }

        public string Key { get; }
        public string Title { get; }
        public LiveConnectionSession Session { get; }
        public Brush AccentBrush { get; }
        public abstract bool CanClose { get; }
    }

    public sealed class RdpWorkspaceTab : WorkspaceTab
    {
        public RdpWorkspaceTab(string key, string title, LiveConnectionSession session)
            : base(key, title, session, new SolidColorBrush(Color.FromRgb(78, 126, 151)))
        {
            RdpView=session.EmbeddedRdp??throw new InvalidOperationException("RDP-вкладка не создана.");
        }

        public EmbeddedRdpView RdpView { get; }
        public override bool CanClose => true;
    }

    public sealed class ToolWorkspaceTab : WorkspaceTab
    {
        public ToolWorkspaceTab(string key, string title, LiveConnectionSession session, LiveToolSession tool)
            : base(
                key,
                title,
                session,
                new SolidColorBrush(
                    tool.Kind != LiveToolKind.Sftp
                        ? Color.FromRgb(43, 82, 105)
                        : Color.FromRgb(190, 139, 44)))
        {
            Tool = tool;
        }

        public LiveToolSession Tool { get; }
        public override bool CanClose => true;
    }

    public partial class SessionWorkspaceControl : UserControl
    {
        public static readonly DependencyProperty SessionsProperty =
            DependencyProperty.Register(
                nameof(Sessions),
                typeof(ObservableCollection<LiveConnectionSession>),
                typeof(SessionWorkspaceControl),
                new PropertyMetadata(null, SessionsChanged));

        private readonly HashSet<LiveConnectionSession> _observedSessions =
            new HashSet<LiveConnectionSession>();
        private Window? _hostWindow;
        private LiveToolSession? _pendingTool;
        private LiveConnectionSession? _pendingRdpSession;

        public SessionWorkspaceControl()
        {
            InitializeComponent();
            Tabs = new ObservableCollection<WorkspaceTab>();
            Loaded += Workspace_Loaded;
            Unloaded += Workspace_Unloaded;
        }

        public ObservableCollection<LiveConnectionSession>? Sessions
        {
            get => (ObservableCollection<LiveConnectionSession>?)GetValue(SessionsProperty);
            set => SetValue(SessionsProperty, value);
        }

        public ObservableCollection<WorkspaceTab> Tabs { get; }
        public event EventHandler? ActiveTabChanged;
        public bool HasActiveTab=>WorkspaceTabs.SelectedItem is WorkspaceTab;
        public string ActiveTabTitle=>(WorkspaceTabs.SelectedItem as WorkspaceTab)?.Title??"Активная вкладка";

        public void SelectTool(LiveToolSession tool)
        {
            if (tool == null)
            {
                return;
            }

            _pendingTool = tool;
            RebuildTabs();
            SelectPendingTool();
        }

        public void SelectRdp(LiveConnectionSession session)
        {
            _pendingRdpSession=session;
            RebuildTabs();
            SelectPendingRdp();
        }

        public void SetFocusMode(bool enabled)
        {
            WorkspaceTabs.ApplyTemplate();
            if(WorkspaceTabs.Template.FindName("WorkspaceHeaderPanel",WorkspaceTabs) is FrameworkElement header)
                header.Visibility=enabled?Visibility.Collapsed:Visibility.Visible;
            if(WorkspaceTabs.Template.FindName("PART_SelectedContentHost",WorkspaceTabs) is FrameworkElement content)
                content.Margin=enabled?new Thickness(0):new Thickness(10,0,10,8);
        }

        private static void SessionsChanged(DependencyObject dependencyObject, DependencyPropertyChangedEventArgs e)
        {
            var workspace = (SessionWorkspaceControl)dependencyObject;
            workspace.DetachSessions(e.OldValue as ObservableCollection<LiveConnectionSession>);
            workspace.AttachSessions(e.NewValue as ObservableCollection<LiveConnectionSession>);
            workspace.RebuildTabs();
        }

        private void Workspace_Loaded(object sender, RoutedEventArgs e)
        {
            _hostWindow = Window.GetWindow(this);
            AttachSessions(Sessions);
            RebuildTabs();
            SelectPendingTool();
            SelectPendingRdp();
        }

        private void Workspace_Unloaded(object sender, RoutedEventArgs e)
        {
            DetachSessions(Sessions);

            var sessions = Sessions?.ToArray() ?? Array.Empty<LiveConnectionSession>();
            var hostWindow = _hostWindow;
            Dispatcher.BeginInvoke(
                new Action(() =>
                {
                    if (hostWindow == null || !hostWindow.IsVisible)
                    {
                        EmbeddedWindowPresenter.RestoreWindows(sessions.SelectMany(session => session.Tools));
                    }
                }),
                DispatcherPriority.ContextIdle);
        }

        private void AttachSessions(ObservableCollection<LiveConnectionSession>? sessions)
        {
            if (sessions == null)
            {
                return;
            }

            sessions.CollectionChanged -= Sessions_CollectionChanged;
            sessions.CollectionChanged += Sessions_CollectionChanged;
            foreach (var session in sessions)
            {
                ObserveSession(session);
            }
        }

        private void DetachSessions(ObservableCollection<LiveConnectionSession>? sessions)
        {
            if (sessions != null)
            {
                sessions.CollectionChanged -= Sessions_CollectionChanged;
            }

            foreach (var session in _observedSessions.ToArray())
            {
                session.PropertyChanged -= Session_PropertyChanged;
                session.Tools.CollectionChanged -= Tools_CollectionChanged;
            }

            _observedSessions.Clear();
        }

        private void ObserveSession(LiveConnectionSession session)
        {
            if (session == null || !_observedSessions.Add(session))
            {
                return;
            }

            session.PropertyChanged += Session_PropertyChanged;
            session.Tools.CollectionChanged += Tools_CollectionChanged;
        }

        private void Sessions_CollectionChanged(object sender, NotifyCollectionChangedEventArgs e)
        {
            if (e.OldItems != null)
            {
                foreach (LiveConnectionSession session in e.OldItems)
                {
                    session.PropertyChanged -= Session_PropertyChanged;
                    session.Tools.CollectionChanged -= Tools_CollectionChanged;
                    _observedSessions.Remove(session);
                }
            }

            if (e.NewItems != null)
            {
                foreach (LiveConnectionSession session in e.NewItems)
                {
                    ObserveSession(session);
                }
            }

            RebuildTabs();
        }

        private void Session_PropertyChanged(object sender, PropertyChangedEventArgs e)
        {
            if (e.PropertyName == "EmbeddedRdp")
            {
                RebuildTabs();
            }
        }

        private void Tools_CollectionChanged(object sender, NotifyCollectionChangedEventArgs e)
        {
            RebuildTabs();
        }

        private void RebuildTabs()
        {
            var selectedKey = (WorkspaceTabs.SelectedItem as WorkspaceTab)?.Key;
            var nextTabs = new List<WorkspaceTab>();

            if (Sessions != null)
            {
                foreach (var session in Sessions)
                {
                    var profile = session.Profile;
                    var profileName = profile?.Name;
                    if (string.IsNullOrWhiteSpace(profileName))
                    {
                        profileName = "Профиль";
                    }

                    var profileKey = profile?.Id.ToString() ?? RuntimeHelpers.GetHashCode(session).ToString();

                    if(session.EmbeddedRdp!=null&&!session.EmbeddedRdp.IsClosed)
                    {
                        nextTabs.Add(
                            new RdpWorkspaceTab(
                                "rdp:" + profileKey,
                                profileName + " · RDP",
                                session));
                    }

                    foreach (var tool in session.Tools)
                    {
                        nextTabs.Add(
                            new ToolWorkspaceTab(
                                "tool:" + profileKey + ":" + tool.DisplayName,
                                profileName + " · " + tool.DisplayName,
                                session,
                                tool));
                    }
                }
            }

            Tabs.Clear();
            foreach (var tab in nextTabs)
            {
                Tabs.Add(tab);
            }

            WorkspaceTabs.SelectedItem =
                Tabs.FirstOrDefault(tab => tab.Key == selectedKey) ??
                Tabs.FirstOrDefault();

            SelectPendingTool();
            SelectPendingRdp();
        }

        private void SelectPendingTool()
        {
            if (_pendingTool == null)
            {
                return;
            }

            var tab = Tabs.OfType<ToolWorkspaceTab>()
                .FirstOrDefault(candidate => ReferenceEquals(candidate.Tool, _pendingTool));
            if (tab == null)
            {
                return;
            }

            WorkspaceTabs.SelectedItem = tab;
            WorkspaceTabs.UpdateLayout();
            ShowToast(tab.Tool.KindText + " открыт во вкладке «" + tab.Title + "»");
            _pendingTool = null;
        }

        private void ShowToast(string message)
        {
            ToastText.Text = message;
            ToastPanel.BeginAnimation(OpacityProperty, null);
            ToastPanel.Visibility = Visibility.Visible;

            var sequence = new DoubleAnimationUsingKeyFrames();
            sequence.KeyFrames.Add(new EasingDoubleKeyFrame(0, KeyTime.FromTimeSpan(TimeSpan.Zero)));
            sequence.KeyFrames.Add(new EasingDoubleKeyFrame(1, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(160))));
            sequence.KeyFrames.Add(new DiscreteDoubleKeyFrame(1, KeyTime.FromTimeSpan(TimeSpan.FromSeconds(2.2))));
            sequence.KeyFrames.Add(new EasingDoubleKeyFrame(0, KeyTime.FromTimeSpan(TimeSpan.FromSeconds(2.55))));
            sequence.Completed += delegate
            {
                ToastPanel.Visibility = Visibility.Collapsed;
            };
            ToastPanel.BeginAnimation(OpacityProperty, sequence);
        }

        private void SelectPendingRdp()
        {
            if(_pendingRdpSession==null)return;
            var tab=Tabs.OfType<RdpWorkspaceTab>().FirstOrDefault(candidate=>ReferenceEquals(candidate.Session,_pendingRdpSession));
            if(tab==null)return;
            WorkspaceTabs.SelectedItem=tab;WorkspaceTabs.UpdateLayout();
            ShowToast("RDP открыт во вкладке «"+tab.Title+"»");
            _pendingRdpSession=null;
        }

        private void CloseTab_Click(object sender, RoutedEventArgs e)
        {
            if ((sender as FrameworkElement)?.Tag is ToolWorkspaceTab tab)
            {
                tab.Tool.Close();
                e.Handled = true;
            }
            else if((sender as FrameworkElement)?.Tag is RdpWorkspaceTab rdpTab)
            {
                rdpTab.Session.CloseEmbeddedRdp();
                ShowToast("RDP-вкладка закрыта.");
                e.Handled=true;
            }
        }

        private void WorkspaceTabs_SelectionChanged(object sender,SelectionChangedEventArgs e)
        {
            ActiveTabChanged?.Invoke(this,EventArgs.Empty);
        }
    }
}
