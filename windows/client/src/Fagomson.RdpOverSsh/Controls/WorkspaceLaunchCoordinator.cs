using System.Linq;
using System.Windows;
using System.Windows.Controls;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh.Controls
{
    public static class WorkspaceLaunchCoordinator
    {
        public static void RouteTool(LiveToolSession tool)
        {
            var application = Application.Current;
            var mainWindow = application?.MainWindow;
            if (application == null || mainWindow == null)
            {
                return;
            }

            var sessionsButton = mainWindow.FindName("SessionsButton") as Button;
            if (sessionsButton == null ||
                sessionsButton.Visibility != Visibility.Visible ||
                !sessionsButton.IsEnabled)
            {
                return;
            }

            var manager = application.Windows
                .OfType<ConnectionManagerWindow>()
                .FirstOrDefault();

            if (manager == null)
            {
                sessionsButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                manager = application.Windows
                    .OfType<ConnectionManagerWindow>()
                    .FirstOrDefault();
            }

            if (manager == null)
            {
                return;
            }

            if (tool.Window is SftpWindow files)
                EmbeddedWindowPresenter.EmbedSftp(tool, files, manager);
            else
                EmbeddedWindowPresenter.PrepareForEmbedding(tool);
            manager.WindowState = WindowState.Maximized;
            if (!manager.IsVisible)
            {
                manager.Show();
            }

            manager.SelectTool(tool);
            if (!manager.IsActive) manager.Activate();
        }

        public static void RouteRdp(LiveConnectionSession session)
        {
            var application=Application.Current;
            var mainWindow=application?.MainWindow;
            if(application==null||mainWindow==null)return;
            var sessionsButton=mainWindow.FindName("SessionsButton") as Button;
            if(sessionsButton==null||sessionsButton.Visibility!=Visibility.Visible||!sessionsButton.IsEnabled)return;
            var manager=application.Windows.OfType<ConnectionManagerWindow>().FirstOrDefault();
            if(manager==null)
            {
                sessionsButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                manager=application.Windows.OfType<ConnectionManagerWindow>().FirstOrDefault();
            }
            if(manager==null)return;
            manager.WindowState=WindowState.Maximized;
            if(!manager.IsVisible)manager.Show();
            manager.SelectRdp(session);manager.Activate();
        }
    }
}
