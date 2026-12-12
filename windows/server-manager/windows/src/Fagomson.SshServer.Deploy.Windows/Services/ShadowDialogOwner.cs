using System.Windows;
using System.Windows.Interop;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static class ShadowDialogOwner
{
    private static bool Usable(Window? window) => window is not null && window.IsLoaded && window.IsVisible &&
        !window.Dispatcher.HasShutdownStarted && !window.Dispatcher.HasShutdownFinished &&
        new WindowInteropHelper(window).Handle != IntPtr.Zero;

    internal static Window? Resolve(Window? preferred)
    {
        if (Usable(preferred)) return preferred;
        var application = Application.Current;
        if (application is null || application.Dispatcher.HasShutdownStarted || !application.Dispatcher.CheckAccess()) return null;
        if (Usable(application.MainWindow)) return application.MainWindow;
        return application.Windows.Cast<Window>().FirstOrDefault(Usable);
    }

    internal static bool Assign(Window dialog, Window? preferred)
    {
        var owner = Resolve(preferred);
        if (owner is null || ReferenceEquals(owner, dialog)) return false;
        dialog.Owner = owner;
        return true;
    }
}
