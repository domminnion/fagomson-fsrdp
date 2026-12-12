using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// Initial program of the explicitly authenticated administrator RDP logon.
// No Explorer desktop, target-user authentication, password storage or manual command.
internal static class LegacyShadowBootstrap
{
    internal sealed record Hello(int SessionId, long LogonTime, string Sid);

    // StartProgram is an executable path, not our command-line transport. The
    // unique RDP working directory carries the non-secret connection identity.
    private static string[] InitialProgramArguments()
    {
        using var process = Process.GetCurrentProcess();
        if (WindowsLegacyShadowBridge.QueryProtocol(process.SessionId) != 2)
            throw new UnauthorizedAccessException("The initial Shadow program must run inside RDP.");
        var directory = WindowsLegacyShadowBridge.InitialWorkingDirectory(process.SessionId);
        if (!Path.IsPathFullyQualified(directory))
            throw new UnauthorizedAccessException("The RDP bootstrap working directory is missing.");
        var fullPath = Path.GetFullPath(directory).TrimEnd('\\');
        var parts = Path.GetFileName(fullPath).Split('-');
        if (parts.Length != 4 || parts[0] != "Bootstrap" ||
            !Guid.TryParseExact(parts[1], "N", out var connection) ||
            !int.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var parent) || parent <= 0 ||
            !long.TryParse(parts[3], NumberStyles.None, CultureInfo.InvariantCulture, out var started) || started <= 0)
            throw new UnauthorizedAccessException("Invalid RDP bootstrap working directory.");
        var expected = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Fagomson", "SSHServerManager", "ShadowConnections",
            "Bootstrap-" + connection.ToString("N") + "-" + parent.ToString(CultureInfo.InvariantCulture) +
            "-" + started.ToString(CultureInfo.InvariantCulture));
        if (!string.Equals(fullPath, Path.GetFullPath(expected), StringComparison.OrdinalIgnoreCase) ||
            !Directory.Exists(fullPath))
            throw new UnauthorizedAccessException("Unexpected RDP bootstrap directory.");
        WindowsLegacyShadowBridge.RequireBootstrapDirectory(fullPath);
        return new[] { "--bootstrap", "Fagomson.Shadow." + connection.ToString("N"),
            parent.ToString(CultureInfo.InvariantCulture), started.ToString(CultureInfo.InvariantCulture) };
    }

    internal static int Run(string[] args)
    {
        WindowsLegacyShadowBridge.HelperProgress("bootstrap-enter", args.Length);
        if (args.Length == 0) args = InitialProgramArguments();
        if (args.Length != 4 || args[0] != "--bootstrap" || !args[1].StartsWith("Fagomson.Shadow.", StringComparison.Ordinal) ||
            !Guid.TryParseExact(args[1]["Fagomson.Shadow.".Length..], "N", out _) ||
            !int.TryParse(args[2], NumberStyles.None, CultureInfo.InvariantCulture, out var parent) || parent <= 0 ||
            !long.TryParse(args[3], NumberStyles.None, CultureInfo.InvariantCulture, out var started) || started <= 0)
            throw new ArgumentException("Invalid bootstrap startup arguments; count=" + args.Length);
        WindowsLegacyShadowBridge.HelperProgress("bootstrap-context-ready", args.Length);
        var text = new TextBlock
        {
            Text = WindowsLegacyShadowBridge.T("Подключаем выбранный Shadow-сеанс...", "Connecting the selected Shadow session..."),
            FontSize = 24, Foreground = Brushes.White, TextWrapping = TextWrapping.Wrap,
            HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(32)
        };
        var window = new Window
        {
            Title = "Shadow", WindowStyle = WindowStyle.None, WindowState = WindowState.Maximized,
            Background = new SolidColorBrush(Color.FromRgb(21, 83, 111)), Content = text
        };
        var application = new Application { ShutdownMode = ShutdownMode.OnMainWindowClose };
        var result = 0;
        using var cancellation = new CancellationTokenSource();
        window.Closed += (_, _) => cancellation.Cancel();
        window.Loaded += async (_, _) =>
        {
            try
            {
                using var pipe = new NamedPipeClientStream(".", args[1] + ".bootstrap", PipeDirection.InOut, PipeOptions.Asynchronous);
                await pipe.ConnectAsync(20000, cancellation.Token);
                WindowsLegacyShadowBridge.HelperProgress("bootstrap-pipe-connected");
                if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out var server) ||
                    server != parent || !WindowsLegacyShadowBridge.IsAlive(parent, started))
                    throw new UnauthorizedAccessException("Unexpected legacy Shadow controller.");
                using var process = Process.GetCurrentProcess();
                using var identity = WindowsIdentity.GetCurrent();
                var own = WindowsLegacyShadowBridge.ReadSessions().Single(item => item.Id == process.SessionId);
                if (own.Protocol != 2 || own.State != 0 || own.LogonTime <= 0 || own.Sid != identity.User?.Value)
                    throw new UnauthorizedAccessException("Expected an authenticated administrator RDP session.");
                await WindowsLegacyShadowBridge.Send(pipe, new Hello(own.Id, own.LogonTime, own.Sid), cancellation.Token);
                WindowsLegacyShadowBridge.HelperProgress("bootstrap-identity-sent");
                using var bindTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation.Token);
                bindTimeout.CancelAfter(TimeSpan.FromSeconds(30));
                var job = await WindowsLegacyShadowBridge.Receive<WindowsLegacyShadowBridge.Job>(pipe, bindTimeout.Token);
                if (job.ParentPid != parent || job.ParentStarted != started || job.ActorSid != own.Sid ||
                    job.HelperSession != own.Id || job.HelperLogon != own.LogonTime ||
                    own.Id == job.OriginSession || own.Id == job.Target.WtsId)
                    throw new UnauthorizedAccessException("Legacy bootstrap job identity changed.");
                WindowsLegacyShadowBridge.HelperProgress("bootstrap-job-bound");
                window.Title = "Shadow: " + job.UserName;
                while (WindowsLegacyShadowBridge.IsAlive(parent, started))
                {
                    using var heartbeat = CancellationTokenSource.CreateLinkedTokenSource(cancellation.Token);
                    heartbeat.CancelAfter(TimeSpan.FromSeconds(20));
                    var notice = await WindowsLegacyShadowBridge.Receive<WindowsLegacyShadowBridge.Notice>(pipe, heartbeat.Token);
                    if (notice.State == "error") throw new IOException(notice.Error);
                    if (notice.State == "ended")
                    {
                        WindowsLegacyShadowBridge.HelperProgress("bootstrap-ended");
                        break;
                    }
                    text.Text = notice.State == "shadowing"
                        ? WindowsLegacyShadowBridge.T("Shadow активен. Возврат: Ctrl+Shift+F12.", "Shadow is active. Return: Ctrl+Shift+F12.")
                        : WindowsLegacyShadowBridge.T("Windows запускает захват выбранного сеанса...", "Windows is starting the selected session capture...");
                }
            }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
            catch (Exception error)
            {
                result = 1;
                WindowsLegacyShadowBridge.HelperFailure(error, "bootstrap");
                MessageBox.Show(window, error.Message, "Shadow Windows 7", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            finally { window.Close(); }
        };
        application.Run(window);
        return result;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(IntPtr pipe, out uint pid);
}
