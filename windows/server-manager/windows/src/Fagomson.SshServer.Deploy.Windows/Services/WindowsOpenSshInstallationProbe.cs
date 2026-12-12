using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal enum OpenSshInstallationKind { Absent, ManagedOpenSsh, ExternalOpenSsh, Incomplete, OtherService, Unverified }
internal sealed record OpenSshInstallationState(OpenSshInstallationKind Kind, int? ConfiguredPort,
    string ServicePath, string Source, string Diagnostic)
{
    // Incomplete or foreign registrations must not open the clean-install wizard.
    public bool IsDetected => Kind != OpenSshInstallationKind.Absent;
    public bool CanManage => Kind is OpenSshInstallationKind.ManagedOpenSsh or OpenSshInstallationKind.ExternalOpenSsh;
    public bool IsManagedByDeploy => Kind == OpenSshInstallationKind.ManagedOpenSsh;
    public bool CanDeploy => Kind == OpenSshInstallationKind.Absent;
}

internal static class WindowsOpenSshInstallationProbe
{
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    public static OpenSshInstallationState Inspect()
    {
        var command = ReadServiceCommand();
        if (command is null)
        {
            var remnants = new[]
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"OpenSSH\sshd.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"OpenSSH\sshd.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"ssh\sshd_config")
            };
            var existing = remnants.Where(Exists).ToArray();
            if (existing.Length > 0)
                return new(OpenSshInstallationKind.Incomplete, null, "", "files-without-service", T(
                    "Служба sshd отсутствует, но найдены серверные файлы или конфигурация. Это не действующая установка. Остатки автоматически не изменяются: ",
                    "The sshd service is absent, but server files or configuration remain. This is not a registered installation. No remnants are changed automatically: ") +
                    string.Join("; ", existing));
            return new(OpenSshInstallationKind.Absent, null, "", "SCM", "");
        }

        var executable = ParseExecutable(command);
        if (executable is null)
            return new(OpenSshInstallationKind.Unverified, null, "", "SCM", T(
                "Служба sshd зарегистрирована, но путь исполняемого файла неоднозначен. Управление отключено; служба не изменяется.",
                "The sshd service is registered, but its executable path is ambiguous. Management is disabled; the service is unchanged."));
        if (!Exists(executable))
            return new(OpenSshInstallationKind.Incomplete, null, executable, "SCM", T(
                "Служба sshd зарегистрирована, но её исполняемый файл отсутствует: ",
                "The sshd service is registered, but its executable is missing: ") + executable);
        var version = FileVersionInfo.GetVersionInfo(executable);
        var product = ((version.ProductName ?? "") + " " + (version.FileDescription ?? "")).Trim();
        var serverFile = Path.GetFileName(executable).Equals("sshd.exe", StringComparison.OrdinalIgnoreCase);
        var serverIdentity = string.IsNullOrWhiteSpace(version.OriginalFilename) ||
            Path.GetFileName(version.OriginalFilename.TrimEnd('\0')).Equals("sshd.exe", StringComparison.OrdinalIgnoreCase);
        if (!serverFile || !serverIdentity || !product.Contains("OpenSSH", StringComparison.OrdinalIgnoreCase))
            return new(product.Length == 0 ? OpenSshInstallationKind.Unverified : OpenSshInstallationKind.OtherService,
                null, executable, "SCM", T(
                    "Имя службы sshd занято, но файл не подтверждён как OpenSSH Server. Менеджер не управляет этой службой. Файл: ",
                    "The sshd service name is in use, but the file is not confirmed as OpenSSH Server. The manager will not manage this service. File: ") +
                    executable + (product.Length == 0 ? "" : Environment.NewLine + product));

        // Metadata identifies the product, not a cryptographic trust verdict. Never execute an unknown binary.
        var kind = OpenSshInstallationKind.ExternalOpenSsh;
        int? port = null;
        var source = "SCM + OpenSSH file metadata";
        try
        {
            var legacy = WindowsOpenSshDeploymentService.InspectExistingOpenSsh();
            port = legacy.ConfiguredPort;
            var legacyPath = string.IsNullOrWhiteSpace(legacy.ServicePath) ? null : ParseExecutable(legacy.ServicePath);
            if (legacy.IsManagedByDeploy && legacyPath is not null &&
                executable.Equals(legacyPath, StringComparison.OrdinalIgnoreCase))
                kind = OpenSshInstallationKind.ManagedOpenSsh;
            if (!string.IsNullOrWhiteSpace(legacy.Source)) source = legacy.Source;
        }
        catch { /* Optional deployment metadata is not a service-presence requirement. */ }
        return new(kind, port, executable, source, "");
    }

    public static bool? ReadPasswordAuthentication(OpenSshInstallationState state)
    {
        if (!state.CanManage) return null;
        try { return WindowsSshPortChangeService.InspectPasswordAuthentication(); }
        catch { return null; }
    }

    private static bool Exists(string path)
    {
        try { _ = File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
        // Access denied / unreadable state is not absence.
    }

    private static string? ParseExecutable(string command)
    {
        var text = Environment.ExpandEnvironmentVariables(command).Trim();
        string path;
        if (text.StartsWith('"'))
        {
            var end = text.IndexOf('"', 1);
            if (end < 0) return null;
            path = text[1..end];
        }
        else
        {
            var match = Regex.Match(text, @"^(.+?\.exe)(?:\s|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            if (!match.Success) return null;
            path = match.Groups[1].Value;
            // Do not mistake an existing unquoted-path prefix executable for the intended binary.
            for (var index = path.IndexOf(' '); index >= 0; index = path.IndexOf(' ', index + 1))
                if (Exists(path[..index] + ".exe")) return null;
        }
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal)) return null;
        return Path.GetFullPath(path);
    }

    private static string? ReadServiceCommand()
    {
        var manager = OpenSCManager(null, null, 1);
        if (manager == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var service = OpenService(manager, "sshd", 1);
            if (service == IntPtr.Zero)
            {
                var error = Marshal.GetLastWin32Error();
                if (error == 1060) return null;
                throw new Win32Exception(error);
            }
            try
            {
                if (!QueryServiceConfig(service, IntPtr.Zero, 0, out var needed) &&
                    Marshal.GetLastWin32Error() != 122)
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (needed < Marshal.SizeOf<ServiceConfig>() || needed > 1024 * 1024)
                    throw new InvalidOperationException("Unexpected service configuration size.");
                var buffer = Marshal.AllocHGlobal((int)needed);
                try
                {
                    if (!QueryServiceConfig(service, buffer, needed, out _))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    var config = Marshal.PtrToStructure<ServiceConfig>(buffer);
                    return Marshal.PtrToStringUni(config.BinaryPath)
                        ?? throw new InvalidOperationException("The sshd service executable path is unavailable.");
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceConfig
    {
        public uint ServiceType, StartType, ErrorControl;
        public IntPtr BinaryPath, LoadOrderGroup;
        public uint TagId;
        public IntPtr Dependencies, ServiceStartName, DisplayName;
    }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfig(IntPtr service, IntPtr config, uint size, out uint needed);
    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);
}
