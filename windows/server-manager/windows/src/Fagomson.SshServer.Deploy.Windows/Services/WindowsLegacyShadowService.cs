using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// Legacy WTS shadow follows the server policy; it has no per-call
// view-only or consent switches. Never silently change policy to emulate them.
internal static class WindowsLegacyShadowService
{
    internal static bool IsLegacy => Environment.OSVersion.Version < new Version(6, 3);
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);
    internal static bool CallerIsRdp() => WindowsLegacyShadowBridge.QueryProtocol(System.Diagnostics.Process.GetCurrentProcess().SessionId) == 2;
    internal static string BlockReason(bool allowBridge = true)
    {
        if (Environment.OSVersion.Version < new Version(6, 1))
            return T("Эта версия Windows не поддерживается менеджером.", "This Windows version is not supported by the manager.");
        using var key = Registry.LocalMachine.OpenSubKey(WindowsShadowPolicyService.PolicyPath);
        if (key?.GetValue("fServerEnableRDP8") is int enabled && enabled != 0)
            return T("Включён RDP 8.0: старый shadow Windows 7 несовместим с этим режимом. Менеджер не отключает его автоматически.",
                "RDP 8.0 is enabled: Windows 7 legacy shadow is incompatible with this mode. The manager does not disable it automatically.");
        if (!CallerIsRdp())
        {
            if (allowBridge) return WindowsLegacyShadowBridge.Availability();
            return T("В Windows 7 откройте панель внутри своего RDP-сеанса администратора. Из консоли VM или SSH старый shadow не запускается.",
                "On Windows 7 open the panel inside your administrator RDP session. Legacy shadow cannot start from the VM console or SSH.");
        }
        return "";
    }
    internal static WindowsSessionShadowService.Capability Evaluate(
        WindowsSessionShadowService.Capability basic, int? policy)
    {
        if (!basic.CanView) return basic;
        var nativeView = policy is 3 or 4;
        var managedView = !nativeView && basic.CanControl &&
            WindowsLegacyShadowBridge.Availability().Length == 0;
        return new(nativeView || managedView, !nativeView && basic.CanControl, basic.CanSkipConsent,
            WindowsShadowPolicyService.Describe(policy) + ". " + (managedView ? T(
                "Windows 7: просмотр через бридж не передаёт мышь, клавиатуру и буфер обмена администратора. Пользователь продолжает работать. Ограничение ввода выполняет менеджер, общая политика Windows не меняется.",
                "Windows 7: bridge viewing does not forward the administrator's mouse, keyboard or clipboard. The user keeps working. Input is restricted by the manager; the shared Windows policy is unchanged.") : T(
                "Windows 7 использует режим политики: для просмотра без управления выберите «Только просмотр» в настройках. Возврат в свой сеанс: Ctrl+Shift+F12.",
                "Windows 7 follows the policy mode: choose View only in settings for read-only access. Return to your session: Ctrl+Shift+F12.")));
    }
    internal static void Start(int sessionId, bool control, bool noConsent, int? policy)
    {
        if (sessionId <= 0) throw new ArgumentOutOfRangeException(nameof(sessionId));
        var blocked = BlockReason(false);
        if (blocked.Length != 0) throw new InvalidOperationException(blocked);
        if (policy is 0 || !WindowsShadowPolicyService.IsValid(policy) ||
            control != (policy is null or 1 or 2) || noConsent != (policy is 2 or 4))
            throw new InvalidOperationException(T("Режим shadow изменился. Обновите состояние и проверьте выбранную политику.",
                "Shadow mode changed. Refresh the state and check the policy."));
        // The Windows 7 shadow.exe imports this legacy entry point. The newer
        // WTS remote-control entry point can return ERROR_CALL_NOT_IMPLEMENTED.
        // Keep this adapter isolated from the Windows 10/11 Shadow path.
        if (!WinStationShadow(IntPtr.Zero, "localhost", sessionId, 0x7B, 3))
        {
            var code = Marshal.GetLastWin32Error();
            throw new InvalidOperationException(T("Windows не смогла запустить shadow. Код ", "Windows could not start shadow. Code ") +
                code + ": " + new Win32Exception(code).Message);
        }
    }
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("winsta.dll", EntryPoint = "WinStationShadow", ExactSpelling = true,
        CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool WinStationShadow(IntPtr serverHandle, string targetServer,
        int targetSession, byte hotkey, ushort modifiers);
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSQuerySessionInformationW(IntPtr server, int session, int info, out IntPtr buffer, out int bytes);
    [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(IntPtr buffer);
}
