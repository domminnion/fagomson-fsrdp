using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Models;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static class WindowsSessionShadowService
{
    internal sealed record Capability(bool CanView, bool CanControl, bool CanSkipConsent, string Reason);
    private static string ClientPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "mstsc.exe");

    internal static string BackendBlockReason()
    {
        if (WindowsLegacyShadowService.IsLegacy) return WindowsLegacyShadowService.BlockReason();
        if (!File.Exists(ClientPath))
            return DeployLanguage.Text("Клиент Windows RDP не найден.", "Windows RDP client was not found.");
        var version = FileVersionInfo.GetVersionInfo(ClientPath);
        if (version.FileMajorPart < 6 || version.FileMajorPart == 6 && version.FileMinorPart < 3 ||
            Environment.OSVersion.Version < new Version(6, 3))
            return DeployLanguage.Text(
                "Современный механизм shadow здесь недоступен. Для Windows 7 нужен отдельный совместимый механизм; изменение политики это не исправляет.",
                "The modern shadow backend is unavailable here. Windows 7 needs a separate compatible backend; changing policy cannot fix this.");
        return "";
    }

    internal static Capability Inspect(WindowsSessionEntry? session)
    {
        if (session is null) return Denied(
            "Выберите активный сеанс RDP или локальной консоли, чтобы просмотреть его или управлять им.",
            "Select an active RDP or local console session to view or control it.");
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                return Denied("Нужны права администратора.", "Administrator rights are required.");
            WindowsManagerOwnership.RequireAccountAccess(session.Sid);
            var policy = WindowsShadowPolicyService.ReadEffectiveValue();
            var capability = EvaluateSession(session, policy);
            if (!capability.CanView && !capability.CanControl) return capability;
            var blocked = BackendBlockReason();
            if (blocked.Length != 0) return new Capability(false, false, false, blocked);
            return WindowsLegacyShadowService.IsLegacy ? WindowsLegacyShadowService.Evaluate(capability, policy) : capability;
        }
        catch (Exception error)
        {
            return new Capability(false, false, false, DeployLanguage.Text(
                "Не удалось прочитать правила shadow: ", "Could not read shadow rules: ") + error.Message);
        }
    }

    // Pure guards are covered without opening or controlling another user's desktop.
    internal static Capability EvaluateSession(WindowsSessionEntry session, int? policy)
    {
        if (session.Current) return Denied("Это сеанс самого менеджера. Выберите другой активный пользовательский сеанс.", "This is the manager's own session. Select another active user session.");
        if (session.WtsId is not > 0 || session.Kind is not ("RDP" or "Локальный" or "Local") || session.Disconnected ||
            session.Current || session.State is not ("Активен" or "Active") || session.LogonTime <= 0 || string.IsNullOrWhiteSpace(session.Sid))
            return Denied("Нужен другой активный сеанс RDP или локальной консоли с подтверждённым владельцем.",
                "An active non-current RDP or local console session with a verified owner is required.");
        if (policy == 0) return Denied("Просмотр и управление запрещены политикой Windows.", "Windows policy disables shadowing.");
        if (policy.HasValue && policy.Value is < 0 or > 4)
            return Denied("Не удалось определить правила shadow.", "Unknown shadow policy.");
        return new Capability(true, policy is not (3 or 4), policy is 2 or 4,
            WindowsShadowPolicyService.Describe(policy) + ". " + DeployLanguage.Text(
                "Фактическую доступность покажет подключение Windows.",
                "Actual availability is determined by the Windows connection."));
    }

    private static Capability Denied(string ru, string en) => new(false, false, false, DeployLanguage.Text(ru, en));

    internal static string BuildArguments(int sessionId, bool control, bool noConsent)
    {
        if (sessionId <= 0) throw new ArgumentOutOfRangeException(nameof(sessionId));
        return "/v:localhost /shadow:" + sessionId + (control ? " /control" : "") + (noConsent ? " /noConsentPrompt" : "");
    }

    internal static void Start(string userName, string expectedSid, WindowsSessionEntry selected,
        bool control, bool noConsent)
    {
        var current = ValidateTarget(userName, expectedSid, selected, control, noConsent);
        if (WindowsLegacyShadowService.IsLegacy)
        {
            if (!WindowsLegacyShadowService.CallerIsRdp() ||
                !control && WindowsShadowPolicyService.ReadEffectiveValue() is not (3 or 4))
            {
                var owner = System.Windows.Application.Current?.Windows.Cast<System.Windows.Window>().FirstOrDefault(window => window.IsActive);
                WindowsLegacyShadowWorkspace.Open(owner,
                    WindowsLegacyShadowBridge.CreateJob(userName, expectedSid, current, control, noConsent));
                WindowsManagerAudit.Write("session.shadow.bridge", "requested;non-modal;parallel=" + WindowsManagerSettingsStore.Current.ShadowParallelSessions);
                return;
            }
            WindowsLegacyShadowService.Start(current.WtsId!.Value, control, noConsent, WindowsShadowPolicyService.ReadEffectiveValue());
            WindowsManagerAudit.Write(control ? "session.shadow.control.legacy" : "session.shadow.view.legacy", "launched");
            return;
        }
        var arguments = BuildArguments(current.WtsId!.Value, control, noConsent);
        var process = Process.Start(new ProcessStartInfo(ClientPath, arguments) { UseShellExecute = true })
            ?? throw new InvalidOperationException("Не удалось открыть клиент shadow.");
        process.Dispose();
        WindowsManagerAudit.Write(control ? "session.shadow.control" : "session.shadow.view", "launched");
    }
    internal static WindowsSessionEntry ValidateTarget(string userName, string expectedSid, WindowsSessionEntry selected,
        bool control, bool noConsent)
    {
        if (!Environment.UserInteractive)
            throw new InvalidOperationException("Shadow запускается из интерактивной панели администратора, не из SSH.");
        WindowsUserAccountActions.RequireTarget(userName, expectedSid, false);
        var snapshot = WindowsUserSessionService.Capture(WindowsAccountService.GetLocalAccounts());
        var current = snapshot.Users.TryGetValue(expectedSid, out var activity)
            ? activity.Sessions.SingleOrDefault(item => item.Id == selected.Id) : null;
        if (current is null || current.WtsId != selected.WtsId || current.LogonTime != selected.LogonTime)
            throw new InvalidOperationException(DeployLanguage.Text(
                "Исходный сеанс завершился или изменился. Обновите список в панели администратора и выберите активный сеанс заново. Другой сеанс того же пользователя автоматически не подставляется.",
                "The original session ended or changed. Refresh the administrator panel and select the active session again. Another logon of the same user is not selected automatically."));
        var capability = Inspect(current);
        if ((control ? !capability.CanControl : !capability.CanView) || noConsent && !capability.CanSkipConsent)
            throw new InvalidOperationException(capability.Reason);
        return current;
    }

    // The verified bridge worker follows the native policy, while the manager
    // independently keeps a viewing transport unable to accept operator input.
    // Never call Start here: that would recursively create another bridge.
    internal static void StartLegacyBridgeWorker(WindowsLegacyShadowBridge.Job job)
    {
        var current = ValidateTarget(job.UserName, job.TargetSid, job.Target, job.Control, job.NoConsent);
        var policy = WindowsShadowPolicyService.ReadEffectiveValue();
        var nativeControl = policy is null or 1 or 2;
        if (job.Control && !nativeControl)
            throw new InvalidOperationException(WindowsShadowPolicyService.Describe(policy));
        WindowsLegacyShadowService.Start(current.WtsId!.Value, nativeControl, job.NoConsent, policy);
        WindowsManagerAudit.Write(job.Control ? "session.shadow.control.legacy" : "session.shadow.view.legacy",
            job.Control ? "launched;verified-bridge;operator-input-enabled" :
                "launched;verified-bridge;manager-restricts-operator-input");
    }

    internal static Process StartModernClient(string userName, string expectedSid, WindowsSessionEntry selected,
        bool control, bool noConsent, bool hosted)
    {
        if (WindowsLegacyShadowService.IsLegacy)
            throw new InvalidOperationException("The legacy Shadow backend cannot be embedded.");
        var current = ValidateTarget(userName, expectedSid, selected, control, noConsent);
        var process = Process.Start(new ProcessStartInfo(ClientPath,
            BuildArguments(current.WtsId!.Value, control, noConsent))
        {
            UseShellExecute = false,
            WindowStyle = hosted ? ProcessWindowStyle.Minimized : ProcessWindowStyle.Normal
        }) ?? throw new InvalidOperationException("Could not start the Shadow client.");
        // Retain the original process handle; cleanup never reopens a recycled PID.
        _ = process.Handle;
        return process;
    }

}
