using System.Text.RegularExpressions;

namespace Fagomson.RdpOverSsh.Services;

internal enum SshImplementation { Disconnected, Unknown, Other, Bitvise, Dropbear, RouterOs, OpenSsh }
internal enum OpenSshUpdateState { Checking, Unsupported, NeedsAdmin, Ready }

internal sealed class OpenSshCapabilities
{
    internal static readonly OpenSshCapabilities Disconnected = new(SshImplementation.Disconnected);
    internal OpenSshCapabilities(SshImplementation implementation) => Implementation = implementation;
    internal SshImplementation Implementation { get; }
    internal bool CanManage => Implementation == SshImplementation.OpenSsh;
    internal OpenSshUpdateState Update { get; private set; } = OpenSshUpdateState.Checking;
    internal bool CanUpdate => CanManage && Update == OpenSshUpdateState.Ready;

    internal static SshImplementation Identify(string? banner, bool routerOs)
    {
        if (routerOs) return SshImplementation.RouterOs;
        var match = Regex.Match(banner ?? "", @"\ASSH-(?:2\.0|1\.99)-(?<software>[!-~]+)(?: [^\r\n]*)?\z");
        if (!match.Success) return SshImplementation.Unknown;
        var software = match.Groups["software"].Value;
        if (Regex.IsMatch(software, @"\AOpenSSH(?:_for_Windows)?_[0-9]+(?:\.[0-9]+)+(?:p[0-9]+)?(?:[-_+.][a-zA-Z0-9._+-]+)?\z", RegexOptions.CultureInvariant))
            return SshImplementation.OpenSsh;
        if (Regex.IsMatch(software, @"\Adropbear(?:[_-]|$)", RegexOptions.IgnoreCase)) return SshImplementation.Dropbear;
        if (Regex.IsMatch(software, @"\A(?:Bitvise|BvSshServer|WinSSHD)(?:[-_./0-9]|$)", RegexOptions.IgnoreCase)) return SshImplementation.Bitvise;
        if (Regex.IsMatch(banner!, @"\ASSH-2\.0-[0-9.]+ FlowSsh: Bitvise SSH Server\b", RegexOptions.IgnoreCase)) return SshImplementation.Bitvise;
        if (Regex.IsMatch(software, @"\A(?:dropbear|ROSSSH|MikroTik|Bitvise|BvSshServer|mod_sftp|libssh|paramiko|AsyncSSH)(?:[-_./0-9]|$)", RegexOptions.IgnoreCase))
            return SshImplementation.Other;
        return SshImplementation.Unknown;
    }

    private int _probeRevision;
    internal int BeginProbe() => Interlocked.Increment(ref _probeRevision);

    internal OpenSshUpdateState FinishProbe(int revision, string? marker)
    {
        var state = marker switch
        {
            "ready" => OpenSshUpdateState.Ready,
            "admin" => OpenSshUpdateState.NeedsAdmin,
            _ => OpenSshUpdateState.Unsupported
        };
        if (revision == Volatile.Read(ref _probeRevision)) Update = state;
        return state;
    }

    internal string Reason(bool update)
    {
        string T(string ru, string en) => LocalizationService.IsEnglish ? en : ru;
        if (Implementation == SshImplementation.Disconnected)
            return T("Подключитесь по SSH для определения сервера.", "Connect via SSH to identify the server.");
        if (Implementation != SshImplementation.Unknown && !CanManage)
            return T("Доступно только для OpenSSH. Это подключение использует другой SSH-сервер.", "Only available for OpenSSH. This connection uses another SSH server.");
        if (!CanManage)
            return T("Реализацию SSH-сервера подтвердить не удалось.", "The SSH server implementation could not be verified.");
        if (!update) return T("Управление ключами и политикой входа OpenSSH.", "Manage OpenSSH keys and sign-in policy.");
        return Update switch
        {
            OpenSshUpdateState.Ready => T("Показать план обновления OpenSSH.", "Show the OpenSSH update plan."),
            OpenSshUpdateState.Checking => T("Проверяем установку OpenSSH и права пользователя.", "Checking the OpenSSH installation and account privileges."),
            OpenSshUpdateState.NeedsAdmin => T("Для обновления нужны права администратора. На Linux права sudo можно подтвердить кнопкой «Проверить» в окне доступа SSH.", "Updating requires administrative rights. On Linux, confirm sudo using Check in the SSH access window."),
            _ => T("Способ обновления активного OpenSSH не подтверждён или не поддерживается.", "The active OpenSSH update method is unverified or unsupported.")
        };
    }

    internal void Require(bool update = false)
    {
        if (!(update ? CanUpdate : CanManage)) throw new InvalidOperationException(Reason(update));
    }
}
