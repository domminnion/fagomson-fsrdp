using System.IO;
using System.Text.RegularExpressions;
using Fagomson.RdpOverSsh.Models;
using Renci.SshNet.Common;

namespace Fagomson.RdpOverSsh.Services;

// Bitvise GlobalAuthMethod: disabled (1), Windows (2), virtual (3), both (4).
internal sealed class BitvisePasswordPolicy(string instance, int accountKind, int password, int interactive)
{
    internal string Instance => instance;
    internal int AccountKind => accountKind;
    internal int Password => password;
    internal int Interactive => interactive;
    internal bool AllowsPassword => password == accountKind || password == 4;
    internal bool AnyPassword => password != 1 || interactive != 1;

    internal BitvisePasswordPolicy WithPassword(bool enable) => enable
        ? new(instance, accountKind, password == 1 ? accountKind : AllowsPassword ? password : 4, interactive)
        : new(instance, accountKind, 1, 1);

    internal bool Matches(BitvisePasswordPolicy other) => instance == other.Instance &&
        accountKind == other.AccountKind && password == other.Password && interactive == other.Interactive;
}

public sealed partial class SshAccessManagerService
{
    private static string BvText(string ru, string en) => ServerMaintenanceService.Text(ru, en);

    internal Task<BitvisePasswordPolicy> InspectBitvisePolicyAsync(CancellationToken token) =>
        RunBitvisePolicyAsync(null, null, token);

    private async Task<BitvisePasswordPolicy> RunBitvisePolicyAsync(BitvisePasswordPolicy? expected,
        BitvisePasswordPolicy? requested, CancellationToken token)
    {
        RequireNativeConnection();
        if (Implementation != SshImplementation.Bitvise) throw new InvalidOperationException("Bitvise SSH Server required.");
        using var stream = typeof(SshAccessManagerService).Assembly.GetManifestResourceStream("FSRDP.Maintenance.bitvise-password.ps1")
            ?? throw new InvalidOperationException("Missing Bitvise policy script.");
        using var reader = new StreamReader(stream);
        var parameters = expected == null || requested == null ? "$write=$false" :
            $"$write=$true; $expectedId='{expected.Instance}'; $expectedKind={expected.AccountKind}; " +
            $"$oldP={expected.Password}; $oldK={expected.Interactive}; $newP={requested.Password}; $newK={requested.Interactive}";
        // Bitvise may keep stdin open for the lifetime of the exec channel.
        var command = MaintenanceEncodedCommand(parameters + "\n" + reader.ReadToEnd().Replace("\r\n", "\n"));
        if (command.Length > 8191)
            throw new InvalidOperationException(BvText("Команда настройки Bitvise превышает ограничение Windows.",
                "The Bitvise configuration command exceeds the Windows command-line limit."));
        SshCommandExecutionResult result;
        var timeout=AccessCommandTimeout(TimeSpan.FromSeconds(15));
        try
        {
            result = await ExecuteAccessCommandAsync(command,timeout,token);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (Exception ex) when (ex is SshOperationTimeoutException || ex is TimeoutException)
        {
            throw new InvalidOperationException(BvText("Bitvise не ответил на запрос политики вовремя. Нажмите «Проверить», чтобы заново прочитать настройки.",
                "Bitvise did not respond to the policy request in time. Click Check to read the settings again."), ex);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(BvText("Не удалось выполнить команду в SSH-сеансе Bitvise. Проверьте подключение и разрешение на запуск PowerShell.",
                "The command could not run in this Bitvise SSH session. Check the connection and permission to run PowerShell."), ex);
        }
        RequireNativeConnection();
        var output = result.Output.Trim();
        var match = Regex.Match(output, @"\AFSRDP-BV:([A-Za-z0-9+/]{1,512}={0,2}),([23]),([1-4]),([1-4])\z");
        if (result.Success && match.Success)
            return new(match.Groups[1].Value, int.Parse(match.Groups[2].Value), int.Parse(match.Groups[3].Value), int.Parse(match.Groups[4].Value));
        if (output == "FSRDP-BV-ERROR:STALE") throw new InvalidOperationException(BvText(
            "Настройки Bitvise уже изменились. Обновите состояние и проверьте выбор.", "Bitvise settings changed. Refresh and review the policy."));
        if (output == "FSRDP-BV-ERROR:CLUSTER") throw new InvalidOperationException(BvText(
            "Этот экземпляр синхронизирует настройки с другими серверами. Измените политику в панели Bitvise.",
            "This instance synchronizes settings with other servers. Change the policy in the Bitvise control panel."));
        if (output == "FSRDP-BV-ERROR:INSTANCE" || output == "FSRDP-BV-ERROR:ACCOUNT") throw new InvalidOperationException(BvText(
            "Bitvise не подтвердил экземпляр сервера или тип учётной записи.", "Bitvise could not identify the instance or account type."));
        if (output == "FSRDP-BV-ERROR:RIGHTS") throw new InvalidOperationException(BvText(
            "Текущий SSH-сеанс запущен без полных прав администратора Windows. Для изменения политики откройте административный сеанс Bitvise.",
            "This SSH session is not elevated. Open an elevated Bitvise session to change the policy."));
        if (output == "FSRDP-BV-ERROR:SCHEMA") throw new InvalidOperationException(BvText(
            "Эта версия Bitvise вернула неизвестные значения парольной политики.", "This version of Bitvise returned unsupported password policy values."));
        if (output == "FSRDP-BV-ERROR:API") throw new InvalidOperationException(BvText(
            "Интерфейс настройки Bitvise (BssCfg) вернул ошибку. Проверьте его доступность на сервере.",
            "The Bitvise configuration interface (BssCfg) returned an error. Check its availability on the server."));
        throw new InvalidOperationException(BvText(
            "SSH-сеанс Bitvise не вернул результат PowerShell. Проверьте, разрешён ли запуск команд для этой учётной записи.",
            "The Bitvise SSH session did not return a PowerShell result. Check whether this account can execute commands."));
    }

    internal async Task ChangeBitvisePasswordAsync(BitvisePasswordPolicy displayed, bool enable,
        string password, string passphrase, CancellationToken token)
    {
        using var lease = await EnterManagedKeyOperationAsync(token);
        var before = await InspectBitvisePolicyAsync(token);
        if (!before.Matches(displayed)) throw new InvalidOperationException(BvText(
            "Политика Bitvise изменилась. Обновите состояние.", "Bitvise policy has changed. Refresh the server state."));
        var target = before.WithPassword(enable);
        if (before.Matches(target)) throw new InvalidOperationException(BvText("Политика уже установлена.", "This policy is already set."));
        if (enable && string.IsNullOrEmpty(password)) throw new ArgumentException(BvText("Введите пароль SSH.", "Enter the SSH password."));
        if (!enable) await VerifyKeyAsync(passphrase, token);
        token.ThrowIfCancellationRequested();
        // Once submitted, observe the bounded write even if the window is closed, so we can recover.
        BitvisePasswordPolicy saved;
        try { saved = await RunBitvisePolicyAsync(before, target, CancellationToken.None); }
        catch (Exception error)
        {
            throw new InvalidOperationException(BvText("Изменение политики Bitvise не подтверждено. Проверьте состояние сервера. ",
                "The Bitvise policy change was not confirmed. Check the server state. ") + error.Message, error);
        }
        if (!saved.Matches(target)) throw new InvalidOperationException(BvText(
            "Bitvise вернул другие настройки после записи. Проверьте политику в панели сервера.",
            "Bitvise returned different settings after saving. Check the server control panel."));
        try
        {
            token.ThrowIfCancellationRequested();
            if (enable) await VerifyBitvisePasswordAfterReloadAsync(password, token);
            else await VerifyKeyAsync(passphrase, token);
            if (!target.Matches(await InspectBitvisePolicyAsync(token)))
                throw new InvalidOperationException(BvText("Политика изменилась во время проверки.", "Policy changed during verification."));
        }
        catch (Exception failure)
        {
            try
            {
                var restored = await RunBitvisePolicyAsync(target, before, CancellationToken.None);
                if (!before.Matches(restored)) throw new InvalidOperationException("Bitvise read-back mismatch.");
            }
            catch (Exception recovery)
            {
                throw new InvalidOperationException(BvText("Проверка входа и возврат прежней политики Bitvise не подтверждены. Проверьте сервер через консоль. ",
                    "Sign-in and restoration of the previous Bitvise policy were not confirmed. Check the server console. ") + recovery.Message, failure);
            }
            if (failure is SshPasswordRejectedException rejected) rejected.Recovery = SshPasswordRetryRecovery.Restored;
            _log(BvText("Возврат прежней парольной политики подтверждён Bitvise.", "Bitvise confirmed restoration of its previous password policy."));
            throw;
        }
        if (enable) UseVerifiedPasswordForProfile(_profile, password, rememberPassword: true);
        else _profile.Authentication = AuthenticationMode.PrivateKeyFile;
        _session.UpdateProfile(_profile);
    }

    private async Task VerifyBitvisePasswordAfterReloadAsync(string password, CancellationToken token)
    {
        var profile = CreatePasswordProbe(password);
        foreach (int delayMs in new[] { 0, 500, 1000, 2000, 3000, 3500 })
        {
            if (delayMs > 0) await Task.Delay(delayMs, token);
            token.ThrowIfCancellationRequested();
            RequireNativeConnection();
            if (await _session.Tunnel.TryVerifyOfferedPasswordAsync(profile, _log, token))
            {
                _log(BvText("Bitvise принял пароль на новом подключении.", "Bitvise accepted the password on a new connection."));
                return;
            }
            if (delayMs == 0)
            {
                _log(BvText("Настройки сохранены. Ожидаем, когда Bitvise предложит пароль для нового подключения.",
                    "Settings saved. Waiting for Bitvise to offer password sign-in on a new connection."));
            }
        }
        throw new TimeoutException(BvText(
            "После сохранения настроек Bitvise не предложил вход по паролю для этой учётной записи. Пароль не отправлялся.",
            "After saving settings, Bitvise did not offer password sign-in for this account. No password was sent."));
    }
}
