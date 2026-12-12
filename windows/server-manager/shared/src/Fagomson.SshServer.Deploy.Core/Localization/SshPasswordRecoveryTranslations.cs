namespace Fagomson.SshServer.Deploy.Core.Localization;

internal static class SshPasswordRecoveryTranslations
{
    private static readonly KeyValuePair<string, string>[] Pairs = new Dictionary<string, string>
    {
        ["Существующие ограничения пользователей сохраняются. Если служба SSH остановлена, она будет запущена."] = "Existing user restrictions are preserved. If the SSH service is stopped, it will be started.",
        ["Включает общий парольный вход SSH. Пароли учётных записей, ключи, порт и firewall не меняются."] = "Enables server-wide SSH password authentication. Account passwords, keys, the port and firewall remain unchanged.",
        ["Служба SSH отключена или имеет нестандартные настройки. Требуется ручная проверка."] = "The SSH service is disabled or has custom settings. Manual review is required.",
        ["Дополнительные ограничения SSH требуют ручной проверки. Настройки не изменены."] = "Additional SSH restrictions require manual review. Settings were not changed.",
        ["После восстановления ключевого доступа отключите парольный вход из клиента."] = "After restoring key-based access, disable password authentication from the client.",
        ["Разрешаю парольный вход SSH на сервере. Соединения могут прерваться."] = "I authorize SSH password authentication on this server. Connections may be interrupted.",
        ["Разрешение парольного SSH-входа без изменения ключей и паролей."] = "Enabling SSH password authentication without changing keys or account passwords.",
        ["Служба SSH меняет состояние или требует ручного восстановления."] = "The SSH service is transitioning or requires manual recovery.",
        ["Парольный вход SSH разрешён. Проверьте подключение из клиента."] = "SSH password authentication is enabled. Check an actual connection from the client.",
        ["Конфигурация SSH изменилась параллельно. Повторите операцию."] = "The SSH configuration was changed concurrently. Run the operation again.",
        ["Парольный вход SSH уже разрешён. Настройки не изменены."] = "SSH password authentication is already enabled. Settings were not changed.",
        ["Парольный вход SSH запрещён. Для следующего удалённого подключения используйте ключ."] = "SSH password authentication is disabled. Use a key for the next remote connection.",
        ["Парольный вход SSH уже запрещён. Настройки не изменены."] = "SSH password authentication is already disabled. Settings were not changed.",
        ["Текущая консоль остаётся доступной; перед удалённым подключением убедитесь, что рабочий закрытый ключ сохранён."] = "The current console remains available; before reconnecting remotely, make sure a working private key is saved.",
        ["Запрещает парольную и интерактивную SSH-аутентификацию. Ключи, учётные записи, порт и firewall не меняются."] = "Disables password and keyboard-interactive SSH authentication. Keys, accounts, the port, and firewall remain unchanged.",
        ["Запретить парольный доступ"] = "Disable password access",
        ["Запрет парольного входа остановлен."] = "Disabling password access stopped.",
        ["Запрет парольного входа не подтверждён."] = "Disabling password access was not confirmed.",
        ["SSH не подтвердил запрет парольного входа."] = "SSH did not confirm that password authentication is disabled.",
        ["Запрещаем общий парольный вход SSH."] = "Disabling server-wide SSH password authentication.",
        ["Парольный доступ SSH"] = "SSH password access",
        ["Запретить"] = "Disable",
        ["Неизвестный путь службы SSH. Требуется ручная проверка."] = "Unknown SSH service path. Manual review is required.",
        ["Дождитесь завершения изменения политики SSH в клиенте."] = "Wait for the SSH policy operation in the client to finish.",
        ["Для восстановления требуются права администратора."] = "Administrative privileges are required for recovery.",
        ["Восстановление парольного входа не подтверждено."] = "Password access recovery was not confirmed.",
        ["SSH не подтвердил разрешение парольного входа."] = "SSH did not confirm that password authentication is enabled.",
        ["Проверяем службу SSH и текущую политику входа."] = "Inspecting the SSH service and its current authentication policy.",
        ["Применяем общую политику парольного входа SSH."] = "Applying the server-wide SSH password authentication policy.",
        ["Восстановление парольного входа остановлено."] = "Password access recovery stopped.",
        ["Не удалось автоматически восстановить SSH: "] = "Could not automatically restore SSH: ",
        ["Исходная конфигурация SSH восстановлена."] = "The original SSH configuration was restored.",
        ["Вернуть парольный доступ"] = "Restore password access",
        ["Не найден sshd_config."] = "sshd_config was not found.",
        ["Проверка SSH: "] = "SSH validation: ",
        ["Восстановить"] = "Restore",
    }.OrderByDescending(pair => pair.Key.Length).ToArray();

    public static string Translate(string value)
    {
        foreach (var pair in Pairs)
        {
            // This short button caption must not rewrite older, longer captions.
            if (pair.Key == "Восстановить" && !string.Equals(value, pair.Key, StringComparison.Ordinal))
                continue;
            value = value.Replace(pair.Key, pair.Value, StringComparison.Ordinal);
        }
        return value;
    }
}
