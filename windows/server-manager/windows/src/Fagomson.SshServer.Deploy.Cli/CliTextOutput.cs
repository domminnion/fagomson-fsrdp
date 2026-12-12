using System.Text.Json;

namespace Fagomson.SshServer.Deploy.Cli;

internal static class CliTextOutput
{
    private static readonly Dictionary<string, string> Labels = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["command"] = "Команда",
        ["version"] = "Версия",
        ["code"] = "Код результата",
        ["error"] = "Ошибка",
        ["data"] = "Результат",
        ["installation"] = "Установка SSH",
        ["kind"] = "Тип",
        ["configuredPort"] = "Настроенный порт SSH",
        ["servicePath"] = "Программа службы",
        ["source"] = "Источник",
        ["diagnostic"] = "Диагностика",
        ["isDetected"] = "Обнаружен",
        ["isManaged"] = "Управляется менеджером",
        ["canDeploy"] = "Можно установить",
        ["canRemove"] = "Можно удалить",
        ["canManage"] = "Можно управлять",
        ["passwordAuthentication"] = "Парольный вход SSH",
        ["managedAccount"] = "Учётная запись установки",
        ["note"] = "Примечание",
        ["name"] = "Имя",
        ["userName"] = "Пользователь",
        ["user"] = "Пользователь",
        ["sid"] = "SID",
        ["disabled"] = "Отключена",
        ["lockedOut"] = "Заблокирована",
        ["builtIn"] = "Встроенная",
        ["serviceAccount"] = "Служебная",
        ["protectedAccount"] = "Защищённая учётная запись",
        ["items"] = "Записи",
        ["warnings"] = "Предупреждения",
        ["warning"] = "Предупреждение",
        ["host"] = "Адрес",
        ["port"] = "Порт",
        ["endpoint"] = "Подключение",
        ["ip"] = "IP",
        ["hostKey"] = "Отпечаток ключа сервера",
        ["authentication"] = "Способ входа",
        ["authenticated"] = "Авторизация успешна",
        ["commandChannelVerified"] = "Командный канал проверен",
        ["authenticationOnly"] = "Только проверка авторизации",
        ["tunnelChecked"] = "Туннель проверен",
        ["rdpAvailable"] = "RDP доступен",
        ["desktopLoginTested"] = "Вход в рабочий стол проверен",
        ["profile"] = "Профиль",
        ["profiles"] = "Профили",
        ["privateKeyPresent"] = "Ключ найден",
        ["rdpEnabled"] = "RDP включён",
        ["rdpHost"] = "Адрес RDP",
        ["rdpPort"] = "Порт RDP",
        ["sameKey"] = "Ключ совпадает",
        ["keyReplaced"] = "Ключ заменён",
        ["profileSaved"] = "Профиль сохранён",
        ["serverCopyDeleted"] = "Копия из выдачи удалена",
        ["keyAuthenticationVerified"] = "Вход новым ключом проверен",
        ["cleanupError"] = "Ошибка очистки",
        ["output"] = "Файл",
        ["remoteExitCode"] = "Код удалённой команды",
        ["stdout"] = "Вывод команды",
        ["stderr"] = "Диагностика команды",
        ["complete"] = "Полные данные",
        ["state"] = "Состояние",
        ["sessions"] = "Сеансы",
        ["processes"] = "Процессы",
        ["processCount"] = "Число процессов",
        ["users"] = "Пользователи",
        ["unassigned"] = "Без установленного владельца",
        ["expectedSid"] = "Ожидаемый SID",
        ["computer"] = "Компьютер",
        ["effectiveValue"] = "Shadow в реестре",
        ["localValue"] = "Shadow в локальной групповой политике",
        ["effectiveDescription"] = "Текущая политика Windows",
        ["localDescription"] = "Локальная групповая политика",
        ["canEdit"] = "Можно изменить локально",
        ["token"] = "Идентификатор состояния для --expected",
        ["changed"] = "Настройка изменена",
        ["policy"] = "Политика",
        ["message"] = "Сообщение",
        ["canView"] = "Можно просматривать",
        ["canControl"] = "Можно управлять",
        ["canSkipConsent"] = "Политика разрешает без запроса",
        ["reason"] = "Причина",
        ["passed"] = "Успешных проверок",
        ["tests"] = "Проверки",
        ["networkTested"] = "Сеть проверена",
        ["guiTested"] = "GUI проверен"
    };

    internal static void Write(string json)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        var code = root.GetProperty("code").GetInt32();
        Console.WriteLine(code == 0 ? "Успешно" : code == 9 ? "Выполнено с предупреждениями" : "Ошибка выполнения");
        Render(root, "", "");
    }

    private static string Label(string name) => Labels.TryGetValue(name, out var label) ? label : name;
    private static string Value(string value) => value == "true" || value == "True" ? "да" :
        value == "false" || value == "False" ? "нет" :
        value == "ManagedOpenSsh" ? "OpenSSH, установленный менеджером" :
        value == "Password" ? "пароль" : value == "PrivateKeyFile" ? "SSH-ключ" :
        value == "Configured port only; external NAT and client reachability are not probed." ?
            "Показан порт конфигурации. Внешний проброс и доступность для клиента не проверялись." : value;

    private static void Render(JsonElement node, string name, string indent)
    {
        if (name == "ok") return;
        if (node.ValueKind == JsonValueKind.Null) return;
        if (node.ValueKind == JsonValueKind.Object)
        {
            if (name.Length > 0) Console.WriteLine(indent + Label(name) + ":");
            foreach (var property in node.EnumerateObject()) Render(property.Value, property.Name, name.Length == 0 ? indent : indent + "  ");
        }
        else if (node.ValueKind == JsonValueKind.Array)
        {
            Console.WriteLine(indent + Label(name) + ": " + node.GetArrayLength());
            var index = 0;
            foreach (var item in node.EnumerateArray()) Render(item, (++index).ToString(), indent + "  ");
        }
        else Console.WriteLine(indent + Label(name) + ": " + Value(node.ToString()));
    }
}
