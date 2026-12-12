using System.Globalization;

namespace Fagomson.SshServer.Deploy.Core.Localization;

public enum DeployLanguageKind
{
    Russian,
    English
}

public static class DeployLanguage
{
    private const string RussianCode = "ru";
    private const string EnglishCode = "en";
    private static readonly object Sync = new();
    private static bool _initialized;

    private static readonly Dictionary<string, string> RussianToEnglish = new(StringComparer.Ordinal)
    {
        ["Удалить все ZIP-комплекты пользователя этой установки из FSRDP-Profile-Transfer, включая прежние установки."] = "Delete all transfer ZIP packages for this deployment user from FSRDP-Profile-Transfer, including previous installations.",
        ["Удаляются только распознанные комплекты FSRDP этого пользователя. Другие файлы и копии вне папки передачи сохраняются. Пустой каталог удаляется."] = "Only recognized FSRDP packages for this user are removed. Other files and copies outside the transfer directory are retained. An empty directory is removed.",
        ["Пользователь первоначального доступа"] = "Initial access user",
        ["Права нового пользователя"] = "New user permissions",
        ["Имя нового пользователя"] = "New user name",
        ["Обычный пользователь"] = "Standard user",
        ["Администратор"] = "Administrator",
        ["Первоначальный доступ"] = "Initial access",
        ["Выберите пользователя из списка."] = "Select a user from the list.",
        ["Для выбранного пользователя нет готового профиля Windows. Войдите в систему этой учётной записью и снова откройте менеджер."] = "The selected user has no prepared Windows profile. Sign in with that account and reopen the manager.",
        ["Пользователь с таким именем уже существует. Укажите другое имя. Для выпуска ключа существующему пользователю выберите его в окне управления пользователями."] = "A user with this name already exists. Enter another name. To issue a key for an existing user, select the account in user management.",
        ["Подготавливаем SSH-доступ действующему пользователю без изменения его пароля и прав."] = "Preparing SSH access for the existing user without changing the password or permissions.",
        ["Не удалось определить права удаляемого пользователя."] = "Could not determine the permissions of the user being deleted.",
        ["Недопустимое имя пользователя."] = "Invalid user name.",
        ["Создание пользователей доступно только через актуальный инструмент управления пользователями."] = "User creation is only available through the current user management tool.",
        ["Удаление OpenSSH Server"] = "OpenSSH Server removal",
        ["Удалить существующий OpenSSH Server?"] = "Remove the existing OpenSSH Server?",
        ["Состояние FSRDP не найдено. Доступно только полное удаление серверных компонентов OpenSSH."] = "No FSRDP state was found. Only complete removal of the OpenSSH server components is available.",
        ["Учётная запись, созданная менеджером"] = "Account created by the manager",
        ["Эти параметры применяются только к режимам удаления FSRDP. Существовавшие до настройки менеджером пользователи никогда не удаляются."] = "These settings apply only to FSRDP removal modes. Users that existed before manager configuration are never removed.",
        ["Активную учётную запись мастер не удалит. Если профиль пользователя занят Windows, состояние менеджера сохранится для повторной попытки после выхода или перезагрузки."] = "The manager will not delete an active account. If the user's Windows profile is in use, the manager state will be preserved so removal can be retried after sign-out or restart.",
        ["Удалить настройки и компоненты, добавленные менеджером. Если OpenSSH существовал до установки FSRDP, сервер останется и получит прежнюю конфигурацию. Если OpenSSH установил менеджер, сервер будет удалён."] = "Remove the settings and components added by the manager. If OpenSSH existed before FSRDP was installed, the server will remain and its previous configuration will be restored. If the manager installed OpenSSH, the server will be removed.",
        ["Созданные менеджером учётная запись и ключ профиля удаляются только по выбранным выше параметрам. Существующие системные учётные записи и сохранённые вручную ZIP-профили не затрагиваются."] = "The manager-created account and profile key are removed only according to the options selected above. Existing system accounts and manually saved ZIP profiles are not affected.",
        ["Менеджер продолжит учитывать сохранённый SSH-профиль и позднее сможет удалить его полностью."] = "The manager will continue tracking the preserved SSH profile and can remove it completely later.",
        ["Доступ и учётная запись"] = "Access and account",
        ["Отозвать FSRDP-доступ"] = "Revoke FSRDP access",
        ["Удалить пользователя и данные"] = "Delete user and data",
        ["GUI работает от обычного пользователя. Root-права запрашиваются только для системных операций."] = "The GUI runs as a standard user. Root privileges are requested only for system operations.",
        ["Комплект пользователя создан. Его можно получить через FSRDP по парольной сессии или сохранить вручную. Настройки OpenSSH не изменялись."] = "The user package was created. Retrieve it through FSRDP during a password session or save it manually. OpenSSH settings were not changed.",
        ["Комплект пользователя создан. OpenSSH, firewall и RDP не изменялись."] = "The user package was created. OpenSSH, the firewall, and RDP were not changed.",
        ["Проверяем действующий SSH-порт без изменения службы и конфигурации."] = "Checking the active SSH port without changing the service or configuration.",
        ["Создаём Ed25519-ключ и одноразовый ZIP-комплект пользователя."] = "Creating an Ed25519 key and a one-time ZIP user package.",
        ["Пользователь и ключевой комплект подготовлены. OpenSSH и Windows Firewall не изменялись."] = "The user and key package are ready. OpenSSH and Windows Firewall were not changed.",
        ["Пользователь и ключевой комплект подготовлены. OpenSSH, firewall и RDP не изменялись."] = "The user and key package are ready. OpenSSH, the firewall, and RDP were not changed.",
        ["Управление пользователями и ключами"] = "User and Key Management",
        ["Управление пользователями и ключами..."] = "User and Key Management...",
        ["Создание пользователей и выпуск комплектов для действующего SSH. Подходит и для сервера, установленного другим способом."] = "Create users and issue packages for an existing SSH server, including installations from other sources.",
        ["Готовый профиль выбран. Пароль учётной записи не запрашивается, не изменяется и не сохраняется."] = "A prepared profile is selected. The account password is not requested, changed, or saved.",
        ["Парольный вход SSH уже разрешён."] = "SSH password authentication is already enabled.",
        ["Парольный вход SSH выключен и может быть восстановлен."] = "SSH password authentication is disabled and can be restored.",
        ["Состояние будет проверено перед применением."] = "The state will be verified before applying changes.",
        ["Текущий порт SSH будет определён автоматически."] = "The current SSH port will be detected automatically.",
        ["Текущий обнаруженный порт SSH: "] = "Detected SSH port: ",
        ["Текущий порт будет проверен при открытии окна."] = "The current port will be verified when the window opens.",
        ["Сменить порт SSH-сервера..."] = "Change SSH server port...",
        ["Сменить порт SSH-сервера"] = "Change SSH server port",
        ["Конфигурация и перезапуск службы OpenSSH"] = "OpenSSH configuration and service restart",
        ["Текущий порт: "] = "Current port: ",
        ["Новый порт"] = "New port",
        ["После применения служба SSH будет перезапущена. При ошибке прежняя конфигурация будет восстановлена."] = "The SSH service will be restarted after applying. The previous configuration will be restored if an error occurs.",
        ["Введите порт от 1 до 65535."] = "Enter a port from 1 to 65535.",
        ["Применить"] = "Apply",
        ["Порт SSH-сервера изменён"] = "SSH server port changed",
        ["Порт SSH уже настроен"] = "SSH port is already configured",
        ["Настройки не изменялись."] = "No settings were changed.",
        ["Установлена актуальная версия SSH"] = "SSH is up to date",
        ["Доступно обновление SSH"] = "An SSH update is available",
        ["Установлена актуальная версия. Переустановить для восстановления?"] = "The installed version is up to date. Reinstall it to repair the installation?",
        ["Доступна новая версия пакетов SSH. Выполнить обновление?"] = "New SSH package versions are available. Install the update?",
        ["Установлено: "] = "Installed: ",
        ["Доступно: "] = "Available: ",
        ["не установлен"] = "not installed",
        ["Переустановить"] = "Reinstall",
        ["Обновить"] = "Update",
        ["Официальный Win32-OpenSSH (GitHub)"] = "Official Win32-OpenSSH (GitHub)",
        ["Репозитории текущего дистрибутива Linux"] = "Current Linux distribution repositories",
        ["Пользователи, ключи и параметры доступа будут сохранены. SSH и RDP через туннель могут прерваться."] = "Users, keys and access settings will be preserved. SSH and tunneled RDP connections may be interrupted.",
        ["Отмена оставит SSH без изменений. Могут сохраниться только кэш пакетов и журнал проверки."] = "Cancel leaves SSH unchanged. Only package cache data and the check log may be retained.",
        ["Версии SSH изменились после проверки. Запустите проверку заново."] = "SSH versions changed after the check. Run the check again.",
        ["Обслуживание SSH отменено. Служба и настройки не изменены."] = "SSH maintenance was cancelled. The service and settings were not changed.",
        ["Служба SSH продолжает работать в прежнем состоянии."] = "The SSH service remains in its previous state.",
        ["Проверенный пакет SSH изменился. Повторите проверку."] = "The verified SSH package changed. Run the check again.",
        ["Не удалось определить установленную версию SSH. Обслуживание остановлено."] = "Could not determine the installed SSH version. Maintenance was stopped.",
        ["Не удалось определить доступную версию SSH. Обслуживание остановлено."] = "Could not determine the available SSH version. Maintenance was stopped.",
        ["Установленная версия SSH новее доступной. Понижение версии запрещено."] = "The installed SSH version is newer than the available version. Downgrades are not allowed.",
        ["Не удалось определить версии пакета SSH: "] = "Could not determine SSH package versions: ",
        ["В репозитории нет доступной версии пакета SSH: "] = "No SSH package version is available in the repository: ",
        ["Переустановить / обновить SSH"] = "Reinstall / update SSH",
        ["Обновляется только OpenSSH. Пользователи, ключи, профиль FSRDP и параметры доступа сохраняются."] = "Only OpenSSH is updated. Users, keys, the FSRDP profile and access settings are preserved.",
        ["Источник обновления: официальный Win32-OpenSSH с GitHub. Системная служба Windows OpenSSH при необходимости будет переведена на эту сборку."] = "Update source: official Win32-OpenSSH from GitHub. The Windows OpenSSH service will be switched to this build if needed.",
        ["Источник обновления: репозитории текущего дистрибутива Linux."] = "Update source: the current Linux distribution repositories.",
        ["Разрешаю обновление SSH; соединения могут прерваться, альтернативный доступ сохранён."] = "I authorize the SSH update; connections may be interrupted and I have alternative access.",
        ["Обновление OpenSSH с сохранением настроек и ключей."] = "Updating OpenSSH while preserving settings and keys.",
        ["OpenSSH переустановлен / обновлён. Настройки и ключи сохранены."] = "OpenSSH was reinstalled / updated. Settings and keys were preserved.",
        ["Обновление SSH остановлено."] = "SSH update stopped.",
        ["Версия OpenSSH: "] = "OpenSSH version: ",
        ["Для завершения требуется перезагрузка."] = "A restart is required to finish.",
        ["Настройки FSRDP уже созданы. Можно переустановить / обновить SSH или выбрать параметры удаления."] = "FSRDP is already configured. You can reinstall / update SSH or choose removal options.",
        ["Для существующего SSH доступны переустановка / обновление и отдельное удаление."] = "For existing SSH, reinstall / update and separate removal are available.",
        [". Доступны переустановка / обновление SSH и параметры удаления."] = ". SSH reinstall / update and removal options are available.",
        [" Можно переустановить / обновить SSH с сохранением настроек либо отдельно удалить сервер."] = " You can reinstall / update SSH while preserving settings, or remove the server separately.",
        ["Переустановка SSH не подтверждена."] = "SSH reinstallation was not confirmed.",
        ["Сначала завершите отложенное удаление SSH."] = "Finish the pending SSH removal first.",
        ["OpenSSH Server не установлен. Выполните обычное развёртывание."] = "OpenSSH Server is not installed. Run a regular deployment.",
        ["Не найден sshd_config. Без сохранённой конфигурации требуется отдельное восстановление."] = "sshd_config was not found. Recovery of the missing configuration requires a separate operation.",
        ["Недопустимый файл блокировки обслуживания SSH."] = "Invalid SSH maintenance lock file.",
        ["Обнаружена временная настройка службы SSH: "] = "A temporary SSH service override was found: ",
        ["Служба SSH замаскирована администратором: "] = "The SSH service was masked by an administrator: ",
        ["Обновление требует удаления или понижения версии пакетов. Операция остановлена."] = "The update requires package removal or a downgrade. The operation was stopped.",
        ["Загружаем пакеты SSH до остановки службы."] = "Downloading SSH packages before stopping the service.",
        ["Если dpkg занят, ожидаем освобождения блокировки до 120 секунд."] = "If dpkg is busy, wait up to 120 seconds for its lock to be released.",
        ["Переустанавливаем / обновляем пакеты OpenSSH с сохранением настроек."] = "Reinstalling / updating OpenSSH packages while preserving settings.",
        ["Не удалось проверить конфигурацию обновлённого SSH."] = "Could not validate the updated SSH configuration.",
        ["Служба SSH была остановлена и оставлена остановленной."] = "The SSH service was stopped beforehand and has been left stopped.",
        ["Настройки SSH восстановлены."] = "SSH settings were restored.",
        ["Не удалось восстановить работу SSH: "] = "Could not restore SSH operation: ",
        [" Проверьте временные маски systemd."] = " Check the temporary systemd masks.",
        ["Версия пакетов автоматически не откатывается."] = "Package versions are not automatically rolled back.",
        ["Останавливаем SSH после загрузки проверенного пакета."] = "Stopping SSH after downloading the verified package.",
        ["Обслуживание SSH с нестандартной учётной записью службы требует ручной проверки."] = "SSH maintenance with a custom service account requires manual review.",
        ["Нестандартные параметры службы SSH требуют ручной проверки."] = "Custom SSH service arguments require manual review.",
        ["Неизвестный каталог SSH. Обновление сторонней сборки требует ручной проверки."] = "Unknown SSH directory. Updating a custom build requires manual review.",
        ["Не удалось проверить службу SSH."] = "Could not inspect the SSH service.",
        ["Не удалось прочитать параметры обслуживания SSH."] = "Could not read SSH maintenance parameters.",
        ["Не удалось проверить версии MSI перед обновлением"] = "Could not check MSI versions before updating",
        ["Не удалось определить режим переустановки MSI."] = "Could not determine the MSI reinstallation mode.",
        ["GitHub Win32-OpenSSH для Windows"] = "GitHub Win32-OpenSSH for Windows",
        ["СИСТЕМНАЯ УСТАНОВКА • ИЗМЕНЯЕТ WINDOWS"] = "SYSTEM INSTALLATION • MODIFIES WINDOWS",
        ["ЭТАПЫ"] = "STEPS",
        ["ЭТАПЫ МАСТЕРА"] = "WIZARD STEPS",
        ["1   Настройка"] = "1   Setup",
        ["2   План"] = "2   Plan",
        ["3   Готово"] = "3   Complete",
        ["1   Параметры"] = "1   Settings",
        ["2   План установки"] = "2   Installation plan",
        ["3   Результат"] = "3   Result",
        ["ШАГ 1 ИЗ 3"] = "STEP 1 OF 3",
        ["Перед запуском создайте точку восстановления или резервную копию системы и убедитесь, что сохранён альтернативный доступ к Windows."] = "Before starting, create a restore point or system backup and make sure you retain an alternative way to access Windows.",
        ["Первоначальный парольный доступ"] = "Initial password access",
        ["Мастер скачает официальный Win32-OpenSSH с GitHub и настроит сервер на выбранный порт."] = "The wizard will download the official Win32-OpenSSH from GitHub and configure the server on the selected port.",
        ["Установка FSRDP уже обнаружена"] = "An existing FSRDP installation was detected",
        ["Перед удалением мастер предложит восстановить исходное состояние, сохранить рабочий SSH-профиль или принудительно удалить также OpenSSH Server."] = "Before removal, the wizard will offer to restore the original state, preserve the working SSH profile, or forcibly remove OpenSSH Server as well.",
        ["Параметры удаления..."] = "Removal options...",
        ["Обнаружен существующий OpenSSH"] = "An existing OpenSSH installation was detected",
        ["Полностью удалить найденный OpenSSH Server, его службу, конфигурацию и host keys"] = "Completely remove the detected OpenSSH Server, its service, configuration, and host keys",
        ["Понимаю, что текущие SSH-подключения будут разорваны"] = "I understand that current SSH connections will be terminated",
        ["Перед удалением конфигурация и ключи сохраняются в защищённой резервной копии. Существующие учётные записи Windows не удаляются. После очистки перезагрузите Windows и отдельно запустите чистое развёртывание."] = "Before removal, the configuration and keys are saved in a protected backup. Existing Windows accounts are not removed. After cleanup, restart Windows and run a clean deployment separately.",
        ["Удалить OpenSSH Server..."] = "Remove OpenSSH Server...",
        ["Имя сервера"] = "Server name",
        ["SSH-порт"] = "SSH port",
        ["Учётная запись для SSH"] = "SSH account",
        ["Создать отдельную"] = "Create a dedicated account",
        ["Мастер создаст локального администратора."] = "The wizard will create a local administrator.",
        ["Использовать существующую"] = "Use an existing account",
        ["Учётная запись уже должна существовать."] = "The account must already exist.",
        ["Выберите готовый профиль из списка или введите имя вручную."] = "Select a prepared profile from the list or enter a name manually.",
        ["Пользователь"] = "User",
        ["Пароль"] = "Password",
        ["Повторите пароль"] = "Repeat password",
        ["Пароль нужен для первого подключения из FSRDP. Он не сохраняется мастером и не записывается в журнал."] = "The password is required for the first connection from FSRDP. The wizard does not save it or write it to the log.",
        ["Резервная точка создана, альтернативный доступ к Windows сохранён"] = "A restore point has been created and alternative access to Windows is available",
        ["✓  Проверить права администратора"] = "✓  Verify administrator privileges",
        ["✓  Скачать и проверить официальный GitHub MSI"] = "✓  Download and verify the official GitHub MSI",
        ["✓  Создать резервную копию sshd_config"] = "✓  Back up sshd_config",
        ["✓  Включить парольную авторизацию"] = "✓  Enable password authentication",
        ["✓  Разрешить SSH-туннели"] = "✓  Enable SSH tunnels",
        ["✓  Подготовить пользователя"] = "✓  Prepare the user",
        ["✓  Проверить Windows Firewall"] = "✓  Check Windows Firewall",
        ["✓  Запустить sshd автоматически"] = "✓  Start sshd automatically",
        ["✓  Проверить локальный SSH-порт"] = "✓  Check the local SSH port",
        ["✓  OpenSSH Server готов"] = "✓  OpenSSH Server is ready",
        ["Локальная служба SSH готова. Теперь подключитесь к серверу из FSRDP по паролю."] = "The local SSH service is ready. You can now connect to the server from FSRDP using the password.",
        ["Сервер"] = "Server",
        ["Система"] = "System",
        ["Адреса"] = "Addresses",
        ["Ключ профиля"] = "Profile key",
        ["Одноразовый ZIP"] = "One-time ZIP",
        ["Резервная копия"] = "Backup",
        ["Сохранить профиль..."] = "Save profile...",
        ["Скопировать данные подключения"] = "Copy connection details",
        ["Назад"] = "Back",
        ["Продолжить"] = "Continue",
        ["Установить OpenSSH"] = "Install OpenSSH",
        ["Закрыть"] = "Close",
        ["Подготовка..."] = "Preparing...",
        ["Подождите..."] = "Please wait...",
        ["Развёртывание OpenSSH"] = "OpenSSH deployment",
        ["Развёртывание OpenSSH Server"] = "Deploying OpenSSH Server",
        ["Не закрывайте окно и не выключайте компьютер."] = "Do not close this window or turn off the computer.",
        ["Как удалить FSRDP?"] = "How should FSRDP be removed?",
        ["Выберите, должен ли SSH-профиль остаться рабочим"] = "Choose whether the SSH profile should remain operational",
        ["Учётная запись, созданная текущей установкой Deploy"] = "Account created by the current Deploy installation",
        ["Эти параметры применяются только к режимам удаления FSRDP. Существовавшие до Deploy пользователи никогда не удаляются."] = "These settings apply only to FSRDP removal modes. Users that existed before Deploy are never removed.",
        ["Эти параметры применяются только к двум режимам удаления FSRDP. Существовавшие до Deploy пользователи никогда не удаляются."] = "These settings apply only to the two FSRDP removal modes. Users that existed before Deploy are never removed.",
        ["Удалить также локальный профиль пользователя и все его файлы, включая сохранённые в нём ZIP-профили."] = "Also remove the local user profile and all of its files, including ZIP profiles stored in it.",
        ["Активную учётную запись мастер не удалит. Если профиль пользователя занят Windows, состояние Deploy сохранится для повторной попытки после выхода или перезагрузки."] = "The wizard will not remove the active account. If Windows is using the user profile, Deploy state will be retained for another attempt after sign-out or restart.",
        ["Удалить FSRDP и восстановить исходное состояние"] = "Remove FSRDP and restore the original state",
        ["Удалить настройки и компоненты, добавленные Deploy. Если OpenSSH существовал до установки FSRDP, сервер останется и получит прежнюю конфигурацию. Если OpenSSH установил Deploy, сервер будет удалён."] = "Remove settings and components added by Deploy. If OpenSSH existed before FSRDP, the server will remain and its previous configuration will be restored. If Deploy installed OpenSSH, the server will be removed.",
        ["Удалить настройки и компоненты, добавленные Deploy. Если OpenSSH существовал до установки FSRDP, он останется и будет возвращён к прежней конфигурации. Если OpenSSH установил Deploy, серверный пакет будет удалён."] = "Remove settings and components added by Deploy. If OpenSSH existed before FSRDP, it will remain and its previous configuration will be restored. If Deploy installed OpenSSH, the server package will be removed.",
        ["Созданные Deploy учётная запись и ключ профиля удаляются только по выбранным выше параметрам. Существующие системные учётные записи и сохранённые вручную ZIP-профили не затрагиваются."] = "The account and profile key created by Deploy are removed only according to the settings selected above. Existing system accounts and manually saved ZIP profiles are not affected.",
        ["Созданная Deploy учётная запись и ключ профиля будут удалены. Существующие системные учётные записи, домашние папки и экспортированные ZIP-профили не затрагиваются."] = "The account and profile key created by Deploy will be removed. Existing system accounts, home directories, and exported ZIP profiles are not affected.",
        ["Удалить FSRDP"] = "Remove FSRDP",
        ["Сохранить SSH-профиль"] = "Preserve SSH profile",
        ["Оставить рабочими SSH-службу, пользователя, серверный ключ профиля и правило SSH-порта. Настройки встроенного Windows RDP мастер не изменяет."] = "Keep the SSH service, user, server profile key, and SSH port rule operational. The wizard does not change the built-in Windows RDP settings.",
        ["Удалить RDP-компоненты, но оставить рабочими SSH-службу, пользователя, серверный ключ профиля и правило SSH-порта."] = "Remove RDP components while keeping the SSH service, user, server profile key, and SSH port rule operational.",
        ["Deploy продолжит учитывать сохранённый SSH-профиль и позднее сможет удалить его полностью."] = "Deploy will continue tracking the preserved SSH profile and can remove it completely later.",
        ["Мастер продолжит учитывать сохранённый SSH-профиль и позднее сможет удалить его полностью."] = "The wizard will continue tracking the preserved SSH profile and can remove it completely later.",
        ["Удалить RDP, сохранить SSH"] = "Remove RDP, preserve SSH",
        ["Удалить также OpenSSH Server"] = "Also remove OpenSSH Server",
        ["Удалить FSRDP, GitHub MSI, системный компонент OpenSSH Server, службу sshd, серверную конфигурацию и host keys. OpenSSH Client и существующие системные пользователи сохраняются."] = "Remove FSRDP, the GitHub MSI, the OpenSSH Server system component, the sshd service, server configuration, and host keys. OpenSSH Client and existing system users are preserved.",
        ["Удалить FSRDP, серверные пакеты OpenSSH, sshd_config, server drop-in и host keys. OpenSSH Client, системные пользователи и домашние файлы других пользователей сохраняются."] = "Remove FSRDP, OpenSSH server packages, sshd_config, the server drop-in, and host keys. OpenSSH Client, system users, and other users' home files are preserved.",
        ["Этот режим удаляет сервер независимо от того, существовал ли он до FSRDP. Для дальнейшего управления может потребоваться локальная консоль."] = "This mode removes the server whether or not it existed before FSRDP. A local console may be required for further administration.",
        ["Удалить одноразовый ZIP-профиль текущей установки и автоматический каталог FSRDP-Profile-Transfer, если он станет пустым."] = "Remove the current installation's one-time ZIP profile and the automatic FSRDP-Profile-Transfer directory if it becomes empty.",
        ["Удалить одноразовый ZIP-профиль текущей установки и автоматический каталог FSRDP-Profile-Transfer."] = "Remove the current installation's one-time ZIP profile and the automatic FSRDP-Profile-Transfer directory.",
        ["Сохранённые вручную копии профиля и другие файлы не затрагиваются."] = "Manually saved profile copies and other files are not affected.",
        ["Удаляется только записанный мастером автоматический ZIP. Сохранённые вручную копии профиля и другие файлы не затрагиваются; непустой каталог сохраняется."] = "Only the automatic ZIP recorded by the wizard is removed. Manually saved profile copies and other files are not affected; a non-empty directory is preserved.",
        ["Удалить также известные правила OpenSSH в Windows Firewall, даже если они существовали до FSRDP."] = "Also remove known OpenSSH rules from Windows Firewall, even if they existed before FSRDP.",
        ["Другие правила и настройки Windows Firewall не изменяются."] = "Other Windows Firewall rules and settings are not changed.",
        ["Удалить также выбранный Deploy межсетевой экран, его конфигурацию и правила, даже если он существовал до FSRDP."] = "Also remove the firewall selected by Deploy, its configuration, and its rules, even if it existed before FSRDP.",
        ["Опасная очистка: сервер останется без автоматически настроенной сетевой защиты. Чужие таблицы и другие firewall-службы не удаляются."] = "Dangerous cleanup: the server will be left without automatically configured network protection. Unrelated tables and other firewall services are not removed.",
        ["Я понимаю, что после операции вход по SSH и RDP через SSH-туннель прекратится."] = "I understand that SSH access and RDP through the SSH tunnel will stop after this operation.",
        ["Удалить FSRDP и OpenSSH Server"] = "Remove FSRDP and OpenSSH Server",
        ["Если профиль ещё не сохранён или вы не уверены в выборе, отмените удаление и сначала проверьте ZIP-профиль."] = "If the profile has not been saved yet or you are unsure, cancel removal and verify the ZIP profile first.",
        ["Отмена"] = "Cancel",
        ["Удаление FSRDP"] = "FSRDP removal",
        ["Локальная подготовка Linux для подключения FSRDP"] = "Local Linux preparation for FSRDP connections",
        ["Локальная подготовка Linux для подключений FSRDP"] = "Local Linux preparation for FSRDP connections",
        ["От чистой системы до первого SSH-подключения"] = "From a clean system to the first SSH connection",
        ["Безопасное повышение прав"] = "Safe privilege elevation",
        ["GUI работает от обычного пользователя. Root-права запрашиваются только при установке."] = "The GUI runs as a regular user. Root privileges are requested only when required.",
        ["ПРОВЕРКА СИСТЕМЫ"] = "SYSTEM CHECK",
        ["УСТАНОВЛЕНО"] = "INSTALLED",
        ["ГОТОВО"] = "READY",
        ["ТРЕБУЕТСЯ ПРОВЕРКА"] = "CHECK REQUIRED",
        ["Параметры Linux-сервера"] = "Linux server settings",
        ["Мастер проверит систему до внесения изменений."] = "The wizard will check the system before making changes.",
        ["Удаление ожидает перезагрузки"] = "Removal is waiting for a restart",
        ["GNOME Remote Desktop не освободил завершённую RDP-сессию. Выбранные параметры сохранены; после перезагрузки можно продолжить без переустановки FSRDP."] = "GNOME Remote Desktop did not release the ended RDP session. The selected settings were saved; removal can continue after a restart without reinstalling FSRDP.",
        ["Продолжить удаление"] = "Continue removal",
        ["Повторная установка заблокирована, пока сохранено управляемое состояние. Можно безопасно вернуть конфигурацию, созданную этим мастером."] = "Reinstallation is blocked while managed state is present. The configuration created by this wizard can be safely restored.",
        ["Перед удалением мастер предложит полностью очистить установку или сохранить рабочий SSH-профиль."] = "Before removal, the wizard will offer to clean the installation completely or preserve the working SSH profile.",
        ["Определяем платформу..."] = "Detecting platform...",
        ["Читаем /etc/os-release и проверяем системные компоненты."] = "Reading /etc/os-release and checking system components.",
        ["Проверить"] = "Check",
        ["Название сервера"] = "Server name",
        ["Например, Debian, Ubuntu или ALT Linux"] = "For example, Debian, Ubuntu, or ALT Linux",
        ["Учётная запись"] = "Account",
        ["Создать отдельного администратора FSRDP"] = "Create a dedicated FSRDP administrator",
        ["Использовать существующего локального пользователя"] = "Use an existing local user",
        ["Первоначальный пароль создаваемой учётной записи"] = "Initial password for the new account",
        ["Установить и настроить межсетевой экран (рекомендуется)"] = "Install and configure a firewall (recommended)",
        ["Входящие соединения будут закрыты, исходящие разрешены. Снаружи останется доступен только выбранный SSH-порт."] = "Incoming connections will be blocked and outgoing connections allowed. Only the selected SSH port will remain externally accessible.",
        ["Настроить RDP для обнаруженного рабочего стола через SSH-туннель"] = "Configure RDP for the detected desktop through an SSH tunnel",
        ["Мастер определит рабочий стол и выберет совместимый RDP-бэкенд. Порт RDP в firewall не открывается."] = "The wizard will detect the desktop and select a compatible RDP backend. The RDP port is not opened in the firewall.",
        ["Пароль GNOME Remote Login"] = "GNOME Remote Login password",
        ["Пароль RDP"] = "RDP password",
        ["Создать ключ и подготовить переносимый профиль FSRDP"] = "Create a key and prepare a portable FSRDP profile",
        ["Мастер установит уникальный Ed25519-ключ, отдельно проверит вход и предложит сохранить совместимый ZIP-профиль."] = "The wizard will install a unique Ed25519 key, verify login independently, and offer to save a compatible ZIP profile.",
        ["Первый вход выполняется по паролю"] = "The first login uses a password",
        ["Парольный и ключевой вход SSH останутся активны. Отключать пароль следует только позднее, после подтверждённого внешнего входа по ключу."] = "Both password and key SSH login will remain enabled. Disable password login only later, after a confirmed external key login.",
        ["Обнаружена существующая конфигурация"] = "An existing configuration was detected",
        ["Это не чистая установка. Проверьте найденные компоненты перед продолжением:"] = "This is not a clean installation. Review the detected components before continuing:",
        ["Безопасные настройки будут сохранены. При конфликте мастер остановится и выполнит откат вместо перезаписи чужой конфигурации."] = "Safe settings will be preserved. If a conflict is detected, the wizard will stop and roll back instead of overwriting an unrelated configuration.",
        ["Как поступить с OpenSSH"] = "How to handle OpenSSH",
        ["Использовать существующий OpenSSH без установки второго сервера"] = "Use the existing OpenSSH without installing a second server",
        ["Полностью сбросить OpenSSH Server и создать чистую конфигурацию FSRDP"] = "Fully reset OpenSSH Server and create a clean FSRDP configuration",
        ["Сброс удалит серверную конфигурацию SSH, host keys и старые резервные файлы. Fingerprint сервера изменится."] = "The reset will remove the SSH server configuration, host keys, and old backup files. The server fingerprint will change.",
        ["ALT Linux: OpenSSH является системно важным пакетом. После подтверждения мастер принудительно удалит его и сразу установит заново. Если операция будет прервана, для восстановления может потребоваться локальная консоль."] = "ALT Linux: OpenSSH is a system-critical package. After confirmation, the wizard will forcibly remove it and immediately reinstall it. If the operation is interrupted, a local console may be required for recovery.",
        ["ALT Linux: OpenSSH является системно важным пакетом. Этот режим принудительно удалит его. После операции для дальнейшего управления системой может потребоваться локальная консоль."] = "ALT Linux: OpenSSH is a system-critical package. This mode will forcibly remove it. A local console may be required for further administration after the operation.",
        ["Сохранить текущие authorized_keys выбранного пользователя"] = "Preserve the selected user's current authorized_keys",
        ["Оставить защищённый архив прежнего OpenSSH после успешной установки"] = "Keep a protected archive of the previous OpenSSH after successful installation",
        ["Я понимаю, что SSH и RDP через туннель будут прерваны, а fingerprint сервера изменится."] = "I understand that SSH and tunneled RDP will be interrupted and the server fingerprint will change.",
        ["Я проверил найденные компоненты и разрешаю продолжить."] = "I reviewed the detected components and authorize the wizard to continue.",
        ["План изменений"] = "Change plan",
        ["1. Определить Linux, пакетную базу и root-права"] = "1. Detect Linux, the package database, and root privileges",
        ["2. Установить openssh-server из системного репозитория"] = "2. Install openssh-server from the system repository",
        ["3. Сохранить sshd_config, drop-in и authorized_keys"] = "3. Preserve sshd_config, the drop-in, and authorized_keys",
        ["4. Создать администратора fsrdp-admin"] = "4. Create the fsrdp-admin administrator",
        ["5. Настроить SSH TCP 22, ключи, SFTP и туннели"] = "5. Configure SSH TCP 22, keys, SFTP, and tunnels",
        ["6. Настроить межсетевой экран"] = "6. Configure the firewall",
        ["7. Настроить совместимый RDP-бэкенд"] = "7. Configure a compatible RDP backend",
        ["8. Создать и проверить ключ профиля"] = "8. Create and verify the profile key",
        ["9. Проверить службы, эффективную SSH-конфигурацию и открытые локальные порты"] = "9. Verify services, the effective SSH configuration, and open local ports",
        ["10. Сохранить системное состояние без паролей и подготовить экспорт"] = "10. Save password-free system state and prepare export",
        ["Доступ к консоли сохранён, резервная копия создана. Я понимаю риски и разрешаю продолжить установку."] = "Console access is available and a backup has been created. I understand the risks and authorize the installation.",
        ["Сервер FSRDP готов"] = "FSRDP server is ready",
        ["Межсетевой экран"] = "Firewall",
        ["Готовый профиль FSRDP"] = "Ready FSRDP profile",
        ["Локальный адрес подставлен автоматически. Для доступа через Интернет замените его на внешний IP или DNS и при необходимости укажите внешний SSH-порт."] = "The local address was filled in automatically. For Internet access, replace it with an external IP or DNS name and specify the external SSH port if necessary.",
        ["Название профиля"] = "Profile name",
        ["SSH-адрес"] = "SSH address",
        ["IP-адрес или DNS-имя"] = "IP address or DNS name",
        ["Внешний SSH-порт"] = "External SSH port",
        ["Включить пароль RDP в переносимый профиль"] = "Include the RDP password in the portable profile",
        ["Сохранить профиль FSRDP..."] = "Save FSRDP profile...",
        ["Операция FSRDP"] = "FSRDP operation",
        ["Развёртывание сервера FSRDP"] = "FSRDP server deployment",
        ["Ожидаем подтверждения системных прав..."] = "Waiting for system privilege confirmation...",
        ["Не закрывайте мастер и не выключайте сервер до завершения операции."] = "Do not close the wizard or turn off the server until the operation is complete.",
        ["Исправить пакетный менеджер"] = "Repair package manager",
        ["Завершить сеанс и продолжить"] = "End session and continue",
        ["Перезагрузить сейчас"] = "Restart now",
        ["Удалить учётную запись, если её создала текущая установка Deploy."] = "Remove the account if it was created by the current Deploy installation.",
        ["Удалить также её домашнюю папку и все файлы, включая сохранённые в ней ZIP-профили."] = "Also remove its home directory and all files, including ZIP profiles stored there.",
        ["Если домашнюю папку не удалять, учётная запись будет удалена, а пользовательские файлы останутся на диске. Активную учётную запись и последнего администратора мастер удалять не будет."] = "If the home directory is preserved, the account will be removed while user files remain on disk. The wizard will not remove the active account or the last administrator.",

        ["Открываем мастер и проверяем состояние OpenSSH..."] = "Opening the wizard and checking OpenSSH state...",
        ["Не удалось проверить состояние OpenSSH."] = "OpenSSH state could not be checked.",
        ["Сначала удалите обнаруженный OpenSSH через доступную кнопку удаления."] = "First remove the detected OpenSSH using the available removal button.",
        ["Сначала удалите текущую управляемую установку FSRDP через красный блок."] = "First remove the current managed FSRDP installation using the red panel.",
        ["Сначала удалите обнаруженный OpenSSH отдельной кнопкой, перезагрузите Windows и снова запустите мастер."] = "First remove the detected OpenSSH using the separate button, restart Windows, and run the wizard again.",
        ["Неуправляемая установка OpenSSH больше не обнаружена."] = "The unmanaged OpenSSH installation is no longer detected.",
        ["Подтвердите полное удаление OpenSSH и разрыв текущих SSH-подключений."] = "Confirm complete OpenSSH removal and termination of current SSH connections.",
        ["Найденный OpenSSH Server, его служба, серверная конфигурация, host keys и известные правила Windows Firewall будут удалены. "] = "The detected OpenSSH Server, its service, server configuration, host keys, and known Windows Firewall rules will be removed. ",
        ["Существующие учётные записи Windows сохранятся."] = "Existing Windows accounts will be preserved.",
        ["Развёртывание FSRDP после удаления не запускается. Текущие SSH-подключения будут разорваны. Продолжить?"] = "FSRDP deployment will not start after removal. Current SSH connections will be terminated. Continue?",
        ["Удаление завершено. Перезагрузить Windows сейчас?"] = "Removal is complete. Restart Windows now?",
        ["Выберите «Нет», если хотите выполнить перезагрузку позже."] = "Choose No if you want to restart later.",
        ["Не удалось запустить автоматическую перезагрузку. Перезагрузите Windows вручную."] = "Automatic restart could not be started. Restart Windows manually.",
        ["Проверка"] = "Check",
        ["Проверка системы"] = "System check",
        ["Требуется отдельное удаление"] = "Separate removal required",
        ["Подтверждение удаления"] = "Removal confirmation",
        ["Полное удаление OpenSSH"] = "Complete OpenSSH removal",
        ["Полное удаление OpenSSH Server"] = "Complete OpenSSH Server removal",
        ["Перезагрузка Windows"] = "Windows restart",
        ["Перезагрузка не запущена"] = "Restart was not started",
        ["Безопасность"] = "Safety",
        ["Подтверждение установки"] = "Installation confirmation",
        ["Продолжить?"] = "Continue?",
        ["Не удалось определить состояние установленного OpenSSH."] = "The installed OpenSSH state could not be determined.",
        ["SSH-порт должен быть целым числом от 1 до 65535."] = "The SSH port must be an integer from 1 to 65535.",
        ["Укажите имя пользователя."] = "Enter a user name.",
        ["Пароль должен содержать не менее 8 символов."] = "The password must contain at least 8 characters.",
        ["Введённые пароли не совпадают."] = "The passwords do not match.",
        ["Подтвердите, что резервная точка создана и альтернативный доступ к Windows сохранён."] = "Confirm that a restore point has been created and alternative access to Windows is available.",
        ["Мастер установит OpenSSH Server, настроит sshd_config, пользователя и правило Windows Firewall для TCP "] = "The wizard will install OpenSSH Server and configure sshd_config, the user, and a Windows Firewall rule for TCP ",
        ["Одноразовый ZIP-профиль уже удалён или недоступен."] = "The one-time ZIP profile has already been removed or is unavailable.",
        ["Сохранить одноразовый профиль FSRDP"] = "Save one-time FSRDP profile",
        ["Профиль FSRDP (*.zip)|*.zip"] = "FSRDP profile (*.zip)|*.zip",
        ["Профиль сохранён. ZIP содержит закрытый SSH-ключ; храните его как конфиденциальный файл."] = "The profile was saved. The ZIP contains a private SSH key; store it as a confidential file.",
        ["Не удалось сохранить профиль:"] = "Could not save the profile:",
        ["Данные подключения скопированы в буфер обмена."] = "Connection details were copied to the clipboard.",
        ["Не удалось скопировать данные подключения:"] = "Could not copy connection details:",
        ["Источник: "] = "Source: ",
        [" Обнаруженный порт: "] = " Detected port: ",
        [" Служба: "] = " Service: ",
        [" Перед развёртыванием FSRDP удалите OpenSSH отдельной операцией и перезагрузите Windows."] = " Remove OpenSSH in a separate operation and restart Windows before deploying FSRDP.",
        ["Найдена управляемая установка FSRDP на порту "] = "A managed FSRDP installation was found on port ",
        [" для учётной записи "] = " for account ",
        [". Повторная установка заблокирована до выбора режима удаления."] = ". Reinstallation is blocked until a removal mode is selected.",
        ["Будет создан локальный администратор "] = "A local administrator will be created: ",
        ["Будет использован существующий пользователь "] = "The existing user will be used: ",
        ["✓  Открыть Windows Firewall TCP "] = "✓  Open Windows Firewall TCP ",
        ["✓  Проверить 127.0.0.1:"] = "✓  Check 127.0.0.1:",
        ["Мастер установит OpenSSH Server на порт "] = "The wizard will install OpenSSH Server on port ",
        ["Мастер установит OpenSSH Server на выбранный вами порт. Ключ настроим следующим этапом из FSRDP."] = "The wizard will install OpenSSH Server on the port you choose. The SSH key will be configured in the next step using FSRDP.",
        [". Ключ настроим следующим этапом из FSRDP."] = ". The key will be configured in the next step from FSRDP.",
        ["После подтверждения начнутся реальные изменения Windows."] = "Actual Windows changes will begin after confirmation.",
        ["Используйте указанный адрес, пользователя и введённый пароль в FSRDP."] = "Use the displayed address, user, and entered password in FSRDP.",
        ["Проверьте план установки"] = "Review the installation plan",
        ["Сервер готов к подключению"] = "Server is ready to connect",
        ["Локальная служба слушает порт "] = "The local service is listening on port ",
        [". Готовый ключевой профиль можно получить через FSRDP по парольной сессии или забрать вручную."] = ". The ready key profile can be retrieved through FSRDP using the password session or copied manually.",
        ["Определите IP через настройки Windows"] = "Find the IP address in Windows settings",
        ["Сервер: "] = "Server: ",
        ["Адреса: "] = "Addresses: ",
        ["Пользователь: "] = "User: ",
        ["SSH-порт: "] = "SSH port: ",
        ["Ключ профиля: "] = "Profile key: ",
        ["IP-адрес не определён"] = "IP address was not detected",
        ["Сохранение SSH-профиля"] = "Preserving SSH profile",
        ["SSH-служба, пользователь и ключ останутся рабочими."] = "The SSH service, user, and key will remain operational.",
        ["Для завершения требуется перезагрузка"] = "A restart is required to finish",
        ["SSH-профиль сохранён"] = "SSH profile preserved",
        ["FSRDP и OpenSSH Server удалены"] = "FSRDP and OpenSSH Server removed",
        ["Исходное состояние восстановлено"] = "Original state restored",
        ["OpenSSH Server готов"] = "OpenSSH Server is ready",
        ["Развёртывание остановлено"] = "Deployment stopped",
        ["Удаление остановлено"] = "Removal stopped",
        ["Готово"] = "Done",
        ["Удаление завершено"] = "Removal complete",
        ["OpenSSH удалён"] = "OpenSSH removed",
        ["Резервная копия: "] = "Backup: ",
        ["Замечания:"] = "Warnings:",
        ["Для завершения освобождения компонентов требуется перезагрузка Windows."] = "Windows must be restarted to finish releasing components.",
        ["Windows завершит освобождение удерживаемых компонентов при перезагрузке."] = "Windows will finish releasing locked components during restart.",
        ["Очистка OpenSSH завершена."] = "OpenSSH cleanup is complete.",
        ["Новое развёртывание FSRDP выполняется отдельным запуском после перезагрузки."] = "Run a new FSRDP deployment separately after the restart.",
        ["Удалить учётную запись "] = "Remove account ",
        [", созданную Deploy."] = ", created by Deploy.",
        ["Учётная запись "] = "Account ",
        [" существовала до Deploy и будет сохранена."] = " existed before Deploy and will be preserved.",
        ["ОК"] = "OK",
        ["Да"] = "Yes",
        ["Нет"] = "No",

        ["Поддерживаемая система: "] = "Supported system: ",
        ["Система пока не готова к установке"] = "The system is not ready for installation yet",
        ["Обнаружено: "] = "Detected: ",
        [". Выбранный RDP-бэкенд: "] = ". Selected RDP backend: ",
        [". Порт 3389 в firewall не открывается."] = ". Port 3389 is not opened in the firewall.",
        [". Автоматическая настройка RDP недоступна; SSH можно установить отдельно."] = ". Automatic RDP configuration is unavailable; SSH can be installed separately.",
        ["Введите имя существующего пользователя"] = "Enter an existing user name",
        ["Сохранённое состояние установки уже отсутствует."] = "The saved installation state is no longer present.",
        ["Не удалось прочитать сохранённый режим удаления: "] = "Could not read the saved removal mode: ",
        ["Сохранённый режим удаления уже отсутствует. Откройте параметры удаления заново."] = "The saved removal mode is no longer present. Open removal options again.",
        ["Для завершения удаления требуется перезагрузка"] = "A restart is required to finish removal",
        ["Удаление ожидает завершения пользовательской сессии"] = "Removal is waiting for the user session to end",
        ["Установка FSRDP удалена"] = "FSRDP installation removed",
        ["Не удалось определить Linux-систему."] = "The Linux system could not be detected.",
        ["Не найден pkexec. Для безопасного запуска системного помощника установите пакет policykit-1."] = "pkexec was not found. Install the policykit-1 package to run the system helper safely.",
        ["Название сервера должно содержать от 1 до 80 символов."] = "The server name must contain from 1 to 80 characters.",
        ["Укажите имя создаваемого Linux-пользователя."] = "Enter the name of the Linux user to create.",
        ["Введите имя существующего Linux-пользователя."] = "Enter the name of an existing Linux user.",
        ["Имя Linux-пользователя должно начинаться со строчной буквы или подчёркивания и содержать только a-z, 0-9, _ и -."] = "The Linux user name must start with a lowercase letter or underscore and contain only a-z, 0-9, _, and -.",
        ["Удалённый вход root этим мастером не настраивается. Используйте отдельную учётную запись."] = "This wizard does not configure remote root login. Use a separate account.",
        ["Пароль создаваемой учётной записи должен содержать не менее 8 символов."] = "The new account password must contain at least 8 characters.",
        ["Пароль не должен содержать перевод строки или нулевой символ."] = "The password must not contain a line break or null character.",
        ["Рабочий стол или тип графической сессии определён неоднозначно. Продолжите без автоматической установки RDP."] = "The desktop or graphical session type could not be determined reliably. Continue without automatic RDP installation.",
        ["Для GNOME Remote Desktop оставьте автоматическую настройку firewall включённой: сервис должен быть закрыт извне и доступен только через SSH-туннель."] = "Keep automatic firewall configuration enabled for GNOME Remote Desktop: the service must be blocked externally and available only through the SSH tunnel.",
        ["Пароль GNOME Remote Login должен содержать не менее 8 символов."] = "The GNOME Remote Login password must contain at least 8 characters.",
        ["Пароль RDP не должен содержать перевод строки или нулевой символ."] = "The RDP password must not contain a line break or null character.",
        ["Введённые пароли GNOME Remote Login не совпадают."] = "The GNOME Remote Login passwords do not match.",
        ["Будет создан отдельный администратор "] = "A dedicated administrator will be created: ",
        ["Будет использован существующий пользователь "] = "The existing user will be used: ",
        ["; его пароль не изменяется."] = "; the password will not be changed.",
        ["Выбран полный сброс OpenSSH Server"] = "Full OpenSSH Server reset selected",
        ["Обнаружен действующий OpenSSH"] = "An active OpenSSH installation was detected",
        ["Обнаружена существующая конфигурация OpenSSH"] = "An existing OpenSSH configuration was detected",
        ["Мастер временно сохранит прежнее состояние, полностью переустановит сервер OpenSSH и создаст чистую конфигурацию FSRDP."] = "The wizard will temporarily preserve the previous state, fully reinstall OpenSSH Server, and create a clean FSRDP configuration.",
        ["FSRDP будет использовать уже установленный OpenSSH. Второй SSH-сервер устанавливаться не будет."] = "FSRDP will use the installed OpenSSH. A second SSH server will not be installed.",
        ["Я разрешаю полностью заменить текущий OpenSSH Server конфигурацией FSRDP"] = "I authorize complete replacement of the current OpenSSH Server with the FSRDP configuration",
        ["Использовать существующий OpenSSH"] = "Use the existing OpenSSH",
        ["2. Полностью переустановить OpenSSH Server и создать чистую конфигурацию"] = "2. Fully reinstall OpenSSH Server and create a clean configuration",
        ["2. Использовать существующий OpenSSH без установки второго сервера"] = "2. Use the existing OpenSSH without installing a second server",
        ["4. Создать администратора "] = "4. Create administrator ",
        [" и задать первоначальный пароль"] = " and set an initial password",
        ["4. Проверить пользователя "] = "4. Verify user ",
        [" и предоставить административные права при необходимости"] = " and grant administrative privileges if necessary",
        ["5. Настроить SSH TCP "] = "5. Configure SSH TCP ",
        [", ключи, SFTP и туннели"] = ", keys, SFTP, and tunnels",
        ["6. Закрыть входящие соединения и разрешить только SSH TCP "] = "6. Block incoming connections and allow only SSH TCP ",
        ["6. Не изменять брандмауэр"] = "6. Do not change the firewall",
        ["7. Настроить GNOME Remote Desktop Remote Login на TCP 3389 и закрыть порт извне firewall"] = "7. Configure GNOME Remote Desktop Remote Login on TCP 3389 and block the port externally with the firewall",
        ["7. Установить xrdp и привязать его только к 127.0.0.1:3389"] = "7. Install xrdp and bind it only to 127.0.0.1:3389",
        ["7. Не устанавливать RDP-бэкенд"] = "7. Do not install an RDP backend",
        ["8. Создать Ed25519-ключ, установить его пользователю и проверить отдельный вход"] = "8. Create an Ed25519 key, install it for the user, and verify an independent login",
        ["8. Не создавать переносимый профиль FSRDP"] = "8. Do not create a portable FSRDP profile",
        ["SSH слушает TCP "] = "SSH is listening on TCP ",
        [" доступен через SSH-туннель на 127.0.0.1:"] = " is available through the SSH tunnel at 127.0.0.1:",
        ["Служба SSH слушает TCP "] = "The SSH service is listening on TCP ",
        [". RDP-бэкенд не устанавливался."] = ". No RDP backend was installed.",
        ["IP-адрес не определён автоматически"] = "The IP address was not detected automatically",
        ["Не создавался"] = "Not created",
        ["По умолчанию пароль RDP не включается. Включайте его только для контролируемой передачи профиля."] = "The RDP password is not included by default. Include it only for a controlled profile transfer.",
        ["Пароль RDP мастеру неизвестен и в профиль не включается."] = "The wizard does not know the RDP password, so it cannot be included in the profile.",
        ["Одноразовый ZIP для получения клиентом сохранён: "] = "The one-time ZIP for client retrieval was saved at: ",
        ["Переносимый профиль не был подготовлен во время установки."] = "A portable profile was not prepared during installation.",
        ["Название профиля должно содержать от 1 до 80 символов."] = "The profile name must contain from 1 to 80 characters.",
        ["Укажите локальный, внешний IP-адрес или DNS-имя SSH-сервера."] = "Enter the local or external IP address or DNS name of the SSH server.",
        ["Внешний SSH-порт должен быть числом от 1 до 65535."] = "The external SSH port must be a number from 1 to 65535.",
        ["Сохранить готовый профиль FSRDP"] = "Save the ready FSRDP profile",
        ["Готовый пакет FSRDP"] = "Ready FSRDP package",
        ["Профиль сохранён. ZIP содержит закрытый SSH-ключ; храните его как секрет."] = "The profile was saved. The ZIP contains a private SSH key; keep it secret.",
        ["Не удалось сохранить профиль: "] = "Could not save the profile: ",
        ["Пароль: в данные подключения не включён."] = "Password: not included in the connection details.",
        ["После запуска появится системный запрос административных прав."] = "A system privilege prompt will appear after starting.",
        ["Установить сервер"] = "Install server",

        ["План подтверждён. Запрашиваем административные права..."] = "Plan confirmed. Requesting administrative privileges...",
        ["Удаление подтверждено. Запрашиваем административные права..."] = "Removal confirmed. Requesting administrative privileges...",
        ["Подтвердите административные права в системном окне PolicyKit."] = "Confirm administrative privileges in the PolicyKit system dialog.",
        ["Проверяем готовность пакетного менеджера "] = "Checking package manager readiness: ",
        ["Проверена платформа: "] = "Platform verified: ",
        ["Обнаружено окружение: "] = "Detected environment: ",
        ["Создаём резервную точку перед системными изменениями."] = "Creating a restore point before system changes.",
        ["Настраиваем защиту сети до запуска серверных служб."] = "Configuring network protection before starting server services.",
        ["Обновляем индекс системных пакетов apt."] = "Updating the apt package index.",
        ["Устанавливаем пакеты: "] = "Installing packages: ",
        ["Устанавливаем необходимые серверные компоненты."] = "Installing required server components.",
        ["Подготавливаем административную учётную запись."] = "Preparing the administrative account.",
        ["Записываем отдельный конфигурационный файл FSRDP для SSH."] = "Writing a dedicated FSRDP configuration file for SSH.",
        ["Записываем отдельный конфигурационный файл FSRDP."] = "Writing a dedicated FSRDP configuration file.",
        ["Создаём уникальный Ed25519-ключ переносимого профиля."] = "Creating a unique Ed25519 key for the portable profile.",
        ["Настраиваем системный GNOME Remote Desktop Remote Login."] = "Configuring system GNOME Remote Desktop Remote Login.",
        ["Проверяем синтаксис и эффективные параметры sshd."] = "Checking sshd syntax and effective settings.",
        ["Включаем и запускаем службу SSH."] = "Enabling and starting the SSH service.",
        ["Включаем и перезапускаем службу SSH."] = "Enabling and restarting the SSH service.",
        ["Проверяем независимый вход по созданному ключу."] = "Verifying independent login with the created key.",
        ["Запускаем GNOME Remote Desktop и проверяем, что firewall не открывает RDP наружу."] = "Starting GNOME Remote Desktop and verifying that the firewall does not expose RDP externally.",
        ["Запускаем xrdp и проверяем отсутствие внешнего прослушивания."] = "Starting xrdp and verifying that it is not listening externally.",
        ["Получаем fingerprint серверного ключа."] = "Retrieving the server key fingerprint.",
        ["Одноразовый ZIP-профиль сохранён: "] = "One-time ZIP profile saved: ",
        ["SSH, защита сети и выбранные компоненты установлены и проверены."] = "SSH, network protection, and the selected components were installed and verified.",
        ["Сервер FSRDP установлен и проверен."] = "The FSRDP server was installed and verified.",
        ["Развёртывание успешно завершено."] = "Deployment completed successfully.",
        ["Безопасное восстановление исходного состояния"] = "Safe restoration of the original state",
        ["RDP будет удалён, а SSH-профиль и доступ останутся рабочими."] = "RDP will be removed while the SSH profile and access remain operational.",
        ["FSRDP и OpenSSH Server будут удалены; SSH-подключения прекратятся."] = "FSRDP and OpenSSH Server will be removed; SSH connections will stop.",
        ["FSRDP, OpenSSH Server и настроенный межсетевой экран будут удалены; SSH-подключения прекратятся, сетевая защита будет отключена."] = "FSRDP, OpenSSH Server, and the configured firewall will be removed; SSH connections will stop and network protection will be disabled.",
        ["Активные SSH- и RDP-подключения могут быть прерваны."] = "Active SSH and RDP connections may be interrupted.",
        ["Операция завершена. Окно можно закрыть."] = "The operation is complete. You can close this window.",
        ["Пакетный менеджер требует восстановления."] = "The package manager requires repair.",
        ["FSRDP остановился до системных изменений. Восстановление может настроить незавершённые системные пакеты."] = "FSRDP stopped before system changes. Repair can configure unfinished system packages.",
        ["ПРОВЕРКА ПАКЕТНОГО МЕНЕДЖЕРА: "] = "PACKAGE MANAGER CHECK: ",
        ["Пакетный менеджер занят."] = "The package manager is busy.",
        ["Дождитесь завершения другой установки или обновления, затем повторите операцию FSRDP."] = "Wait for the other installation or update to finish, then retry the FSRDP operation.",
        ["Операция остановлена. Проверьте журнал перед закрытием окна."] = "The operation stopped. Review the log before closing the window.",
        ["ОШИБКА: "] = "ERROR: ",
        ["Восстанавливаем пакетный менеджер..."] = "Repairing the package manager...",
        ["Будут завершены прерванные настройки системных пакетов и исправлены их зависимости."] = "Interrupted system package configuration will be completed and dependencies repaired.",
        ["Восстановление пакетного менеджера подтверждено пользователем. Запрашиваем административные права..."] = "Package manager repair confirmed by the user. Requesting administrative privileges...",
        ["Пакетный менеджер восстановлен."] = "The package manager was repaired.",
        ["Закройте окно и заново подтвердите установку или удаление FSRDP."] = "Close this window and confirm FSRDP installation or removal again.",
        ["Проверка пакетного менеджера завершена успешно. Исходная операция автоматически не продолжалась."] = "The package manager check completed successfully. The original operation was not resumed automatically.",
        ["Дождитесь завершения другой установки или обновления и повторите восстановление."] = "Wait for the other installation or update to finish and retry the repair.",
        ["Восстановление пакетного менеджера не завершено."] = "Package manager repair did not complete.",
        ["Проверьте журнал. Исходная операция FSRDP не продолжалась."] = "Review the log. The original FSRDP operation was not resumed.",
        ["ОШИБКА ВОССТАНОВЛЕНИЯ ПАКЕТОВ: "] = "PACKAGE REPAIR ERROR: ",
        ["Открываем системное окно перезагрузки..."] = "Opening the system restart dialog...",
        ["Подтвердите перезагрузку в окне GNOME. После входа мастер автоматически продолжит удаление."] = "Confirm the restart in the GNOME dialog. After sign-in, the wizard will continue removal automatically.",
        ["Перезагрузка выбрана пользователем. Открываем штатный системный диалог GNOME..."] = "Restart selected by the user. Opening the standard GNOME system dialog...",
        ["Подтвердите перезагрузку в системном окне."] = "Confirm the restart in the system dialog.",
        ["Если системный диалог отменён, сохранённое удаление останется доступно для повторной попытки."] = "If the system dialog is canceled, the saved removal will remain available for another attempt.",
        ["Системный диалог перезагрузки открыт. Активные блокировки обрабатывает GNOME."] = "The system restart dialog is open. GNOME is handling active inhibitors.",
        ["Не удалось запустить перезагрузку."] = "The restart could not be started.",
        ["Сохранённое удаление не потеряно. Перезагрузите систему обычным способом или повторите попытку."] = "The saved removal was not lost. Restart the system normally or try again.",
        ["ОШИБКА ПЕРЕЗАГРУЗКИ: "] = "RESTART ERROR: ",
        ["Сеанс пользователя "] = "User session ",
        [" ещё не завершён."] = " has not ended yet.",
        ["При продолжении будут закрыты все процессы этого пользователя. Несохранённые данные в его программах могут быть потеряны."] = "Continuing will terminate all processes for this user. Unsaved data in the user's applications may be lost.",
        ["Удаление не начиналось. Для продолжения явно подтвердите завершение пользовательских процессов."] = "Removal has not started. Explicitly confirm termination of user processes to continue.",
        ["Выбранный режим удаления сохранён без паролей и ключей. После входа в систему мастер откроется и продолжит операцию."] = "The selected removal mode was saved without passwords or keys. After sign-in, the wizard will open and continue the operation.",
        ["Удаление безопасно приостановлено. Выберите перезагрузку сейчас или выполните её позже."] = "Removal was paused safely. Restart now or do so later.",
        ["Позже"] = "Later",
        ["Компоненты FSRDP удалены."] = "FSRDP components were removed.",
        ["Удаление успешно завершено."] = "Removal completed successfully.",
        ["Завершаем пользовательскую сессию..."] = "Ending the user session...",
        ["Мастер завершит процессы только созданной Deploy учётной записи, повторно проверит их отсутствие и продолжит удаление."] = "The wizard will terminate processes only for the account created by Deploy, verify that they are gone, and continue removal.",
        ["Завершение пользовательских процессов явно подтверждено. Повторяем безопасную проверку удаления..."] = "Termination of user processes was explicitly confirmed. Repeating the safe removal check...",
        ["Удаляем FSRDP и OpenSSH Server без переустановки."] = "Removing FSRDP and OpenSSH Server without reinstallation.",
        ["Удаляем только те системные пакеты, которых не было до развёртывания."] = "Removing only system packages that were not present before deployment.",
        ["Удаляем выбранный межсетевой экран, его конфигурацию и принадлежащие ему правила."] = "Removing the selected firewall, its configuration, and its rules.",
        ["Удаляем серверные пакеты и конфигурацию OpenSSH. OpenSSH Client сохраняется."] = "Removing OpenSSH server packages and configuration. OpenSSH Client is preserved.",
        ["Удаляем сохранённую точку состояния FSRDP."] = "Removing the saved FSRDP state checkpoint.",
        ["FSRDP и OpenSSH Server удалены. OpenSSH Client сохранён."] = "FSRDP and OpenSSH Server were removed. OpenSSH Client was preserved.",
        ["Управляемые настройки FSRDP удалены, исходная конфигурация восстановлена."] = "Managed FSRDP settings were removed and the original configuration was restored.",
        ["RDP-компоненты удалены. SSH-служба, пользователь, ключ профиля и правило SSH-порта сохранены и остаются управляемыми."] = "RDP components were removed. The SSH service, user, profile key, and SSH port rule were preserved and remain managed.",

        ["Права администратора подтверждены."] = "Administrator privileges confirmed.",
        ["Проверяем пароль и права администратора для "] = "Verifying password and administrator privileges for ",
        ["Проверяем существующего пользователя "] = "Checking existing user ",
        ["Ищем официальный Win64-пакет PowerShell/Win32-OpenSSH."] = "Looking for the official Win64 PowerShell/Win32-OpenSSH package.",
        ["Найден "] = "Found ",
        ["Скачиваем "] = "Downloading ",
        ["Проверяем цифровую подпись загруженного MSI."] = "Verifying the downloaded MSI digital signature.",
        ["Подпись действительна: "] = "Signature is valid: ",
        ["Сохраняем исходную конфигурацию в "] = "Saving the original configuration to ",
        ["Устанавливаем сервер из официального GitHub MSI."] = "Installing the server from the official GitHub MSI.",
        ["Исправляем права sshd_config и host keys официальным скриптом."] = "Repairing sshd_config and host key permissions with the official script.",
        ["Создаём локального администратора "] = "Creating local administrator ",
        ["Создаём конфигурацию и host keys."] = "Creating configuration and host keys.",
        ["Создаём входящее правило TCP "] = "Creating inbound TCP rule ",
        ["Включаем автоматический запуск и запускаем GitHub OpenSSH."] = "Enabling automatic startup and starting GitHub OpenSSH.",
        ["Проверяем доступность 127.0.0.1:"] = "Checking availability of 127.0.0.1:",
        ["Создаём управляемый Ed25519-ключ и одноразовый ZIP-профиль."] = "Creating a managed Ed25519 key and one-time ZIP profile.",
        ["GitHub OpenSSH слушает локальный порт "] = "GitHub OpenSSH is listening on local port ",
        [". Следующий тест выполняется из FSRDP."] = ". The next test is performed from FSRDP.",
        ["Сохраняем существующие конфигурацию и ключи перед изменением OpenSSH."] = "Saving the existing configuration and keys before changing OpenSSH.",
        ["Существующие данные сохранены: "] = "Existing data saved: ",
        ["Удаляем изменения FSRDP и восстанавливаем прежнюю конфигурацию OpenSSH."] = "Removing FSRDP changes and restoring the previous OpenSSH configuration.",
        ["Удаляем FSRDP и OpenSSH Server, установленный текущей установкой Deploy."] = "Removing FSRDP and OpenSSH Server installed by the current Deploy installation.",
        ["Удаляем FSRDP и OpenSSH Server независимо от происхождения установки."] = "Removing FSRDP and OpenSSH Server regardless of installation origin.",
        ["Удаляем управляемый ключ текущей установки."] = "Removing the managed key of the current installation.",
        ["Удаляем правило TCP, созданное Deploy для порта "] = "Removing the TCP rule created by Deploy for port ",
        ["Удаляем локальный профиль и файлы созданной Deploy учётной записи."] = "Removing the local profile and files of the account created by Deploy.",
        ["Удаляем регистрацию службы sshd."] = "Removing the sshd service registration.",
        ["Удаляем серверную конфигурацию, host keys и authorized_keys."] = "Removing the server configuration, host keys, and authorized_keys.",
        ["Удаляем системный компонент OpenSSH Server, если он установлен."] = "Removing the OpenSSH Server system component if installed.",
        ["Удаляем GitHub Win32-OpenSSH штатным Windows Installer."] = "Removing GitHub Win32-OpenSSH with Windows Installer.",
        ["Удаляем каталоги GitHub OpenSSH из Program Files."] = "Removing GitHub OpenSSH directories from Program Files.",
        ["FSRDP и установленный им OpenSSH Server удалены."] = "FSRDP and the OpenSSH Server it installed were removed.",
        ["Управляемые настройки FSRDP удалены, существовавший ранее OpenSSH сохранён и его конфигурация восстановлена."] = "Managed FSRDP settings were removed; the pre-existing OpenSSH was preserved and its configuration restored.",
        ["SSH-служба, пользователь, ключ профиля и правило SSH-порта сохранены и остаются управляемыми."] = "The SSH service, user, profile key, and SSH port rule were preserved and remain managed.",
        ["Если обнаружены действующие пользовательские правила nftables, мастер сохранит их и пропустит автоматическую настройку."] = "If active custom nftables rules are detected, the manager will preserve them and skip automatic firewall configuration.",
        ["Обнаружены действующие пользовательские правила nftables. Существующие правила сохранены; автоматическая настройка firewall пропущена."] = "Active custom nftables rules were detected. The existing rules were preserved and automatic firewall configuration was skipped.",
        ["Пользовательские правила nftables сохранены. Автоматическая настройка firewall пропущена."] = "Custom nftables rules were preserved. Automatic firewall configuration was skipped.",
        ["Пользовательские правила nftables сохранены. Мастер не изменял firewall; убедитесь, что SSH TCP "] = "Custom nftables rules were preserved. The manager did not change the firewall; make sure SSH TCP ",
        [" разрешён вручную."] = " is allowed manually.",
        ["ПРЕДУПРЕЖДЕНИЕ: "] = "WARNING: ",
        ["ОШИБКА"] = "ERROR"
    };

    private static readonly KeyValuePair<string, string>[] ReplacementPairs = RussianToEnglish
        .OrderByDescending(pair => pair.Key.Length)
        .ToArray();

    public static DeployLanguageKind Current { get; private set; } = DeployLanguageKind.English;
    public static DeployLanguageKind Recommended { get; private set; } = DeployLanguageKind.English;
    public static bool HasSavedPreference { get; private set; }
    public static bool IsEnglish => Current == DeployLanguageKind.English;

    public static void Initialize()
    {
        lock (Sync)
        {
            if (_initialized)
            {
                return;
            }

            Recommended = DetectRecommendedLanguage();
            if (TryLoad(out var saved))
            {
                Current = saved;
                HasSavedPreference = true;
            }
            else
            {
                Current = Recommended;
                HasSavedPreference = false;
            }

            _initialized = true;
        }
    }

    public static void SetLanguage(DeployLanguageKind language)
    {
        Initialize();
        Current = language;
        TrySave(language);
        HasSavedPreference = true;
    }

    public static string Text(string russian, string english) => IsEnglish ? english : russian;

    public static string Translate(string? value) =>
        IsEnglish ? TranslateToEnglish(value) : value ?? string.Empty;

    public static string TranslateToEnglish(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return value ?? string.Empty;
        }

        if (RussianToEnglish.TryGetValue(value, out var exact))
        {
            return exact;
        }

        var translated = SshPasswordRecoveryTranslations.Translate(value);
        foreach (var pair in ReplacementPairs)
        {
            if (translated.Contains(pair.Key, StringComparison.Ordinal))
            {
                translated = translated.Replace(pair.Key, pair.Value, StringComparison.Ordinal);
            }
        }

        return translated;
    }

    public static bool ContainsRussian(string? value) =>
        !string.IsNullOrEmpty(value) && value.Any(character =>
            character is >= '\u0400' and <= '\u04FF');

    private static DeployLanguageKind DetectRecommendedLanguage()
    {
        var candidates = new[]
        {
            CultureInfo.CurrentUICulture.Name,
            CultureInfo.CurrentCulture.Name,
            Environment.GetEnvironmentVariable("LC_ALL"),
            Environment.GetEnvironmentVariable("LC_MESSAGES"),
            Environment.GetEnvironmentVariable("LANGUAGE"),
            Environment.GetEnvironmentVariable("LANG")
        };

        return candidates.Any(IsRussianLocale)
            ? DeployLanguageKind.Russian
            : DeployLanguageKind.English;
    }

    private static bool IsRussianLocale(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var normalized = value.Trim().Replace('_', '-');
        return normalized.Equals(RussianCode, StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith(RussianCode + "-", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith(RussianCode + ":", StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryLoad(out DeployLanguageKind language)
    {
        language = Recommended;
        try
        {
            if (!File.Exists(PreferencePath))
            {
                return false;
            }

            var value = File.ReadAllText(PreferencePath).Trim();
            if (value.Equals(RussianCode, StringComparison.OrdinalIgnoreCase))
            {
                language = DeployLanguageKind.Russian;
                return true;
            }
            if (value.Equals(EnglishCode, StringComparison.OrdinalIgnoreCase))
            {
                language = DeployLanguageKind.English;
                return true;
            }
        }
        catch
        {
        }

        return false;
    }

    private static void TrySave(DeployLanguageKind language)
    {
        try
        {
            var directory = Path.GetDirectoryName(PreferencePath)!;
            Directory.CreateDirectory(directory);
            File.WriteAllText(
                PreferencePath,
                language == DeployLanguageKind.Russian ? RussianCode : EnglishCode);
        }
        catch
        {
            // The selected language still applies to the current process.
        }
    }

    private static string PreferencePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Fagomson",
        "SSHServerDeploy",
        "language.txt");
}
