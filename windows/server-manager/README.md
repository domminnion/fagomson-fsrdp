# Fagomson SSH Server Manager

<img src="windows/src/Fagomson.SshServer.Deploy.Windows/Assets/FagomsonServerDeploy-A.png" width="88" alt="Значок Fagomson SSH Server Manager">

**0.9.24 Stable · Windows x64** · [English](README.en.md)

Панель для администратора компьютера, к которому пользователи подключаются по SSH. С её помощью можно установить или обновить OpenSSH, настроить порт и вход по паролю, а также проверить текущие подключения. В окне «Пользователи и ключи» администратор создаёт локальные учётные записи Windows, выдаёт персональные комплекты SSH-ключей и готовит их замену. Пользователь получает свой комплект в [Fagomson Secure RDP Client](../client/README.md) и подключается к тому же компьютеру.

**[Скачать для Windows x64 на GitHub](https://github.com/domminnion/fagomson-fsrdp/releases/tag/server-manager-v0.9.24)** · [Страница на сайте Fagomson](https://fagomson.info/ru/projects/fsrdp/server-manager/)

## Первый запуск

1. На компьютере, которым хотите управлять, запустите установщик `Fagomson-SSH-Server-Manager-0.9.24-Setup-2.exe`. Откройте панель с правами администратора Windows.
2. При первой настройке назначьте владельца панели в разделе «Настройки → Общие → Владелец и полномочия панели». Затем откройте «Управление сервером» и проверьте состояние OpenSSH.
3. Чтобы выдать ключ, откройте «Пользователи и ключи», выберите нужную учётную запись и подготовьте комплект. Выпуск и замена комплекта описаны в [руководстве администратора](docs/WINDOWS-MANAGER-GUIDE.md). В [видеообзоре на русском](https://youtu.be/lXoL77VOS7g) показано, как получить готовый комплект в клиенте и проверить вход.

## Сборка из исходников

В комплект входят графическая панель, консольная утилита и помощник ShadowHost. Их версия задана в [ManagerVersion.props](windows/src/ManagerVersion.props).

### Переносимый комплект

Потребуются Windows x64, PowerShell и .NET 8 SDK или более новый SDK с поддержкой .NET 8. При первом восстановлении зависимостей нужен доступ к NuGet либо локальный кэш соответствующих пакетов.

Из каталога с этим README выполните команду

```powershell
.\windows\build-windows-x64.ps1
```

Сценарий собирает GUI, CLI и ShadowHost как самостоятельные программы для `win-x64`, добавляет документацию и создаёт `artifacts\Fagomson-SSH-Server-Manager-0.9.24-win-x64-portable.zip` вместе с SHA-256. Для повторной сборки той же версии укажите новый каталог через `-ArtifactDirectory`.

### Установщик

Для сборки установщика дополнительно понадобится WiX CLI с командой `wix build`. Команды используют переносимый ZIP из предыдущего шага и иконку из исходников.

```powershell
$archive = '.\artifacts\Fagomson-SSH-Server-Manager-0.9.24-win-x64-portable.zip'
.\windows\installer\Build-Setup.ps1 `
    -PortableArchive $archive `
    -ArchiveSha256 (Get-FileHash $archive -Algorithm SHA256).Hash `
    -IconDirectory '.\windows\src\Fagomson.SshServer.Deploy.Windows\Assets' `
    -OutputDirectory '.\artifacts\setup'
```

Результат — `artifacts\setup\Fagomson-SSH-Server-Manager-0.9.24-Setup-2.exe`. Установщик содержит MSI с комплектом панели.

## Структура

- [windows/src](windows/src) — GUI, CLI, ShadowHost, манифесты и иконки.
- [shared/src](shared/src) — общая библиотека, используемая Windows-панелью.
- [windows/installer](windows/installer) — описание MSI и загрузчик установщика.
- [docs](docs) — встроенные руководства [на русском](docs/WINDOWS-MANAGER-GUIDE.md) и [на английском](docs/WINDOWS-MANAGER-GUIDE.en.md), [справочник CLI](docs/WINDOWS-MANAGER-CLI.md), [заметки выпуска](docs/WINDOWS-MANAGER-0.9.24.txt) и [лицензионные уведомления сторонних библиотек](docs/WINDOWS-THIRD-PARTY-NOTICES.txt).
