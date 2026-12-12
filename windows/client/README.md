# Fagomson Secure RDP Client для Windows

**0.27.17 Stable · Windows x64** · [English](README.en.md)

FSRDP объединяет удалённый рабочий стол, SSH-терминал и двухпанельный файловый менеджер SFTP. К рабочему столу можно подключиться напрямую по RDP или через SSH-туннель. При подключении через SSH порт RDP можно оставить закрытым для интернета.

**[Скачать установщик для Windows x64](https://fagomson.info/files/fsrdp/FSRDP-0.27.17-Setup.exe)** · [SHA-256](https://fagomson.info/files/fsrdp/FSRDP-0.27.17-Setup.exe.sha256) · [Релиз на GitHub](https://github.com/domminnion/fagomson-fsrdp/releases/tag/client-v0.27.17) · [Страница на Fagomson.info](https://fagomson.info/ru/projects/fsrdp/client/)

## Первое подключение

1. Установите и откройте FSRDP. Нажмите **Создать вручную**. Если у вас есть профиль FSRDP в ZIP или файл `.rdp`, нажмите **Загрузить профиль**.
2. В новом профиле выберите прямой RDP или подключение через SSH. Укажите адрес сервера, порт и пользователя. Для SSH выберите вход по паролю или ключу. Если нужен рабочий стол через туннель, включите RDP и укажите адрес и порт рабочего стола, доступные с SSH-сервера.
3. Нажмите **Сохранить профиль**, затем **RDP**, **Терминал** или **SFTP**. Для терминала и передачи файлов достаточно SSH-профиля.

Диспетчер подключений позволяет держать открытыми несколько независимых сеансов. Можно переносить профили между компьютерами и импортировать настройки из Bitvise или PuTTY. [Справка клиента](src/Fagomson.RdpOverSsh/Help/ru.md)

Если администратор подготовил для вас комплект ключа в [Fagomson SSH Server Manager](../server-manager/README.md), подключитесь по SSH и в настройках профиля откройте **Доступ SSH этого профиля → Открыть… → Получить комплект с сервера**. В пятиминутном обзоре показан весь путь от создания профиля до проверочного входа по ключу и открытия рабочего стола. [Смотреть на YouTube](https://youtu.be/lXoL77VOS7g)

## Сборка

Сборка проверена на Windows x64 с .NET SDK 10.0.404. Оба приложения используют .NET Framework 4.6.2. Команду выполняйте из каталога `windows/client`. SDK восстановит пакеты NuGet и соберёт терминальную библиотеку, графический клиент и CLI.

```powershell
dotnet build .\src\Fagomson.RdpOverSsh.Cli\Fagomson.RdpOverSsh.Cli.csproj -c Release
```

Готовые `FSRDP.exe` и `FSRDP.Cli.exe` находятся в `src\Fagomson.RdpOverSsh.Cli\bin\Release\net462\`. При переносе сборки сохраняйте рядом файлы конфигурации и библиотеки из этого каталога.

Для сборки собственного Setup нужны инструменты WiX, MSVC и автономный установщик .NET Framework 4.8. Команда и расположение зависимостей приведены в [инструкции упаковщика](installer/README.md#зависимости-сборки-setup).

## Проверка

CLI выводит справку по командам и выполняет автономные проверки импорта профиля, получения комплекта и проверки ключа. Для проверок укажите отдельный каталог данных.

```powershell
$cli = '.\src\Fagomson.RdpOverSsh.Cli\bin\Release\net462\FSRDP.Cli.exe'
& $cli --help
$testData = Join-Path ([System.IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
& $cli self-test --data-dir $testData
```

## Состав

- `src/Fagomson.RdpOverSsh` содержит WPF-интерфейс, логику подключений и встроенные ресурсы. Каталог `Maintenance` содержит сценарии, которые Windows-клиент использует для обслуживания удалённых систем.
- `src/Fagomson.RdpOverSsh.Cli` содержит точку входа CLI. Оба клиента используют код графического проекта и общую версию из `FSRDP.Version.props`.
- `installer` содержит исходники MSI, загрузчика Setup и действия MSI на C для завершения работающего клиента.
- `vendor/VtNetCore` содержит исходники терминальной библиотеки и её [лицензию MIT](vendor/VtNetCore/LICENSE). Сведения о сторонних компонентах приведены в [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
