# Fagomson Secure RDP Client для Windows

Исходники графического клиента FSRDP и консольного клиента FSRDP.Cli версии **0.27.17**. Графический клиент поддерживает прямой RDP, RDP через SSH, интерактивный SSH-терминал и двухпанельный SFTP. Режимы работы описаны во встроенной [русской справке](src/Fagomson.RdpOverSsh/Help/ru.md) и [английской справке](src/Fagomson.RdpOverSsh/Help/en.md).

## Сборка

Сборка проверена на Windows x64 с .NET SDK 10.0.404. Оба приложения используют .NET Framework 4.6.2. Команду выполняйте из каталога `windows/client`. SDK восстановит пакеты NuGet и соберёт терминальную библиотеку, графический клиент и CLI.

```powershell
dotnet build .\src\Fagomson.RdpOverSsh.Cli\Fagomson.RdpOverSsh.Cli.csproj -c Release
```

Готовые `FSRDP.exe` и `FSRDP.Cli.exe` находятся в `src\Fagomson.RdpOverSsh.Cli\bin\Release\net462\`. При переносе сборки сохраняйте рядом файлы конфигурации и библиотеки из этого каталога. Готовый установщик версии 0.27.17 доступен на [странице проекта](https://fagomson.info/ru/projects/fsrdp/#windows).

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
