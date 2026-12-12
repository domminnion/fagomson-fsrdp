# Fagomson SSH Server Manager для Windows x64

Панель управляет локальными пользователями Windows, доступом по OpenSSH и выдачей ключевых комплектов для FSRDP. В комплекте три программы: графическая панель, консольная утилита и помощник ShadowHost. Они собираются из исходников **0.9.24 Stable**. Версия задана в [ManagerVersion.props](windows/src/ManagerVersion.props).

## Переносимый комплект

Потребуются Windows x64, PowerShell и .NET 8 SDK или более новый SDK с поддержкой .NET 8. При первом восстановлении зависимостей нужен доступ к NuGet либо локальный кэш соответствующих пакетов.

Из каталога с этим README выполните:

```powershell
.\windows\build-windows-x64.ps1
```

Сценарий собирает GUI, CLI и ShadowHost как самостоятельные программы для `win-x64`, добавляет документацию и создаёт `artifacts\Fagomson-SSH-Server-Manager-0.9.24-win-x64-portable.zip` вместе с SHA-256. Для повторной сборки той же версии укажите новый каталог через `-ArtifactDirectory`.

## Установщик

Для сборки установщика дополнительно понадобится WiX CLI с командой `wix build`. Следующие команды используют переносимый ZIP из предыдущего шага и иконку из исходников:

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
