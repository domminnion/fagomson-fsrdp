# CLI: понятный вывод

GUI: запустите FSRDP.exe. Консоль: FSRDP.Cli.exe в той же папке.
CLI хранит профили отдельно от GUI.

```powershell
.\FSRDP.Cli.exe profiles --format text
.\FSRDP.Cli.exe import --package .\profile.zip --name "Мой сервер" --format text
.\FSRDP.Cli.exe ssh-check --profile "Мой сервер" --format text
.\FSRDP.Cli.exe rdp-check --profile "Мой сервер" --format text
```

Для входа с паролем ключа добавьте --ask-passphrase.
При первом подключении сверяйте отпечаток сервера и передавайте --host-key SHA256:...
Пароли не передавайте аргументами командной строки.

Без --format text сохраняется JSON для автоматизации.
ssh-check по умолчанию проверяет авторизацию и командный канал.
Для намеренной проверки только авторизации есть --auth-only.
rdp-check проверяет ответ RDP через туннель, но не вход в рабочий стол.

Manager:
```powershell
.\Fagomson.SSH.Server.Manager.Cli.exe status --format text
.\Fagomson.SSH.Server.Manager.exe --admin-panel
```
