FSRDP - Fagomson Secure RDP Client
0.27.15 Stable — portable / переносимая сборка

RU
1. Распакуйте архив в отдельную папку.
2. Запустите FSRDP.exe.
3. Профили, ключи и настройки сохраняются рядом с программой в папке Data.
4. Для переноса скопируйте всю папку целиком.
5. Не запускайте FSRDP.exe прямо из ZIP-архива.
6. Подсказка после отказа по ключу описана в справке «Смена порта между Bitvise и OpenSSH». История входов хранится в Data.
7. В поле «Команда FSRDP» нажмите Tab для подсказок. Готовые и свои команды доступны в «Справочнике команд». Для запуска мышью нажмите «Вставить в терминал», затем «Enter».

Fix 18: настройки -> Поведение верхней панели: задержки, область края и число кликов.
Меню «Команды» в RDP отправляет системный экран и диспетчер задач удалённой Windows.
Команда «Отключить RDP» закрывает рабочий стол, сохраняя SSH-сессию и её инструменты.
Ctrl+Alt+End — удалённый системный экран; физическое Ctrl+Alt+Delete остаётся локальным.
Перед обновлением установленной копии завершите клиент; сохраните её папку Data.

EN
1. Extract the archive to a dedicated folder.
2. Run FSRDP.exe.
3. Profiles, keys and settings are stored beside the application in the Data folder.
4. Copy the entire folder to move the portable installation.
5. Do not run FSRDP.exe directly from the ZIP archive.
6. For the prompt after a rejected key, see “Switching ports between Bitvise and OpenSSH” in Help. Sign-in history is stored in Data.
7. Press Tab in the FSRDP command field for suggestions. Use Command reference to browse built-in commands and save your own. To run a command with the mouse, click Paste into terminal, then Enter.

Fix 18: Settings -> Top toolbar behavior: delays, edge area and click count.
The RDP Commands menu sends Windows security and Task Manager to the remote session.
Disconnect RDP closes the remote desktop connection and keeps the SSH session and its tools available.
Ctrl+Alt+End opens remote Windows security; physical Ctrl+Alt+Delete stays local.
Exit the installed client before replacing it; preserve its Data folder.

Связка с SSH Server Manager: встроенная Документация → темы о ключевых комплектах менеджера.
Выпущенный ZIP получает кнопка «Получить комплект с сервера» либо «Загрузить профиль…».
«Создать и установить» создаёт другой ключ самим клиентом. Обычный OpenSSH также
поддерживается; у других клиентов параметры и ключи настраиваются вручную.
