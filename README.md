<p align="center">
  <img src="./media/fsrdp.png" width="104" height="104" alt="Логотип FSRDP">
</p>

<h1 align="center">FSRDP</h1>

<p align="center"><strong>Удалённый рабочий стол, SSH-терминал и передача файлов по SFTP</strong></p>

<p align="center">
  <a href="https://fagomson.info/ru/projects/fsrdp/">Официальный сайт</a> ·
  <a href="https://fagomson.info/ru/projects/fsrdp/#windows">Скачать для Windows</a> ·
  <a href="https://www.youtube.com/@fagomson">YouTube-канал</a> ·
  <a href="./README.en.md">English</a>
</p>

FSRDP объединяет [Fagomson Secure RDP Client](./windows/client/README.md) для удалённого доступа и [Fagomson SSH Server Manager](./windows/server-manager/README.md) для управления OpenSSH. В клиенте можно открыть рабочий стол по RDP через SSH-туннель, выполнить команды в терминале и передать файлы. Через панель администратор настраивает сервер и выдаёт пользователям комплекты SSH-ключей.

## Windows

| Страница проекта | Для чего нужен | Релиз Windows x64 |
| --- | --- | --- |
| [**Fagomson Secure RDP Client**](./windows/client/README.md) | RDP напрямую или через SSH-туннель, профили подключений, SSH-терминал и SFTP. | [0.27.17](https://github.com/domminnion/fagomson-fsrdp/releases/tag/client-v0.27.17) |
| [**Fagomson SSH Server Manager**](./windows/server-manager/README.md) | Настройка OpenSSH, управление пользователями и выдача комплектов ключей для подключения из [клиента](./windows/client/README.md). | [0.9.24 Stable](https://github.com/domminnion/fagomson-fsrdp/releases/tag/server-manager-v0.9.24) |

Стабильные установщики для **Windows x64** и их контрольные суммы SHA-256 доступны [на странице загрузки](https://fagomson.info/ru/projects/fsrdp/#windows).

## Видео

| Windows · клиент и серверная панель | Android · FSRDP Mobile |
| --- | --- |
| <a href="https://www.youtube.com/watch?v=lXoL77VOS7g"><img src="https://i.ytimg.com/vi/lXoL77VOS7g/maxresdefault.jpg" width="360" alt="Смотреть обзор FSRDP для Windows и Fagomson SSH Server Manager на YouTube"></a> | <a href="https://www.youtube.com/watch?v=ugyNE7dXPwA"><img src="https://i.ytimg.com/vi/ugyNE7dXPwA/maxresdefault.jpg" width="360" alt="Смотреть обзор FSRDP Mobile на YouTube"></a> |
| [Получение комплекта ключей и проверка входа по RDP](https://www.youtube.com/watch?v=lXoL77VOS7g) | [RDP, SSH и отправка фото из Telegram по SFTP](https://www.youtube.com/watch?v=ugyNE7dXPwA) |

## Linux · в разработке

Готовим клиент и серверную панель для **Debian, Ubuntu и ALT Linux**. Клиент находится на стадии **Alpha**, панель управления — **Preview**. Новости о выпусках будут на [странице проекта](https://fagomson.info/ru/projects/fsrdp/#linux).

## Android

**FSRDP Mobile** позволяет работать с удалённым рабочим столом, SSH-терминалом и файлами по SFTP с телефона. Приложение доступно участникам [закрытого тестирования Google Play](https://play.google.com/apps/testing/com.fagomson.aRDP). Актуальные ссылки собраны [в разделе FSRDP Mobile](https://fagomson.info/ru/projects/fsrdp/#mobile).
