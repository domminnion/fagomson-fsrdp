<p align="center">
  <img src="./media/fsrdp.png" width="104" height="104" alt="FSRDP logo">
</p>

<h1 align="center">FSRDP</h1>

<p align="center"><strong>Remote desktop, SSH terminal, and SFTP file transfer</strong></p>

<p align="center">
  <a href="https://fagomson.info/en/projects/fsrdp/">Official website</a> ·
  <a href="https://fagomson.info/en/projects/fsrdp/#windows">Download for Windows</a> ·
  <a href="https://www.youtube.com/@fagomson">YouTube channel</a> ·
  <a href="./README.md">Русский</a>
</p>

FSRDP brings together the [Fagomson Secure RDP Client](./windows/client/README.en.md) for remote access and the [Fagomson SSH Server Manager](./windows/server-manager/README.en.md) for OpenSSH administration. The client can open an RDP session through an SSH tunnel, run commands, and transfer files. Administrators can use the server manager to configure OpenSSH and issue SSH key bundles to users.

## Windows

| Project page | What it does | Windows x64 release |
| --- | --- | --- |
| [**Fagomson Secure RDP Client**](./windows/client/README.en.md) | Direct RDP and RDP over SSH, saved connection profiles, an SSH terminal, and SFTP. | [0.27.17](https://github.com/domminnion/fagomson-fsrdp/releases/tag/client-v0.27.17) |
| [**Fagomson SSH Server Manager**](./windows/server-manager/README.en.md) | Configure OpenSSH, manage users, and issue SSH key bundles for [client](./windows/client/README.en.md) connections. | [0.9.24 Stable](https://github.com/domminnion/fagomson-fsrdp/releases/tag/server-manager-v0.9.24) |

Stable **Windows x64** installers and their SHA-256 checksums are available on the [download page](https://fagomson.info/en/projects/fsrdp/#windows).

## Videos

| Windows · client and server manager | Android · FSRDP Mobile |
| --- | --- |
| <a href="https://www.youtube.com/watch?v=lXoL77VOS7g"><img src="https://i.ytimg.com/vi/lXoL77VOS7g/maxresdefault.jpg" width="360" alt="Watch the FSRDP for Windows and SSH Server Manager walkthrough on YouTube"></a> | <a href="https://www.youtube.com/watch?v=ugyNE7dXPwA"><img src="https://i.ytimg.com/vi/ugyNE7dXPwA/maxresdefault.jpg" width="360" alt="Watch the FSRDP Mobile walkthrough on YouTube"></a> |
| [Retrieve the SSH key bundle and verify an RDP connection](https://www.youtube.com/watch?v=lXoL77VOS7g) | [RDP, SSH, and sending a photo from Telegram over SFTP](https://www.youtube.com/watch?v=ugyNE7dXPwA) |

Both videos are in Russian.

## Linux · in development

The client and server manager are in development for **Debian, Ubuntu, and ALT Linux**. The client is in **Alpha** and the server manager is in **Preview**. Release announcements will appear on the [project website](https://fagomson.info/en/projects/fsrdp/#linux).

## Android

**FSRDP Mobile** offers remote desktop access, an SSH terminal, and SFTP file transfer on Android. The app is available to participants in the [Google Play closed test](https://play.google.com/apps/testing/com.fagomson.aRDP). See [FSRDP Mobile on the official website](https://fagomson.info/en/projects/fsrdp/#mobile) for current links.
