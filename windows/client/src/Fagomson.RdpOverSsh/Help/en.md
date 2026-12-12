# FSRDP 0.27.15 Stable for Windows — help

## Getting started

What the client does, how to choose a connection, and how to sign in.

### Using this guide

Choose a chapter on the left and expand it with the arrow. Each topic opens separately. Search matches titles and text and keeps the parent chapters visible. Try “MikroTik”, “disable password”, “xrdp” or “reconnect”.

Start with Quick start if you already have the endpoint and credentials. For a virtual server, open Working with a VPS. For a ZIP issued by SSH Server Manager, open Receiving a manager package. To manage a server from the client, open Remote maintenance.

### Purpose and capabilities

FSRDP is a portable Windows client for remote work. It combines a protected SSH tunnel, Remote Desktop for Windows and Linux, an SSH terminal, SFTP, and profile management in one application.

Main capabilities:

- RDP through an SSH tunnel without publishing the RDP port on the Internet.
- Direct RDP over a local network, VPN, or published address.
- Server OS discovery over SSH and Winbox over SSH for MikroTik.
- An interactive SSH terminal and a two-pane SFTP file manager.
- One active session or multiple independent connections in Connection Manager.
- SSH password authentication or private keys in Bitvise/PuTTY PPK v2/v3, OpenSSH, and PEM formats.
- A local key store, server key installation, access verification, and safe rollback.
- Import of FSRDP ZIP, Bitvise TLP/BSCP, PuTTY REG, and .rdp files.
- Portable profiles, tool shortcuts, backup addresses, and recovery after the network returns.

The SSH workflow requires a working SSH server on the remote side. RDP also requires a reachable desktop service on the target Windows or Linux system.

### Quick start

1. Select **Create manually**, **Load profile**, or **Load folder**.
2. For a new profile, choose an SSH tunnel or direct RDP.
3. Enter the address, port, user, and authentication method. For a key, select a file or a Key Store item.
4. Enable RDP when needed and check its address, port, and display settings.
5. Select **Save profile**.
6. Use **RDP**, **Terminal**, or **SFTP**.

Terminal and SFTP are available only for SSH profiles, but RDP does not have to be configured. Direct RDP does not use SSH settings.

### Connection types

**Protected SSH tunnel.** FSRDP first establishes SSH, then creates a local tunnel to the RDP service. The profile can also provide Terminal and SFTP.

**Direct remote computer.** FSRDP starts RDP without SSH. Use this for a local network, VPN, or an already protected published address. Terminal, SFTP, and SSH management are unavailable.

The type of a new profile is selected before its first save. To use another type, create or duplicate a profile and configure the copy.

## Profiles and data migration

Create or edit profiles, import from other clients, export and back up data.

### Main window and profiles

The profile list is on the left. A card shows whether a profile is selected and connected. The upper area displays status, quick tool buttons, and disconnect.

A new profile starts as a draft and is not saved automatically. **Save** adds it permanently; **Cancel** removes the draft and restores the previous selection. FSRDP warns about unsaved changes before switching profiles or connecting.

The profile context menu can:

- rename a profile;
- create an independent duplicate;
- create desktop shortcuts for RDP, Terminal, and SFTP;
- delete the profile.

**Load profile** adds one supported file. **Load folder** searches a selected folder for supported profiles. A safe copy is created when names collide. **Export** creates a portable ZIP for the selected profile. Save changes before exporting so the package unambiguously matches the profile shown on screen.

The connection log is at the bottom. It can be copied or cleared.

### Importing profiles

**FSRDP ZIP.** Adds a portable profile together with the required private key and saved encrypted credentials.

Import restores archived data rather than rediscovering the current server key or managed-installation state. Even a completely fresh client receives old details when an old ZIP is loaded. Reusing the same address, port, user name, and password after redeployment does not guarantee that the former key and its tag still match. Deleting a profile from the list, a local key, or a ZIP does not revoke the public key on the server. If no current package is available, see **Lost key: recovery without reinstalling the server**.

**Bitvise TLP/BSCP.** Imports addresses, ports, users, tunnel/RDP settings, and an available private key. The source file is unchanged. When installed Bitvise can retrieve a stored RDP password through its native mechanism from a temporary copy, FSRDP transfers it; otherwise the password can be entered later.

**PuTTY REG.** Imports an exported PuTTY sessions branch. An adjacent available PPK is transferred automatically. PuTTY does not export SSH passwords, so they must be entered manually.

**.rdp file.** Creates a direct RDP profile. Before adding it, review the name, address, port, Windows user, full screen, and clipboard. A Windows password is not imported.

Folder loading processes supported sources in a batch. Review every imported profile and save any corrections.

### Export, Data, and updates

**Updating with Setup.** Run the downloaded installer under your Windows account. Select Install / Update, or Repair if Setup shows its maintenance screen. Updating and repairing an installed copy preserve the profiles, keys and settings in its Data folder.

If FSRDP is running, including in the notification area, Setup shows the Close applications page. Select Allow closing and then Continue to end the client and its active connections. Select Cancel to keep the current session open. If the client asks to save a profile, respond in its window. If the page appears again, close the remaining FSRDP windows and continue.

**Rebuilds with the same version.** Run the newly downloaded Setup and choose Repair if Setup opens the maintenance screen. Check the build timestamp next to the version number.

**Moving a profile.** Installed and manually unpacked copies have separate Data folders. Use Export to move a single profile.

Export creates a ZIP containing profile.json, the private key for key-based SSH authentication, and saved encrypted passwords. A direct RDP profile does not require an SSH key. A key passphrase is not written to the package.

Save the profile before exporting. On another computer, use **Load profile** rather than arranging ZIP contents manually. A package containing a working key or password effectively grants access, so share it only with a trusted recipient.

The portable build stores state beside the application in Data: profiles, private and public keys, trusted server keys, the deployment catalog, and settings.

To avoid a mixed state:

- close every FSRDP window and process before copying Data;
- move the whole folder instead of merging individual JSON and key files from different copies;
- do not synchronize Data while the application is running, because in-memory state can overwrite some files on exit;
- unpack a new portable build into a separate folder;
- prefer profile ZIP export and loading for one connection.

A backup of the complete Data folder made while FSRDP is closed preserves the relationship between profiles, keys, and known installations.

### Endpoint, port and RDP

The automatically chosen package address may be local. NAT can make the external SSH port differ from the server port. Retrieval through a connected profile retains the current SSH endpoint and asks for confirmation when the port differs. For file import, review the external host and port yourself.

Do not substitute the external SSH address for the RDP destination inside the tunnel. For ordinary RDP to that same server the internal destination is `127.0.0.1:3389`, unless configured differently by the administrator.

The current Windows user-panel issuance path produces an SSH package with RDP disabled. If RDP is needed, review/enable its client settings and ensure that the server and account permit RDP. Key issuance alone does not configure all of that.

The manager package does not contain the Windows RDP password. Enter it separately; the key passphrase or outer ZIP password cannot replace it. Successful SSH key verification does not verify RDP service availability, Windows logon rights or the desktop password.

## Remote Desktop (RDP)

Direct RDP, RDP over SSH, Linux desktops, separate credentials and system commands.

### RDP settings and credentials

For RDP through SSH, the address inside the tunnel is normally 127.0.0.1, the standard port is 3389, and local port 0 selects a free port automatically. Use another internal address when the SSH server is a gateway to a separate RDP computer.

For direct RDP, enter the real remote-computer address and RDP port. No SSH tunnel is created. **SSH credentials for RDP** is hidden: separate RDP credentials are used.

The user field accepts a local name, DOMAIN\user, or user@domain. A simple name for direct RDP is passed as a local account of the remote computer so Windows does not substitute the current computer's user.

When **SSH credentials for RDP** is disabled, blank RDP user and password fields are not replaced with SSH credentials. Windows may display a prompt, use Credential Manager, or reuse RDP credentials stored earlier.

Enable **SSH credentials for RDP** when Remote Desktop uses the same user name and password as SSH. While enabled, the separate RDP fields are unavailable, but their previously saved values are retained and become active again when the option is disabled.

The option uses the SSH account name and password specifically. A private SSH key and its passphrase are not an RDP password and cannot be supplied in its place. If the profile authenticates to SSH only with a key and the client does not know the account password, enter separate RDP credentials or allow Windows to request them.

GNOME Remote Login uses separate service credentials. They open the sign-in screen, where a personal system account is selected. Matching SSH credentials from an earlier deployment does not mean that the service accepts every local user's credentials. See **GNOME Remote Login: Ubuntu and other systems**.

The Windows message **An authentication error has occurred. Extended information is available** normally means that the RDP user or password is missing or rejected. If FSRDP already shows a connected SSH tunnel and a reachable RDP port, this is not an SSH failure. Enable **SSH credentials for RDP** when the values match, or disable it and fill in the separate fields.

Windows Credential Manager can remember credentials for an RDP address. Opening an `.rdp` file with no password can therefore sign in immediately on one computer but prompt or fail on another. The `.rdp` file itself normally does not contain a transferable usable password; test with a clean Credential Manager entry when reproducibility matters.

**Save and include in exports** encrypts the RDP password and adds it to a portable package. Full screen and shared clipboard are also available. Disabling RDP leaves SSH, Terminal, and SFTP available.

After SSH connects, FSRDP probes RDP availability separately through the tunnel. Terminal and SFTP remain available if the RDP port cannot be reached. **Check RDP** repeats the probe and also synchronizes service credentials for an applicable GNOME Remote Login endpoint. An open port alone does not confirm successful desktop sign-in.

### Check RDP through SSH

Connect through SSH and open the profile’s **RDP** tab. **Check RDP** tests whether the target port is reachable through SSH. With the required permissions it can also retrieve the service credentials for GNOME Remote Login. Port reachability and desktop sign-in are checked separately. If SSH works and RDP fails, review the target endpoint, service type, RDP credentials and rights.

### xrdp: local and remote sessions

On Debian with Xfce and other Linux configurations using xrdp, a local graphical session and a separate xrdp session for the same account may conflict. Symptoms include an error after entering the password, a black screen, or the RDP window closing. This is one possible cause, not an explanation for every RDP failure.

1. Save your work in that user's local desktop.
2. **Log out** of the graphical session. Locking the screen, switching users, or closing the virtual machine console window does not end the session.
3. Try RDP again. Alternatively, use a different account without an open local graphical session.

An ordinary SSH connection as the same user does not itself cause this conflict. This notice does not require closing SSH or rebooting the server. Different users can still work in separate remote sessions.

The RDP tab shows an amber notice when Linux inspection through SSH finds an active xrdp service, its readable port configuration, and a matching local destination in the profile. Information is refreshed on SSH connection and with **Check RDP**. The automatic notice is not shown for direct RDP or a tunnel targeting another computer: that computer's service cannot be identified from the SSH server's information. The notice may also be absent with unreadable or nonstandard configuration.

The notice does not check who is currently signed in to the graphical desktop, block connections, or end sessions. It does not change passwords, permissions, services, or server settings. If logging out of the local session does not help, investigate xrdp separately. GNOME Remote Login uses a different sign-in flow; see its separate help topic for service credentials.

### GNOME Remote Login: Ubuntu and other systems

This section applies to system **GNOME Remote Desktop Remote Login** on Ubuntu and other Linux systems. It does not apply to xrdp, Windows RDP, or GNOME desktop sharing of an existing session.

**Sign-in has two steps.** First, the RDP client uses shared GNOME service credentials to open the sign-in screen. You then select your personal Ubuntu or other system account and enter its password. In this mode, FSRDP does not pass a second set of credentials to sign in to the desktop automatically.

The GNOME service user does not have to match the SSH user. These are service credentials and do not require an additional local Linux account. Several profiles can share the same service credentials while using different SSH and desktop accounts.

1. Connect to the intended server through SSH.
2. On the RDP tab, select **Check RDP**.
3. Enter a sudo password if requested. Reading service credentials requires administrative privileges. The one-time sudo password is not saved.
4. After successful synchronization, the **GNOME Remote Login: two-step sign-in** notice shows the detected system name and a button opening this help topic.
5. Open RDP, then select your own account on the system sign-in screen and enter its password.

**What synchronization changes:** the client replaces the current profile's RDP user and password with the server's active service credentials, turns off **SSH credentials for RDP**, and enables saving the RDP password. Your SSH user, password, and key stay unchanged; the check does not change server accounts or their passwords. The service password uses the existing protected profile credential storage and is included in exports when passwords are saved. Do not share this package with unauthorized people.

The notice is saved with the profile. The fields are labelled **GNOME service user** and **GNOME service password**. If you turn **SSH credentials for RDP** on again, the notice explains how to synchronize service credentials again. After upgrading an older profile, select **Check RDP** again to obtain this notice.

The automatic port probe during a normal connection does not retrieve service credentials again. For a new manually created profile or after service credentials change, select **Check RDP** again. The client also attempts synchronization after successfully enabling or installing RDP through server-management tools. Without sudo privileges, ask the administrator for the Remote Login credentials or a prepared profile.

Synchronization targets the SSH server itself: the tunnel destination must be `127.0.0.1` or `localhost`, the system GNOME service must be active, RDP must be enabled, and its port must match the profile. For another computer behind an SSH gateway or a direct RDP profile, enter service credentials manually or use a prepared profile. An installed GNOME desktop alone does not justify replacing credentials for xrdp or another RDP service.

Two parallel windows can use the same service credentials for the first step and select different users on their sign-in screens. A tab caption identifies the profile; it does not confirm which user was selected inside GNOME. A personal desktop password and an SSH key serve different purposes.

### Send system commands to an RDP session

The RDP toolbar’s **Commands** menu opens the remote Windows security screen or Task Manager. Ctrl+Alt+End and Ctrl+Shift+Esc invoke the corresponding actions when the connected RDP surface has focus. The local Windows handles physical Ctrl+Alt+Delete.

**Disconnect RDP** closes the remote desktop connection and keeps the SSH tunnel, terminal, and SFTP available. In Connection Manager, the command is also available in the profile’s **Actions** menu. For a separate Microsoft Remote Desktop window, find it in the FSRDP tray menu. Choose **Retry connection** on the tab or open RDP again from the profile.

## Connection Manager, sessions and display

Work with tabs and profiles, reconnect, use a separate window, full screen and scaling.

### Session modes and Connection Manager

**One active session** replaces the previous connection after confirmation. In FSRDP's separate RDP window, **Main window** restores the main window from the tray. The RDP window minimizes and the session stays connected.

**Parallel sessions** maintain independent SSH tunnels and tools for multiple profiles. They are controlled through **Connection Manager**.

The left side lists active profiles and tool counts. Buttons open RDP, Terminal, and SFTP or focus an existing tab. One tab is displayed at a time, while the other connections continue.

Available commands:

- **Expand tab** or F11 hides the panels and enlarges the workspace;
- Esc or another F11 restores the manager panels;
- Ctrl+Alt+PageUp and Ctrl+Alt+PageDown move between tabs;
- the tab menu selects any open tab;
- **Close current tab** ends only the selected tool;
- **End session** closes every profile tool and stops its tunnel;
- **Main window** returns to profile editing.

The embedded RDP tab shows preparation, connection, interruption, and failure. **Connect again** and **Retry connection** repeat RDP through the active tunnel. Closing the RDP tab does not have to end SSH, Terminal, or SFTP.

### Reconnect or end a session

In Connection Manager, **Open** lists tools and **Profiles** lists saved profiles. For a profile with an active session, its action menu is available in both sections. Select the intended profile before reconnecting or ending the session.

After an embedded RDP window loses its connection, click **Reconnect** in the session. For RDP over SSH, the client checks the transport and restores it if needed. Closing one tool tab and ending all tools in the selected session are separate actions.

### Change toolbar behavior and scaling

Open **Top toolbar behavior…** in settings. Set the hover reveal delay, the click reveal delay, the hide delay, the top-edge area and the number of clicks for quick reveal. The defaults are 5, 1 and 2 seconds, 6 pixels and one click. Click **Apply**.

**Toolbar settings** (⚙) opens the shared top toolbar settings from Connection Manager, the expanded tab or a separate RDP window. **Main window** restores FSRDP from the tray and leaves sessions open. Use **Scale** to change the picture size. **Fit** places the image inside the available area. Use the RDP toolbar to switch to a separate window or full screen.

## Server OS and troubleshooting

Identify Windows, Linux and RouterOS, use backup addresses and inspect logs.

### How FSRDP identifies the server OS

After SSH authentication, the client reads remote system information in the background. It uses `uname` and `/etc/os-release` on Linux, the product name and build from the registry on Windows, and RouterOS information for MikroTik. The result describes the SSH server even if the RDP target behind it is another computer.

The OS and its description appear alongside the connected profile. If the query fails, FSRDP retries once and records the result in the log. Existing SSH, SFTP and RDP tools can keep working with an unknown OS. A direct RDP profile does not provide the SSH channel for this query.

For MikroTik the profile shows **Winbox over SSH** in place of the RDP tab. On Linux the client can read an active xrdp service’s configuration and identify a loopback port. RDP availability, administrative rights and the service in use are checked separately. The distribution name alone cannot establish that the machine is a rented VPS or that a particular RDP service is configured.

### Backup addresses and network recovery

FSRDP obtains every IPv4 address for a DNS name and probes them in parallel. Multiple addresses can also be entered manually with semicolons. The last successful IP receives priority, and a network failure advances to the next reachable candidate.

**Probe each IP** limits the quick address check. **Establish SSH** sets the time allowed for a complete SSH connection.

Recommended values:

- wired network or office Wi-Fi - 1 / 2 seconds;
- Wi-Fi through VPN or a higher-latency network - 2 / 5 seconds;
- unstable network - 3 / 8 seconds.

An invalid user, password, key, or passphrase is an authentication failure and stops attempts against the other addresses.

Settings can enable SSH recovery after sleep or when the network returns. FSRDP recreates only lost tunnels. Terminal and SFTP belong to the old SSH channel, so they close after a loss and must be reopened. A protected key may require its passphrase again.

### Logs, security, and common problems

The main log shows address probing, the selected IP, SSH negotiation, tunnel creation, tool launches, and failure reasons. Error dialogs explain the problem in plain language; the log retains SSH technical details. If one address rejects sign-in and another times out, the final message preserves the sign-in rejection and notes failures at other addresses. SSH Access Management has a separate log for rights, authorized_keys, verification, backups, and rollback.

Passwords, key passphrases, and a one-time sudo password must not appear in logs. A log may contain addresses, users, paths, and key fingerprints, so review it before publishing.

- **No SSH address responds.** Check DNS or IP, SSH port, routing, VPN, firewall, and timeouts.
- **The SSH server rejected password sign-in.** Check the user name, SSH password, keyboard layout, and Caps Lock. Password sign-in or account access may also be prohibited. The SSH response does not reliably distinguish an incorrect user name from an incorrect password.
- **The SSH server rejected key sign-in.** Check the user name, selected private key, and authorization of the matching public key for this user on the server.
- **The server did not offer the selected sign-in method.** Check the profile method and server policy: another method or additional authentication may be required.
- **Could not open the SSH private key.** This is a local file, format, or passphrase error, not a server access rejection.
- **The SSH server response timed out.** This does not prove that the user name or password is incorrect. The server may delay a failed sign-in response. Password sign-in uses an SSH timeout of at least 8 seconds, retaining a larger profile value. Prompt responses are handled immediately. TCP availability probing has a separate timeout; this change does not add retries with the same password.
- **The key is protected.** Enter the correct key passphrase; it is not the SSH account password.
- **The SSH server key changed.** Do not accept it until an administrator confirms the new fingerprint.
- **The private-key file is missing.** Select the key again, restore the complete Data folder, or load a complete ZIP.
- **Insufficient rights.** A user can change their own authorized_keys, but server policy and the shared administrators file require elevation.
- **SSH works but RDP does not open.** Check the internal address, port, RDP service, and the SSH server's access to the destination.
- **RDP reports an authentication error while SSH works.** Check the credentials on the RDP tab. If RDP uses the same user name and password as SSH, enable **SSH credentials for RDP**; otherwise enter a separate RDP user and password. Without either source, the tunnel and RDP service may be reachable while sign-in is rejected.
- **RDP is unavailable while Terminal and SFTP work.** The profile may have been deployed without RDP or its port may not be ready. Open the profile's RDP tab and select **Check RDP**.
- **Ubuntu RDP rejects a personal password before showing the sign-in screen.** GNOME Remote Login requires service credentials first. Connect through SSH and select **Check RDP**; see **GNOME Remote Login: Ubuntu and other systems**.
- **The old key is rejected after reinstallation.** Connect the old profile by password and retrieve the one-time profile through **SSH Access for This Profile**.
- **The one-time profile is not found.** Check `~/FSRDP-Profile-Transfer/` or import the manual ZIP copy saved by Deploy.
- **RDP fields are blank but sign-in succeeds.** Windows may have reused saved credentials; SSH credentials are not substituted automatically.
- **Terminal or SFTP disappeared after sleep.** Its SSH channel was lost; open the tool again after recovery.
- **Old settings appeared after an update.** Close FSRDP and check the Data folder beside the running EXE. Do not merge data from different copies.
- **A terminal command is unavailable.** Use commands supported by the remote operating system's shell.

## SSH, terminal, SFTP and CLI

Connect over SSH, transfer files and automate tasks with the command-line client.

### SSH configuration and authentication

Enter the SSH server, port, and user. The server field accepts one address or multiple IP addresses or DNS names separated by semicolons. Every candidate uses the same SSH port, user, and expected server key.

Two authentication methods are available:

- **Private key** — Bitvise/PuTTY PPK v2/v3, OpenSSH, or PEM. A .pub file contains only the public part and cannot sign in.
- **SSH password** — keep it only in memory for the current run or enable **Save and include in exports**.

A selected private key is copied into the portable Data\Keys store. A key can also be selected or created in the shared Key Store. New keys can use Ed25519 or RSA 3072; Ed25519 is recommended for current servers, while RSA provides compatibility.

A private-key passphrase is intentionally never written to the profile, Data, or an export. The field is cleared after switching profiles. An established SSH session remains usable, but a new connection or network recovery may require the passphrase again.

An SSH password and a key passphrase are different secrets. The password authenticates the server account; the passphrase only unlocks the local private key.

On the first connection, FSRDP displays the SSH server key. Accept the fingerprint only after verification. If a stored server key changes, the connection stops because the server may have been reinstalled or substituted.

### SSH Terminal and SFTP

Terminal opens an interactive shell on the SSH server. Windows normally provides cmd or PowerShell, while Linux and Unix use the account's shell. Available commands are determined by the remote system. Ctrl+C interrupts the current command and should return the prompt without reconnecting.

To copy, select text with the mouse and press Ctrl+Shift+C or use **Copy** in the context menu. Multiline output is copied with its line breaks. Ctrl+C without the copy command is sent to the remote shell as an interrupt. Paste with Ctrl+Shift+V or the context-menu command.

Press **Ctrl+Shift+Space** to move from SSH to the **FSRDP command** field. On a Windows server, type `IP` and press **Tab** to see `ipconfig`, `ipconfig /all` and `ipconfig /displaydns`. Click a suggestion once to fill the field. With the keyboard, select a result with Up and Down and press **Right Arrow**. **Paste into terminal** puts the command in the shell. Run it with the **Enter** button to the right of the field or with the Enter key in the SSH terminal. Tab in SSH still uses the remote shell's completion. In cmd.exe, it can complete file and folder names. [Windows command reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/windows-commands)

**Command reference** opens on **All commands**, which combines built-in and saved commands for the selected OS. Search by command text or description to fill the input field. Use **My commands** to add, edit, or delete your entries. Fill in **Comment (required)** when saving a new or edited entry. Earlier entries with an empty comment still support selection and deletion. Saved changes appear immediately in the combined list. If the same command is present for the selected OS, your description takes precedence. Personal commands are stored in `Data/terminal-commands.json`. Linux Portable uses the same format in `Data/fsrdp/terminal-commands.json`. Close FSRDP before copying the file between versions.

SFTP has two panes: this computer on the left and the remote server on the right. Both panes provide a path field, parent navigation, home, refresh, and name filtering.

SFTP can:

- upload and download files or folders;
- transfer items by dragging them between panes;
- rename and delete selected items;
- create folders on the server;
- display size, type, modification time, and remote permissions;
- show transfer progress.

Operations use the SSH user's permissions. Terminal and SFTP must be reopened after their SSH session is lost and recovered.

### Use the CLI and a separate data directory

For automation, start with `FSRDP.Cli.exe --help`. The CLI works with profiles, SSH checks, commands, SFTP, tunneling and package retrieval. `fetch-package` retrieves and verifies the ZIP over SSH. `import` reads a local file. Use `--data-dir` to isolate a test run. See `CLI-README.md` and `CLI-QUICKSTART.md` beside the program for options and examples.

## SSH keys and password access

Local key storage, public key installation and revocation, login policy and recovery.

### SSH Key Store

The shared Key Store opens from Settings and does not require a selected profile or connection. It displays each key's name, algorithm, fingerprint, private-key location, profile usage, public part, and known server installations.

Key Store can:

- create an Ed25519 or RSA 3072 key;
- import one private-key file;
- add supported keys from a folder;
- copy the public key;
- select a key for the profile being edited;
- delete a local key;
- verify and safely revoke a known server installation.

Deleting a local file and revoking its public key on a server are separate actions. Before deletion, make sure no profile needs the key and another verified login method remains available.

### SSH Access Management

In a saved SSH profile, select **SSH access for this profile → Open…**. FSRDP uses the current SSH connection or connects using the profile settings. You can open key management directly from the profile. FSRDP identifies the SSH implementation for each connection. For OpenSSH it checks the authorized_keys path, account privileges and sign-in policy. On Bitvise and other servers offering the SSH publickey subsystem, FSRDP can register a public key using RFC 4819. On MikroTik RouterOS it imports the public key for the signed-in user. On Dropbear it checks the running server’s key directory. A separate sign-in verifies the key before switching the profile. Sign-in checks remain available when the server does not offer a writable key store. RouterOS may disable password sign-in for that user after import according to the router settings. Terminal, SFTP and forwarding remain available subject to server permissions.

Expand **Server response wait** under **Server status**. Leave the field blank for the automatic setting, or enter a value in seconds and click **Apply**. The client checks the server again with that value and saves it to the profile when you close the window. The initial SSH connection has a separate timeout in the profile.

Update OpenSSH checks the service handling the connection, its installation method and account privileges. Hover over the button to see why it is disabled. On Linux, use Check in the SSH access window to confirm sudo privileges.

With sufficient OpenSSH permissions, you can perform the following operations.

- create a new key and install its public part;
- install the key already selected by the profile;
- independently test actual key authentication;
- remove only the installed FSRDP entry;
- test password authentication separately;
- enable password authentication;
- disable passwords only after successful key verification;
- roll back the latest managed change;
- inspect an operation log.

When FSRDP creates a key, its private part stays on the client computer. Only the public line is sent to the server. FSRDP marks its entry and preserves the user's other keys when removing it.

The current model uses a server-wide SSH password policy; users and profiles can have individual keys. Enabling passwords does not disable keys. Disabling SSH password authentication does not remove the account password or disable its use for local-console or RDP login. The SSH key authenticates the SSH connection and tunnel, while RDP uses its own credentials. Reusing SSH credentials for RDP is an input convenience, not a merger of these authentication mechanisms.

The message **Помеченная запись ключа FSRDP не найдена; файл не изменён** (the tagged FSRDP key entry was not found; the file was not changed) means the operation did not find the expected tagged entry in the file it checked. It does not mean password recovery failed, and it does not prove that all keys are absent or that the former key was revoked. Stale imported profile details are one possible cause. The same public key may exist with a different tag or in another SSH authorization source. Do not clear the entire `authorized_keys` file: first match the public key, its fingerprint, and its actual installation location.

A standard Windows user can manage their own %USERPROFILE%\.ssh\authorized_keys without administrator rights. Windows OpenSSH administrators may use C:\ProgramData\ssh\administrators_authorized_keys.

Changing server policy, restarting OpenSSH, and editing sshd_config require a Windows administrator. On Linux and Unix, FSRDP requests a one-time sudo password when required; it is not saved or logged.

An incorrect one-time password is reported as **The sudo password was not accepted**. This indicates rejected input, not a lost SSH connection: ordinary operations available to the current account remain usable. If a correct password is accepted but administrative actions remain unavailable, check membership in `sudo`, `wheel`, or the platform's corresponding administrator group.

FSRDP never disables password authentication blindly. It first performs an independent key login and creates a backup. On failure, Linux configuration is restored immediately, while Windows OpenSSH uses a delayed automatic rollback. Key revocation first verifies the previous login method.

### Bitvise SSH Server keys and password sign-in

**Existing keys for Bitvise.** When FSRDP has a saved key for the same account and host, choose **Install existing key on server**. The list shows the source profile or key name, port and filename. Select the key to use if several match. When there is no matching key, you can choose **Create and install**. Both actions require the server to allow key management.

If Bitvise registers the key but the first test sign-in fails, FSRDP retries with the same key. If verification is still pending, reopen **SSH Access for This Profile** and choose **Verify and apply key**. Once Bitvise accepts the key, FSRDP selects it and saves it in the profile.

**Bitvise password sign-in.** Open **SSH Access for This Profile**. The policy check result appears at the top. Section 2, **Bitvise SSH Server password sign-in**, shows the account scope for SSH password authentication and for passwords over keyboard-interactive. Click **Check** at the top to read the settings again. Changing the policy requires an elevated Windows administrator session with access to PowerShell and Bitvise BssCfg. The policy applies to the entire connected Bitvise instance. Use the Bitvise control panel for servers using master/follower synchronization.

- **Disable password after verification** requires a private key in this profile. FSRDP tests a separate key sign-in on the same address and port, disables both password methods for all accounts and tests the key again. Other methods such as Kerberos have separate Bitvise settings.
- **Enable password authentication** permits regular SSH passwords for the current account type. Review the resulting scope in the confirmation dialog. Individual Bitvise account rules still apply. The profile switches to password authentication after a successful separate sign-in.
- If verification fails, FSRDP attempts to restore both previous values through the current connection and reads them back. If the connection drops and the result is unknown, check the policy from the server console.

When enabling passwords, FSRDP applies the setting, waits for Bitvise to offer password authentication, then opens a separate connection. The log entry **Bitvise accepted the password on a new connection** confirms a successful sign-in. Close **SSH Access for This Profile** to save the selected method. If you switch methods twice in that window, FSRDP saves the last verified selection.

### Switching ports between Bitvise and OpenSSH

For example, after receiving an OpenSSH package you might switch the same profile back to the Bitvise port. The profile still selects the package key. Bitvise has its own list of accepted keys for that Windows account and may reject this one. You can return to the previously accepted Bitvise key during sign-in.

1. In FSRDP 0.27.8 or later, sign in to each service at least once with a key for the intended account. A separate key sign-in check also counts, including the one performed when receiving an OpenSSH package. This gives the client a history for both ports.
2. Change the port in the same profile and connect. If the server rejects the selected key, FSRDP looks for another local key that previously authenticated the same account on that host and port with the same server fingerprint.
3. In **Previously verified SSH key**, check the account, port, filename and fingerprint. Choose **Connect with this key**. After a successful connection, FSRDP saves the host, port and key in the profile. Cancelling or a rejected sign-in keeps the original key selection.

**If there is no prompt.** History starts with version 0.27.8. For a first sign-in, select a known working key manually or receive the package issued for the account. The private key file must remain available on this computer for later suggestions. If FSRDP reports a changed server host key, confirm its new fingerprint with the administrator.

### Create a client key or install the profile key

Select the saved SSH profile. Open **SSH access for this profile → Open…** and use **Check** to inspect the platform, current policy and permissions.

The key buttons depend on who manages the account’s keys and whether a package is ready. See **Who manages the keys** under **Receiving a manager package** for each status and its actions.

- **Create and install.** Select Ed25519 or RSA 3072 for a compatible older server. Set a passphrase if needed. The client creates the key locally and installs its public part remotely. Check the independent sign-in and profile save result.
- **Install profile key.** If the profile already has the intended private key, for example after the SSH server was reinstalled, use this action to install its public part. Enter its existing passphrase when needed. If the server host key has changed after a reinstall, confirm the new fingerprint with the administrator.
- **Verify key login.** The client opens a separate connection to confirm the current key. A terminal that was already open does not prove that a new login works.
- **Receive package from server.** Retrieves a ZIP already issued by the manager. See Receiving a manager package.

### Disable or restore OpenSSH password sign-in

In the SSH access window, first verify independent key login. Changing the policy requires server administrator rights. On Linux the client prompts separately if a sudo password is needed.

- **Disable password after verification.** FSRDP checks both password and key access, saves the configuration, then confirms that the same password is rejected and the key still works. After successful verification, the profile switches to key authentication. Windows uses a scheduled rollback as a safeguard. If the connection drops, check the outcome before repeating the operation.
- **Allow password login.** FSRDP uses the saved password or prompts for one and tests a new SSH connection. After successful verification, the profile switches to password authentication and saves the password in protected form. The key remains in the profile and on the server. **Verify password login…** tests a password separately without changing the policy or the profile’s authentication method.

This affects the SSH service policy. The account password still applies where the operating system asks for it, including RDP sign-in. Confirm recovery access before applying the change.

### Revoke an installed key or roll back an action

- **Remove installed key** in the SSH access window removes the client’s marked server entry. Check alternate access and review the operation result. Other `authorized_keys` entries remain.
- **Roll back last change** uses the checkpoint available for the profile. Checkpoint details appear in the backup and rollback section.
- In **SSH Key Store**, you can verify a known installation and revoke it on the corresponding server. Deleting the local private key is a separate action. First check whether a profile still needs it.

### FSRDP key actions

- Get package from server retrieves a manager-issued key and applies it after verification.
- Load profile imports a file received another way.
- Create and install generates a key in the client; it is a separate workflow, not the way to apply a manager-issued ZIP.
- Install profile key restores the public part of an existing local key on a server, for example after reinstallation; it does not retrieve a new private key.
- Verify key login checks authentication; it is not the package-retrieval/consumption command.

The server administrator reserve and client key catalog are not interchangeable. Do not delete a local private key assuming the manager must have kept a reserve.

### Recovery after reinstalling Linux

This section concerns a fresh deployment after removal or reset that creates a new profile, not **Reinstall / update SSH** with settings and keys preserved. After a fresh deployment, an old client profile may still connect by password while its former key or managed-installation details no longer match the server. There is no need to extract a private key manually from system directories.

To recover an existing profile safely:

1. Make sure the new Deploy run completed successfully and created a one-time ZIP in `~/FSRDP-Profile-Transfer/`.
2. Temporarily select SSH password authentication in the old client profile and connect to the same account.
3. Open **SSH Access for This Profile**.
4. Select **Get package from server**.
5. Review the displayed server, user, SSH port, and key fingerprints. If the keys differ, confirm the replacement.
6. FSRDP downloads the package, validates it against the active connection, and independently tests authentication with its private key.
7. For a new key, FSRDP updates the current profile and deletes the one-time ZIP after verification. For a matching key, the profile is left unchanged and server-side ZIP deletion is confirmed in a separate dialog.
8. Disconnect, perform a control connection with the key, and then test RDP.

Receiving a package into an existing profile preserves its name and RDP settings, including its address, port, username, saved password and the option to reuse SSH credentials for RDP. Test RDP through a separate connection.

An empty `~/FSRDP-Profile-Transfer/` directory after successful retrieval is expected. If key verification or profile update fails, the package should remain and the old profile remains available for another attempt. If the package is absent before retrieval, prepare another profile in Deploy or import a manually saved copy from the current deployment, not an archive from before server removal.

### Lost key: recovery without reinstalling the server

Recovery does not require removing SSH, the account, or the deployment. Password-access recovery was added in Windows Deploy 0.9.10 and Linux Deploy 0.3.33. Run it on the server with administrative rights through a physical console, VM console, or hosting-provider console. It is not a remote SSH authentication bypass.

If an old imported profile no longer matches the server and no current one-time package is available:

1. Keep the old profile separately as a reference for the former key fingerprint. A matching address and user name do not prove it still works.
2. Confirm password-access recovery in the local Deploy application. The account password is not reset; its existing password is required.
3. Select **Create manually** in the client. Create a fresh profile with the appropriate address, SSH port, and user, and select password authentication. Do not import the old ZIP again or copy its key details.
4. Verify the server's identity. If its host key changed, compare its fingerprint through a trusted console instead of automatically accepting the change.
5. Sign in by password and open **SSH access for this profile**. If the card confirms independent key management, choose **Create and install**. For a managed account, ask the administrator to issue a package and retrieve it in FSRDP. Verify an independent connection with the new key.
6. Address the former key separately: installing a new key does not revoke the old one. Remove only a positively identified old server entry, preserving other keys and a verified login method.
7. Disable SSH password authentication for the server. Verify that the previously accepted password is now rejected and the new key still works.
8. Disconnect, establish a fresh key-authenticated connection, and check RDP. Save and export the current profile; mark the old archive as obsolete and do not use it to recover this connection.

Deploy recovery permits password authentication at the server level but does not change passwords, keys, ports, firewall rules, or user privileges. Existing account and SSH restrictions remain in effect. A successful Deploy operation does not replace an actual password-login check. Password access does not expire automatically.

## Working with a VPS

Connect to a virtual server, work over SSH, and recover access through the hosting provider’s console.

### Connect to a VPS

Create an SSH profile with the IP address or DNS name, actual SSH port, and server account. Select an authentication method allowed for that account. If you cannot connect, check that the SSH service is running and that both the hosting provider’s network rules and the VPS firewall allow the port.

For a server without a desktop, clear **Use Remote Desktop (RDP)**. **Terminal** opens a command shell, and **SFTP** transfers files if the server permits the account to use its SFTP subsystem.

RDP over SSH requires a remote desktop service. If that service runs on the same VPS, the usual tunnel destination is `127.0.0.1`. Use the VPS’s external address in the **SSH server** field. You can also use a direct RDP profile for a Windows VPS with RDP configured if the network rules allow it.

### Accounts and administrative privileges

On a Linux VPS, enter the account supplied by the provider or administrator. Enter `root` in the **User** field if direct root login is allowed. OpenSSH’s `PermitRootLogin` can restrict that account’s access, including password authentication, even when passwords are allowed for other users.

A standard account can use `sudo` for permitted administrative operations. If FSRDP needs the `sudo` password, it prompts for it separately. On Windows, server-wide OpenSSH settings require an administrator account. Fagomson SSH Server Manager owner and administrator roles are assigned separately from system privileges.

### What is available in SSH Access Management

**SSH Access for This Profile** shows the server state and can test key or password authentication over a new connection. Password policy controls require confirmed administrative access and a supported OpenSSH configuration.

**Policy needs inspection** means FSRDP could not confirm the active OpenSSH configuration or found rules it cannot safely handle automatically. Examples include certain `Match` rules, unsupported `Include` directives, or custom authentication methods. In this state, the policy buttons remain disabled even with `root` access. Use **Check** and review the operation log for details.

**Fagomson SSH Server Manager detected** applies to keys. On Linux, FSRDP detects signs of a manager installation. It blocks key creation, installation, and revocation while it cannot confirm that the current account manages its own keys. If a package for the account is available in the pickup folder and passes validation, use **Get package from server**. For accounts managed by the panel, issue and reissue keys in SSH Server Manager.

### Manage the VPS manually in the SSH terminal

Commands in the SSH terminal run on the VPS with the connected account’s permissions. On Linux, `root` and users with suitable `sudo` privileges can read SSH logs, inspect the active `sshd_config` and `Include` files, edit OpenSSH settings, manage public keys, and control the SSH service. Button restrictions apply only to FSRDP’s automated operations. Use the manager to issue or revoke keys for a managed account so its records are updated as well.

Before applying a manual change, check the configuration syntax with `sshd -t`. If the service uses a custom configuration file, specify the same file with `-f`. Keep the current SSH session open until you have tested a fresh login in a separate connection.

### Recover access through the hosting provider’s console

Make sure you can open the VPS console in the hosting provider’s panel before changing SSH. Use it to sign in and restore a working configuration if fresh SSH logins fail. After a reinstall or snapshot rollback, check the address, port, and current login key. If FSRDP reports a change to the server’s host key, first compare its fingerprint through the trusted VPS console.

## Receiving a manager package

Retrieve the ZIP for your account, import an attachment and verify login with the new key.

### Manager and FSRDP

The SSH server manager and FSRDP client are two parts of one workflow. The manager prepares access for an account on the server. FSRDP retrieves its package, verifies the key and saves the client profile without manually arranging key files or editing JSON.

This chapter details FSRDP with the Windows manager. Server paths, menu actions and RDP parameters below refer to Windows and must not be applied literally to Linux.

During deployment and bulk account adoption, the manager saves a backup of each package in the administrator vault. For self-service pickup, it puts a copy in the transfer folder. FSRDP retrieves the ZIP, verifies sign-in with the new key, saves the profile and removes the pickup copy. For email delivery, the administrator sends the package from the vault.

The server remains OpenSSH and the key is a standard SSH key. Other compatible clients can connect, but the endpoint, user and private key must be configured manually. They are not expected to import the FSRDP profile format or perform its package-consumption workflow.

### Package contents

The manager generates a personal Ed25519 key pair. Its public part is installed for the selected account with a managed marker. The client needs the private part, which is included in the ZIP. Issuance alone does not put the private key on the user's computer.

- `profile.json`
- `package.json`
- `SERVER-INFO.txt`
- `Keys/fsrdp-<identifier>`
- `Keys/fsrdp-<identifier>.pub`
The file without an extension above is the private key. The `.pub` file is public and cannot authenticate by itself. `profile.json` links the key to the FSRDP settings; `SERVER-INFO.txt` contains issuance details and fingerprints. Do not edit the internal files for an ordinary FSRDP import.

Treat the ZIP as a private key. This delivery design intentionally creates the private key on the server and keeps it in the transfer package and, if selected, in the administrator reserve. It does not mean the private key has never existed on the server.

### Passwords and fingerprints

- The Windows account password is for permitted password logon and RDP. Disabling password authentication in SSH does not remove the Windows password needed for RDP.
- The SSH key passphrase protects the private key. A key issued with no passphrase has no passphrase protection.
- The outer email ZIP password protects a separate delivery wrapper. It is neither the key passphrase nor the Windows password.

Changing one does not change the others. Share passwords separately from the corresponding archive. FSRDP does not persist the private-key passphrase; it may need to be entered again after restarting the application.

The SSH server fingerprint identifies the server. The user-key fingerprint identifies the authentication key. Both may start with `SHA256:`, but they are not interchangeable. Verify the server fingerprint with independently obtained administrator information and the user-key fingerprint against the issued key.

### First SSH connection

Package retrieval does not bypass authentication. FSRDP must first connect as the same SSH account for which the ZIP was issued, using an already permitted password or a working key.

1. Obtain the server address, external SSH port, account name and first-login method from the administrator.
2. Select or create an SSH-tunnel profile. A direct RDP profile without SSH cannot perform this retrieval.
3. Verify the server fingerprint. Do not automatically accept a changed server key just to download the package.
4. Establish SSH. RDP image delivery is not a prerequisite for retrieving the key.

If SSH password logon is closed and the user has no working key, that same closed access cannot deliver its replacement. Ask the administrator to send/export the ZIP and import it locally. Do not automatically reopen SSH password authentication.

### Who manages the keys

When two SSH services share an address, check the profile port and the server name at the top of the window. Key and password actions apply to the current connection. Switching to the Bitvise port checks its own keys and password policy.

After signing in over SSH, open **SSH access for this profile** and look at the highlighted card above the administrative access summary. It shows who manages the current account’s keys and whether a package is ready for pickup.

- **Keys managed by Fagomson SSH Server Manager.** Ask the administrator to issue or replace the key under **Users and keys** in the manager. When FSRDP confirms that a ZIP is ready in the pickup folder, click **Get package from server**. **Test key authentication** tests the selected local key through a separate connection.
- **Fagomson SSH Server Manager was not detected**, or the manager is present and this account manages its own key. Once FSRDP confirms that the pickup folder has no package, actions such as **Create and install** are available.
- If account status or package availability could not be confirmed, click **Check**. FSRDP keeps key writes disabled until it can confirm both. Contact the server administrator if the ZIP fails validation.

Windows administrative privileges and permission to change the current account’s key are checked separately.

### Receive from the server

In the client main window, open SSH access for this profile → Open, then use Get package from server.

1. Connect the intended SSH profile and open its access-management window.
2. Wait for package detection. There must be exactly one valid ZIP with one profile belonging to this SSH account.
3. Click Get package from server. If the package port differs, review the request to keep the connected endpoint.
4. Enter the incoming key's passphrase if needed, rather than the old key, account or outer ZIP password.
5. Review the current/incoming key fingerprints and confirm.
6. Read the final result: key verification/profile saving and server-copy removal are reported separately.
7. Close access management and review the profile in the normal client interface.

Retrieving one's own package needs permitted SSH/SFTP access to the transfer folder, not a panel-administrator appointment or Windows administrator privileges.

### Verification and ZIP cleanup

1. FSRDP checks package structure and account identity, downloads the ZIP and extracts the key data.
2. It unlocks the private key if necessary and derives its fingerprint from that key, not merely from a filename or `.pub` sidecar.
3. It authenticates with the received key over an independent SSH connection to the selected endpoint.
4. It saves the local profile, applying the incoming key when different or keeping the current key when identical.
5. It verifies that the transfer ZIP is still the same and only then deletes that copy.

Receiving a package into an existing profile preserves its name, connected SSH endpoint, display preferences and RDP settings, including the RDP address, port, username, saved password and the option to reuse SSH credentials for RDP. A new CLI profile can take its initial RDP settings from the package.

The server ZIP is retained if verification or profile saving fails. If saving succeeds but ZIP deletion fails, the new profile may already be usable: inspect the partial-success warning instead of immediately issuing another key. A package replaced by the administrator while the operation was open is not deleted as the old package. The administrator reserve is not removed.

A local key file alone is not proof of successful retrieval; independent authentication and durable profile saving are the relevant steps.

### Import a file or email

Use this route when first SSH authentication is unavailable, email/manual delivery is preferred, or a local profile must be restored.

The administrator selects Save package or Email package for the current stored ZIP, checks the recipient/account and delivers any passwords separately. Sending the same package does not require reissue.

1. Save the received file in trusted storage.
2. For an ordinary package choose Load profile in FSRDP and select the ZIP itself; manual extraction is unnecessary.
3. For a protected outer email wrapper, open that wrapper with an archive tool and import the inner profile ZIP.
4. Review the imported/updated profile, endpoint, user and key passphrase. Resolve any duplicate/replacement prompt explicitly and keep the old profile until the new access is verified.
5. Perform a new SSH key connection. File import alone is not a network authentication check.

Local ZIP import is not server retrieval and does not itself consume the server transfer file. Export/email preserves the administrator source too.

### Quick start: from password to SSH key

See Receiving a manager package for a manager-issued ZIP.

1. Obtain the permitted first SSH-login method or the ZIP from the administrator.
2. With authorized SSH access as the package account, open SSH access for this profile → Open → Get package from server.
3. Confirm the incoming key and wait for independent authentication and durable profile saving.
4. For file/email delivery choose Load profile, then separately verify a network key login.
5. Password-policy changes remain a separate authorized administrative operation after verifying the new access.

Retrieving your own ZIP does not require sudo or a panel-administrator role. An old open SSH session does not guarantee new SFTP authentication after key revocation. If no password or working key is available, use administrator delivery. Create and install generates a key in the client and is a separate workflow.

### One-time profile and first connection

The manager issues a profile/key ZIP. FSRDP-Profile-Transfer holds the user retrieval copy; the administrator reserve is separate. FSRDP independently verifies authentication, saves the profile and only then deletes the unchanged transfer ZIP. Ordinary key logon or importing a manually downloaded file does not itself consume that server file.

Receiving a manager package describes the complete workflow, passwords, fingerprints, email import, rotation and recovery. OpenSSH remains standard; other clients require manual setup.

### Use another SSH client

1. Obtain the ZIP and separately obtain any needed passwords, endpoint and account name.
2. Extract the package for that client and select `Keys/fsrdp-<identifier>`, not `.pub`, `profile.json` or the outer ZIP.
3. Import it using that client's supported OpenSSH/Ed25519 key procedure. Any conversion to a client-specific format is a separate manual step.
4. Enter the SSH host, port, user and key passphrase, verify the server fingerprint and connect.
5. Configure any RDP tunnel and desktop client separately; an FSRDP profile does not automatically configure them elsewhere.

The manager already installed the public key for this account. Never put the private key in `authorized_keys`. Another client generally does not perform FSRDP's verify → save profile → delete transfer ZIP protocol, so manual download does not imply server cleanup.

### Retrieval and import problems

- Retrieval disabled: wait for detection; check the connected SSH profile and one valid ZIP for that account. A vault-only copy is insufficient.
- ZIP missing: it may have been consumed or moved into the reserve. Re-delivery of the current ZIP does not need a new key.
- Several ZIPs/account mismatch: the administrator must resolve the transfer folder; do not choose a random archive.
- Wrong passphrase: use the incoming key's phrase, not the old key, Windows or email ZIP password.
- Independent authentication failed: the transfer copy remains; inspect endpoint, authentication method and current key.
- Profile saved but cleanup uncertain: verify the saved key and inspect the leftover file; do not rotate automatically.
- Old key no longer works after reissue: get the current ZIP through administrator delivery or another permitted method.
- SSH works but RDP fails: check RDP enablement, tunnel destination, Windows account/password/rights and the desktop service separately.

Use diagnostic logs to identify the failing stage. Do not send private keys, complete user packages or passwords as diagnostic evidence.

## Issuing packages as an administrator

Actions in the Windows manager and coordination with the FSRDP user.

### New user and package

1. Open the add-user dialog and enter the account name, Windows password and confirmation. Choose Standard user or explicitly select Administrator.
2. Review Keep a package copy in the administrator vault. It is enabled by default and can be cleared.
3. If needed, set the new key's passphrase in the issuance controls.
4. Confirm and review the result, including any cleanup warning and actual package locations.
5. Deliver the first-login information or the ZIP using one of the methods below.

With the copy option enabled, both folders contain the same ZIP and key, not two independently issued keys. Retrieval removes only the transfer copy. If no reserve was requested and the only copy was consumed, the old ZIP cannot be retrieved from the administrator vault.

### Package for an existing user

Select the account → Actions → New package. Check the account and Windows profile, then review whether the dialog describes first issue or replacement. Enter the new passphrase if needed, confirm and inspect the result and fingerprint.

The ordinary issue action in the user panel makes matching transfer and administrator copies. Other wizard modes have their own destination selection; check the actual result. Protected identities and delegated scope still apply.

Issuing a replacement creates a new pair and replaces managed access. Re-delivery of a stored ZIP uses the existing pair instead.

### Transfer folder and vault

- The server transfer folder is `FSRDP-Profile-Transfer` under the selected account's registered Windows profile.
- The server administrator vault is `%ProgramData%\Fagomson\SSHServerManager\Packages\<SID>`, restricted to administrators and SYSTEM.
- The client's local FSRDP installation stores imported keys under `Data\Keys` and profiles in `Data\profiles.json`. The CLI can have a separate data directory.

These are different locations. Move to vault in the manager refers to the server reserve; FSRDP's SSH-key catalog refers to local client keys. An ordinary user does not need administrator access to the server vault to retrieve their transfer copy.

### Reissue a key safely

Use reissue for a lost private key without a usable reserve, compromise or an explicit planned rotation. To resend the same working key, use its stored ZIP instead.

1. Before rotation, choose how the new ZIP will reach the user. If the old key is their only access, arrange administrator delivery or another already permitted authentication method.
2. Issue a new package, enter the new passphrase if needed and confirm replacement.
3. Check the result and the new transfer/reserve copies.
4. Deliver and apply the ZIP using the appropriate FSRDP method.
5. Verify independent authentication with the new key before removing temporary delivery arrangements or separately deciding to disable password logon.

After successful reissue, the previous managed key cannot open new connections, although existing sessions may remain. An old open SSH window is not a reliable delivery reserve: SFTP creates a separate authenticated connection. Do not rely on it after revoking the old key.

Foreign manual keys and the account password are not changed by this issuance. Changing SSH password policy is a separate privileged operation, not an automatic retrieval step.

### Deliver the same key again

Actions → Place for retrieval copies the current administrator ZIP back to the user transfer folder without issuing a new pair. An identical existing copy is retained; differing contents stop the operation without overwrite.

If the current FSRDP key matches, the client reports matching fingerprints, still verifies independent authentication, saves the profile and consumes the redundant transfer copy without changing its key.

A lost local key can be restored by importing a current administrator reserve. A `.pub` alone cannot reconstruct the private key. Copying one ZIP to several devices shares that pair; it does not issue independent device keys, and replacement affects future authentication from every device still using it.

### Move a package to the vault

Open Actions → Move to vault with one confirmed transfer ZIP. Review and confirm. A missing reserve is saved and an identical reserve is reused. Only after verification is the transfer copy removed; failure to remove it is reported separately.

A same-name/different-content conflict preserves the files without overwrite. No key or password is changed. After a successful move the client may no longer offer retrieval because the transfer folder has no ZIP; re-deliver a copy or export it when needed.

### Save a package to a file

Open Actions → Save package with one current administrator ZIP. Choose a path outside managed storage, review the account and confirm. The reserve is retained, the key is not reissued and no extra ZIP encryption is added. Exporting a copy does not revoke access on a lost device.

### Ports in saved packages

Settings → Maintenance → Update package ports changes only selected saved ZIP copies. Transfer and reserve copies are separate. It does not change sshd, NAT, firewall rules or already delivered/imported profiles.

Before re-delivery after an external port change, check the ZIP and tell the user the current endpoint. After a partial failure, refresh and inspect each copy before retrying.

## MikroTik and Winbox

Use Winbox over SSH for MikroTik and check the service’s availability.

### Open Winbox through SSH

1. Connect to the MikroTik SSH profile. After RouterOS is identified, open **Winbox over SSH** or its profile action in Connection Manager.
2. For launching the tool, put `winbox64.exe` from Winbox 3 x64 in `Data` next to `FSRDP.exe`. Obtain Winbox separately.
3. Click **Check availability**. The client reads the configured Winbox service port from the router and checks TCP access over SSH. The check number and completion time appear with the result.
4. Click **Open Winbox**. FSRDP opens a local tunnel and passes its address to Winbox. Sign in in the Winbox window.

Connection Manager offers an experimental tab. The standard mode uses a separate window. Closing Winbox releases its tunnel and leaves SSH, the terminal and other open tools available.

### Interpret the Winbox check

- **The TCP port responds over SSH.** You can open Winbox. The availability check does not test the Winbox login.
- **The service is disabled.** Check the Winbox service on the router. Its port can differ from 8291.
- **SSH forwarding is denied.** Direct Winbox access can still work. The client shows a command hint for the router administrator. **Copy** places the command on the clipboard. Review the router’s existing rules and forwarding directions before applying it.
- **The check did not finish or availability is unconfirmed.** Check the current SSH connection and try again. A timeout alone does not establish that the service is off.

The client’s OpenSSH key installation and policy controls apply to supported Windows and Linux servers. Use RouterOS tools to manage RouterOS keys and authentication policy.

## Remote maintenance

Use an existing SSH connection to manage RDP, update OpenSSH or remove Linux components.

### Install, enable or disable RDP

After connecting through SSH, open the RDP tab. On supported Linux servers you can install or enable RDP. On Windows editions supporting incoming RDP you can enable or disable the service. The button’s label depends on the system and state. Review the action, plan and administrative access before confirming. Disabling access can end active RDP sessions. The job reports its outcome through the SSH management channel. The client profile’s RDP checkbox is separate.

Wait for final verification. If the server job has finished, repeat only the availability check. When the result is unknown, inspect the server state before repeating the operation.

### Update OpenSSH or remove managed components

**Update OpenSSH…** in the SSH profile settings is available in supported environments with administrative access. Review the plan and confirm the update. The client verifies a new SSH connection after completion. The service replacement can briefly interrupt SSH.

On a suitable Linux server, **Remove components…** shows a plan to remove xrdp alone or with the desktop installed by FSRDP. SSH and user files are preserved. Full OpenSSH removal is covered separately in the server Deploy chapter.

## Server Deploy wizard

The separate server wizard, supported systems and removal options. For an existing SSH connection see Remote maintenance.

### Deploy: basic Linux deployment

Fagomson SSH Server Deploy prepares Debian, Ubuntu, ALT Server, and ALT Workstation for FSRDP. It detects the platform, package system, OpenSSH service, actual SSH port, configuration files, desktop environment, and available RDP backend. Run it as a standard user from the graphical desktop. Administrative privileges are requested through the system PolicyKit dialog only for stages that change the system.

Before installation:

- select an existing system account or choose to create a dedicated account;
- set the SSH port and whether the firewall should be configured;
- enable RDP only when the server needs a remote desktop;
- review the detected desktop environment and RDP backend in the change plan.

When an existing account is selected, Deploy verifies that the user actually exists. An unknown name is not created silently: installation stops and completed changes are rolled back. An account that existed before installation is not removed when Deploy is uninstalled.

The RDP backend is selected from the distribution and desktop environment. Debian and Ubuntu use xrdp, including GNOME/Wayland: xrdp-sesman creates a separate Xorg session through xorgxrdp and starts the GNOME desktop. ALT Linux with GNOME/Wayland may use the system GNOME Remote Desktop Remote Login service. Only one RDP server runs at a time, and the firewall does not publish the RDP port externally.

Normal installation sequence:

1. Start Deploy and enter the settings on the first step.
2. Review the plan, including the account, SSH port, RDP backend, and firewall actions.
3. Confirm installation and approve administrative privileges in the PolicyKit dialog.
4. Wait for the message that the server was installed and verified.
5. Save the offered profile or transfer the one-time package to the FSRDP computer.

If RDP is not selected, the result is a normal SSH profile: Terminal and SFTP work while RDP remains disabled. RDP can be configured later by reinstalling or changing the server configuration.

### Deploy: Windows 7, 10, and 11

Windows Deploy uses the `sshd` service, the usual `%ProgramData%\ssh\sshd_config` main file, and GitHub Win32-OpenSSH. The actual port is read from the existing configuration and does not have to be 22. Windows Firewall rules are created and removed for the selected SSH port.

When OpenSSH existed before FSRDP, the wizard can preserve it and its compatible configuration or perform a complete reset. A reset is a separate operation: the old server, configuration, and managed rules are removed first, then a reboot is offered. Start the new deployment after reboot rather than on top of unfinished removal.

Redeployment is blocked for an existing managed setup; use **Removal options**. Removing FSRDP and restoring the original state preserves OpenSSH that predates Deploy. Forced OpenSSH removal ends active SSH sessions, so perform it from the local console.

The first launch can take noticeably longer, especially on Windows 7, while components are extracted and scanned by antivirus for the first time. Wait for the window and do not start duplicate copies. Use the complete distributed archive or folder; do not separate the EXE from adjacent libraries unless the build is explicitly marked as single-file.

Windows 7, 10, and 11 have completed deployment and connection checks. On Windows 7, resizing embedded RDP can occasionally disconnect its legacy RDP session; reconnecting through the still-active SSH tunnel normally restores it.

### Deploy: Debian

Debian uses `apt/dpkg`, normally `ssh.service`, `/etc/ssh/sshd_config`, and included files under `/etc/ssh/sshd_config.d/*.conf`. Deploy checks package-manager readiness, preserves the original OpenSSH state, and applies a separate managed configuration.

Deployment, migration from password to key, and removal completed full-cycle testing. Completely removing the SSH server package ends active remote sessions. Run that operation from a local console or another administrator account that is not selected for removal.

With **Xfce and xrdp**, log out of the local graphical session for the account you will use over RDP, or use a different account. Locking the screen is not enough. See **xrdp: local and remote sessions**.

### Deploy: Ubuntu

Ubuntu uses `apt/dpkg`, normally `ssh.service`, `/etc/ssh/sshd_config`, and `/etc/ssh/sshd_config.d/`. The RDP workflow depends on the configured service. System GNOME Remote Desktop Remote Login opens the GDM sign-in screen after checking service credentials. xrdp with xorgxrdp uses its own sign-in and a separate Xorg session; it does not redirect connections to GNOME Remote Login. An installed GNOME desktop does not by itself identify the RDP service.

For GNOME Remote Login, connect through SSH, select **Check RDP**, and authenticate with sudo if requested. See **GNOME Remote Login: Ubuntu and other systems** for details. Enabling or disabling RDP is a separate server-management action.

On systems using GNOME Remote Desktop Remote Login, the service can retain active or unfinished RDP sessions. Repeated test connections, closed client windows, or rejected sign-ins can temporarily leave background sessions. End them on the server or reboot it; this does not by itself indicate a damaged SSH tunnel.

When GNOME Remote Login is used, complete removal may continue normally after reboot if the current desktop or Remote Login holds components being removed. Accept the offered reboot and let Deploy finish its stored plan after sign-in. Do not start a new installation while removal is unfinished.

### Deploy: ALT Server and ALT Workstation

ALT uses `apt-rpm/RPM`, normally `sshd.service`, and `/etc/openssh/sshd_config`. The client identifies ALT before changing authentication policy and checks effective settings through the installed `sshd`; do not substitute Debian's `/etc/ssh/sshd_config` path.

OpenSSH is a system-important package on ALT and is commonly installed by default. The recommended mode is **use the existing OpenSSH** and later remove only FSRDP or RDP components while keeping the SSH profile operational. ALT Server without a suitable graphical environment can be used for SSH/SFTP without RDP; ALT Workstation with GNOME supports Remote Login.

Complete OpenSSH removal on ALT is an advanced dangerous mode. It removes `openssh-server` and related server components, requires explicit confirmations, and ends remote SSH access. Use it only with local-console access and a recovery path. A residual configuration file without the server binary is not treated as an installed SSH server; the next Deploy run offers to review the remnants and install the server again.

### Deploy: removal, reinstallation, and rollback

Depending on detected state, Deploy offers three independent outcomes:

- **Remove FSRDP and restore the original state**: remove managed settings and components, restore the former OpenSSH configuration, and retain a package that existed before Deploy.
- **Remove RDP, keep SSH**: remove RDP components while retaining the SSH service, user, server profile, and selected SSH-port rule.
- **Also remove OpenSSH Server**: remove the OpenSSH server and managed traces completely. The OpenSSH client and unrelated system accounts are retained.

An account is removed only when the current managed installation created it and the user explicitly selects removal. Accounts that existed before Deploy and their home folders are retained. A separate option can preserve the created account's home folder and ZIP profiles.

Do not run complete removal from the same `fsrdp-admin` account selected for deletion. Terminating its processes can close Deploy itself and leave the operation unfinished. Sign in as another administrator, use root, or work from a local console.

Removal is designed to be retried safely after interruption: an already absent managed key or file is treated as removed. A real failure leaves the state file for another attempt. After complete removal, perform the offered reboot, start Deploy again, and create a new plan. Do not select installation over unfinished removal.

## Settings and release history

Language, window behavior and shortcuts. Previous release changes appear at the end of the guide.

### Settings, scale, shortcuts, and tray

Settings selects Russian or English, single or parallel sessions, recovery after network return, and the shared Key Store. After saving, the language applies to the interface and built-in documentation.

The scale control changes text, button, and field size from 100 to 150 percent. The value is retained for later runs.

The profile context menu creates separate RDP, Terminal, and SFTP desktop shortcuts. A direct RDP profile supports only RDP.

In single-session mode, the main window may hide in the system tray after RDP opens. Double-click the icon to restore it. Right-click the icon to open RDP, disconnect, or exit. In parallel mode, the menu also offers **Connection Manager**. Select **Main window** in Connection Manager to restore FSRDP from the tray.

When closing a window with an active connection, you can minimize FSRDP, disconnect the profile, exit completely, or cancel.

### Fix 18 changes

- The RDP **Commands** menu opens Windows security or Task Manager in the remote session. With focus inside RDP, use **Ctrl+Alt+End** or **Ctrl+Shift+Esc**. Physical Ctrl+Alt+Delete stays with local Windows; use the menu or Ctrl+Alt+End for the remote screen.
- **Settings → Top toolbar behavior** controls hover, click and hide delays, edge height and the minimum click count for the dispatcher and standalone full-screen window. By default, one click within the top 8 pixels shows the toolbar without an added delay. Hovering shows it after 5 seconds, and moving off the toolbar hides it after 2 seconds. Changes apply after saving settings.
- **Actions** for an existing connection are shared between Saved Profiles and Open Profiles, including disconnecting the selected profile.
- GNOME Remote Login uses a separate technical RDP username/password to open its login screen, followed by personal Linux sign-in. Profile copies preserve technical credentials independently of the SSH user. Older profiles can explicitly reuse saved credentials from another profile of the same endpoint; credentials are not transferred to a different host or port.
- Winbox checks refer to SSH forwarding. A forwarding denial does not establish that direct Winbox is disabled; a timeout means reachability was not confirmed. Enable diagnostic logging for details.

### Fix 20: manager/client workflow documentation

Added step-by-step manager-package topics: issuance, retrieval, independent verification and profile saving before ZIP removal, file/email import, first authentication, rotation and recovery. Updated old button names and clarified that retrieving one's own package does not require administrative privileges.

This is a documentation update. SSH/RDP mechanisms, profiles, keys and active connections are unchanged. Earlier Fix 18/19 notes remain below.
