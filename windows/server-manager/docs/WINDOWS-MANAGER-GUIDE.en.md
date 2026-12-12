# Windows manager guide — 0.9.24 Stable

Use the contents and search to find a task. The chapter **Manager and FSRDP** explains key issuance and pickup in the client.

## 1. Getting started

### User actions

The Actions dropdown is on each user card on the left; right-click opens the same menu. Each action has a separate dialog. Information, sessions and processes remain on the right. Hover over an unavailable action for its explanation.

### Read this guide

Choose a chapter in the contents to read it in full, or a nested topic for one task. Search filters titles and text. You can select and copy the text. Reading the guide does not run any operation.

## 2. Ownership and panel permissions

### Ownership, permissions and adoption

Settings → General → Owner and panel permissions lets the owner appoint panel administrators and set the accounts they can manage. Windows administrator status does not automatically grant a panel role. Ownership transfer, recovery and personal-key migration are separate confirmed operations. Store recovery material separately.

The owner can adopt an ordinary external account after SID, profile and current-plan checks. Origin is retained; passwords, Windows groups, SSH and keys remain unchanged. Built-ins, service/current accounts and panel identities stay protected. The already-managed tooltip does not remove these protections.

### Managing the server when the owner is away

Sign in with your appointed Windows administrator account and open **Server management** to change the SSH port, enable or disable password authentication, or update or reinstall OpenSSH. If you opened **Users and keys** directly, choose **Back** to return to server management.

The port and password policy apply to the whole SSH server. After a port change, you can separately update selected packages for accounts within your delegated scope. Removing OpenSSH and transferring ownership require the panel owner.

## 3. User account actions

### Windows password and account state

Change password administratively resets the Windows password without the old password. It is not the SSH key passphrase or ZIP password. Check the keyboard layout and Caps Lock; reveal both fields if necessary. Resetting may make EFS files, personal certificates and saved secrets protected by the old password inaccessible; acknowledgement is required. The password is not logged. Update the Windows password in the client afterward; keys are not reissued.

Disabling an account retains files, keys and packages and does not end existing sessions. Enabling does not change SSH password policy. Inactive disabled accounts appear with Show service and disabled accounts enabled. Current, built-in and service accounts are protected from these actions.

### Deleting users and keeping files

Deletion requires panel authority and an account created by the manager or explicitly adopted by the owner. SID and profile are rechecked. Built-ins, service/current accounts, the owner and appointed panel administrators remain protected. Adoption and deletion require separate confirmation.

One confirmation offers deleting the account while keeping personal files in the original folder, or deleting the account and profile data. Keeping files is the default. Managed keys and packages are removed in either case; kept files are not queued for cleanup.

Deletion ends verified sessions and noncritical processes belonging to the selected SID. Other users' processes and critical Windows processes are not terminated. If Windows holds data, the manager retains the cleanup task and its reason. Cleanup retries require an explicit action; a supported post-reboot continuation also requires an explicit prior choice. The persistent Profile cleanup button shows the pending count; after closing sessions or rebooting, open it and explicitly retry cleanup. A separate window shows the user, exact path and result of each attempt. A diagnostic report is available on failure. A stale RefCount alone no longer vetoes cleanup: orphan registration removal requires an absent account, no sessions/processes or loaded profile hives and an exact path match. Other existing accounts and their data are preserved.

### Create a user

Open the add-user dialog in the administrator panel.

1. Enter the new account name, password and confirmation.
2. Keep Standard user, or explicitly choose Administrator.
3. Decide whether to keep the package copy in the administrator vault; the checkbox is enabled by default and can be cleared.
4. Review and confirm creation.

The account password, SSH-key passphrase and outer email ZIP password are separate. Windows account passwords are still needed for permitted RDP logon even when SSH password authentication is disabled.

### Adopt an existing account

The owner opens the selected account’s Actions → Accept under panel management, reviews its SID and profile, then confirms the current plan. Original origin is retained. Adoption does not change Windows groups, passwords, SSH or keys. Protected identities remain protected.

### Adopt several accounts

1. Sign in as the panel owner. In **Users and keys**, click **Accept users…** below the accounts list.
2. Review the proposed accounts. Eligible users are selected initially. Click a row to exclude or include it.
3. Choose whether to issue missing packages. Preparing a replacement for accounts with an existing managed key is a separate option. Confirm the review and click **Accept selected** or **Accept and issue**.

The list excludes disabled, locked and built-in accounts, known service accounts such as ASPNET and HomeGroupUser$, local Windows service logons, the owner, panel administrators and already managed users. Review special-purpose accounts used by third-party applications and deselect those you want to leave outside the panel.

The panel records the whole selection in one operation and issues each confirmed package separately. Every ZIP is saved in the administrator vault. Choose **Through the transfer folder** to place copies for FSRDP pickup, or **By email from the administrator vault** to send each ZIP from the panel after configuring SMTP. The OpenSSH deployment wizard offers the same choice. If any issuance fails, confirm again and click **Retry remaining accounts**. If the selection or authority changed before acceptance, reopen the list for review.

On a new SSH server, the manager offers this list once with first issuance selected. On an existing server, initial setup offers **Migrate with new SSH keys**. The owner is included in the selection. The panel prepares the packages in its administrator vault, validates the SSH configuration, then enables password sign-in and switches to personal keys. It clears the shared key file and replaces the selected accounts' existing personal keys. Keep independent console access during the switch.

Retrieve the owner's package through FSRDP with the account password and test a new connection with the key. Distribute the other packages and disable password sign-in after verifying access. To keep and assign existing shared keys instead, use **Migrate existing SSH keys** under panel ownership and permissions.

### Restore SSH and remove the panel

Choose **Panel removal options → Restore SSH and remove the panel**. This action requires a verified migration backup from a server that already had OpenSSH. Review the plan and keep independent access. The panel restores the original sshd_config, public login keys and recorded permissions, checks OpenSSH, then starts Windows Installer removal. The OpenSSH installation, user home folders and recovery backup are kept. The operation stops before making changes if the recorded files or permissions have drifted.

For a planned replacement, choose **Prepare key change**. Once the user has verified a new login with the new package, the owner can select **Finish key change** to retire the user's previous managed keys.

### Check package pickup

The top of **Users and keys** shows the number of packages still in transfer folders. Expand **Users** to see the accounts. The panel refreshes this information with connection activity and identifies folders it could not check.

The panel checks again before disabling password authentication. It warns if any packages are waiting or any folder status is unknown. An empty transfer folder describes package delivery. Verify SSH key login separately for the accounts that need access.

## 4. Manager and FSRDP: keys and packages

### One workflow, with standard SSH underneath

The SSH server manager and FSRDP client are two parts of one workflow. The manager prepares access for an account on the server. FSRDP retrieves its package, verifies the key and saves the client profile without manually arranging key files or editing JSON.

This chapter details FSRDP with the Windows manager. Server paths, menu actions and RDP parameters below refer to Windows and must not be applied literally to Linux.

During deployment and bulk account adoption, the manager saves a backup of each package in the administrator vault. For self-service pickup, it puts a copy in the transfer folder. FSRDP retrieves the ZIP, verifies sign-in with the new key, saves the profile and removes the pickup copy. For email delivery, the administrator sends the package from the vault.

The server remains OpenSSH and the key is a standard SSH key. Other compatible clients can connect, but the endpoint, user and private key must be configured manually. They are not expected to import the FSRDP profile format or perform its package-consumption workflow.

### What the manager issues

The manager generates a personal Ed25519 key pair. Its public part is installed for the selected account with a managed marker. The client needs the private part, which is included in the ZIP. Issuance alone does not put the private key on the user's computer.

```text
profile.json
package.json
SERVER-INFO.txt
Keys/fsrdp-<identifier>
Keys/fsrdp-<identifier>.pub
```

The file without an extension above is the private key. The `.pub` file is public and cannot authenticate by itself. `profile.json` links the key to the FSRDP settings; `SERVER-INFO.txt` contains issuance details and fingerprints. Do not edit the internal files for an ordinary FSRDP import.

Treat the ZIP as a private key. This delivery design intentionally creates the private key on the server and keeps it in the transfer package and, if selected, in the administrator reserve. It does not mean the private key has never existed on the server.

### Three passwords and two fingerprints

- The Windows account password is for permitted password logon and RDP. Disabling password authentication in SSH does not remove the Windows password needed for RDP.
- The SSH key passphrase protects the private key. A key issued with no passphrase has no passphrase protection.
- The outer email ZIP password protects a separate delivery wrapper. It is neither the key passphrase nor the Windows password.

Changing one does not change the others. Share passwords separately from the corresponding archive. FSRDP does not persist the private-key passphrase; it may need to be entered again after restarting the application.

The SSH server fingerprint identifies the server. The user-key fingerprint identifies the authentication key. Both may start with `SHA256:`, but they are not interchangeable. Verify the server fingerprint with independently obtained administrator information and the user-key fingerprint against the issued key.

### Issue while creating a user

1. Open the add-user dialog and enter the account name, Windows password and confirmation. Choose Standard user or explicitly select Administrator.
2. Review Keep a package copy in the administrator vault. It is enabled by default and can be cleared.
3. If needed, set the new key's passphrase in the issuance controls.
4. Confirm and review the result, including any cleanup warning and actual package locations.
5. Deliver the first-login information or the ZIP using one of the methods below.

With the copy option enabled, both folders contain the same ZIP and key, not two independently issued keys. Retrieval removes only the transfer copy. If no reserve was requested and the only copy was consumed, the old ZIP cannot be retrieved from the administrator vault.

### Issue for an existing account

Select the account → Actions → New package. Check the account and Windows profile, then review whether the dialog describes first issue or replacement. Enter the new passphrase if needed, confirm and inspect the result and fingerprint.

The ordinary issue action in the user panel makes matching transfer and administrator copies. Other wizard modes have their own destination selection; check the actual result. Protected identities and delegated scope still apply.

Issuing a replacement creates a new pair and replaces managed access. Re-delivery of a stored ZIP uses the existing pair instead.

### Distinguish the three storage locations

- The server transfer folder is `FSRDP-Profile-Transfer` under the selected account's registered Windows profile.
- The server administrator vault is `%ProgramData%\Fagomson\SSHServerManager\Packages\<SID>`, restricted to administrators and SYSTEM.
- The client's local FSRDP installation stores imported keys under `Data\Keys` and profiles in `Data\profiles.json`. The CLI can have a separate data directory.

The manager provides access to the server reserve. FSRDP's SSH key catalog shows local client keys. An ordinary user does not need administrator access to the server vault to retrieve their transfer copy.

### Arrange the first authenticated connection

Package retrieval does not bypass authentication. FSRDP must first connect as the same SSH account for which the ZIP was issued, using an already permitted password or a working key.

1. Obtain the server address, external SSH port, account name and first-login method from the administrator.
2. Select or create an SSH-tunnel profile. A direct RDP profile without SSH cannot perform this retrieval.
3. Verify the server fingerprint. Do not automatically accept a changed server key just to download the package.
4. Establish SSH. RDP image delivery is not a prerequisite for retrieving the key.

If SSH password logon is closed and the user has no working key, that same closed access cannot deliver its replacement. Ask the administrator to send/export the ZIP and import it locally. Do not automatically reopen SSH password authentication.

### Who manages the keys

After signing in over SSH, open **SSH access for this profile** and look at the highlighted card above the administrative access summary. It shows who manages the current account’s keys and whether a package is ready for pickup.

- **Keys managed by Fagomson SSH Server Manager.** Ask the administrator to issue or replace the key under **Users and keys** in the manager. When FSRDP confirms that a ZIP is ready in the pickup folder, click **Get package from server**. **Test key authentication** tests the selected local key through a separate connection.
- **Fagomson SSH Server Manager was not detected**, or the manager is present and this account manages its own key. Once FSRDP confirms that the pickup folder has no package, actions such as **Create and install** are available.
- If account status or package availability could not be confirmed, click **Check**. FSRDP keeps key writes disabled until it can confirm both. Contact the server administrator if the ZIP fails validation.

Windows administrative privileges and permission to change the current account’s key are checked separately.

### Retrieve through the FSRDP window

In the client main window, open SSH access for this profile → Open, then use Get package from server.

1. Connect the intended SSH profile and open its access-management window.
2. Wait for package detection. There must be exactly one valid ZIP with one profile belonging to this SSH account.
3. Click Get package from server. If the package port differs, review the request to keep the connected endpoint.
4. Enter the incoming key's passphrase if needed, rather than the old key, account or outer ZIP password.
5. Review the current/incoming key fingerprints and confirm.
6. Read the final result: key verification/profile saving and server-copy removal are reported separately.
7. Close access management and review the profile in the normal client interface.

Retrieving one's own package needs permitted SSH/SFTP access to the transfer folder, not a panel-administrator appointment or Windows administrator privileges.

### Verification, profile saving and ZIP removal

1. FSRDP checks package structure and account identity, downloads the ZIP and extracts the key data.
2. It unlocks the private key if necessary and derives its fingerprint from that key, not merely from a filename or `.pub` sidecar.
3. It authenticates with the received key over an independent SSH connection to the selected endpoint.
4. It saves the local profile, applying the incoming key when different or keeping the current key when identical.
5. It verifies that the transfer ZIP is still the same and only then deletes that copy.

Receiving a package into an existing profile preserves its name, connected SSH endpoint, display preferences and RDP settings, including the RDP address, port, username, saved password and the option to reuse SSH credentials for RDP. A new CLI profile can take its initial RDP settings from the package.

The server ZIP is retained if verification or profile saving fails. If saving succeeds but ZIP deletion fails, the new profile may already be usable: inspect the partial-success warning instead of immediately issuing another key. A package replaced by the administrator while the operation was open is not deleted as the old package. The administrator reserve is not removed.

A local key file alone is not proof of successful retrieval; independent authentication and durable profile saving are the relevant steps.

### Import a ZIP delivered by the administrator

Use this route when first SSH authentication is unavailable, email/manual delivery is preferred, or a local profile must be restored.

The administrator selects Save package or Email package for the current stored ZIP, checks the recipient/account and delivers any passwords separately. Sending the same package does not require reissue.

In Users and keys, the email summary shows how many users have been sent their current package. The user details and email dialog show the send count and most recent SMTP acceptance. Resending the same ZIP increments its count. Issuing a new key starts its count at zero and preserves the history of earlier packages. The panel records SMTP acceptance. Packages emailed with older manager versions may have no recorded sends.

1. Save the received file in trusted storage.
2. For an ordinary package choose Load profile in FSRDP and select the ZIP itself; manual extraction is unnecessary.
3. For a protected outer email wrapper, open that wrapper with an archive tool and import the inner profile ZIP.
4. Review the imported/updated profile, endpoint, user and key passphrase. Resolve any duplicate/replacement prompt explicitly and keep the old profile until the new access is verified.
5. Perform a new SSH key connection. File import alone is not a network authentication check.

Local ZIP import is not server retrieval and does not itself consume the server transfer file. Export/email preserves the administrator source too.

### External endpoints and separate RDP setup

The automatically chosen package address may be local. NAT can make the external SSH port differ from the server port. Retrieval through a connected profile retains the current SSH endpoint and asks for confirmation when the port differs. For file import, review the external host and port yourself.

Do not substitute the external SSH address for the RDP destination inside the tunnel. For ordinary RDP to that same server the internal destination is `127.0.0.1:3389`, unless configured differently by the administrator.

The current Windows user-panel issuance path produces an SSH package with RDP disabled. If RDP is needed, review/enable its client settings and ensure that the server and account permit RDP. Key issuance alone does not configure all of that.

The manager package does not contain the Windows RDP password. Enter it separately; the key passphrase or outer ZIP password cannot replace it. Successful SSH key verification does not verify RDP service availability, Windows logon rights or the desktop password.

### Reissue without losing the delivery route

Use reissue for a lost private key without a usable reserve, compromise or an explicit planned rotation. To resend the same working key, use its stored ZIP instead.

1. Before rotation, choose how the new ZIP will reach the user. If the old key is their only access, arrange administrator delivery or another already permitted authentication method.
2. Issue a new package, enter the new passphrase if needed and confirm replacement.
3. Check the result and the new transfer/reserve copies.
4. Deliver and apply the ZIP using the appropriate FSRDP method.
5. Verify independent authentication with the new key before removing temporary delivery arrangements or separately deciding to disable password logon.

After successful reissue, the previous managed key cannot open new connections, although existing sessions may remain. An old open SSH window is not a reliable delivery reserve: SFTP creates a separate authenticated connection. Do not rely on it after revoking the old key.

Foreign manual keys and the account password are not changed by this issuance. Changing SSH password policy is a separate privileged operation, not an automatic retrieval step.

### Re-deliver or restore the same key

Actions → Place for retrieval copies the current administrator ZIP back to the user transfer folder without issuing a new pair. An identical existing copy is retained; differing contents stop the operation without overwrite.

If the current FSRDP key matches, the client reports matching fingerprints, still verifies independent authentication, saves the profile and consumes the redundant transfer copy without changing its key.

A lost local key can be restored by importing a current administrator reserve. A `.pub` alone cannot reconstruct the private key. Copying one ZIP to several devices shares that pair; it does not issue independent device keys, and replacement affects future authentication from every device still using it.

### Move the transfer package into the vault

If a user has packages awaiting pickup without a reserve, open **Actions → Save a reserve copy**. The panel copies the active ZIPs to the administrator vault, verifies the copies, and keeps the packages available for pickup with the same keys.

To withdraw a single ZIP from pickup and preserve its reserve, open **Actions → Move ZIP to vault**. The panel saves a missing reserve or reuses an identical copy. It removes the transfer copy after verification and reports any removal failure separately.

A same-name/different-content conflict preserves the files without overwrite. No key or password is changed. After a successful move the client may no longer offer retrieval because the transfer folder has no ZIP; re-deliver a copy or export it when needed.

### Export the stored package

Open Actions → Save package with one current administrator ZIP. Choose a path outside managed storage, review the account and confirm. The reserve is retained, the key is not reissued and no extra ZIP encryption is added. Exporting a copy does not revoke access on a lost device.

### Update ports in stored packages

Settings → Maintenance → Update package ports changes only selected saved ZIP copies. Transfer and reserve copies are separate. It does not change sshd, NAT, firewall rules or already delivered/imported profiles.

Before re-delivery after an external port change, check the ZIP and tell the user the current endpoint. After a partial failure, refresh and inspect each copy before retrying.

### Distinguish the client's key buttons

- Get package from server retrieves a manager-issued key and applies it after verification.
- Load profile imports a file received another way.
- Create and install generates a key in the client; it is a separate workflow, not the way to apply a manager-issued ZIP.
- Install profile key restores the public part of an existing local key on a server, for example after reinstallation; it does not retrieve a new private key.
- Verify key login checks authentication; it is not the package-retrieval/consumption command.

The server administrator reserve and client key catalog are not interchangeable. Do not delete a local private key assuming the manager must have kept a reserve.

### Configure another SSH client manually

1. Obtain the ZIP and separately obtain any needed passwords, endpoint and account name.
2. Extract the package for that client and select `Keys/fsrdp-<identifier>`, not `.pub`, `profile.json` or the outer ZIP.
3. Import it using that client's supported OpenSSH/Ed25519 key procedure. Any conversion to a client-specific format is a separate manual step.
4. Enter the SSH host, port, user and key passphrase, verify the server fingerprint and connect.
5. Configure any RDP tunnel and desktop client separately; an FSRDP profile does not automatically configure them elsewhere.

The manager already installed the public key for this account. Never put the private key in `authorized_keys`. Another client generally does not perform FSRDP's verify → save profile → delete transfer ZIP protocol, so manual download does not imply server cleanup.

### Troubleshoot retrieval and import

- Retrieval disabled: wait for detection; check the connected SSH profile and one valid ZIP for that account. A vault-only copy is insufficient.
- ZIP missing: it may have been consumed or moved into the reserve. Re-delivery of the current ZIP does not need a new key.
- Several ZIPs/account mismatch: the administrator must resolve the transfer folder; do not choose a random archive.
- Wrong passphrase: use the incoming key's phrase, not the old key, Windows or email ZIP password.
- Independent authentication failed: the transfer copy remains; inspect endpoint, authentication method and current key.
- Profile saved but cleanup uncertain: verify the saved key and inspect the leftover file; do not rotate automatically.
- Old key no longer works after reissue: get the current ZIP through administrator delivery or another permitted method.
- SSH works but RDP fails: check RDP enablement, tunnel destination, Windows account/password/rights and the desktop service separately.

Use diagnostic logs to identify the failing stage. Do not send private keys, complete user packages or passwords as diagnostic evidence.

## 5. Sessions and processes

### Sessions and individual processes

Ending an SSH connection closes its channels and tunnels. This does not sign out the Windows account: a disconnected RDP session and its applications may remain. Ending a session does not revoke a password or key.

To end one application, select its process row and open that row's context menu. Selection remains visible; the process name and PID appear in the action and confirmation. Blank space offers no termination action. If the process disappears or its identity changes, termination is blocked. Existing system/service safety checks remain. Unsaved application work may be lost.

## 6. Shadow: observation and control

### Shadow: observation and control

Choose a session and an available observation or control mode, with or without consent as permitted by the system and policy. Opening Shadow does not change policy. Support depends on Windows/RDP; Windows 7 uses a separate compatibility path. Separate windows and dispatcher tabs are available. Shadow settings select parallel mode; one connection is active by default, and opening another closes the previous Shadow after confirmation, not the user session. Parallel mode routes input only to the selected tab. Windows 7 has an experimental console path with separate administrator transit RDP logons; inside administrator RDP, single-Shadow switching remains, with Ctrl+Shift+F12 to return. RDP Wrapper must be installed separately. Transit credentials are explicitly saved to the Windows vault. Fitting preserves image proportions without changing the user desktop resolution. Closing Shadow does not sign the user out.

### Input blocking

Blocking user input is a separate control capability, available only when the session backend is ready. Stop and close release captured input. While active Shadow remains open with blocking enabled, disconnecting and reconnecting the user RDP client does not by itself remove the block.

## 7. Recordings and playback

### Recording, playback and cleanup

Observation with recording provides viewing and recording without control. Playback fits the whole frame while preserving proportions. The recordings window can delete selected fragments, a user’s recordings or all authorized recordings. Confirmation and panel authority are required. Active recordings and fragments open in the player are preserved; partial cleanup is reported separately. Refresh after stopping recording or closing the player.

## 8. Profile cleanup

### Pending profile data

Account deletion and profile cleanup can complete separately. Keeping personal files is the default and does not queue them for deletion. Pending cleanup retains its exact SID, path and reason.

1. Open Profile cleanup and review the pending entry.
2. Release the profile through normal session/application closure.
3. Explicitly retry; a supported post-reboot continuation needs a prior explicit choice.

No forced hive unload is performed. A stale RefCount alone is not sufficient to delete a profile. In Preview 12, an already absent one-time scheduler task (0x80070002) is handled as absent; other errors remain visible. CLI code 9 is partial or pending work, not complete success.

## 9. Email and notifications

### SMTP, testing and Gmail restrictions

Configure SMTP once in program settings for the current Windows account. TLS and certificate validation are required. Providers commonly require the full email user name and a separate app password.

Send a test message uses the current unsaved fields. This explicit one-time send works even with email disabled; it neither saves settings nor enables alerts. The test recipient is separate. SMTP acceptance does not prove delivery: a later bounce may report rejection. If the outcome is uncertain, check the mailbox or SMTP log before retrying.

Gmail may reject a password-protected ZIP containing an archive. A warning appears before sending this type of ZIP to gmail.com/googlemail.com. This is not a general restriction on foreign addresses. Other providers may also filter attachments. Google guidelines: https://support.google.com/mail/answer/6590?hl=en

Use another agreed secure channel, or explicitly choose an ordinary ZIP containing a separately passphrase-protected SSH key. Ordinary ZIP delivery is not guaranteed either; profile metadata remains exposed. The manager never removes protection automatically and never adds passwords to mail. Share passwords through a separate channel.

### Importing an emailed package

Ordinary ZIP: choose Load profile in the client and select FSRDP-Profile.zip. No extraction is needed.

Protected email ZIP: obtain the archive password through a separate channel. Open the outer ZIP with a ZIP AES-capable archiver, such as 7-Zip. Extract FSRDP-Profile.zip, then import that inner ZIP as a whole. Do not unpack the second level. Client 0.26.5 cannot open the protected outer ZIP directly.

The archive password, SSH key passphrase and Windows account password are separate. Protecting the email copy neither changes the source ZIP nor sets the key passphrase. A protected key requires its passphrase separately when connecting. The key file remains part of the profile; exiting the application does not delete the file.

### Connecting from another network

The profile contains local connection details. Ask your system administrator for the external DNS name or IP address and SSH port. With NAT, the external port may differ from the server port. Update the fields after import and save the profile. Do not guess or change forwarding/firewall settings.

## 10. Settings and SSH maintenance

### Update OpenSSH or reinstall the same version

1. Make sure you can access the server console. SSH and RDP over the tunnel may disconnect during maintenance.
2. Under **Server management**, acknowledge the maintenance notice and choose **Reinstall / update SSH**. The manager compares the installed version with the official Win32-OpenSSH release on GitHub.
3. Check both versions in the confirmation dialog. Choose **Update** for a newer release or **Reinstall** to repair the current release when the versions match.
4. Check the result and backup location. Test a new connection using the existing key and port, then verify SFTP. For key delivery, make sure FSRDP can see the pickup folder.

## 11. Logs and diagnostics

### Alerts and logs

Configuring SMTP does not enable alerts. Enable email and alerts separately, enter the administrator address and select events and users. Monitoring works only while the manager is open. A key login confirms key use, not ZIP import. Password-change monitoring requires Windows audit events; the manager does not change audit policy or automatically block IPs.

Settings: %LocalAppData%\Fagomson\SSHServerManager\settings.json. SMTP: smtp.json beside it. A remembered SMTP password is protected with the current Windows user's DPAPI; without remembering, it lasts only until the manager exits.

Optional action log: Logs\manager-YYYYMMDD.jsonl in the same directory, up to 8 MiB per day; old logs are not automatically removed. Open log folder is available in settings. Disabling the manager log does not disable Windows/OpenSSH logs. Passwords, private keys and mail contents are not logged.

Fatal reports crash-*.json are saved in the same Logs directory even with action logging disabled. They contain the program version, exception types and stack traces, without exception messages, passwords or keys. If that directory is unavailable, the fallback is %TEMP%\Fagomson\SSHServerManager\CrashLogs. File names use UTC.

## 12. Panel installation and CLI

### Install the panel

The Windows manager is available as an installer and a portable package. The installer updates the application and shortcuts while preserving ownership, keys and SSH settings. If the manager is open, the installer offers a normal close request and waits for it to exit before enabling **Update**. Use the manager for first-time OpenSSH setup and maintenance.

### CLI reference

GUI and CLI share service and authorization implementations. Close the GUI before management via CLI. Help and version do not need elevation:

```powershell
.\Fagomson.SSH.Server.Manager.Cli.exe --help
.\Fagomson.SSH.Server.Manager.Cli.exe version
```

Use CLI.md in the portable package for exact commands. Existing-account changes require the current SID and explicit confirmation. Never put literal passwords in command-line arguments.
