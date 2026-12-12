# Windows manager 0.9.24 Stable — GUI and CLI

Bulk adoption is available in the GUI under **Users and keys → Accept users…**. The CLI retains its per-account adoption commands.

Current reference, checked against source on 21 November 2026. The portable archive contains:
- Fagomson.SSH.Server.Manager.exe: normal GUI and UAC elevation.
- Fagomson.SSH.Server.Manager.Cli.exe: console entry point, no GUI or automatic UAC.

Both use the SAME compiled service implementations, package storage, account
checks, protected settings and key-generation helper. This is not a second
independent implementation. CLI operates on the LOCAL Windows machine where it
runs; remote automation must first connect to that machine through SSH.

## Before running

Close the GUI first. New GUI and CLI releases share a machine-wide operation
gate, in addition to the existing account/session instance guard. This prevents
simultaneous management from the new executables. Close any old releases too,
including those in other Windows sessions: old releases do not know the new gate.

Start PowerShell as administrator, or use an already elevated administrative SSH
session. Management commands return code 5 instead of opening a UAC window.
Help and version do not require elevation.

The current CLI does not add unattended reboot/resume,
in-place SSH reinstall, SMTP-settings editing, or password-policy recovery.
Use the existing GUI workflows for these operations. No reboot is automatic.

## Command discovery and read-only examples

~~~powershell
.\Fagomson.SSH.Server.Manager.Cli.exe --help
.\Fagomson.SSH.Server.Manager.Cli.exe version
.\Fagomson.SSH.Server.Manager.Cli.exe status
.\Fagomson.SSH.Server.Manager.Cli.exe users
.\Fagomson.SSH.Server.Manager.Cli.exe user-info --user test
.\Fagomson.SSH.Server.Manager.Cli.exe activity --user test
.\Fagomson.SSH.Server.Manager.Cli.exe packages --user test
.\Fagomson.SSH.Server.Manager.Cli.exe cleanup-list
~~~

Standard output is one JSON result with ok, code, command, version, data and
error. Progress goes to standard error. Localized backend explanations may
follow the GUI language; JSON property names and command names are stable.
status reports configured state, not a remote NAT connectivity test.

## Confirmations and identities

Every changing command requires --yes; missing confirmation never opens a
dialog. Changes to an existing account require BOTH --user and --sid.
Read the SID from users; never substitute a new account merely because its
name matches a deleted account.

Process termination also requires --created from activity, not a PID alone.
session-end requires the full --session-id from activity. The shared backend
rechecks account, process and session identities and protects the manager,
its parent processes, current session and critical Windows processes.

user-delete requires --profile-data keep or --profile-data delete. There is
no implicit destructive choice. Manager-created accounts and accounts explicitly
adopted by the owner are eligible; protected identities remain excluded.

## Secrets

Use --ask-password, --ask-key-passphrase, --ask-archive-password or
--ask-smtp-password for hidden console input. Password values are never accepted
as literal command-line options. Interactive secret entry requires a console;
for redirected input or SSH automation use --password-env NAME,
--key-passphrase-env NAME, --archive-password-env NAME or --smtp-password-env NAME.

Environment variable options contain the NAME, never the value. Supply values
through your secure launch environment. CLI captures and removes those variables
from its own process environment before launching child operations; it does not
modify the parent shell's environment. It does not persist the supplied secrets.
Do not put secrets in shell history, scripts, logs or documentation.

No account-password complexity rule is added by CLI; Windows policy still applies.
The existing GUI rules for SSH-key passphrases and protected mail archives remain.

## User and package examples

Set `$accountName` to the name of a disposable test account. After creating it,
set `$accountSid` to its SID from the `users` command and `$exportPath` to the destination ZIP path.

~~~powershell
.\Fagomson.SSH.Server.Manager.Cli.exe user-create --user $accountName --ask-password --yes
.\Fagomson.SSH.Server.Manager.Cli.exe package-issue --user $accountName --sid $accountSid --ask-key-passphrase --yes
.\Fagomson.SSH.Server.Manager.Cli.exe package-deliver --user $accountName --sid $accountSid --yes
.\Fagomson.SSH.Server.Manager.Cli.exe package-reserve --user $accountName --sid $accountSid --yes
.\Fagomson.SSH.Server.Manager.Cli.exe package-export --user $accountName --sid $accountSid --out $exportPath --yes
.\Fagomson.SSH.Server.Manager.Cli.exe package-port --user $accountName --sid $accountSid --source both --port 2244 --yes
~~~

Creating or reissuing makes both a transfer copy and an administrator copy.
Reissue replaces the managed key only through the existing transactional
issuance service. Unmanaged/legacy shared keys are NOT silently removed.
Old-copy cleanup warnings are returned as partial completion, not success.

package-deliver copies the existing vault package into the transfer folder;
an identical existing copy is retained. package-reserve first saves or verifies
the administrator copy, then removes only the transfer copy. Conflicting content
is not silently overwritten. package-export never rotates the key.

package-port changes only the selected source: vault, transfer, or both.
It does not change the SSH service, the host, keys or archives already delivered.

## Email

CLI uses the same saved SMTP settings and Email enabled preference as GUI.
If the SMTP password was not remembered, supply it with --ask-smtp-password
or --smtp-password-env. Saved passwords remain scoped to the Windows account.
Set `$recipient` to the intended email address and `$serverHost` to the SSH server name.

~~~powershell
.\Fagomson.SSH.Server.Manager.Cli.exe package-email --user $accountName --sid $accountSid --source vault --to $recipient --host $serverHost --port 2244 --ask-archive-password --yes
~~~

Only the outgoing copy receives the specified host and port. Omitted endpoint
options keep the source endpoint. Verify the EXTERNAL client endpoint yourself:
CLI cannot infer your router's forwarding. Source ZIPs, keys and SSH settings
are unchanged. --unprotected explicitly selects an unencrypted outgoing ZIP.
Successful submission means SMTP accepted the message, not inbox delivery.
Code 9 can mean uncertain submission: inspect the mailbox before retrying.

## Server operations

The panel owner and appointed panel administrators can run `server-install` and `server-port`. The initial account for a clean install must be within the operator's scope. Only the owner can run `server-remove` or initiate an ownership transfer. Use the GUI for OpenSSH update, forced reinstall and server-wide password authentication.

server-install supports a clean deployment using an EXISTING administrator.
Provide its current SID, password and an explicit --port. It does not adopt an
incomplete or unverified existing installation; use GUI recovery in that case.

server-port and server-remove can interrupt the very SSH connection that
launched them. All three server operations require BOTH --yes and
--acknowledge-disconnect. Have an independent recovery channel or run locally.
No independent recovery channel is created automatically.

server-remove defaults to keeping the account and profile. Account removal
requires --delete-managed-account --user NAME --sid SID; profile removal adds
--delete-profile-data. Modes match the shared GUI backend:
- full: remove manager deployment changes according to recorded installation state.
- preserve-profile: retain the SSH profile and management state.
- remove-server: explicitly remove OpenSSH Server.

--remove-transfer and --remove-firewall apply only to remove-server.
Reboot-required and cleanup warnings return code 9. No reboot is performed.
After server-port, update selected stored packages separately with package-port;
the client-facing port can legitimately differ from the service port behind NAT.

## Cleanup and exit codes

cleanup-retry accepts --sid and --operation-id from cleanup-list, plus --yes.
It retries ONLY a previously confirmed deletion and retains the original SID,
registered-path and ownership guards. It does not invent new deletion requests
or forcibly unload Windows registry hives.

- 0: completed successfully.
- 2: invalid arguments or missing explicit confirmation.
- 3: operation failed.
- 5: insufficient privileges or access denied.
- 7: another manager is running.
- 9: partial completion, reboot/pending cleanup, or uncertain email submission.
- 130: cancelled.

Inspect returned state before retrying any changing operation. A nonzero exit
does not imply that no change occurred. Snapshot your test VM before destructive
tests. Building this release does not run any management operations or tests.

## Building and retaining a working copy

windows\build-windows-x64.ps1 publishes both self-contained single-file EXEs
and their documentation into one portable archive. Version fields come from
windows\src\ManagerVersion.props.

Optional -CliWorkDirectory PARENT retains the exact published CLI binary and
documentation under a version-specific child folder. Existing working copies
are not overwritten; test data is not copied or deleted. This is a local tool
copy, not an automatically installed Codex plugin.

## RDP shadow policy

This is the policy on the computer HOSTING the RDP sessions, not the source RDP
client. View/control buttons do not change policy as a side effect.

~~~powershell
$state = .\Fagomson.SSH.Server.Manager.Cli.exe shadow-policy | ConvertFrom-Json
if (-not $state.ok -or -not $state.data.canEdit) { throw "Policy is read-only; inspect reason." }
.\Fagomson.SSH.Server.Manager.Cli.exe shadow-policy-set --mode view --consent required --expected $state.data.token --yes --format text
~~~

Modes: default, disabled, view, control. For view/control, --consent must explicitly
be required or not-required. For default/disabled, omit --consent.
Read a fresh token before each change. The token prevents overwriting a state
that changed after inspection. No automatic retry after a stale token or failure.

Local Group Policy and the effective registry value are saved together, with
rollback diagnostics on failure. Unrelated policy entries are retained.
No service restart, logoff, reboot, SSH or RDP Wrapper change is performed.
Domain-joined computers and confirmed active MDM Shadow policy remain read-only.
Hotfix 14 ignores orphan enrollment entries and unrelated MDM registration.
Windows 7 supports local policy editing and legacy WTS shadow from an administrator
RDP session. Legacy view/control and consent follow the explicitly configured policy;
the return hotkey is Ctrl+Shift+F12. Enabled RDP 8.0 blocks legacy shadow, not editing.
A saved policy does not prove that a shadow connection will succeed.

For human-readable results, append --format text to any command.


## Account adoption

The panel owner reviews an existing account using `user-adopt-plan --user NAME --sid SID`. Apply the returned SID, revision and profile path using `user-adopt --user NAME --sid SID --revision REVISION --profile PATH --yes`. Omit `--profile` when the plan has an empty profile path. Acceptance records the existing origin and follows the usual separate account deletion confirmation.


## Current ownership and command coverage

OS elevation and panel authority are independent checks. Opening the application,
upgrading it or using a deployment account never automatically registers an owner.
The GUI create-user checkbox now defaults to keeping an administrator copy and
can be cleared. The CLI create/reissue workflow makes both copies explicitly;
the GUI checkbox is not a new CLI flag.

Ownership commands: `ownership-status`, `ownership-initialize`,
`administrator-grant`, `administrator-revoke`, `ownership-transfer`,
`ownership-transfer-cancel`, `ownership-transfer-accept`, `ownership-recover`.
Personal-key migration uses `ssh-personal-status` followed by an explicitly
reviewed `ssh-personal-migrate` with the current plan revision and bindings.
Recovery and initial registration write recovery material only to a new private
`--recovery-out` file; it is not included in stdout. Use `--help` for required
revision, scope and identity options; do not infer them from a previous release.

Account adoption uses `user-adopt-plan --user NAME --sid SID`, then
`user-adopt --user NAME --sid SID --revision REVISION_FROM_PLAN --yes`.
Add `--profile PATH_FROM_PLAN` when the plan contains a registered profile;
omit it for an empty profile. Only the owner can accept an ordinary external
account. Built-ins, service/current accounts and panel identities remain
protected. Adoption changes the management registry, not SSH, passwords or keys.

Current command groups also cover status/users/activity/packages, key issue and
revocation, enable/disable/password/delete, package delivery/reserve/export/port/
email, Shadow capability/local policy, session/process termination, cleanup
retry, and server install/port/remove. `server-*` changes additionally require
`--acknowledge-disconnect` and independent recovery access. They are distinct
from a future installer for the manager application itself.

CLI does not expose the GUI recording/player/recording-cleanup dialogs or a
live interactive Shadow control stream. Never derive a nonexistent command
from a GUI feature name. Read `--help` from the exact executable being tested.

## Full current command inventory

| Group | Commands |
| --- | --- |
| Ownership | `ownership-status`, `ownership-initialize`, `administrator-grant`, `administrator-revoke`, `ownership-transfer`, `ownership-transfer-cancel`, `ownership-transfer-accept`, `ownership-recover` |
| Key migration | `ssh-personal-status`, `ssh-personal-migrate` |
| Inventory | `status`, `users`, `user-info`, `activity`, `packages`, `cleanup-list` |
| Adoption | `user-adopt-plan`, `user-adopt` |
| Accounts | `user-create`, `user-enable`, `user-disable`, `user-password`, `user-revoke`, `user-delete` |
| Packages | `package-issue`, `package-deliver`, `package-reserve`, `package-export`, `package-port`, `package-email` |
| Sessions/processes | `session-end`, `sessions-end-all`, `process-end` |
| Shadow/policy | `session-shadow-check`, `shadow-policy`, `shadow-policy-set` |
| Cleanup | `cleanup-retry` |
| Server | `server-install`, `server-port`, `server-remove` |

`version` and `--help` are available without elevation. For optional flags and
the exact identity/revision values use the executable's help and current plan.

See the [current GUI guide](WINDOWS-MANAGER-GUIDE.md). Historical Hotfix sections below
or in other files describe their original release and are not current defaults.
