# Fagomson Secure RDP Client for Windows

**0.27.17 Stable · Windows x64** · [Русский](README.md)

FSRDP brings together a remote desktop, an SSH terminal, and a two-pane SFTP file manager. You can connect to a desktop directly over RDP or through an SSH tunnel. With a tunnel, the RDP port can stay closed to the internet.

**[Download the Windows x64 installer](https://fagomson.info/files/fsrdp/FSRDP-0.27.17-Setup.exe)** · [SHA-256](https://fagomson.info/files/fsrdp/FSRDP-0.27.17-Setup.exe.sha256) · [GitHub release](https://github.com/domminnion/fagomson-fsrdp/releases/tag/client-v0.27.17) · [Project page on Fagomson.info](https://fagomson.info/en/projects/fsrdp/client/)

## First connection

1. Install and open FSRDP. Select **Create manually**. If you have an FSRDP profile ZIP or an `.rdp` file, select **Load profile**.
2. For a new profile, choose direct RDP or an SSH connection. Enter the server address, port, and username. For SSH, select password or key authentication. To open a desktop through the tunnel, enable RDP and enter the desktop address and port as seen from the SSH server.
3. Select **Save profile**, then **RDP**, **Terminal**, or **SFTP**. An SSH profile is sufficient for terminal access and file transfers.

The connection manager can keep several independent sessions open. You can move profiles between computers and import settings from Bitvise or PuTTY. [Client guide](src/Fagomson.RdpOverSsh/Help/en.md)

If your administrator has prepared a key bundle using [Fagomson SSH Server Manager](../server-manager/README.en.md), connect over SSH and select **SSH access for this profile → Open… → Get package from server**. This five-minute walkthrough shows how to create a profile, receive the key, verify a new SSH login, and open the remote desktop. [Watch on YouTube (in Russian)](https://youtu.be/lXoL77VOS7g)

## Build

The build was verified on Windows x64 with .NET SDK 10.0.404. Both applications target .NET Framework 4.6.2. Run the command from `windows/client`. The SDK restores the NuGet packages and builds the terminal library, GUI, and CLI.

```powershell
dotnet build .\src\Fagomson.RdpOverSsh.Cli\Fagomson.RdpOverSsh.Cli.csproj -c Release
```

The output directory is `src\Fagomson.RdpOverSsh.Cli\bin\Release\net462\`. When copying `FSRDP.exe` and `FSRDP.Cli.exe` to another location, keep the configuration files and libraries from that directory alongside them.

Building the installer requires WiX, MSVC, and the .NET Framework 4.8 offline installer. The packaging guide lists the required files, their locations, and the build command. [Installer build instructions (in Russian)](installer/README.md#зависимости-сборки-setup)

## Test

The CLI can print its command reference and run offline checks for profile import, key bundle retrieval, and key verification. Give the tests a separate data directory.

```powershell
$cli = '.\src\Fagomson.RdpOverSsh.Cli\bin\Release\net462\FSRDP.Cli.exe'
& $cli --help
$testData = Join-Path ([System.IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
& $cli self-test --data-dir $testData
```

## Source layout

- `src/Fagomson.RdpOverSsh` contains the WPF interface, connection logic, and embedded resources. Its `Maintenance` directory holds scripts the Windows client uses to maintain remote systems.
- `src/Fagomson.RdpOverSsh.Cli` contains the CLI entry point. The CLI shares code with the GUI project. Both read their version from `FSRDP.Version.props`.
- `installer` contains the MSI and Setup bootstrapper sources, including the C code the MSI uses to close a running client.
- `vendor/VtNetCore` contains the terminal library and its [MIT license](vendor/VtNetCore/LICENSE). For other dependencies, see the [third-party notices](THIRD-PARTY-NOTICES.txt).
