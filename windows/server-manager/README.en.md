# Fagomson SSH Server Manager

<img src="windows/src/Fagomson.SshServer.Deploy.Windows/Assets/FagomsonServerDeploy-A.png" width="88" alt="Fagomson SSH Server Manager icon">

**0.9.24 Stable · Windows x64** · [Русский](README.md)

Use the manager on the Windows computer that accepts SSH connections. An administrator can install or update OpenSSH, change the listening port, configure password authentication, and check active connections. In **Users and keys**, the administrator can create local Windows accounts, issue personal SSH key packages, and prepare replacement keys. Each user can receive their package in [Fagomson Secure RDP Client](../client/README.en.md) and connect to that computer.

**[Download for Windows x64 on GitHub](https://github.com/domminnion/fagomson-fsrdp/releases/tag/server-manager-v0.9.24)** · [Product page on the Fagomson website](https://fagomson.info/en/projects/fsrdp/server-manager/)

## Getting started

1. On the computer you want to manage, run `Fagomson-SSH-Server-Manager-0.9.24-Setup-2.exe`. Open the manager with Windows administrator privileges.
2. On first setup, register the panel owner under **Settings → General → Owner and panel permissions**. Then open **Server management** and check the OpenSSH status.
3. To issue a key, open **Users and keys**, choose the account, and prepare a key package. The [administrator guide](docs/WINDOWS-MANAGER-GUIDE.en.md) covers issuing and replacing packages. The [video walkthrough in Russian](https://youtu.be/lXoL77VOS7g) shows how to receive a ready-made package in the client and verify that the user can sign in.

## Building from source

The package includes the graphical manager, its command-line tool, and the ShadowHost helper. [ManagerVersion.props](windows/src/ManagerVersion.props) defines the version for all three.

### Portable package

Use Windows x64, PowerShell, and the .NET 8 SDK or a newer SDK that supports .NET 8. The first restore requires access to NuGet or a local cache containing the required packages.

From the directory containing this README, run

```powershell
.\windows\build-windows-x64.ps1
```

The script publishes all three programs as self-contained `win-x64` applications. It adds the documentation and creates `artifacts\Fagomson-SSH-Server-Manager-0.9.24-win-x64-portable.zip` and its SHA-256 checksum. To rebuild the same version, supply a fresh output directory with `-ArtifactDirectory`.

### Installer

Building the installer also requires the WiX CLI with the `wix build` command. Use the portable ZIP from the previous step and the icon from the source tree.

```powershell
$archive = '.\artifacts\Fagomson-SSH-Server-Manager-0.9.24-win-x64-portable.zip'
.\windows\installer\Build-Setup.ps1 `
    -PortableArchive $archive `
    -ArchiveSha256 (Get-FileHash $archive -Algorithm SHA256).Hash `
    -IconDirectory '.\windows\src\Fagomson.SshServer.Deploy.Windows\Assets' `
    -OutputDirectory '.\artifacts\setup'
```

The result is `artifacts\setup\Fagomson-SSH-Server-Manager-0.9.24-Setup-2.exe`. The installer includes the MSI for the manager suite.

## Source layout

- [windows/src](windows/src) contains the GUI, CLI, ShadowHost, manifests, and icons.
- [shared/src](shared/src) contains the shared library used by the Windows manager.
- [windows/installer](windows/installer) contains the MSI definition and installer bootstrapper.
- [docs](docs) contains the built-in guides in [English](docs/WINDOWS-MANAGER-GUIDE.en.md) and [Russian](docs/WINDOWS-MANAGER-GUIDE.md), the [CLI reference in Russian](docs/WINDOWS-MANAGER-CLI.md), the [release notes in Russian](docs/WINDOWS-MANAGER-0.9.24.txt), and the [third-party notices](docs/WINDOWS-THIRD-PARTY-NOTICES.txt).
