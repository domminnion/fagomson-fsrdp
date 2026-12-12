param([Parameter(Mandatory)][string]$OutputFile)
$ErrorActionPreference = 'Stop'
$locator = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $locator -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'Building the MSI action requires MSVC x86 and the Windows SDK.' }
& (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch x86 -HostArch amd64 -SkipAutomaticLocation
$object = [IO.Path]::ChangeExtension($OutputFile, '.obj')
& cl.exe /nologo /LD /MT /O1 /W4 /WX /utf-8 "/Fo$object" (Join-Path $PSScriptRoot 'CloseRunningClient.c') /link /MACHINE:X86 /SUBSYSTEM:WINDOWS,6.01 "/OUT:$OutputFile" msi.lib
if ($LASTEXITCODE) { throw 'Failed to build the FSRDP maintenance action.' }
