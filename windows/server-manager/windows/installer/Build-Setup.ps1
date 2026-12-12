[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PortableArchive,
    [Parameter(Mandatory)][string]$ArchiveSha256,
    [Parameter(Mandatory)][string]$IconDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
[xml]$managerVersion = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\src\ManagerVersion.props'))
$version = [string]$managerVersion.Project.PropertyGroup.Version
$displayVersion = ([string]$managerVersion.Project.PropertyGroup.InformationalVersion).Replace('$(Version)', $version)
$baseName = 'Fagomson-SSH-Server-Manager-' + $version
$portableName = $baseName + '-win-x64-portable'
$archive = (Resolve-Path -LiteralPath $PortableArchive).Path
$icons = (Resolve-Path -LiteralPath $IconDirectory).Path
$target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if ((Get-FileHash -LiteralPath $archive).Hash -cne $ArchiveSha256.ToUpperInvariant()) { throw 'Portable package checksum mismatch.' }
$null = [IO.Directory]::CreateDirectory($target)
$build = Join-Path $target ('setup-build-' + [Guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($build)
$payload = Join-Path $build 'payload'
$null = [IO.Directory]::CreateDirectory($payload)
$files = @('Fagomson.SSH.Server.Manager.exe','Fagomson.SSH.Server.Manager.Cli.exe','Fagomson.SSH.Server.ShadowHost.exe',
    'CLI.md','DOCUMENTATION.md','README.md','RELEASE-NOTES.txt','THIRD-PARTY-NOTICES.txt','BUILD-INFO.txt')
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead($archive)
try {
    if ($zip.Entries.Count -ne $files.Count) { throw 'Unexpected portable package inventory.' }
    foreach ($file in $files) {
        $entry = $zip.GetEntry($portableName + '/' + $file)
        if (-not $entry) { throw ('Missing file in portable package: ' + $file) }
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $payload $file))
    }
} finally { $zip.Dispose() }

$msi = Join-Path $build ($baseName + '.msi')
& wix build -arch x64 -d "Payload=$payload" -d "Icons=$icons" -d "Version=$version" -d "DisplayVersion=$displayVersion" -pdbtype none -o $msi (Join-Path $PSScriptRoot 'Product.wxs')
if ($LASTEXITCODE) { throw 'WiX build failed.' }
$icon = Join-Path $icons 'FagomsonServerDeploy-A.ico'
& dotnet build (Join-Path $PSScriptRoot 'Setup.csproj') -c Release -o (Join-Path $build 'bin') -m:1 -nr:false -p:UseSharedCompilation=false -p:NuGetAudit=false "-p:ManagerMsi=$msi" "-p:ManagerIcon=$icon" --ignore-failed-sources
if ($LASTEXITCODE) { throw 'Setup program build failed.' }
$name = $baseName + '-Setup-2.exe'
$destination = Join-Path $target $name
[IO.File]::Copy((Join-Path (Join-Path $build 'bin') $name), $destination, $false)
$sha = (Get-FileHash -LiteralPath $destination).Hash
[IO.File]::WriteAllText($destination + '.sha256', $sha + '  ' + $name + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
[pscustomobject]@{ Setup=$destination; Msi=$msi; Payload=$payload; Sha256=$sha; PortableSha256=$ArchiveSha256; Build=$build } |
    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $target 'candidate.json') -Encoding UTF8
Write-Output ('BUILT | ' + $destination)
