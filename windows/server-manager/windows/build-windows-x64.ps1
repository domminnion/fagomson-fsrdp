[CmdletBinding()]
param([string]$CliWorkDirectory = '', [string]$ArtifactDirectory = '')

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$project = Join-Path $PSScriptRoot 'src\Fagomson.SshServer.Deploy.Windows\Fagomson.SshServer.Deploy.Windows.csproj'
$versionFile = Join-Path $PSScriptRoot 'src\ManagerVersion.props'
[xml]$projectXml = [System.IO.File]::ReadAllText($versionFile)
$version = [string]$projectXml.Project.PropertyGroup.Version
$bugfix = [int]$projectXml.Project.PropertyGroup.DeployBugfix
$preview = [int]$projectXml.Project.PropertyGroup.DeployPreview
$hotfix = [int]$projectXml.Project.PropertyGroup.DeployHotfix
if ($version -notmatch '^\d+\.\d+\.\d+$' -or $bugfix -lt 0 -or $preview -lt 0 -or $hotfix -lt 0) { throw 'Invalid build version.' }
$revision = if ($bugfix -gt 0) { "-bugfix-$bugfix" } elseif ($preview -gt 0 -and $hotfix -gt 0) { "-preview-$preview-hotfix-$hotfix" } elseif ($preview -gt 0) { "-preview-$preview" } else { '' }
$artifactName = "Fagomson-SSH-Server-Manager-${version}${revision}-win-x64-portable"
$artifactRoot = if ($ArtifactDirectory) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ArtifactDirectory) } else { Join-Path $projectRoot 'artifacts' }
$output = Join-Path $artifactRoot $artifactName
$archive = Join-Path $artifactRoot ($artifactName + '.zip')
if (Test-Path -LiteralPath $archive) { throw "Archive already exists: $archive" }
if (Test-Path -LiteralPath $output) { throw "Output directory already exists: $output" }
New-Item -ItemType Directory -Path $output | Out-Null
dotnet publish $project -m:1 -nr:false -p:UseSharedCompilation=false --configuration Release --runtime win-x64 --self-contained true --output $output -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:PublishTrimmed=false -p:DebugType=None
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed: $LASTEXITCODE" }
$binary = Join-Path $output 'Fagomson.SSH.Server.Deploy.exe'
if (-not (Test-Path -LiteralPath $binary)) { throw "Missing published executable: $binary" }
$managerBinary = Join-Path $output 'Fagomson.SSH.Server.Manager.exe'
$safeOutput = [System.IO.Path]::GetFullPath($output).TrimEnd('\') + '\'
foreach ($path in @($binary, $managerBinary)) {
    if (-not [System.IO.Path]::GetFullPath($path).StartsWith($safeOutput, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Published binary path escaped the output directory.'
    }
}
Move-Item -LiteralPath $binary -Destination $managerBinary
$cliProject = Join-Path $PSScriptRoot 'src\Fagomson.SshServer.Deploy.Cli\Fagomson.SshServer.Deploy.Cli.csproj'
$cliStage = Join-Path $artifactRoot ('.manager-cli-build-' + [Guid]::NewGuid().ToString('N'))
dotnet publish $cliProject -m:1 -nr:false -p:UseSharedCompilation=false --configuration Release --runtime win-x64 --self-contained true --output $cliStage -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:PublishTrimmed=false -p:DebugType=None
if ($LASTEXITCODE -ne 0) { throw "CLI dotnet publish failed: $LASTEXITCODE" }
$cliBinary = Join-Path $cliStage 'Fagomson.SSH.Server.Manager.Cli.exe'
if (-not (Test-Path -LiteralPath $cliBinary)) { throw "Missing CLI executable: $cliBinary" }
Copy-Item -LiteralPath $cliBinary -Destination (Join-Path $output 'Fagomson.SSH.Server.Manager.Cli.exe')
$shadowProject = Join-Path $PSScriptRoot 'src\Fagomson.SshServer.Deploy.ShadowHost\Fagomson.SshServer.Deploy.ShadowHost.csproj'
$shadowStage = Join-Path $artifactRoot ('.manager-shadow-build-' + [Guid]::NewGuid().ToString('N'))
dotnet publish $shadowProject -m:1 -nr:false -p:UseSharedCompilation=false --configuration Release --runtime win-x64 --self-contained true --output $shadowStage -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:PublishTrimmed=false -p:DebugType=None
if ($LASTEXITCODE -ne 0) { throw "Shadow helper publish failed: $LASTEXITCODE" }
Copy-Item -LiteralPath (Join-Path $shadowStage 'Fagomson.SSH.Server.ShadowHost.exe') -Destination (Join-Path $output 'Fagomson.SSH.Server.ShadowHost.exe')
& (Join-Path $projectRoot 'docs\Copy-ManagerDocumentation.ps1') -RepositoryRoot $projectRoot -OutputDirectory $output
$releaseSuffix = if ($hotfix -gt 0) { "-PREVIEW-$preview-HOTFIX-$hotfix" } elseif ($preview -gt 0) { "-PREVIEW-$preview" } else { '' }
$releaseNotes = "docs\WINDOWS-MANAGER-$version$releaseSuffix.txt"
Copy-Item -LiteralPath (Join-Path $projectRoot $releaseNotes) -Destination (Join-Path $output 'RELEASE-NOTES.txt')
Copy-Item -LiteralPath (Join-Path $projectRoot 'docs\WINDOWS-THIRD-PARTY-NOTICES.txt') -Destination (Join-Path $output 'THIRD-PARTY-NOTICES.txt')
$displayVersion = ([string]$projectXml.Project.PropertyGroup.InformationalVersion).Replace('$(Version)', $version)
$buildInfo = @(
    'Fagomson SSH Server Manager'
    "Version: $displayVersion"
    'Runtime: win-x64; self-contained .NET 8; GUI, CLI and Shadow helper'
    "Built UTC: $([DateTimeOffset]::UtcNow.ToString('O'))"
    'Scope: account adoption, key issuance and replacement, SMTP readiness and package pickup notices.'
    'Existing installations require explicit owner confirmation. Unknown shared-key owners are chosen explicitly; existing credentials are not silently discarded.'
    'Recording, Shadow and input-blocking transport/capture mechanisms are retained with additional actor/account permission checks.'
    'Build-only candidate: no machines are updated and no migration, SSH configuration or live session operations are started.'
    'See RELEASE-NOTES.txt for migration limits, independent recovery access and manual acceptance steps.'
) -join [Environment]::NewLine
[System.IO.File]::WriteAllText((Join-Path $output 'BUILD-INFO.txt'), $buildInfo, [System.Text.UTF8Encoding]::new($false))
# Fail packaging if an executable or user-facing guide belongs to another release.
foreach ($file in @('Fagomson.SSH.Server.Manager.exe','Fagomson.SSH.Server.Manager.Cli.exe','Fagomson.SSH.Server.ShadowHost.exe')) {
    if ((Get-Item -LiteralPath (Join-Path $output $file)).VersionInfo.ProductVersion -cne $displayVersion) { throw "Version mismatch: $file" }
}
foreach ($file in @('README.md','CLI.md','DOCUMENTATION.md','RELEASE-NOTES.txt')) {
    $first = Get-Content -LiteralPath (Join-Path $output $file) -TotalCount 1
    if (-not $first.Contains($displayVersion)) { throw "Documentation version mismatch: $file" }
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($output, $archive, [System.IO.Compression.CompressionLevel]::Optimal, $true)
$hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
[System.IO.File]::WriteAllText($archive + '.sha256', "$hash  $([System.IO.Path]::GetFileName($archive))`n", [System.Text.UTF8Encoding]::new($false))
if ($CliWorkDirectory.Length -gt 0) {
    $workRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CliWorkDirectory)
    $work = Join-Path $workRoot $artifactName
    if (Test-Path -LiteralPath $work) { throw "CLI working copy already exists: $work" }
    New-Item -ItemType Directory -Path $work | Out-Null
    Copy-Item -LiteralPath (Join-Path $output 'Fagomson.SSH.Server.Manager.Cli.exe') -Destination (Join-Path $work 'Fagomson.SSH.Server.Manager.Cli.exe')
    Copy-Item -LiteralPath (Join-Path $output 'CLI.md') -Destination (Join-Path $work 'CLI.md')
    Copy-Item -LiteralPath (Join-Path $output 'BUILD-INFO.txt') -Destination (Join-Path $work 'BUILD-INFO.txt')
    Write-Host "CLI working copy: $work"
}
Write-Host "Build: $displayVersion"
Write-Host "Artifact: $archive"
Write-Host "SHA256: $hash"
