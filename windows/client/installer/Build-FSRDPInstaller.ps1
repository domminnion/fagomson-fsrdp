param([ValidateRange(0, 65535)][int]$SetupRevision = 0)

$ErrorActionPreference = 'Stop'

$windowsRoot = Split-Path -Parent $PSScriptRoot
$versionFile = Join-Path $windowsRoot 'FSRDP.Version.props'
$cliProject = Join-Path $windowsRoot 'src\Fagomson.RdpOverSsh.Cli\Fagomson.RdpOverSsh.Cli.csproj'
$appOutput = Join-Path $windowsRoot 'src\Fagomson.RdpOverSsh.Cli\bin\Release\net462'
$assets = Join-Path $windowsRoot 'src\Fagomson.RdpOverSsh\Assets'
$msiProject = Join-Path $PSScriptRoot 'FSRDP.Msi\FSRDP.Msi.wixproj'
$bundleSource = Join-Path $PSScriptRoot 'FSRDP.Bundle.Wix3\Bundle.wxs'
$bundleSourceDirectory = Join-Path $PSScriptRoot 'FSRDP.Bundle.Wix3'
$bundleOutputDirectory = Join-Path $bundleSourceDirectory 'bin'
$wix3 = Join-Path $PSScriptRoot 'vendor\wix3141\bin'
$candle = Join-Path $wix3 'candle.exe'
$light = Join-Path $wix3 'light.exe'
$balExtension = Join-Path $wix3 'WixBalExtension.dll'
$utilExtension = Join-Path $wix3 'WixUtilExtension.dll'
$netFx = Join-Path $PSScriptRoot 'vendor\prerequisites\NDP48-x86-x64-AllOS-ENU.exe'

[xml]$projectXml = Get-Content -LiteralPath $versionFile -Raw
$versionNode = Select-Xml -Xml $projectXml -XPath '/Project/PropertyGroup/Version' | Select-Object -First 1
$version = if ($null -eq $versionNode) { '' } else { [string]$versionNode.Node.InnerText }
if ([string]::IsNullOrWhiteSpace($version)) { throw 'Не удалось определить версию FSRDP.' }
if ($SetupRevision -gt 0) { $version = "$version.$SetupRevision" }

$expectedNetFxHash = '0A3A390C47E639D0F7FC65B21195FEE6B7F65B066F80F70C60FAB191D14B7E40'
$actualNetFxHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $netFx).Hash
if ($actualNetFxHash -ne $expectedNetFxHash) { throw "Неверная контрольная сумма .NET Framework 4.8: $actualNetFxHash" }

dotnet build $cliProject --configuration Release --framework net462 -p:FSRDPSetupRevision=$SetupRevision
if ($LASTEXITCODE -ne 0) { throw 'Сборка FSRDP завершилась ошибкой.' }
foreach ($name in 'FSRDP.exe', 'FSRDP.Cli.exe') {
    $binary = Get-Item -LiteralPath (Join-Path $appOutput $name)
    if ($binary.VersionInfo.ProductVersion.Split('+')[0] -ne $version) {
        throw "Версия $name ($($binary.VersionInfo.ProductVersion)) отличается от версии установщика $version."
    }
}

dotnet build $msiProject --configuration Release `
    -p:ProductVersion=$version `
    -p:AppSourceDir=$appOutput `
    -p:AssetsDir=$assets `
    -p:DocsDir=$windowsRoot
if ($LASTEXITCODE -ne 0) { throw 'Сборка FSRDP MSI завершилась ошибкой.' }

$msi = Join-Path $PSScriptRoot "FSRDP.Msi\bin\Release\ru-RU\FSRDP-$version.msi"
if (-not (Test-Path -LiteralPath $msi)) { $msi = Join-Path $PSScriptRoot "FSRDP.Msi\bin\Release\FSRDP-$version.msi" }
if (-not (Test-Path -LiteralPath $msi)) { throw 'Собранный FSRDP MSI не найден.' }

foreach ($requiredTool in @($candle, $light, $balExtension, $utilExtension)) {
    if (-not (Test-Path -LiteralPath $requiredTool)) { throw "Не найден компонент WiX 3.14.1: $requiredTool" }
}

New-Item -ItemType Directory -Path $bundleOutputDirectory -Force | Out-Null
$bundleObject = Join-Path $bundleOutputDirectory 'Bundle.wixobj'
$setup = Join-Path $bundleOutputDirectory "FSRDP-$version-Setup.exe"
$setupBuildStamp = [DateTime]::UtcNow.ToString("yyyy-MM-dd HH:mm 'UTC'", [Globalization.CultureInfo]::InvariantCulture)

& $candle -nologo `
    -ext $balExtension `
    -ext $utilExtension `
    "-dProductVersion=$version" `
    "-dBundleVersion=$version" `
    "-dSetupBuildStamp=$setupBuildStamp" `
    "-dMsiPath=$msi" `
    "-dNetFx48Path=$netFx" `
    "-dAssetsDir=$assets" `
    "-dInstallerSourceDir=$bundleSourceDirectory" `
    -out $bundleObject `
    $bundleSource
if ($LASTEXITCODE -ne 0) { throw 'Компиляция Windows 7-совместимого FSRDP EXE-установщика завершилась ошибкой.' }

& $light -nologo `
    -ext $balExtension `
    -ext $utilExtension `
    -cultures:ru-ru `
    -out $setup `
    $bundleObject
if ($LASTEXITCODE -ne 0) { throw 'Сборка Windows 7-совместимого FSRDP EXE-установщика завершилась ошибкой.' }

$artifactDirectory = Join-Path $windowsRoot "artifacts\installer\FSRDP-$version-installer"
New-Item -ItemType Directory -Path $artifactDirectory -Force | Out-Null
$artifactSetup = Join-Path $artifactDirectory "FSRDP-$version-Setup.exe"
$artifactMsi = Join-Path $artifactDirectory "FSRDP-$version.msi"
Copy-Item -LiteralPath $setup -Destination $artifactSetup -Force
Copy-Item -LiteralPath $msi -Destination $artifactMsi -Force

[pscustomobject]@{
    Version = $version
    BundleVersion = $version
    Setup = $artifactSetup
    SetupBytes = (Get-Item -LiteralPath $artifactSetup).Length
    SetupSHA256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $artifactSetup).Hash
    Msi = $artifactMsi
    MsiSHA256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $artifactMsi).Hash
} | Format-List
