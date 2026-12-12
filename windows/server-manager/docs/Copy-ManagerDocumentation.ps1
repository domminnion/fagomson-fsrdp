[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$RepositoryRoot,
    [Parameter(Mandatory=$true)][string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
$repository = [IO.Path]::GetFullPath($RepositoryRoot)
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (-not (Test-Path -LiteralPath $output -PathType Container)) { throw 'Documentation output directory must exist.' }
$files = @(
    @{Source='windows\README.md'; Name='README.md'},
    @{Source='docs\WINDOWS-MANAGER-GUIDE.md'; Name='DOCUMENTATION.md'},
    @{Source='docs\WINDOWS-MANAGER-CLI.md'; Name='CLI.md'}
)
$destinations = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($file in $files) {
    $sourcePath = [IO.Path]::GetFullPath((Join-Path $repository $file.Source))
    if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) { throw "Missing documentation: $($file.Source)" }
    $destinations.Add($sourcePath, $file.Name)
}
foreach ($file in $files) {
    $sourcePath = [IO.Path]::GetFullPath((Join-Path $repository $file.Source))
    $sourceDirectory = [IO.Path]::GetDirectoryName($sourcePath)
    $content = [IO.File]::ReadAllText($sourcePath)
    # Flat portable packages use different guide names. Keep working local links;
    # unavailable repository-only references become readable text, not dead links.
    $content = [regex]::Replace($content, '\[([^\]]+)\]\(([^)]+)\)', [Text.RegularExpressions.MatchEvaluator]{
        param($match)
        $link = $match.Groups[2].Value
        if ($link -match '^(?:[a-z][a-z0-9+.-]*:|#|/)') { return $match.Value }
        $parts = $link.Split(@('#'), 2)
        $linkedPath = [IO.Path]::GetFullPath((Join-Path $sourceDirectory $parts[0]))
        if ($destinations.ContainsKey($linkedPath)) {
            $anchor = if ($parts.Length -eq 2) { '#' + $parts[1] } else { '' }
            return '[' + $match.Groups[1].Value + '](' + $destinations[$linkedPath] + $anchor + ')'
        }
        return $match.Groups[1].Value
    })
    [IO.File]::WriteAllText((Join-Path $output $file.Name), $content.Replace("`r`n", "`n"), [Text.UTF8Encoding]::new($false))
}
