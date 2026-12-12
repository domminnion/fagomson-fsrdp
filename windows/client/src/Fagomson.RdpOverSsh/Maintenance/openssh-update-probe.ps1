# Read-only. Match the listener to this SSH command before inspecting its installation.
$ErrorActionPreference = 'Stop'
$service = Get-WmiObject Win32_Service -Filter "Name='sshd'"
if (!$service -or $service.StartName -ne 'LocalSystem' -or !$service.ProcessId) { return }
$ancestor = $PID
for ($depth = 0; $depth -lt 24 -and $ancestor -and $ancestor -ne $service.ProcessId; $depth++) {
    $ancestor = (Get-WmiObject Win32_Process -Filter "ProcessId=$ancestor").ParentProcessId
}
if ($ancestor -ne $service.ProcessId) { return }
$command = [regex]::Match($service.PathName, '^(?:"([^"]+)"|([^"]+?\.exe))\s*$', 'IgnoreCase')
if (!$command.Success) { return }
$exe = [IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($command.Groups[1].Value + $command.Groups[2].Value))
$pf = [Environment]::GetFolderPath('ProgramFiles')
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$admin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($exe -eq (Join-Path ([Environment]::SystemDirectory) 'OpenSSH\sshd.exe')) {
    if (!$admin) { 'FSRDP-UPDATE:admin'; return }
    if ((Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0').State -ne 'Installed') { return }
} else {
    if (@((Join-Path $pf 'OpenSSH\sshd.exe'), (Join-Path $pf 'OpenSSH-Win64\sshd.exe')) -notcontains $exe) { return }
    $products = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object { $_.WindowsInstaller -eq 1 -and $_.DisplayName -match 'OpenSSH' -and $_.Publisher -match 'Microsoft' }
    $msi = New-Object -ComObject WindowsInstaller.Installer
    $owned = $false
    foreach ($product in $products) {
        $code = $product.PSChildName
        $database = $msi.OpenDatabase($msi.ProductInfo($code, 'LocalPackage'), 0)
        $view = $database.OpenView('SELECT `File`.`FileName`, `Component`.`ComponentId` FROM `File`, `Component` WHERE `File`.`Component_` = `Component`.`Component` AND `File`.`File` = `Component`.`KeyPath`')
        $view.Execute()
        while ($record = $view.Fetch()) {
            if (($record.StringData(1) -split '\|') -contains 'sshd.exe' -and $msi.ComponentPath($code, $record.StringData(2)) -eq $exe) { $owned = $true; break }
        }
        $view.Close()
        if ($owned) { break }
    }
    if (!$owned) { return }
}
if ($admin) { 'FSRDP-UPDATE:ready' } else { 'FSRDP-UPDATE:admin' }
