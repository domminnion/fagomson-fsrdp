# FSRDP supplies expected and requested policy values before this script.
$ErrorActionPreference = 'Stop'
try {
    $principal = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'RIGHTS' }
    $cfg = New-Object -ComObject Bitvise.BssCfg
    $instances = @($cfg.instances.entries)
    $name = $env:BVSSHSERVERINSTANCE
    if ($name) {
        $instances = @($instances | Where-Object {
            $_.name -eq $name -or ("Bitvise SSH Server - " + $_.name) -eq $name -or
                (!$_.name -and $name -eq 'Bitvise SSH Server')
        })
    }
    if ($instances.Count -ne 1 -or !$instances[0].serviceName) { throw 'INSTANCE' }
    $entry = $instances[0]
    if (!$entry.canManage) { $cfg = New-Object -ComObject $entry.cfgObjName }
    $cfg.SetInstance([string]$entry.name)
    $id = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($entry.serviceName))
    if ($env:VIRTUSER) { $kind = 3 } elseif ($env:SSHWINUSER) { $kind = 2 } else { throw 'ACCOUNT' }
    if ($write) { $cfg.settings.Lock() }
    try {
        $cfg.instanceSettings.Load()
        if ($null -eq $cfg.instanceSettings.instanceType -or [int]$cfg.instanceSettings.instanceType -ne 0) { throw 'CLUSTER' }
        # BssCfg replaces the settings object on Load. Read its properties from the new object.
        $cfg.settings.Load()
        $access = $cfg.settings.access
        $p = [int]$access.passwordMethod
        $k = [int]$access.kbdiPasswordMethod
        if ((1..4) -notcontains $p -or (1..4) -notcontains $k) { throw 'SCHEMA' }
        if ($write) {
            if ($id -cne $expectedId -or $kind -ne $expectedKind -or $p -ne $oldP -or $k -ne $oldK) { throw 'STALE' }
            $access.passwordMethod = $newP
            $access.kbdiPasswordMethod = $newK
            $cfg.settings.Save()
            $cfg.settings.Load()
            $p = [int]$cfg.settings.access.passwordMethod
            $k = [int]$cfg.settings.access.kbdiPasswordMethod
        }
    } finally { if ($write) { $cfg.settings.Unlock() } }
    Write-Output "FSRDP-BV:$id,$kind,$p,$k"
} catch {
    $code = $_.Exception.Message
    if (@('RIGHTS','INSTANCE','ACCOUNT','CLUSTER','SCHEMA','STALE') -notcontains $code) { $code = 'API' }
    Write-Output "FSRDP-BV-ERROR:$code"
    exit 1
}
