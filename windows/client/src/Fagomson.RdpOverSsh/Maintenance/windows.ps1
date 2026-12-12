param(
    [ValidateSet('prepare','apply')][string]$Phase,
    [ValidateSet('ssh','rdp')][string]$Operation,
    [int]$Port,
    [string]$JobDirectory,
    [switch]$DebugTrace
)
$ErrorActionPreference='Stop'
$job=$JobDirectory
if([string]::IsNullOrEmpty($job)){$job=Split-Path -Parent $MyInvocation.MyCommand.Path}
$root=Split-Path -Parent $job
$utf8=New-Object Text.UTF8Encoding($false)
function Log([string]$message) {
    if($DebugTrace){$message='['+[DateTime]::UtcNow.ToString('o')+'] '+$message}
    [IO.File]::AppendAllText((Join-Path $job 'log.txt'),$message+[Environment]::NewLine,$utf8)
}
function DebugLog([string]$message) { if($DebugTrace){Log ('DEBUG: '+$message)} }
function State([string]$value) { DebugLog ('state='+$value); [IO.File]::WriteAllText((Join-Path $job 'status.txt'),$value,$utf8) }
function RdpDebugSnapshot {
    if(-not $DebugTrace){return}
    foreach($name in @('TermService','SessionEnv','UmRdpService')){
        $s=Get-WmiObject Win32_Service -Filter ("Name='"+$name+"'") -ErrorAction SilentlyContinue
        if($null -ne $s){DebugLog ('service='+$name+' state='+$s.State+' start='+$s.StartMode+' pid='+$s.ProcessId+' exit='+$s.ExitCode)}
    }
}
function NoLinks([string]$path) {
    $item=Get-Item -LiteralPath $path -Force
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Reparse points require manual maintenance.'}
}
function Service {
    $s=Get-WmiObject Win32_Service -Filter "Name='sshd'"
    if($null -eq $s -or $s.StartName -ne 'LocalSystem'){throw 'An OpenSSH service running as LocalSystem is required.'}
    $match=[regex]::Match($s.PathName,'^"?([^"]*?sshd\.exe)"?\s*$',[Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if(-not $match.Success){throw 'Custom sshd service arguments require manual maintenance.'}
    $exe=[IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($match.Groups[1].Value))
    $pf=[Environment]::GetFolderPath('ProgramFiles')
    $allowed=@((Join-Path $pf 'OpenSSH\sshd.exe'),(Join-Path $pf 'OpenSSH-Win64\sshd.exe'),(Join-Path ([Environment]::SystemDirectory) 'OpenSSH\sshd.exe'))
    if($allowed -notcontains $exe){throw 'Unknown OpenSSH installation directory.'}
    NoLinks $exe
    return @($s,$exe)
}
function CopyTree([string]$from,[string]$to,[bool]$mirror) {
    NoLinks $from
    if(Test-Path -LiteralPath $to){NoLinks $to}
    $mode='/E';if($mirror){$mode='/MIR'}
    & robocopy.exe $from $to $mode /COPYALL /DCOPY:T /XJ /R:1 /W:1 /NFL /NDL /NP | Out-Null
    if($LASTEXITCODE -gt 7){throw 'SSH configuration backup or restoration failed.'}
}
function Policy([string]$exe) {
    & $exe -t -f $config 2>&1 | Out-Null
    if($LASTEXITCODE -ne 0){throw 'sshd_config validation failed.'}
    $lines=@(& $exe -T -f $config)
    if($LASTEXITCODE -ne 0){throw 'Cannot read effective SSH settings.'}
    return (($lines | ForEach-Object {$_ -replace '^challengeresponseauthentication ','kbdinteractiveauthentication '} |
        Where-Object {$_ -match '^(port|listenaddress|passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication|permitrootlogin|authenticationmethods|authorizedkeysfile|authorizedkeyscommand|allowusers|denyusers|allowgroups|denygroups)\s'} |
        Sort-Object) -join [Environment]::NewLine)
}
function VersionOf([string]$exe) {
    $v=[Diagnostics.FileVersionInfo]::GetVersionInfo($exe)
    if($v.FileMajorPart -le 0){throw 'Cannot determine the installed OpenSSH version.'}
    return New-Object Version($v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart,$v.FilePrivatePart)
}
function ComCall($object,[string]$name,[object[]]$arguments) {
    return $object.GetType().InvokeMember($name,[Reflection.BindingFlags]::InvokeMethod,$null,$object,$arguments)
}
function MsiVersion([string]$path) {
    $installer=New-Object -ComObject WindowsInstaller.Installer
    $database=ComCall $installer 'OpenDatabase' @($path,0)
    $tick=[char]96
    $view=ComCall $database 'OpenView' @('SELECT '+$tick+'FileName'+$tick+', '+$tick+'Version'+$tick+' FROM '+$tick+'File'+$tick)
    ComCall $view 'Execute' @() | Out-Null
    $version=$null
    while($true){
        $record=ComCall $view 'Fetch' @()
        if($null -eq $record){break}
        $name=$record.GetType().InvokeMember('StringData',[Reflection.BindingFlags]::GetProperty,$null,$record,@(1))
        if(($name -split '\|')[-1] -eq 'sshd.exe'){
            if($null -ne $version){throw 'Ambiguous MSI server version.'}
            $version=$record.GetType().InvokeMember('StringData',[Reflection.BindingFlags]::GetProperty,$null,$record,@(2))
        }
    }
    ComCall $view 'Close' @() | Out-Null
    if(-not $version){throw 'No sshd.exe version in the MSI.'}
    return [version]$version
}
function DownloadPackage {
    $url=[IO.File]::ReadAllText((Join-Path $job 'package.url')).Trim()
    $uri=New-Object Uri($url)
    if($uri.Scheme -ne 'https' -or $uri.Host -ne 'github.com' -or -not $uri.AbsolutePath.StartsWith('/PowerShell/Win32-OpenSSH/releases/download/')){
        throw 'Unexpected OpenSSH package URL.'
    }
    Log 'Downloading the official OpenSSH installer on this server. SFTP is not used.'
    # PowerShell 2.0 rejects a numeric cast for an unnamed enum member, even
    # when the patched CLR accepts TLS 1.2. Keep TLS 1.2 without a weak fallback.
    [Net.ServicePointManager]::SecurityProtocol=[Enum]::ToObject([Net.SecurityProtocolType],3072)
    DebugLog ('download TLS protocol='+[int][Net.ServicePointManager]::SecurityProtocol+' CLR='+[Environment]::Version)
    $request=[Net.HttpWebRequest]::Create($uri)
    $request.UserAgent='FSRDP/0.26.0'
    $request.Timeout=300000
    $request.ReadWriteTimeout=120000
    $response=$null;$input=$null;$output=$null
    try{
        $response=$request.GetResponse()
        DebugLog ('installer HTTP response; bytes='+$response.ContentLength)
        if($response.ResponseUri.Scheme -ne 'https'){throw 'The package download redirected outside HTTPS.'}
        if($response.ContentLength -gt 33554432){throw 'OpenSSH package exceeds the download limit.'}
        $input=$response.GetResponseStream()
        $output=[IO.File]::Open($package,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        $buffer=New-Object byte[] 65536
        while(($count=$input.Read($buffer,0,$buffer.Length)) -gt 0){
            if($output.Length+$count -gt 33554432){throw 'OpenSSH package exceeds the download limit.'}
            $output.Write($buffer,0,$count)
        }
    }finally{
        if($null -ne $output){$output.Close()}
        if($null -ne $input){$input.Close()}
        if($null -ne $response){$response.Close()}
    }
    $expected=[IO.File]::ReadAllText((Join-Path $job 'package.expected-sha256')).Trim()
    $stream=[IO.File]::OpenRead($package)
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$actual=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}
    finally{try{$sha.Clear()}finally{$stream.Close()}}
    if($expected.Length -gt 0 -and $actual -ne $expected){throw 'OpenSSH package checksum mismatch.'}
    [IO.File]::WriteAllText((Join-Path $job 'package.sha256'),$actual,$utf8)
    Log ('OpenSSH package SHA-256: '+$actual)
}
function VerifyPackage {
    DebugLog 'Authenticode verification started'
    $signature=Get-AuthenticodeSignature -FilePath $package
    DebugLog ('Authenticode status='+$signature.Status)
    if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|,\s*)O=Microsoft Corporation(,|$)'){
        throw 'The OpenSSH MSI must have a valid Microsoft signature.'
    }
    $stream=[IO.File]::OpenRead($package)
    $sha=$null
    try{
        $sha=[Security.Cryptography.SHA256]::Create()
        $hash=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()
    }finally{
        # Keep hash cleanup compatible with PowerShell 2.0 / CLR 2.0.
        try{if($null -ne $sha){$sha.Clear()}}finally{$stream.Close()}
    }
    if($hash -ne ([IO.File]::ReadAllText((Join-Path $job 'package.sha256')).Trim())){throw 'The package hash changed.'}
}
function RdpInfo {
    $os=Get-WmiObject Win32_OperatingSystem
    $v=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    if($os.ProductType -eq 1 -and $v.EditionID -notmatch '^(Professional|Enterprise|Education|Ultimate|Business|IoTEnterprise)'){
        throw 'This Windows edition does not support the built-in RDP server.'
    }
    $policy=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -ErrorAction SilentlyContinue
    if($null -ne $policy -and $null -ne $policy.fDenyTSConnections){throw 'RDP is managed by Group Policy.'}
    $settings=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $listener=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
    if([int]$listener.PortNumber -ne $Port){throw 'The profile RDP port does not match the Windows listener.'}
    $service=Get-WmiObject Win32_Service -Filter "Name='TermService'"
    if($null -eq $service){throw 'Remote Desktop Services is missing.'}
    DebugLog ('RDP denied='+$settings.fDenyTSConnections+' listener_port='+$listener.PortNumber+' service='+$service.State+' startup='+$service.StartMode)
    return @{Denied=[int]$settings.fDenyTSConnections;Running=($service.State -eq 'Running');StartMode=$service.StartMode}
}
function RestoreRdp($saved) {
    Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value $saved.Denied
    $mode=$saved.StartMode;if($mode -eq 'Auto'){$mode='Automatic'}
    Set-Service TermService -StartupType Manual
    if($saved.Running){Start-Service TermService}else{Stop-Service TermService -Force}
    Set-Service TermService -StartupType $mode
}
$firewallProperties=@('Name','Description','ApplicationName','ServiceName','Protocol','LocalPorts','RemotePorts','LocalAddresses','RemoteAddresses','Direction','Enabled','Profiles','Action','EdgeTraversal','InterfaceTypes')
function SshRules($fw) { return @($fw.Rules | Where-Object {$_.Name -like '*ssh*' -or $_.ServiceName -eq 'sshd' -or $_.ApplicationName -like '*\sshd.exe'}) }
function SaveFirewall {
    $fw=New-Object -ComObject HNetCfg.FwPolicy2
    $items=@(SshRules $fw | ForEach-Object {
        $rule=$_;$item=New-Object PSObject
        foreach($property in $firewallProperties){$item | Add-Member NoteProperty $property ($rule.$property)}
        $item
    })
    Export-Clixml -InputObject $items -Path (Join-Path $backup 'firewall.xml')
}
function RestoreFirewall([string]$oldExe,[string]$newExe) {
    $fw=New-Object -ComObject HNetCfg.FwPolicy2
    foreach($rule in @(SshRules $fw)){$fw.Rules.Remove($rule.Name)}
    $items=Import-Clixml -Path (Join-Path $backup 'firewall.xml')
    foreach($item in $items){
        $rule=New-Object -ComObject HNetCfg.FWRule
        foreach($property in $firewallProperties){
            $value=$item.$property
            if($property -eq 'ApplicationName' -and [Environment]::ExpandEnvironmentVariables([string]$value) -eq $oldExe){$value=$newExe}
            if($null -ne $value -and -not (($property -eq 'LocalPorts' -or $property -eq 'RemotePorts') -and @(6,17) -notcontains $item.Protocol)){$rule.$property=$value}
        }
        $fw.Rules.Add($rule)
    }
}
$lock=$null;$changed=$false;$saved=$null
$configDir=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ssh'
$config=Join-Path $configDir 'sshd_config'
$backup=Join-Path $job 'backup'
$package=Join-Path $job 'openssh.msi'
try {
    $lock=New-Object IO.FileStream((Join-Path $root 'maintenance.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    State 'running'
    if($Port -lt 1 -or $Port -gt 65535){throw 'Invalid RDP port.'}
    $os=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $identity='Windows|'+$os.CurrentBuildNumber+'|'+$os.EditionID
    DebugLog ('worker phase='+$Phase+' operation='+$Operation+' OS='+$identity+' process='+$PID+' PS='+$PSVersionTable.PSVersion)
    if($Operation -eq 'rdp'){RdpDebugSnapshot}
    if($Phase -eq 'prepare'){
        $saved=@{Identity=$identity;Operation=$Operation}
        $text='OS: '+$identity+[Environment]::NewLine
        if($Operation -eq 'ssh'){
            $serviceInfo=Service;$service=$serviceInfo[0];$exe=$serviceInfo[1]
            NoLinks $configDir
            foreach($entry in @(Get-ChildItem -LiteralPath $configDir -Recurse -Force)){NoLinks $entry.FullName}
            DownloadPackage
            VerifyPackage
            $current=VersionOf $exe;$candidate=MsiVersion $package
            DebugLog ('verified versions: installed='+$current+' candidate='+$candidate+' executable='+$exe)
            if($candidate -lt $current){throw 'Downgrading OpenSSH is not allowed.'}
            $saved.Path=$exe;$saved.ServicePath=$service.PathName;$saved.StartMode=$service.StartMode
            $saved.Policy=Policy $exe;$saved.Current=$current.ToString();$saved.Candidate=$candidate.ToString()
            $saved.Mode='ssh'
            $text+='OpenSSH: '+$current+' -> '+$candidate+[Environment]::NewLine
            $text+='Source: official Microsoft Win32-OpenSSH MSI. Server and Client components.'+[Environment]::NewLine
            $text+='Configuration, host keys and existing SSH firewall rules will be preserved.'+[Environment]::NewLine
            if($exe -like ([Environment]::SystemDirectory+'\*')){$text+='The Windows optional component will be replaced as the active service by the GitHub build in Program Files.'+[Environment]::NewLine}
            $nochange=($candidate -eq $current)
        }else{
            $saved.Rdp=RdpInfo
            $saved.Mode='rdp-enable';if($saved.Rdp.Denied -eq 0 -and $saved.Rdp.Running){$saved.Mode='rdp-disable'}
            $text+='Action: '+$saved.Mode+[Environment]::NewLine
            $text+='No firewall rules are opened or changed. Existing network rules continue to apply.'+[Environment]::NewLine
            $nochange=$false
        }
        Export-Clixml -InputObject $saved -Path (Join-Path $job 'plan.xml')
        [IO.File]::WriteAllText((Join-Path $job 'plan.txt'),$text,$utf8)
        [IO.File]::WriteAllText((Join-Path $job 'mode'),$saved.Mode,$utf8)
        if($nochange){State 'nochange'}else{State 'prepared'}
        if(-not [string]::IsNullOrEmpty($JobDirectory)){return}
        exit 0
    }
    $saved=Import-Clixml -Path (Join-Path $job 'plan.xml')
    if($saved.Identity -ne $identity -or $saved.Operation -ne $Operation){throw 'OS or operation changed after confirmation.'}
    if($Operation -eq 'rdp'){
        $current=RdpInfo
        if($current.Denied -ne $saved.Rdp.Denied -or $current.Running -ne $saved.Rdp.Running){throw 'RDP state changed after confirmation.'}
        $changed=$true
        $deny=0;if($saved.Mode -eq 'rdp-disable'){$deny=1}
        Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value $deny
        if($deny -eq 0){Set-Service TermService -StartupType Automatic;Start-Service TermService}
        else{Stop-Service TermService -Force}
        $current=RdpInfo
        if($current.Denied -ne $deny -or ($deny -eq 0 -and -not $current.Running)){throw 'Windows did not confirm the requested RDP state.'}
        Log 'RDP state changed. Firewall, accounts and passwords were not changed.'
        RdpDebugSnapshot
    }else{
        $serviceInfo=Service;$service=$serviceInfo[0];$exe=$serviceInfo[1]
        VerifyPackage
        if($service.PathName -ne $saved.ServicePath -or (VersionOf $exe).ToString() -ne $saved.Current -or (Policy $exe) -ne $saved.Policy){throw 'SSH installation changed after confirmation.'}
        New-Item -ItemType Directory -Path $backup | Out-Null
        & icacls.exe $backup /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        if($LASTEXITCODE -ne 0){throw 'Cannot protect the SSH backup.'}
        CopyTree $configDir (Join-Path $backup 'ssh') $false
        SaveFirewall
        $changed=$true
        Stop-Service sshd -Force
        (Get-Service sshd).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
        CopyTree $configDir (Join-Path $backup 'ssh') $true
        $arguments='/i "'+$package+'" ADDLOCAL=Server,Client /qn /norestart /L*v "'+(Join-Path $backup 'msi.log')+'"'
        # Own the process handle from creation until ExitCode has been captured.
        # Start-Process -PassThru on legacy PowerShell can lose the exit result.
        $process=New-Object Diagnostics.Process
        $process.StartInfo=New-Object Diagnostics.ProcessStartInfo
        $process.StartInfo.FileName=Join-Path $env:SystemRoot 'System32\msiexec.exe'
        $process.StartInfo.Arguments=$arguments
        $process.StartInfo.UseShellExecute=$false
        $process.StartInfo.CreateNoWindow=$true
        $process.StartInfo.WindowStyle=[Diagnostics.ProcessWindowStyle]::Hidden
        $msiExitCode=$null
        try{
            if(-not $process.Start()){throw 'The MSI installer process could not be started.'}
            $msiProcessId=$process.Id
            $msiProcessHandle=$process.Handle
            DebugLog ('MSI started: runner=System.Diagnostics.Process pid='+$msiProcessId+' handle_retained='+($msiProcessHandle -ne [IntPtr]::Zero))
            $process.WaitForExit()
            if(-not $process.HasExited){throw 'The MSI installer has not confirmed process termination. Inspect backup/msi.log.'}
            $msiExitCode=$process.ExitCode
            if($null -eq $msiExitCode){
                DebugLog ('MSI exited: pid='+$msiProcessId+' exit_code=unavailable')
                throw 'The MSI installer exited but its exit code is unavailable. Inspect backup/msi.log before repeating the update.'
            }
            DebugLog ('MSI exited: pid='+$msiProcessId+' exit_code='+$msiExitCode)
        }finally{$process.Close()}
        if(@(0,3010,1641) -notcontains $msiExitCode){throw ('MSI failed: '+$msiExitCode)}
        Stop-Service sshd -Force -ErrorAction SilentlyContinue
        $serviceInfo=Service;$newExe=$serviceInfo[1]
        if((VersionOf $newExe).ToString() -ne $saved.Candidate){throw 'The service does not use the approved OpenSSH version.'}
        CopyTree (Join-Path $backup 'ssh') $configDir $true
        if((Policy $newExe) -ne $saved.Policy){throw 'The new OpenSSH version changed the effective access policy.'}
        RestoreFirewall $exe $newExe
        $startMode=$saved.StartMode;if($startMode -eq 'Auto'){$startMode='Automatic'}
        Set-Service sshd -StartupType Manual
        Start-Service sshd
        (Get-Service sshd).WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
        Set-Service sshd -StartupType $startMode
        Log ('OpenSSH updated to '+$saved.Candidate+'. Backup: '+$backup)
        if($msiExitCode -ne 0){Log 'Windows requested a reboot. No automatic reboot was performed.'}
    }
    State 'complete'
}catch{
    DebugLog ('exception='+$_.Exception.GetType().FullName+' line='+$_.InvocationInfo.ScriptLineNumber+' hresult='+$_.Exception.HResult)
    if($Operation -eq 'rdp'){RdpDebugSnapshot}
    Log ('FAILED: '+$_.Exception.Message)
    if($changed -and $null -ne $saved){
        try{
            if($Operation -eq 'rdp'){RestoreRdp $saved.Rdp}
            else{
                Stop-Service sshd -Force -ErrorAction SilentlyContinue
                CopyTree (Join-Path $backup 'ssh') $configDir $true
                $serviceInfo=Service
                RestoreFirewall $saved.Path $serviceInfo[1]
                Policy $serviceInfo[1] | Out-Null
                Set-Service sshd -StartupType Manual
                Start-Service sshd
                Log 'SSH settings restored. Package versions were NOT rolled back.'
            }
        }catch{Log ('Recovery needs console access: '+$_.Exception.Message)}
    }
    State 'failed'
    if(-not [string]::IsNullOrEmpty($JobDirectory)){return}
    exit 1
}finally{if($null -ne $lock){$lock.Close()}}
