using System.IO;

namespace Fagomson.RdpOverSsh.Services;

internal enum PanelKeyPolicy { Unknown, Absent, NeedsSetup, Legacy, Independent, Managed }

public sealed partial class SshAccessManagerService
{
    internal static PanelKeyPolicy ParsePanelKeyPolicy(string output)
    {
        var lines = output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
            .Where(line => line.StartsWith("FSRDP-KEY-POLICY:", StringComparison.Ordinal)).ToArray();
        if (lines.Length != 1) return PanelKeyPolicy.Unknown;
        return lines[0] switch
        {
            "FSRDP-KEY-POLICY:1:absent" => PanelKeyPolicy.Absent,
            "FSRDP-KEY-POLICY:1:setup" => PanelKeyPolicy.NeedsSetup,
            "FSRDP-KEY-POLICY:1:legacy" => PanelKeyPolicy.Legacy,
            "FSRDP-KEY-POLICY:1:independent" => PanelKeyPolicy.Independent,
            "FSRDP-KEY-POLICY:1:managed" => PanelKeyPolicy.Managed,
            _ => PanelKeyPolicy.Unknown
        };
    }

    internal static bool AllowsOwnKeyWrite(PanelKeyPolicy policy, ServerProfilePresence presence) =>
        (policy == PanelKeyPolicy.Independent || policy == PanelKeyPolicy.Absent) &&
        presence == ServerProfilePresence.Missing;

    internal async Task<PanelKeyPolicy> InspectPanelKeyPolicyAsync(CancellationToken token)
    {
        RequireCurrentOpenSsh();
        var platform = await DetectPlatformAsync(token);
        RequireCurrentOpenSsh();
        var command = platform == SshServerPlatform.Windows
            ? EncodeRawPowerShell(WindowsKeyPolicyScript + "\n'FSRDP-KEY-POLICY:1:'+(Get-FsrdpKeyPolicy)")
            : "sh -c " + ShellQuote(UnixKeyPolicyScript + "\nprintf 'FSRDP-KEY-POLICY:1:%s\\n' \"$(fsrdp_key_policy)\"");
        var result = await _session.Tunnel.ExecuteCommandAsync(command, TimeSpan.FromSeconds(10), token);
        return result.Success ? ParsePanelKeyPolicy(result.Output) : PanelKeyPolicy.Unknown;
    }

    private async Task RequireOwnKeyWriteAsync(CancellationToken token)
    {
        try
        {
            var policy = await InspectPanelKeyPolicyAsync(token);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(20));
            using var sftp = await _session.Tunnel.CreateSftpClientAsync(_ => { }, deadline.Token, 12);
            sftp.OperationTimeout = TimeSpan.FromSeconds(8);
            using var stop = deadline.Token.Register(() => Task.Run(() => { try { sftp.Dispose(); } catch { } }));
            var package = await ServerPackageReceiveService.InspectPresenceAsync(sftp, _profile, deadline.Token);
            if (AllowsOwnKeyWrite(policy, package.State)) return;
            throw new InvalidOperationException(KeyPolicyMessage(policy, package.State));
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (Exception error) when (error is OperationCanceledException or Renci.SshNet.Common.SshException or IOException)
        {
            throw new InvalidOperationException(KeyPolicyMessage(PanelKeyPolicy.Unknown, ServerProfilePresence.Unknown), error);
        }
    }

    internal static string KeyPolicyMessage(PanelKeyPolicy policy, ServerProfilePresence presence)
    {
        var english = LocalizationService.IsEnglish;
        if (presence == ServerProfilePresence.Present)
            return english ? "A package is waiting. Use Get package from server." : "Комплект готов к выдаче. Нажмите «Получить комплект с сервера».";
        if (presence == ServerProfilePresence.Invalid)
            return english ? "The server package failed validation. Ask the server administrator to check it." : "Комплект на сервере не прошёл проверку. Попросите администратора сервера проверить его.";
        if (policy == PanelKeyPolicy.Managed && presence == ServerProfilePresence.Missing)
            return english
                ? "No package is waiting. Ask the panel administrator to issue one under Users and keys."
                : "В папке выдачи пока нет комплекта. Попросите администратора панели выпустить его в разделе «Пользователи и ключи».";
        if (policy == PanelKeyPolicy.Managed)
            return english
                ? "The pickup folder could not be checked. Run the check again or ask the panel administrator whether the package is ready."
                : "Не удалось проверить папку выдачи. Повторите проверку или уточните у администратора панели, готов ли комплект.";
        if (policy == PanelKeyPolicy.NeedsSetup)
            return english ? "Complete the manager's initial setup to check who manages this account's keys." : "Завершите первичную настройку менеджера, чтобы узнать, кто управляет ключами этой учётной записи.";
        if (policy == PanelKeyPolicy.Legacy)
            return english ? "Ask the administrator to open the current manager on the server, then check which application manages the keys again." : "Попросите администратора открыть актуальную версию менеджера на сервере, затем повторите проверку управления ключами.";
        if (!AllowsOwnKeyWrite(policy, presence))
            return english ? "The key management status or package availability could not be confirmed. Run the check again before changing keys." : "Не удалось подтвердить управление ключами или наличие комплекта. Повторите проверку перед изменением ключей.";
        return policy == PanelKeyPolicy.Absent
            ? (english ? "Fagomson SSH Server Manager was not detected. You can manage this profile's key in FSRDP." : "Fagomson SSH Server Manager не обнаружен. Ключом профиля можно управлять в FSRDP.")
            : (english ? "You can manage this account's key directly in FSRDP." : "Ключом этой учётной записи можно управлять прямо в FSRDP.");
    }

    // The authenticated server session reads protected HKLM registration and only its own SID.
    private const string WindowsKeyPolicyScript = """
$ErrorActionPreference='Stop'
function Test-FsrdpRegistry($k){
 if(!$k){return $false}
 $s=$k.GetAccessControl([Security.AccessControl.AccessControlSections]'Access,Owner')
 $bytes=$s.GetSecurityDescriptorBinaryForm()
 $d=New-Object Security.AccessControl.RawSecurityDescriptor -ArgumentList (,$bytes + 0)
 $t=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
 if(!($t -contains $d.Owner.Value) -or $null -eq $d.DiscretionaryAcl){return $false}
 foreach($a in $d.DiscretionaryAcl){
  if(([int]$a.AceFlags -band 8) -ne 0){continue}
  if($a -isnot [Security.AccessControl.QualifiedAce]){return $false}
  if($a.AceQualifier -eq 'AccessAllowed' -and ($a.AccessMask -band 0x500d0026) -ne 0 -and !($t -contains $a.SecurityIdentifier.Value)){return $false}
 }
 return $true
}
function Test-FsrdpPath($path){
 try{[void][IO.File]::GetAttributes($path);return $true}
 catch { $e=$_.Exception.GetBaseException();if($e -is [IO.FileNotFoundException] -or $e -is [IO.DirectoryNotFoundException]){return $false};throw }
}
function Get-FsrdpKeyPolicy {
 try{
  if([IntPtr]::Size -ne 8){return 'unknown'}
  $h=[Microsoft.Win32.Registry]::LocalMachine
  $base='SOFTWARE\Fagomson\SSHServerManager'
  $owner=$h.OpenSubKey($base+'\Ownership')
  $state=$h.OpenSubKey($base+'\ClientKeyPolicy')
  if($state -and (Test-FsrdpRegistry $state)){
   $ready=$state.GetValue('ReadyRegistration')
   if($owner -and (Test-FsrdpRegistry $owner) -and $ready -match '^[a-fA-F0-9]{32}$'){
    $registration=[regex]::Matches([string]$owner.GetValue('Registration'),'"RegistrationId"\s*:\s*"([a-fA-F0-9]{32})"')
    if($registration.Count -ne 1 -or $registration[0].Groups[1].Value -cne $ready){return 'legacy'}
    $rights=[Security.AccessControl.RegistryRights]'ReadPermissions,QueryValues'
    $accounts=$state.OpenSubKey('Accounts','ReadSubTree',$rights)
    if(!(Test-FsrdpRegistry $accounts)){return 'unknown'}
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $own=$accounts.OpenSubKey($sid,'ReadSubTree',$rights)
    if(!$own){return 'independent'}
    if((Test-FsrdpRegistry $own) -and $own.GetValue('Managed') -eq 1){return 'managed'}
    return 'unknown'
   }
  }
  if($owner){return 'legacy'}
  if($state -or $h.OpenSubKey($base+'\Installation')){return 'setup'}
  $pd=[Environment]::GetFolderPath('CommonApplicationData')
  $pf=[Environment]::GetFolderPath('ProgramFiles')
  foreach($path in @((Join-Path $pd 'Fagomson\SSHServerManager'),(Join-Path $pd 'Fagomson\SSHServerDeploy'),(Join-Path $pf 'Fagomson\SSH Server Manager'))){
   if(Test-FsrdpPath $path){return 'legacy'}
  }
  return 'absent'
 }catch{return 'unknown'}
}
""";

    private const string UnixKeyPolicyScript = """
fsrdp_key_policy() {
  for root in / /var /var/lib /opt; do
    if [ -e "$root" ] || [ -L "$root" ]; then
      [ -d "$root" ] && [ -r "$root" ] && [ -x "$root" ] || { echo unknown; return; }
    fi
  done
  for p in /var/lib/fagomson-ssh-server-manager-ownership /var/lib/fagomson/ssh-server-manager-ownership \
      /var/lib/fagomson-ssh-server-manager-packages /var/lib/fagomson-ssh-server-manager-diagnostics \
      /var/lib/fagomson-ssh-server-manager-client /opt/fagomson-ssh-server-manager /usr/local/bin/fagomson-ssh-server-manager; do
    if [ -e "$p" ] || [ -L "$p" ]; then echo legacy; return; fi
  done
  if [ -d /var/lib/fagomson ] && { [ ! -r /var/lib/fagomson ] || [ ! -x /var/lib/fagomson ]; }; then echo unknown; return; fi
  echo absent
}
""";

    private static string GuardWindowsKeyWrite(string script) => WindowsKeyPolicyScript + "\n" + """
$fsrdpGate=New-Object Threading.Mutex($false,'Global\Fagomson.SSHServerManager.GuiCliOperation')
$fsrdpHeld=$false
try {
 try{$fsrdpHeld=$fsrdpGate.WaitOne(0)}catch [Threading.AbandonedMutexException]{$fsrdpHeld=$true}
 if(!$fsrdpHeld){throw 'The SSH Server Manager is busy. Retry after it is closed.'}
 if(!(@('absent','independent') -contains (Get-FsrdpKeyPolicy))){throw 'SSH Server Manager key policy no longer permits this operation.'}
 $fsrdpPickup=Join-Path $env:USERPROFILE 'FSRDP-Profile-Transfer'
 if(Test-FsrdpPath $fsrdpPickup){
  $d=Get-Item -LiteralPath $fsrdpPickup -Force
  if(!$d.PSIsContainer -or ($d.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Package availability could not be confirmed.'}
  if(@(Get-ChildItem -LiteralPath $fsrdpPickup -Filter '*.zip' -Force | Where-Object {!$_.PSIsContainer}).Count -gt 0){throw 'A package is waiting. Use Get package from server.'}
 }
""" + "\n" + script + "\n}finally{if($fsrdpHeld){$fsrdpGate.ReleaseMutex()};$fsrdpGate.Dispose()}\n";

    private const string GuardUnixKeyWrite = UnixKeyPolicyScript + "\n" + """
[ "$(fsrdp_key_policy)" = absent ] || { echo 'SSH Server Manager key policy no longer permits this operation.' >&2; exit 81; }
fsrdp_pickup="$HOME/FSRDP-Profile-Transfer"
if [ -e "$fsrdp_pickup" ] || [ -L "$fsrdp_pickup" ]; then
  [ -d "$fsrdp_pickup" ] && [ -r "$fsrdp_pickup" ] && [ -x "$fsrdp_pickup" ] || exit 81
  [ ! -L "$fsrdp_pickup" ] || exit 81
  for zip in "$fsrdp_pickup"/*.[zZ][iI][pP]; do
    if [ -e "$zip" ] || [ -L "$zip" ]; then echo 'A package is waiting. Use Get package from server.' >&2; exit 81; fi
  done
fi
"""+ "\n";
}

