using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

public sealed partial class SshAccessManagerService
{
    private const string UnixServerResolver = @"set -eu
export LC_ALL=C
unit=
daemon_pid=
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  for candidate in ssh.service sshd.service; do
    pid=$(systemctl show ""$candidate"" -p MainPID --value 2>/dev/null || true)
    case ""$pid"" in ''|0|*[!0-9]*) continue ;; esac
    [ -z ""$daemon_pid"" ] || [ ""$daemon_pid"" = ""$pid"" ] || { echo 'Multiple SSH services: automatic management is unavailable.' >&2; exit 78; }
    daemon_pid=""$pid""; unit=""systemd:$candidate""
  done
else
  for pidfile in /run/sshd.pid /var/run/sshd.pid; do
    [ -f ""$pidfile"" ] || continue
    pid=$(cat ""$pidfile"")
    case ""$pid"" in ''|0|*[!0-9]*) continue ;; esac
    [ -d ""/proc/$pid"" ] || continue
    [ -z ""$daemon_pid"" ] || [ ""$daemon_pid"" = ""$pid"" ] || exit 78
    daemon_pid=""$pid""
  done
  if [ -x /etc/init.d/sshd ] && [ ! -x /etc/init.d/ssh ]; then unit=init:sshd
  elif [ -x /etc/init.d/ssh ] && [ ! -x /etc/init.d/sshd ]; then unit=init:ssh
  fi
fi
[ -n ""$daemon_pid"" ] && [ -n ""$unit"" ] || { echo 'Cannot identify the running SSH service.' >&2; exit 78; }
parent=$$
while [ ""$parent"" -gt 1 ] && [ ""$parent"" != ""$daemon_pid"" ]; do parent=$(awk '/^PPid:/ {print $2}' ""/proc/$parent/status"") || exit 78; done
[ ""$parent"" = ""$daemon_pid"" ] || { echo 'The active SSH channel belongs to another listener.' >&2; exit 78; }
SSHD=$(readlink ""/proc/$daemon_pid/exe"")
case ""$SSHD"" in /*/sshd) ;; *) echo 'Unsupported SSH executable.' >&2; exit 78 ;; esac
case ""$SSHD"" in *[!a-zA-Z0-9_./-]*) exit 78 ;; esac
args=$(tr '\000' ' ' < ""/proc/$daemon_pid/cmdline"")
case "" $args "" in *"" -o""*) echo 'SSH command-line policy overrides require manual management.' >&2; exit 78 ;; esac
cfg=$(printf '%s\n' ""$args"" | awk '{for(i=1;i<=NF;i++){if($i==""-f""){print $(i+1);exit};if($i~/^-f./){print substr($i,3);exit}}}')
if [ -z ""$cfg"" ]; then
  debug=$(""$SSHD"" -T -ddd 2>&1 >/dev/null) || { echo 'Cannot read the default configuration of the active sshd.' >&2; exit 78; }
  # OpenSSH stderr uses CRLF on Unix too; remove only the diagnostic line terminator.
  cfg=$(printf '%s\n' ""$debug"" | awk '{sub(/\r$/, """")} $2==""load_server_config:""&&$3==""filename""{print $4;exit}')
fi
case ""$cfg"" in /*) ;; *) echo 'Cannot determine the active sshd configuration.' >&2; exit 78 ;; esac
case ""$cfg"" in *[!a-zA-Z0-9_./-]*) echo 'Unsupported configuration path.' >&2; exit 78 ;; esac
[ -f ""$cfg"" ] && [ ! -L ""$cfg"" ] || { echo 'Configuration is missing or is a symbolic link.' >&2; exit 78; }
reload_sshd(){
  case ""$unit"" in
    systemd:ssh.service) systemctl reload ssh.service ;;
    systemd:sshd.service) systemctl reload sshd.service ;;
    init:ssh) /etc/init.d/ssh reload ;;
    init:sshd) /etc/init.d/sshd reload ;;
    *) return 78 ;;
  esac
}
audit_config(){
  [ ""$2"" -lt 9 ] && [ -f ""$1"" ] || return 1
  awk -v included=""$2"" '
  /^[ \t]*#/ {next}
  {k=tolower($1)}
  k==""match"" {if(included>0)exit 1; m=1; for(i=2;i<=NF;i++)if(tolower($i)==""host""||tolower($i)==""exec"")exit 1}
  k==""authenticationmethods""&&tolower($2)!=""any"" {exit 1}
  m&&(k==""passwordauthentication""||k==""kbdinteractiveauthentication""||k==""challengeresponseauthentication""||k==""pubkeyauthentication""||k==""include"") {exit 1}
  k==""include"" {for(i=2;i<=NF&&substr($i,1,1)!=""#"";i++)if($i!~/^\/[A-Za-z0-9_.\/?*-]+$/)exit 1}
  ' ""$1"" || return 1
  for inc in $(awk 'tolower($1)==""include""{for(i=2;i<=NF&&substr($i,1,1)!=""#"";i++)print $i}' ""$1""); do
    [ -e ""$inc"" ] || continue
    ( audit_config ""$inc"" ""$(($2+1))"" ) || return 1
  done
}
";

    private const string UnixSessionContext = @"user=$1
home=$2
connection=$3
case ""$user"" in ''|*[!a-zA-Z0-9_.@-]*) echo 'Unsupported SSH user name.' >&2; exit 78 ;; esac
set -- $connection
[ ""$#"" = 4 ] || { echo 'SSH connection context is unavailable.' >&2; exit 78; }
context=""user=$user,host=$1,addr=$1,laddr=$3,lport=$4""
";

    private const string UnixInspectionBody = @"effective=$(""$SSHD"" -T -f ""$cfg"" -C ""$context"")
pass=$(printf '%s\n' ""$effective"" | awk '$1==""passwordauthentication""{print $2;exit}')
pub=$(printf '%s\n' ""$effective"" | awk '$1==""pubkeyauthentication""{print $2;exit}')
kbd=$(printf '%s\n' ""$effective"" | awk '$1==""kbdinteractiveauthentication""||$1==""challengeresponseauthentication""{print $2;exit}')
auth=$(printf '%s\n' ""$effective"" | awk '$1==""authenticationmethods""{$1="""";sub(/^ /,"""");print;exit}')
# Expand configured paths without evaluating shell syntax or expanding tokens twice.
key_uid=$(id -u ""$user"" 2>/dev/null) || key_uid=
key_candidates=$(printf '%s\n' ""$effective"" |
  FSRDP_KEY_USER=""$user"" FSRDP_KEY_HOME=""$home"" FSRDP_KEY_UID=""$key_uid"" awk '
function expand_key_path(value,    result, j, c) {
  result=""""
  for (j=1; j<=length(value); j++) {
    c=substr(value,j,1)
    if (c==""%"") {
      c=substr(value,++j,1)
      if (c==""%"") c=""%""
      else if (c==""u"") c=ENVIRON[""FSRDP_KEY_USER""]
      else if (c==""h"") c=ENVIRON[""FSRDP_KEY_HOME""]
      else if (c==""U"" && ENVIRON[""FSRDP_KEY_UID""]!="""") c=ENVIRON[""FSRDP_KEY_UID""]
      else return """"
    }
    result=result c
  }
  if (result=="""") return """"
  if (substr(result,1,1)!=""/"") result=ENVIRON[""FSRDP_KEY_HOME""] ""/"" result
  if (result ~ /[[:cntrl:]]/ || substr(result,1,1)!=""/"") return """"
  return result
}
$1==""authorizedkeysfile"" {
  if ($0 ~ /[\047""\\]/) exit
  for (i=2; i<=NF; i++) {
    if ($i==""none"") continue
    candidate=expand_key_path($i)
    if (candidate=="""" || candidate ~ /\/(\.\.?)(\/|$)/) continue
    if (index(candidate, ENVIRON[""FSRDP_KEY_HOME""] ""/"") == 1 || $i ~ /%[uU]/) print candidate
  }
  exit
}')
# Prefer an existing file; for a new installation prefer a configured home path.
target=$(printf '%s\n' ""$key_candidates"" | (
  first=
  home_target=
  while IFS= read -r candidate; do
    [ -n ""$candidate"" ] && [ ! -L ""$candidate"" ] || continue
    if [ -f ""$candidate"" ]; then printf '%s\n' ""$candidate""; exit 0; fi
    [ ! -e ""$candidate"" ] || continue
    [ -n ""$first"" ] || first=""$candidate""
    case ""$candidate"" in ""$home""/*) [ -n ""$home_target"" ] || home_target=""$candidate"" ;; esac
  done
  if [ -n ""$home_target"" ]; then printf '%s\n' ""$home_target""; else printf '%s\n' ""$first""; fi
))
safe=no; if audit_config ""$cfg"" 0; then safe=yes; fi
printf '__FSRDP_PASSWORD__=%s\n__FSRDP_PUBKEY__=%s\n__FSRDP_KBD__=%s\n__FSRDP_AUTHMETHODS__=%s\n__FSRDP_AUTHORIZED_KEYS__=%s\n__FSRDP_POLICY_SAFE__=%s\n__FSRDP_CONFIG__=%s\n' ""$pass"" ""$pub"" ""$kbd"" ""$auth"" ""$target"" ""$safe"" ""$cfg""
if [ ""$safe"" != yes ]; then echo '__FSRDP_POLICY_ERROR__=Custom Match, Include or authentication rules require manual management.'; fi
";

    private const string WindowsServerContext = @"$ErrorActionPreference='Stop'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=New-Object Security.Principal.WindowsPrincipal($identity)
$admin=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$service=Get-WmiObject Win32_Service -Filter ""Name='sshd'"" -ErrorAction Stop
if(!$service -or [uint32]$service.ProcessId -eq 0){throw 'The sshd service is not running'}
$ancestor=$PID
for($depth=0;$depth -lt 24 -and $ancestor -and $ancestor -ne $service.ProcessId;$depth++){
    $ancestor=(Get-WmiObject Win32_Process -Filter (""ProcessId=""+$ancestor)).ParentProcessId
}
if($ancestor -ne $service.ProcessId){throw 'The active SSH channel belongs to another listener.'}
$command=[Regex]::Match([string]$service.PathName,'(?i)^\s*(?:""(?<exe>[^""]+)""|(?<exe>.+?\.exe))(?<args>.*)$')
if(!$command.Success){throw 'Cannot determine the active sshd executable'}
$sshd=[Environment]::ExpandEnvironmentVariables($command.Groups['exe'].Value)
if(!(Test-Path -LiteralPath $sshd)){throw 'The active sshd executable is unavailable'}
$config=Join-Path $env:ProgramData 'ssh\sshd_config'
$arguments=@([Regex]::Matches($command.Groups['args'].Value,'""[^""]*""|\S+') | ForEach-Object {$_.Value.Trim('""')})
for($i=0;$i -lt $arguments.Count;$i++){
    $arg=$arguments[$i]
    if($arg -ceq '-f'){$i++;if($i -ge $arguments.Count){throw 'Invalid sshd -f argument'};$config=$arguments[$i]}
    elseif($arg.StartsWith('-f',[StringComparison]::Ordinal)){$config=$arg.Substring(2)}
    elseif($arg -ceq '-E' -or $arg -ceq '-p'){$i++;if($i -ge $arguments.Count){throw 'Invalid sshd service arguments'}}
    elseif($arg -cne '-D' -and $arg -cne '-e'){throw 'Custom sshd service arguments require manual management'}
}
$config=[Environment]::ExpandEnvironmentVariables($config)
if(![IO.Path]::IsPathRooted($config) -or !(Test-Path -LiteralPath $config)){throw 'The active sshd configuration is unavailable'}
$parts=@($env:SSH_CONNECTION -split '\s+' | Where-Object {$_})
if($parts.Count -ne 4){throw 'SSH connection context is unavailable'}
$user=$env:USERNAME.ToLowerInvariant()
if($user -match '[,\r\n]'){throw 'Unsupported SSH user name'}
$context='user='+$user+',host='+$parts[0]+',addr='+$parts[0]+',laddr='+$parts[2]+',lport='+$parts[3]
function Audit-Config([string]$path,[int]$depth){
    if($depth -gt 8){return $false}
    $matched=$false
    foreach($line in [IO.File]::ReadAllLines($path)){
        $trim=($line -split '#',2)[0].Trim();if(!$trim){continue}
        $fields=@($trim -split '\s+');$name=$fields[0].ToLowerInvariant()
        if($name -eq 'match'){$matched=$true;if($depth -gt 0 -or $trim -match '(?i)\b(host|exec)\b'){return $false}}
        if($name -eq 'authenticationmethods' -and ($fields.Count -ne 2 -or $fields[1] -ne 'any')){return $false}
        if($matched -and $name -match '^(passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|pubkeyauthentication|include)$'){return $false}
        if($name -eq 'include'){
            for($n=1;$n -lt $fields.Count;$n++){
                $pattern=$fields[$n]
                if(![IO.Path]::IsPathRooted($pattern) -or $pattern -match '[""'']'){return $false}
                foreach($item in @(Get-ChildItem -Path $pattern -ErrorAction SilentlyContinue)){
                    if($item.PSIsContainer -or !(Audit-Config $item.FullName ($depth+1))){return $false}
                }
            }
        }
    }
    return $true
}
$policySafe=Audit-Config $config 0
$effective=@(& $sshd -T -f $config -C $context 2>&1)
if($LASTEXITCODE -ne 0){throw 'The active sshd could not evaluate its configuration'}
function Effective-Value([string]$name){foreach($line in $effective){$m=[Regex]::Match([string]$line,'(?i)^'+[Regex]::Escape($name)+'\s+(.+)$');if($m.Success){return $m.Groups[1].Value.Trim()}};return 'unknown'}
$password=Effective-Value 'passwordauthentication'
$pubkey=Effective-Value 'pubkeyauthentication'
$authMethods=Effective-Value 'authenticationmethods'
$keyPaths=Effective-Value 'authorizedkeysfile'
$target=''
if($keyPaths -ne 'unknown' -and $keyPaths -ne 'none'){
    $homePrefix=[IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\')+'\'
    $sharedAdmin=[IO.Path]::GetFullPath((Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'))
    foreach($entry in @([Regex]::Matches($keyPaths,'""[^""]+""|[^\s""]+') | ForEach-Object {$_.Value.Trim('""')})){
        if($entry -eq 'none' -or $entry -match '(^|[\\/])\.\.([\\/]|$)'){continue}
        $path=$entry.Replace('__PROGRAMDATA__',$env:ProgramData).Replace('%h',$env:USERPROFILE).Replace('%u',$user)
        if($path -match '[%\r\n""*?\[\]]' -or $path.StartsWith('\\')){continue}
        if(![IO.Path]::IsPathRooted($path)){$path=Join-Path $env:USERPROFILE $path}
        $path=[IO.Path]::GetFullPath($path)
        if(!$path.StartsWith($homePrefix,[StringComparison]::OrdinalIgnoreCase) -and $path -ne $sharedAdmin -and !$entry.Contains('%u')){continue}
        if(Test-Path -LiteralPath $path -PathType Container){continue}
        if(!$target){$target=$path}
        if(Test-Path -LiteralPath $path -PathType Leaf){$target=$path;break}
    }
}
$adminFile=$target -and [string]::Equals([IO.Path]::GetFullPath($target),[IO.Path]::GetFullPath((Join-Path $env:ProgramData 'ssh\administrators_authorized_keys')),[StringComparison]::OrdinalIgnoreCase)
";

    private const string UnixPolicyTransaction = @"policy_step='проверка средств защитного отката'
command -v flock >/dev/null 2>&1 && command -v setsid >/dev/null 2>&1 && command -v sha256sum >/dev/null 2>&1 || { echo 'Safe policy rollback utilities are unavailable.' >&2; exit 78; }
policy_step='проверка действующей конфигурации'
audit_config ""$cfg"" 0 || { echo 'Custom authentication rules require manual management.' >&2; exit 78; }
__FSRDP_POLICY_INPUT__
policy_step='получение блокировки изменения политики'
lock=""$cfg.fsrdp-policy-lock""
mkdir ""$lock"" 2>/dev/null || { echo 'Another SSH policy change is awaiting confirmation or rollback.' >&2; exit 78; }
umask 077
tx=
cleanup(){
  code=$?
  trap - EXIT HUP INT TERM
  if [ ""$code"" -ne 0 ]; then
    printf 'FSRDP: %s (код %s).\n' ""$policy_step"" ""$code"" >&2
    if [ -n ""$tx"" ] && [ -f ""$tx/armed"" ]; then
      if sh ""$tx/finish"" rollback; then
        if [ ""$(cat ""$tx/state"")"" = rolledback ]; then
          echo 'Прежняя конфигурация восстановлена сервером.' >&2
        else
          echo 'Контрольная точка уже подтверждена; откат не выполнялся.' >&2
        fi
      else
        echo 'Немедленный откат не подтверждён. Защитный откат запланирован через 90 секунд от создания контрольной точки.' >&2
      fi
      printf 'Резервная копия: %s/backup\n' ""$tx"" >&2
    else
      echo 'Сбой до применения: действующий файл конфигурации не заменялся.' >&2
      if [ -f ""$lock/transaction"" ]; then rm -f ""$lock/transaction""; fi
      rmdir ""$lock"" 2>/dev/null || true
    fi
  fi
  exit ""$code""
}
trap cleanup EXIT
trap 'exit 125' HUP INT TERM
policy_step='создание резервной копии'
tx=$(mktemp -d ""$cfg.fsrdp-policy.XXXXXXXX"")
printf '%s\n' ""$tx"" > ""$lock/transaction""
printf '%s\n' ""$cfg"" > ""$tx/config""
printf '%s\n' ""$SSHD"" > ""$tx/executable""
printf '%s\n' ""$unit"" > ""$tx/unit""
cp --preserve=all ""$cfg"" ""$tx/backup""
sha256sum < ""$tx/backup"" | cut -d ' ' -f 1 > ""$tx/original""
cp --preserve=all ""$tx/backup"" ""$tx/candidate""
__FSRDP_POLICY_CANDIDATE__
policy_step='проверка подготовленного файла конфигурации'
""$SSHD"" -t -f ""$tx/candidate""
sha256sum < ""$tx/candidate"" | cut -d ' ' -f 1 > ""$tx/expected""
policy_step='подготовка защитного отката'
cat > ""$tx/finish"" <<'FSRDP_FINISH_SCRIPT'
__FSRDP_FINISH__
FSRDP_FINISH_SCRIPT
chmod 700 ""$tx/finish""
printf 'armed\n' > ""$tx/state""
: > ""$tx/armed""
cat > ""$tx/watchdog"" <<'FSRDP_WATCHDOG_SCRIPT'
#!/bin/sh
set -eu
tx=$(CDPATH= cd -- ""$(dirname -- ""$0"")"" && pwd)
: > ""$tx/ready""
i=0
while [ ""$i"" -lt 90 ]; do
  state=$(cat ""$tx/state"")
  case ""$state"" in committed|rolledback) exit 0 ;; esac
  sleep 1
  i=$((i+1))
done
sh ""$tx/finish"" rollback
FSRDP_WATCHDOG_SCRIPT
chmod 700 ""$tx/watchdog""
policy_step='запуск защитного отката'
nohup setsid sh ""$tx/watchdog"" > ""$tx/watchdog.log"" 2>&1 < /dev/null &
i=0
while [ ! -f ""$tx/ready"" ] && [ ""$i"" -lt 30 ]; do sleep 0.1; i=$((i+1)); done
[ -f ""$tx/ready"" ] || { echo 'The policy rollback watchdog did not start.' >&2; exit 79; }
[ ""$(sha256sum < ""$cfg"" | cut -d ' ' -f 1)"" = ""$(cat ""$tx/original"")"" ] || { echo 'Configuration changed during preparation.' >&2; exit 83; }
policy_step='применение подготовленной конфигурации'
mv -f ""$tx/candidate"" ""$cfg""
policy_step='перечитывание конфигурации службой SSH'
reload_sshd
printf 'applied\n' > ""$tx/state""
policy_step='передача контрольной точки клиенту'
printf '__FSRDP_CONFIG__=%s\n__FSRDP_BACKUP__=%s\n__FSRDP_TRANSACTION_PATH__=%s\n' ""$cfg"" ""$tx/backup"" ""$tx""
trap - EXIT HUP INT TERM
";

    private const string UnixPolicyFinish = @"#!/bin/sh
set -eu
export LC_ALL=C
tx=$(CDPATH= cd -- ""$(dirname -- ""$0"")"" && pwd)
exec 9>""$tx/action.lock""
flock -x 9
cfg=$(cat ""$tx/config"")
SSHD=$(cat ""$tx/executable"")
unit=$(cat ""$tx/unit"")
state=$(cat ""$tx/state"")
reload_sshd(){
  case ""$unit"" in
    systemd:ssh.service) systemctl reload ssh.service ;;
    systemd:sshd.service) systemctl reload sshd.service ;;
    init:ssh) /etc/init.d/ssh reload ;;
    init:sshd) /etc/init.d/sshd reload ;;
    *) return 78 ;;
  esac
}
release_lock(){
  lock=""$cfg.fsrdp-policy-lock""
  if [ -f ""$lock/transaction"" ] && [ ""$(cat ""$lock/transaction"")"" = ""$tx"" ]; then
    rm -f ""$lock/transaction""; rmdir ""$lock""
  fi
}
case ""$1"" in
 commit)
    if [ ""$state"" = committed ]; then exit 0; fi
    [ ""$state"" = applied ] || { echo 'The policy transaction is not awaiting confirmation.' >&2; exit 82; }
    [ ""$(sha256sum < ""$cfg"" | cut -d ' ' -f 1)"" = ""$(cat ""$tx/expected"")"" ] || { echo 'Configuration changed before confirmation.' >&2; exit 83; }
    printf 'committed\n' > ""$tx/state""; release_lock
    ;;
 rollback)
    case ""$state"" in committed|rolledback) exit 0 ;; esac
    current=$(sha256sum < ""$cfg"" | cut -d ' ' -f 1)
    before=$(cat ""$tx/original"")
    if [ ""$current"" != ""$before"" ]; then
      [ ""$current"" = ""$(cat ""$tx/expected"")"" ] || { echo 'Rollback stopped: configuration was changed by another writer. Backup preserved.' >&2; exit 83; }
      ""$SSHD"" -t -f ""$tx/backup""
      restore=$(mktemp ""$cfg.fsrdp-restore.XXXXXXXX"")
      cp --preserve=all ""$tx/backup"" ""$restore""
      mv -f ""$restore"" ""$cfg""
    fi
    reload_sshd
    printf 'rolledback\n' > ""$tx/state""; release_lock
    ;;
 *) exit 84 ;;
esac
";

    private static string UnixRootCommand(string script)
    {
        var command="sh -c \"$fsrdp_script\" -- \"$(id -un)\" \"$HOME\" \"$(printenv SSH_CONNECTION)\"";
        return "sh -lc "+ShellQuote("set -eu\nfsrdp_script="+ShellQuote(script)+"\nif [ \"$(id -u)\" = 0 ]; then "+command+
            "; elif sudo -n true >/dev/null 2>&1; then sudo -n -- "+command+
            "; elif [ \"$(printenv FSRDP_SUDO_STDIN)\" = 1 ]; then sudo -S -p '' -- "+command+
            "; else echo '__FSRDP_ERROR__=ADMIN_REQUIRED'; exit 77; fi");
    }

    private static string SafeUnixInspection() => UnixPrivilegeInspection(UnixServerResolver+UnixSessionContext+UnixInspectionBody);

    private static string UnixPrivilegeInspection(string inspectionBody)
    {
        // Root entry proves elevation independently of the inspection command's exit code.
        var root="if [ \"$(id -u)\" != 0 ]; then exit 77; fi\nprintf '__FSRDP_ROOT_STARTED__=yes\\n'\n"+
            inspectionBody;
        var command="sh -c "+ShellQuote(root)+" -- \"$(id -un)\" \"$HOME\" \"$(printenv SSH_CONNECTION)\"";
        var script="set -u\nmode=none\nadmin=no\noutput=\nresult=77\nattempted=no\n"+
            "if [ \"$(id -u)\" = 0 ]; then mode=root; elif sudo -n true >/dev/null 2>&1; then mode=passwordless; elif command -v sudo >/dev/null 2>&1; then mode=password; fi\n"+
            "if [ \"$mode\" = root ]; then attempted=yes; output=$("+command+" 2>&1); result=$?; "+
            "elif [ \"$mode\" = passwordless ]; then attempted=yes; output=$(sudo -n -- "+command+" 2>&1); result=$?; "+
            "elif [ \"$mode\" = password ] && [ \"$(printenv FSRDP_SUDO_STDIN)\" = 1 ]; then attempted=yes; output=$(LC_ALL=C sudo -S -p '' -- "+command+" 2>&1); result=$?; fi\n"+
            "if printf '%s\\n' \"$output\" | grep -F -x -q '__FSRDP_ROOT_STARTED__=yes'; then admin=yes; "+
            "elif [ \"$attempted\" = yes ]; then if [ \"$mode\" != root ]; then mode=denied; fi; if [ \"$result\" = 0 ]; then result=77; fi; fi\n"+
            "printf '%s\\n' \"$output\"\n"+
            "printf '__FSRDP_ADMIN__=%s\\n__FSRDP_ADMIN_MODE__=%s\\n' \"$admin\" \"$mode\"\n"+
            "if [ \"$result\" != 0 ]; then\n"+
            "  echo '__FSRDP_PASSWORD__=unknown'; echo '__FSRDP_PUBKEY__=unknown'; echo '__FSRDP_KBD__=unknown'; echo '__FSRDP_AUTHMETHODS__='; echo '__FSRDP_AUTHORIZED_KEYS__='; echo '__FSRDP_POLICY_SAFE__=no'\n"+
            "  detail=$(printf '%s\\n' \"$output\" | sed '/^__FSRDP_/d' | tr '\\r\\n' '  ')\n"+
            "  if [ \"$admin\" = yes ]; then reason='Права root получены, но проверка конфигурации SSH завершилась ошибкой'; "+
            "elif [ \"$mode\" = password ] && [ \"$attempted\" = no ]; then reason='Для чтения действующей конфигурации требуется одноразовый пароль sudo'; "+
            "elif [ \"$mode\" = denied ]; then reason='sudo не разрешил запуск проверки с правами root'; "+
            "else reason='Не удалось запустить проверку конфигурации с правами root'; fi\n"+
            "  printf '__FSRDP_POLICY_ERROR__=%s (код %s). %s\\n' \"$reason\" \"$result\" \"$detail\"\n"+
            "fi\nexit 0";
        return "sh -lc "+ShellQuote(script);
    }
    private static string SafeWindowsInspection()
    {
        return EncodePowerShell("try{\n"+WindowsServerContext+@"
Write-Output ('__FSRDP_ADMIN__='+$(if($admin){'yes'}else{'no'}))
Write-Output ('__FSRDP_ADMIN_MODE__='+$(if($admin){'administrator'}else{'none'}))
Write-Output ('__FSRDP_PASSWORD__='+$password)
Write-Output ('__FSRDP_PUBKEY__='+$pubkey)
Write-Output '__FSRDP_KBD__=no'
Write-Output ('__FSRDP_AUTHMETHODS__='+$authMethods)
Write-Output ('__FSRDP_AUTHORIZED_KEYS__='+$target)
Write-Output ('__FSRDP_POLICY_SAFE__='+$(if($policySafe){'yes'}else{'no'}))
Write-Output ('__FSRDP_CONFIG__='+$config)
if(!$policySafe){Write-Output '__FSRDP_POLICY_ERROR__=Custom Match, Include or authentication rules require manual management.'}
}catch{
Write-Output ('__FSRDP_ADMIN__='+$(if($admin){'yes'}else{'no'}))
Write-Output ('__FSRDP_ADMIN_MODE__='+$(if($admin){'administrator'}else{'none'}))
Write-Output '__FSRDP_PASSWORD__=unknown'
Write-Output '__FSRDP_PUBKEY__=unknown'
Write-Output '__FSRDP_KBD__=unknown'
Write-Output '__FSRDP_POLICY_SAFE__=no'
Write-Output ('__FSRDP_POLICY_ERROR__='+$_.Exception.Message)
}");
    }

    private static string SafeUnixPolicy(bool enabled,string restoreConfig="",string restoreBackup="")
    {
        var restoring=!string.IsNullOrEmpty(restoreBackup);
        var input=restoring
            ? "expected_config="+ShellQuote(restoreConfig)+"\nrestore_backup="+ShellQuote(restoreBackup)+"\n[ \"$cfg\" = \"$expected_config\" ] && [ -f \"$restore_backup\" ] && [ ! -L \"$restore_backup\" ] || { echo 'Backup does not belong to the active configuration.' >&2; exit 78; }\n"
            : "\"$SSHD\" -T -f \"$cfg\" > /dev/null\n";
        var candidate=restoring
            ? "cp --preserve=all \"$restore_backup\" \"$tx/candidate\"\n"+
              "audit_config \"$tx/candidate\" 0 || { echo 'The backup contains custom authentication rules.' >&2; exit 78; }\n"+
              "effective=$(\"$SSHD\" -T -f \"$tx/candidate\" -C \"$context\")\n"+
              "pass=$(printf '%s\\n' \"$effective\" | awk '$1==\"passwordauthentication\"{print $2;exit}')\n"+
              "[ \"$pass\" = "+(enabled?"yes":"no")+" ] || { echo 'The backup password policy could not be confirmed.' >&2; exit 78; }\n"
            : "printf 'PubkeyAuthentication yes\\nPasswordAuthentication "+(enabled?"yes":"no")+"\\nChallengeResponseAuthentication no\\n' > \"$tx/header\"\n"+
              "awk 'BEGIN{m=0} tolower($1)==\"match\"{m=1} !m&&tolower($1)~/^(passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|challengeresponseauthentication)$/ {next} {print}' \"$tx/backup\" > \"$tx/body\"\n"+
              "cat \"$tx/header\" \"$tx/body\" > \"$tx/candidate\"\n";
        var transaction=UnixPolicyTransaction.Replace("__FSRDP_POLICY_INPUT__",input)
            .Replace("__FSRDP_POLICY_CANDIDATE__",candidate).Replace("__FSRDP_FINISH__",UnixPolicyFinish);
        var diagnostics="policy_step='определение действующей службы SSH'\n"+
            "trap 'code=$?; if [ \"$code\" -ne 0 ]; then printf \"FSRDP: %s (код %s).\\n\" \"$policy_step\" \"$code\" >&2; fi' EXIT\n";
        return UnixRootCommand(diagnostics+UnixServerResolver+(restoring?UnixSessionContext:"")+transaction);
    }

    private async Task<string> FinishUnixPolicyAsync(PolicyChangeInfo change,bool commit,CancellationToken token)
    {
        if(string.IsNullOrWhiteSpace(change.GuardPath))throw new InvalidOperationException("Linux не вернул контрольную точку отката.");
        var script="set -eu\ntx="+ShellQuote(change.GuardPath)+"\n[ -d \"$tx\" ] && [ ! -L \"$tx\" ] && [ \"$(stat -c %u \"$tx\")\" = 0 ] || exit 78\n"+
            "sh \"$tx/finish\" "+(commit?"commit":"rollback")+"\nprintf '__FSRDP_POLICY_STATE__=%s\\n' \"$(cat \"$tx/state\")\"";
        var values=await RunMarkedAsync(UnixRootCommand(script),token,true);
        var state=Read(values,"POLICY_STATE");
        if(commit?state!="committed":state!="rolledback"&&state!="committed")
            throw new InvalidOperationException("Сервер не подтвердил завершение контрольной точки Linux: "+state+".");
        return state;
    }

    private static void RequireKnownPolicy(SshAccessInspection inspection)
    {
        if(!inspection.PolicyChangeSupported||!inspection.PasswordAuthenticationEnabled.HasValue||
            !inspection.PublicKeyAuthenticationEnabled.HasValue||
            (inspection.Platform==SshServerPlatform.Unix&&!inspection.KeyboardInteractiveAuthenticationEnabled.HasValue))
            throw new InvalidOperationException("Политика SSH не определена либо содержит индивидуальные правила. Изменения остановлены. Нажмите «Проверить», подтвердите административные права и проверьте настройки службы. "+inspection.PolicyError);
    }

    private static string RequireKeyTarget(SshAccessInspection inspection)
    {
        var target=inspection.AuthorizedKeysPath;
        if(string.IsNullOrWhiteSpace(target)||target.Any(char.IsControl))
            throw new InvalidOperationException("Не удалось определить действующий файл ключей. Обновите состояние сервера с административными правами. Нестандартный AuthorizedKeysFile следует проверить вручную.");
        return target;
    }

    private static string SafeWindowsRemoveKey(string target,string tag,string fingerprint)
    {
        var script = @"$ErrorActionPreference='Stop'
$target="+PowerShellLiteral(target)+";$tag="+PowerShellLiteral(tag)+";$expected="+PowerShellLiteral(fingerprint)+@"
if(!(Test-Path -LiteralPath $target)){throw 'MANAGED_KEY_FILE_MISSING'}
$p=[IO.Path]::GetFullPath($target)
while($p){if(([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'KEY_PATH_UNSAFE'};$parent=[IO.Directory]::GetParent($p);if($null -eq $parent){break};$p=$parent.FullName}
$stream=[IO.File]::Open($target,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
try{
    if($stream.Length -gt 262144){throw 'KEY_FILE_TOO_LARGE'}
    $bytes=New-Object byte[] ([int]$stream.Length);$offset=0
    while($offset -lt $bytes.Length){$n=$stream.Read($bytes,$offset,$bytes.Length-$offset);if($n -le 0){throw 'KEY_FILE_READ_FAILED'};$offset+=$n}
    $encoding=New-Object Text.UTF8Encoding($false,$true)
    $text=$encoding.GetString($bytes)
    $lines=@([Regex]::Split($text,'\r?\n'))
    $tagged=@($lines | Where-Object {@($_.Trim() -split '\s+') -ccontains $tag})
    if($tagged.Count -eq 0){throw 'MANAGED_KEY_NOT_FOUND'}
    if($tagged.Count -ne 1){throw 'MANAGED_KEY_AMBIGUOUS'}
    $parts=@($tagged[0].Trim() -split '\s+')
    if($parts.Count -ne 3 -or $parts[2] -cne $tag){throw 'KEY_ENTRY_HAS_OPTIONS_OR_EXTRA_FIELDS'}
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$actual='SHA256:'+([Convert]::ToBase64String($sha.ComputeHash([Convert]::FromBase64String($parts[1])))).TrimEnd('=')}finally{$sha.Dispose()}
    if($actual -cne $expected){Write-Output '__FSRDP_ERROR__=MANAGED_KEY_CONFLICT';throw 'The server entry belongs to a different key. Nothing was removed.'}
    $match=[Regex]::Match($text,'(?m)^'+[Regex]::Escape($tagged[0])+'(\r?\n|$)')
    if(!$match.Success){throw 'KEY_LINE_CHANGED'}
    $content=$text.Remove($match.Index,$match.Length)
    $output=$encoding.GetBytes($content)
    $backup=$target+'.fsrdp-remove-'+[Guid]::NewGuid().ToString('N')+'.bak'
    [IO.File]::WriteAllBytes($backup,$bytes)
    [IO.File]::SetAccessControl($backup,[IO.File]::GetAccessControl($target))
    try{$stream.Position=0;$stream.Write($output,0,$output.Length);$stream.SetLength($output.Length);$stream.Flush()}
    catch{$failure=$_.Exception;$stream.Position=0;$stream.Write($bytes,0,$bytes.Length);$stream.SetLength($bytes.Length);$stream.Flush();throw $failure}
    Write-Output ('__FSRDP_BACKUP__='+$backup)
}finally{$stream.Dispose()}
Write-Output '__FSRDP_RESTORED__=yes'";
        return EncodePowerShell(tag.StartsWith("fsrdp-pending:", StringComparison.Ordinal) ? script : GuardWindowsKeyWrite(script));
    }

    private static string SafeUnixRemoveKey(string target,string tag,string fingerprint)
    {
        var script="target="+ShellQuote(target)+"\ntag="+ShellQuote(tag)+"\nexpected="+ShellQuote(fingerprint)+"\n"+@"
set -eu
umask 077
[ -f ""$target"" ] || { echo '__FSRDP_ERROR__=MANAGED_KEY_FILE_MISSING'; exit 81; }
[ ""$(readlink -f ""$target"")"" = ""$target"" ] || { echo 'KEY_PATH_UNSAFE' >&2; exit 81; }
command -v flock >/dev/null 2>&1 || { echo 'Safe key locking is unavailable.' >&2; exit 81; }
lock=""$(dirname ""$target"")/.fsrdp-key-operation.lock""
[ ! -L ""$lock"" ] || exit 81
exec 9>""$lock""
flock -w 5 9 || { echo 'KEY_FILE_BUSY' >&2; exit 81; }
backup=$(mktemp ""$target.fsrdp-remove.XXXXXXXX"")
cp --preserve=all ""$target"" ""$backup""
before=$(sha256sum < ""$backup"" | cut -d ' ' -f 1)
count=$(awk -v t=""$tag"" '{for(i=1;i<=NF;i++){p=$i;sub(/\r$/,"""",p);if(p==t){n++;break}}}END{print n+0}' ""$backup"")
[ ""$count"" != 0 ] || { echo '__FSRDP_ERROR__=MANAGED_KEY_NOT_FOUND'; exit 82; }
[ ""$count"" = 1 ] || { echo 'MANAGED_KEY_AMBIGUOUS' >&2; exit 82; }
entry=$(mktemp ""$target.fsrdp-entry.XXXXXXXX"")
tmp=$(mktemp ""$target.fsrdp-remove-tmp.XXXXXXXX"")
trap 'rm -f ""$entry"" ""$tmp""' EXIT HUP INT TERM
awk -v t=""$tag"" '{sub(/\r$/,"""");if(NF==3&&$3==t)print}' ""$backup"" > ""$entry""
[ -s ""$entry"" ] || { echo 'KEY_ENTRY_HAS_OPTIONS_OR_EXTRA_FIELDS' >&2; exit 82; }
actual=$(ssh-keygen -l -f ""$entry"" -E sha256 | awk '{print $2}')
[ ""$actual"" = ""$expected"" ] || { echo '__FSRDP_ERROR__=MANAGED_KEY_CONFLICT'; exit 82; }
cp --preserve=all ""$backup"" ""$tmp""
awk -v t=""$tag"" '{p=$3;sub(/\r$/,"""",p);if(!(NF==3&&p==t))print}' ""$backup"" > ""$tmp""
[ ""$(sha256sum < ""$target"" | cut -d ' ' -f 1)"" = ""$before"" ] || { echo 'KEY_FILE_CONCURRENT_CHANGE' >&2; exit 83; }
mv -f ""$tmp"" ""$target""
printf '__FSRDP_RESTORED__=yes\n__FSRDP_BACKUP__=%s\n' ""$backup""
";
        return "sh -lc "+ShellQuote(tag.StartsWith("fsrdp-pending:", StringComparison.Ordinal) ? script : GuardUnixKeyWrite + script);
    }
}
