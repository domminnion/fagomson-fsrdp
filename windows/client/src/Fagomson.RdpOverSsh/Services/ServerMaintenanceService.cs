using System.IO;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Newtonsoft.Json.Linq;
using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

internal sealed class ServerMaintenancePlan
{
    internal string Id = Guid.NewGuid().ToString("N");
    internal OpenSshCapabilities? SshConnection;
    internal bool Windows;
    internal string Operation = "";
    internal string Directory = "";
    internal string Description = "";
    internal string Mode = "";
    internal bool NoChange;
    internal string Release = "";
    internal string LastLog = "";
    internal string OsIdentity = "";
    internal string DesktopCatalog = "";
    internal int LinuxDispatchSequence;
}

internal sealed class GnomeRemoteLoginCredentials
{
    internal GnomeRemoteLoginCredentials(string username,string password){Username=username;Password=password;}
    internal string Username { get; }
    internal string Password { get; }
}

internal sealed partial class ServerMaintenanceService
{
    private readonly LiveConnectionSession _session;
    private readonly SshAccessManagerService _access;
    private readonly Action<string> _log;
    private readonly int _port;
    internal string Stage { get; private set; } = Text("проверка прав управления", "checking administrative access");
    internal bool ApplyMayBeRunning { get; private set; }
    private readonly System.Diagnostics.Stopwatch _diagnosticClock=System.Diagnostics.Stopwatch.StartNew();
    private long _stageStarted;
    private readonly string _diagnosticId=Guid.NewGuid().ToString("N");

    private void SetStage(string ru, string en)
    {
        var now=_diagnosticClock.ElapsedMilliseconds;
        ClientDiagnostics.Event("maintenance.stage","operation",_diagnosticId,"profile",_session.ProfileId,
            "endpoint",_session.ActiveAddress,"previous",Stage,"previous_ms",now-_stageStarted,
            "next",Text(ru,en),"elapsed_ms",now,"apply_dispatched",ApplyMayBeRunning);
        _stageStarted=now;
        Stage=Text(ru,en);
        _log(Text("Этап: ","Stage: ")+Stage+".");
    }

    private sealed class PackageSource
    {
        internal string Url = "";
        internal string Digest = "";
        internal string Release = "";
        internal Version? PackageVersion;
    }

    private static byte[] Worker(bool windows)
    {
        var name=windows?"windows.ps1":"linux.sh";
        using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("FSRDP.Maintenance."+name)
            ?? throw new InvalidOperationException("Missing embedded maintenance commands."))
        using(var memory=new MemoryStream()){stream.CopyTo(memory);return memory.ToArray();}
    }

    internal ServerMaintenanceService(LiveConnectionSession session, SshAccessManagerService access, Action<string> log)
    {
        _session=session; _access=access; _log=log; _port=session.Profile.DestinationPort;
        // This access instance belongs to the maintenance dialog. Other key/policy
        // managers retain their existing transport and authentication behavior.
        _access.UseFastMaintenanceTransport=true;
        if(_port<1 || _port>65535)_port=3389;
    }

    internal static string Text(string ru,string en) => LocalizationService.IsEnglish?en:ru;
    private static string Sh(string text) => "'"+text.Replace("'","'\"'\"'")+"'";
    private static string Ps(string text) => "'"+text.Replace("'","''")+"'";
    private static string Encoded(string script) => "powershell.exe -NoProfile -NonInteractive -EncodedCommand "+Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
    private static string Hash(byte[] bytes) { using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","").ToLowerInvariant(); }
    private static string Decode(string value) => Encoding.UTF8.GetString(Convert.FromBase64String(value));
    private static string Value(Dictionary<string,string> values,string name) => values.TryGetValue(name,out var value)?value:"";
    private static Dictionary<string,string> Markers(string text)
    {
        return SshCommandMarkerReader.Parse(text);
    }

    internal static bool IsLocalGnomeRemoteLoginTarget(ConnectionProfile profile)
    {
        var destination=profile.DestinationHost?.Trim()??"";
        return profile.TransportMode==ConnectionTransportMode.SshTunnel && profile.RdpEnabled &&
            (destination=="127.0.0.1" || destination.Equals("localhost",StringComparison.OrdinalIgnoreCase));
    }

    internal async Task<bool> IsGnomeRemoteLoginActiveAsync(CancellationToken token)
    {
        if(!_session.CanOpenSshTools||_session.IsRouterOs||!IsLocalGnomeRemoteLoginTarget(_session.Profile))return false;
        const string command="if command -v grdctl >/dev/null 2>&1 && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet gnome-remote-desktop.service; then printf '__FSRDP_GNOMERDP__=1\\n'; else printf '__FSRDP_GNOMERDP__=0\\n'; fi";
        var result=await _session.Tunnel.ExecuteCommandAsync(command,TimeSpan.FromSeconds(10),token);
        return result.Success&&Value(Markers(result.Output),"GNOMERDP")=="1";
    }

    internal async Task<GnomeRemoteLoginCredentials?> ReadGnomeRemoteLoginCredentialsAsync(CancellationToken token)
    {
        SetStage("чтение технических данных GNOME Remote Login","reading GNOME Remote Login credentials");
        var values=await _access.MaintenanceRootAsync(
            "set -eu\n"+
            "if ! command -v grdctl >/dev/null 2>&1 || ! systemctl is-active --quiet gnome-remote-desktop.service; then printf '__FSRDP_GRDSTATE__=inactive\\n'; exit 0; fi\n"+
            "details=$(LC_ALL=C grdctl --system status --show-credentials 2>/dev/null)\n"+
            "rdp_status=$(printf '%s\\n' \"$details\" | sed -n 's/^[[:space:]]*Status:[[:space:]]*//p' | head -n 1)\n"+
            "rdp_port=$(printf '%s\\n' \"$details\" | sed -n 's/^[[:space:]]*Port:[[:space:]]*//p' | head -n 1)\n"+
            "if [ \"$rdp_status\" != enabled ] || [ \"$rdp_port\" != \""+_port+"\" ]; then printf '__FSRDP_GRDSTATE__=different-target\\n'; exit 0; fi\n"+
            "username=$(printf '%s\\n' \"$details\" | sed -n 's/^[[:space:]]*Username:[[:space:]]*//p' | head -n 1)\n"+
            "password=$(printf '%s\\n' \"$details\" | sed -n 's/^[[:space:]]*Password:[[:space:]]*//p' | head -n 1)\n"+
            "if [ -z \"$username\" ] || [ -z \"$password\" ]; then printf '__FSRDP_GRDSTATE__=missing\\n'; exit 0; fi\n"+
            "printf '__FSRDP_GRDSTATE__=ready\\n'\n"+
            "printf '__FSRDP_GRDUSERNAME64__=%s\\n' \"$(printf '%s' \"$username\" | base64 | tr -d '\\n')\"\n"+
            "printf '__FSRDP_GRDPASSWORD64__=%s\\n' \"$(printf '%s' \"$password\" | base64 | tr -d '\\n')\"\n",
            token,TimeSpan.FromSeconds(20));
        var state=Value(values,"GRDSTATE");
        if(state=="inactive"||state=="different-target")return null;
        if(state!="ready")throw new InvalidOperationException(Text(
            "GNOME Remote Login активен, но его технические имя или пароль не настроены.",
            "GNOME Remote Login is active, but its technical username or password is not configured."));
        try
        {
            var username=Decode(Value(values,"GRDUSERNAME64"));
            var password=Decode(Value(values,"GRDPASSWORD64"));
            if(string.IsNullOrWhiteSpace(username)||string.IsNullOrEmpty(password))throw new FormatException();
            return new GnomeRemoteLoginCredentials(username,password);
        }
        catch(Exception ex) when(ex is FormatException or ArgumentException)
        {
            throw new InvalidOperationException(Text(
                "Ответ GNOME Remote Login не содержит корректных технических данных.",
                "The GNOME Remote Login response does not contain valid technical credentials."));
        }
    }

    internal async Task<ServerMaintenancePlan> PrepareAsync(string operation,CancellationToken token)
    {
        if(operation!="ssh" && operation!="rdp")throw new ArgumentException(nameof(operation));
        if(!_session.CanOpenSshTools)throw new InvalidOperationException(Text("Сначала подключитесь по SSH.","Connect through SSH first."));
        if (operation == "ssh") await _access.ProbeUpdateAsync(token, requireReady: true);
        if(operation=="rdp")
        {
            var destination=_session.Profile.DestinationHost.Trim();
            if(destination!="127.0.0.1" && !destination.Equals("localhost",StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException(Text("Управление RDP доступно для самого SSH-сервера. В профиле должен быть адрес внутри туннеля 127.0.0.1 или localhost. Другой компьютер автоматически не изменяется.",
                    "RDP management targets the SSH server itself. The tunnel destination must be 127.0.0.1 or localhost. Another computer is never modified automatically."));
        }
        SetStage("определение ОС сервера","identifying the server OS");
        var os=await RemoteServerDiscovery.InspectAsync(_session.Tunnel,token,windowsTimeout:TimeSpan.FromSeconds(30));
        if(os==null)throw new InvalidOperationException(Text("ОС сервера не определена. Изменений нет.","The server OS could not be identified. Nothing was changed."));
        _session.OperatingSystem=os;
        var plan=new ServerMaintenancePlan {Operation=operation,SshConnection=operation=="ssh"?_session.OpenSsh:null,Windows=os.ShortName.StartsWith("Win",StringComparison.OrdinalIgnoreCase),OsIdentity=os.Description};
        ClientDiagnostics.Event("maintenance.plan","operation",_diagnosticId,"plan",plan.Id,"kind",operation,"os",os.Description);
        _log(Text("Свежая проверка ОС: ","Fresh OS inspection: ")+os.Description);
        PackageSource? package=null;
        if(plan.Windows && operation=="ssh")
        {
            SetStage("определение разрядности Windows и предлагаемого выпуска OpenSSH","identifying Windows architecture and the available OpenSSH release");
            var info=await _access.MaintenancePowerShellAsync(@"
$o=Get-WmiObject Win32_OperatingSystem
Write-Output ('__FSRDP_ARCH__='+$o.OSArchitecture)
$s=Get-WmiObject Win32_Service -Filter ""Name='sshd'""
if($null -eq $s){throw 'OpenSSH Server service was not found.'}
$m=[regex]::Match($s.PathName,'^""?([^""]*?sshd\.exe)""?\s*$',[Text.RegularExpressions.RegexOptions]::IgnoreCase)
if(-not $m.Success){throw 'Custom sshd service arguments require manual maintenance.'}
$exe=[IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($m.Groups[1].Value))
$v=[Diagnostics.FileVersionInfo]::GetVersionInfo($exe)
if($v.FileMajorPart -le 0){throw 'Cannot determine the installed OpenSSH version.'}
Write-Output ('__FSRDP_VERSION__='+('{0}.{1}.{2}.{3}' -f $v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart,$v.FilePrivatePart))
",token);
            var architecture=Value(info,"ARCH");
            if(string.IsNullOrEmpty(architecture))
                throw new InvalidOperationException(Text("Разрядность Windows не определена.","Windows architecture could not be identified."));
            package=await FindPackageAsync(architecture.Contains("64")?"64":"32",token);
            plan.Release=package.Release;
            if(!Version.TryParse(Value(info,"VERSION"),out var current))
                throw new InvalidOperationException(Text("Установленная версия OpenSSH не определена. Скачивание не выполнялось.",
                    "The installed OpenSSH version could not be identified. No download was performed."));
            if(package.PackageVersion!=null)
            {
                ClientDiagnostics.Event("maintenance.versions","operation",_diagnosticId,"installed",current,
                    "candidate",package.PackageVersion,"release",package.Release);
                _log(Text("Сравнение до скачивания: установлен OpenSSH ","Pre-download comparison: installed OpenSSH ")+current+
                    Text("; версия официального пакета ","; official package version ")+package.PackageVersion+".");
                if(current.CompareTo(package.PackageVersion)>=0)
                {
                    plan.NoChange=true;
                    _log(Text("Более новой версии в выбранном источнике нет. Установщик не скачивался, серверное задание не создавалось.",
                        "The selected source has no newer version. No installer was downloaded and no server job was created."));
                    return plan;
                }
            }
            else
                _log(Text("Версия пакета не указана в распознаваемом формате. Сравнение будет выполнено по проверенному MSI.",
                    "The package version is not in a recognized format. Comparison will use the verified MSI."));
        }
        var script=Worker(plan.Windows);
        ClientDiagnostics.Event("maintenance.worker","operation",_diagnosticId,"bytes",script.Length,"sha256",Hash(script));
        SetStage("передача последовательности команд через SSH","sending the command sequence over SSH");
        if(plan.Windows)
        {
            var values=await _access.MaintenancePowerShellAsync(WindowsBootstrap(plan,script,package),token);
            plan.Directory=Decode(Value(values,"DIR64"));
        }
        else
        {
            plan.Directory="/var/lib/fsrdp-client-maintenance/"+plan.Id;
            var bootstrap="set -eu\nroot=/var/lib/fsrdp-client-maintenance\n"+
                "if [ -e \"$root\" ]; then [ ! -L \"$root\" ] && [ \"$(stat -c %u \"$root\")\" = 0 ]; else mkdir -m 711 \"$root\"; fi\n"+
                "chmod 711 \"$root\"\nd="+Sh(plan.Directory)+"\nmkdir -m 711 \"$d\"\n"+
                "printf 'running\\n' >\"$d/status.txt\"\n: >\"$d/log.txt\"\nchmod 644 \"$d/status.txt\" \"$d/log.txt\"\n";
            if(operation=="rdp")
            {
                var values=await _access.MaintenanceRootAsync(bootstrap+LinuxInline(plan,"prepare"),token,TimeSpan.FromMinutes(2));
                if(Value(values,"DISPATCHSTATE")=="needs-install-plan")
                {
                    SetStage("подготовка установки RDP отдельным заданием","preparing the RDP installation in a separate job");
                    await _access.MaintenanceRootAsync(LinuxWorkerFile(plan,script)+LinuxStart(plan,"prepare"),token);
                }
            }
            else
                await _access.MaintenanceRootAsync(bootstrap+LinuxWorkerFile(plan,script)+LinuxStart(plan,"prepare"),token);
        }
        SetStage(plan.Windows && operation=="ssh"
                ?"загрузка установщика на сервере и подготовка плана"
                :"подготовка плана на сервере",
            plan.Windows && operation=="ssh"
                ?"downloading the installer on the server and preparing the plan"
                :"preparing the plan on the server");
        var state=await WaitAsync(plan,false,token);
        if(!plan.Windows && state=="desktop-choice")
        {
            var choices=ParseDesktopCatalog(plan.DesktopCatalog);
            var choice=SelectLinuxDesktop?.Invoke(plan.OsIdentity,choices);
            if(choice==null)throw new OperationCanceledException();
            if(!choice.Available || !choices.Any(item=>item.Id==choice.Id && item.Available))
                throw new InvalidOperationException(Text("Рабочий стол недоступен.","The desktop is unavailable."));
            SetStage("подготовка зависимостей выбранного рабочего стола","preparing dependencies for the selected desktop");
            ClientDiagnostics.Event("maintenance.desktop-choice","plan",plan.Id,"desktop",choice.Id);
            await _access.MaintenanceRootAsync("set -eu\nprintf '%s\\n' "+Sh(choice.Id)+" >"+Sh(plan.Directory+"/desktop-choice")+
                "\nprintf 'running\\n' >"+Sh(plan.Directory+"/status.txt")+"\n"+LinuxStart(plan,"prepare"),token);
            state=await WaitAsync(plan,false,token);
        }
        plan.NoChange=state=="nochange";
        return plan;
    }

    internal async Task ApplyAsync(ServerMaintenancePlan plan,CancellationToken token)
    {
        if (plan.Operation == "ssh")
        {
            if (!ReferenceEquals(plan.SshConnection, _session.OpenSsh))
                throw new InvalidOperationException(Text("SSH-подключение изменилось. Составьте новый план.", "The SSH connection changed. Prepare a new plan."));
            await _access.ProbeUpdateAsync(token, requireReady: true);
        }
        if(plan.Mode=="rdp-catalog")throw new InvalidOperationException("Desktop selection is incomplete.");
        SetStage("повторная проверка сервера перед применением","rechecking the server before applying");
        // Never use saved profile OS metadata to select a privileged operation.
        var os=await RemoteServerDiscovery.InspectAsync(_session.Tunnel,token,windowsTimeout:TimeSpan.FromSeconds(30));
        if(os==null || os.Description!=plan.OsIdentity)
            throw new InvalidOperationException(Text("ОС сервера изменилась или не подтверждена. Повторите проверку.","The server OS changed or cannot be confirmed. Inspect it again."));
        SetStage(plan.Operation=="ssh"?"обновление OpenSSH и перезапуск службы":"применение настроек RDP",
            plan.Operation=="ssh"?"updating OpenSSH and restarting the service":"applying RDP settings");
        // The dispatch response can be lost after the server has already started.
        if (plan.Operation == "ssh") _access.RequireCurrentOpenSsh();
        ApplyMayBeRunning=true;
        if(plan.Windows)
            await _access.MaintenancePowerShellAsync(plan.Operation=="rdp"
                ?"$d="+Ps(plan.Directory)+";"+WindowsInline(plan,"apply")
                :WindowsSchedule(plan,"apply"),token);
        else if(plan.Operation=="rdp" && (plan.Mode=="rdp-enable" || plan.Mode=="rdp-disable"))
            await _access.MaintenanceRootAsync(LinuxInline(plan,"apply"),token,TimeSpan.FromMinutes(2));
        else
            await _access.MaintenanceRootAsync("set -eu\nprintf 'running\\n' >"+Sh(plan.Directory+"/status.txt")+"\n"+LinuxStart(plan,"apply"),token);
        await WaitAsync(plan,true,token);
        if(plan.Operation=="ssh")
        {
            SetStage("проверка нового SSH-входа после перезапуска","verifying a new SSH sign-in after restart");
            await _session.Tunnel.VerifyAuthenticationAsync(_session.Profile,_log,token);
            _log(Text("После обновления выполнен независимый вход SSH. Ключ сервера проверен.","A new independent SSH sign-in succeeded after the update. The host key was checked."));
        }
    }

    private static string LinuxWorkerFile(ServerMaintenancePlan plan,byte[] script) =>
        "set -eu\nd="+Sh(plan.Directory)+"\n"+
        "printf '%s' "+Sh(Convert.ToBase64String(script))+" | base64 -d >\"$d/worker.sh\"\n"+
        "printf '%s  %s\\n' "+Sh(Hash(script))+" \"$d/worker.sh\" | sha256sum -c - >/dev/null\n"+
        "chmod 600 \"$d/worker.sh\"\n";

    private string LinuxInline(ServerMaintenancePlan plan,string phase)
    {
        // The shell receives commands over SSH; no script file or background unit is needed.
        return "set -eu\nd="+Sh(plan.Directory)+"\n"+
            "printf 'running\\n' >\"$d/status.txt\"\n"+
            "commands=$(printf '%s' "+Sh(Convert.ToBase64String(Worker(false)))+" | base64 -d)\n"+
            "rc=0\n/bin/bash -c \"$commands\" "+Sh(plan.Directory+"/inline")+" "+phase+" rdp "+_port+" inline "+(ClientDiagnostics.Enabled?"1":"0")+" || rc=$?\n"+
            "if [ \"$rc\" -ne 0 ]; then\n"+
            "  printf 'Inline RDP command exited with code %s\\n' \"$rc\" >>\"$d/log.txt\"\n"+
            "  printf 'failed\\n' >\"$d/status.txt\"\n"+
            "fi\n"+
            "printf '__FSRDP_DISPATCHSTATE__=%s\\n' \"$(cat \"$d/status.txt\")\"\n";
    }

    private string LinuxStart(ServerMaintenancePlan plan,string phase)
    {
        plan.LinuxDispatchSequence++;
        return "if systemd-run --quiet --no-block --unit=fsrdp-maint-"+plan.Id+"-"+phase+"-"+plan.LinuxDispatchSequence+
            " --property=Type=oneshot --property=TimeoutStartSec=infinity /bin/bash "+
            Sh(plan.Directory+"/worker.sh")+" "+phase+" "+plan.Operation+" "+_port+" background "+(ClientDiagnostics.Enabled?"1":"0")+"; then\n"+
            "printf '__FSRDP_DISPATCHED__=1\\n'\nelse\nrc=$?\n"+
            "printf 'Cannot dispatch the maintenance job (code %s).\\n' \"$rc\" >&2\nexit \"$rc\"\nfi\n";
    }

    private string WindowsBootstrap(ServerMaintenancePlan plan,byte[] commands,PackageSource? package)
    {
        var setup=WindowsRootPrefix()+
            "$d=Join-Path $root "+Ps(plan.Id)+";if(Test-Path -LiteralPath $d){throw 'Job already exists'};"+
            "New-Item -ItemType Directory -Path $d | Out-Null;"+
            "[Console]::WriteLine('__FSRDP_DIR64__='+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($d)));";
        if(plan.Operation=="rdp")return setup+WindowsInline(plan,"prepare");
        setup+="[IO.File]::WriteAllBytes((Join-Path $d 'worker.ps1'),[Convert]::FromBase64String("+Ps(Convert.ToBase64String(commands))+"));"+
            "CheckHash (Join-Path $d 'worker.ps1') "+Ps(Hash(commands))+";";
        if(package==null)throw new InvalidOperationException("OpenSSH package source is missing.");
        setup+="[IO.File]::WriteAllText((Join-Path $d 'package.url'),"+Ps(package.Url)+");"+
            "[IO.File]::WriteAllText((Join-Path $d 'package.expected-sha256'),"+Ps(package.Digest)+");";
        return setup+WindowsScheduleBody(plan,"prepare");
    }

    private string WindowsInline(ServerMaintenancePlan plan,string phase)
    {
        // RDP does not restart SSH: run its command sequence in the existing session.
        return "[IO.File]::WriteAllText((Join-Path $d 'status.txt'),'running');"+
            "$commands=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("+Ps(Convert.ToBase64String(Worker(true)))+"));"+
            "& ([ScriptBlock]::Create($commands)) -Phase "+phase+" -Operation rdp -Port "+_port+" -JobDirectory $d"+(ClientDiagnostics.Enabled?" -DebugTrace":"")+";";
    }

    private static string WindowsRootPrefix() => @"
$getAclCommand=Get-Command Get-Acl -CommandType Cmdlet -ErrorAction SilentlyContinue
$setAclCommand=Get-Command Set-Acl -CommandType Cmdlet -ErrorAction SilentlyContinue
$getAclLiteral=($null -ne $getAclCommand -and $getAclCommand.Parameters.ContainsKey('LiteralPath'))
$setAclLiteral=($null -ne $setAclCommand -and $setAclCommand.Parameters.ContainsKey('LiteralPath'))
$literalAcl=($PSVersionTable.PSVersion.Major -ge 3 -and $getAclLiteral -and $setAclLiteral)
$aclProfile='legacy-directory-acl'
if($literalAcl){$aclProfile='literal-acl'}
[Console]::WriteLine('__FSRDP_ACLPROFILE__='+$aclProfile)
[Console]::WriteLine('__FSRDP_GETACLLITERAL__='+$getAclLiteral)
[Console]::WriteLine('__FSRDP_SETACLLITERAL__='+$setAclLiteral)
$root=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'FSRDPClient-Maintenance'
if(Test-Path -LiteralPath $root){
  $item=Get-Item -LiteralPath $root -Force
  if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Invalid maintenance directory'}
  if($literalAcl){$existingAcl=Get-Acl -LiteralPath $root}
  else{$existingAcl=[IO.Directory]::GetAccessControl($root)}
  $owner=$existingAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value
  if(@('S-1-5-18','S-1-5-32-544') -notcontains $owner){throw 'Unexpected maintenance directory owner'}
}else{New-Item -ItemType Directory -Path $root | Out-Null}
$acl=New-Object Security.AccessControl.DirectorySecurity
$acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)')
if($literalAcl){Set-Acl -LiteralPath $root -AclObject $acl}
else{[IO.Directory]::SetAccessControl($root,$acl)}
function CheckHash([string]$path,[string]$expected){
  $stream=[IO.File]::OpenRead($path)
  $sha=$null
  try{
    $sha=[Security.Cryptography.SHA256]::Create()
    $actual=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()
  }finally{
    # Clear is public on CLR 2.0; Stream.Close also works on the legacy runtime.
    try{if($null -ne $sha){$sha.Clear()}}finally{$stream.Close()}
  }
  if($actual -ne $expected){throw 'Transferred file checksum mismatch'}
}
";

    private string WindowsSchedule(ServerMaintenancePlan plan,string phase) =>
        "$d="+Ps(plan.Directory)+";"+WindowsScheduleBody(plan,phase);

    private string WindowsScheduleBody(ServerMaintenancePlan plan,string phase) =>
        "[IO.File]::WriteAllText((Join-Path $d 'status.txt'),'running');"+
        "$scheduler=New-Object -ComObject Schedule.Service;$scheduler.Connect();$folder=$scheduler.GetFolder('\\');"+
        "$task=$scheduler.NewTask(0);$task.Principal.UserId='SYSTEM';$task.Principal.LogonType=5;$task.Principal.RunLevel=1;"+
        "$task.Settings.Enabled=$true;$task.Settings.AllowDemandStart=$true;$task.Settings.DisallowStartIfOnBatteries=$false;$task.Settings.StopIfGoingOnBatteries=$false;$task.Settings.ExecutionTimeLimit='PT0S';"+
        "$action=$task.Actions.Create(0);$action.Path=Join-Path $env:SystemRoot 'System32\\WindowsPowerShell\\v1.0\\powershell.exe';"+
        "$action.Arguments='-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File '+[char]34+(Join-Path $d 'worker.ps1')+[char]34+' -Phase "+phase+" -Operation "+plan.Operation+" -Port "+_port+(ClientDiagnostics.Enabled?" -DebugTrace":"")+"';"+
        "$registered=$folder.RegisterTaskDefinition('FSRDP-Maint-"+plan.Id+"-"+phase+"',$task,6,'SYSTEM',$null,5);$registered.Run($null) | Out-Null;";

    private async Task<string> WaitAsync(ServerMaintenancePlan plan,bool applying,CancellationToken token)
    {
        using var trace=ClientDiagnostics.Begin("maintenance.wait","operation",_diagnosticId,"plan",plan.Id,"applying",applying,"directory",plan.Directory);
        var poll=0;
        var statusReadFailures=0;
        var pollClock=System.Diagnostics.Stopwatch.StartNew();
        var until=DateTime.UtcNow.AddMinutes(30);
        while(DateTime.UtcNow<until)
        {
            poll++;
            token.ThrowIfCancellationRequested();
            Dictionary<string,string>? values=null;
            try
            {
                var command=StatusCommand(plan,applying);
                // A retry reads the existing job over a fresh connection; it never
                // resubmits preparation or the package transaction.
                var independent=(applying && plan.Operation=="ssh") || (plan.Windows && statusReadFailures>0);
                trace.Note("status-read","number",poll,"independent_connection",independent,
                    "windows_closed_stdin",plan.Windows);
                var result=independent
                    ?await _session.Tunnel.ExecuteWithAuthenticationAsync(_session.Profile,command,TimeSpan.FromSeconds(15),_log,token)
                    :await _session.Tunnel.ExecuteCommandAsync(command,TimeSpan.FromSeconds(15),token);
                if(result.Success)
                {
                    values=Markers(result.Output);
                    if(plan.Windows)
                    {
                        if(string.IsNullOrWhiteSpace(Value(values,"STATE")))
                            throw new InvalidOperationException(Text("Сервер не передал состояние задания.","The server did not return a job state."));
                        statusReadFailures=0;
                    }
                }
                else if(plan.Windows)
                {
                    var readError=Value(Markers(result.Output),"ERROR64");
                    if(readError.Length>0)
                        ClientDiagnostics.DetailOutput(trace,"status-error",Decode(readError));
                    trace.Note("status-read-failed","exit",result.ExitStatus.ToString());
                    throw new InvalidOperationException(Text("Не удалось прочитать состояние задания на сервере.","Could not read the server job state."));
                }
            }
            catch(Exception ex) when(ex is not OperationCanceledException)
            {
                trace.Failure(ex);
                values=null;
                if(plan.Windows && (!applying || plan.Operation!="ssh"))
                {
                    statusReadFailures++;
                    trace.Note("status-read-retry","consecutive_failures",statusReadFailures,"limit",3);
                    if(statusReadFailures>=3)
                        throw new TimeoutException(Text(
                            "Состояние задания не получено после трёх попыток чтения. Задание может продолжать работу. Не запускайте операцию повторно; проверьте журнал на сервере: ",
                            "The job state could not be read after three attempts. The job may still be running. Do not restart the operation; inspect the server log: ")+plan.Directory,ex);
                }
                else if(!applying || plan.Operation!="ssh")throw;
                // Service restarts are expected. The detached worker owns the package transaction.
            }
            if(values!=null)
            {
                var log=Value(values,"LOG64");
                if(log.Length>0)
                {
                    var text=Decode(log);
                    var delta=text.StartsWith(plan.LastLog,StringComparison.Ordinal)?text.Substring(plan.LastLog.Length):text;
                    if(!string.IsNullOrWhiteSpace(delta))ClientDiagnostics.DetailOutput(trace,"worker",delta.TrimEnd());
                    plan.LastLog=text;
                }
                var description=Value(values,"PLAN64");
                if(description.Length>0)plan.Description=Decode(description);
                var mode=Value(values,"MODE64");
                if(mode.Length>0)plan.Mode=Decode(mode).Trim();
                var desktop=Value(values,"DESKTOP64");
                if(desktop.Length>0)plan.DesktopCatalog=Decode(desktop);
                var diagnostic=Value(values,"DIAGNOSTIC64");
                if(diagnostic.Length>0)ClientDiagnostics.DetailOutput(trace,"worker-diagnostic",Decode(diagnostic).TrimEnd());
                var indexStage=Value(values,"INDEXSTAGE64");
                if(!applying && !plan.Windows && indexStage.Length>0)
                {
                    var step=Decode(indexStage).Trim();
                    var next=step switch
                    {
                        "repositories"=>Text("проверка доступности репозиториев с сервера","checking repository availability from the server"),
                        "indexes"=>Text("обновление индексов пакетов","refreshing package indexes"),
                        "ready"=>Text("подготовка плана пакетов","preparing the package plan"),
                        _=>""
                    };
                    if(next.Length>0 && !string.Equals(Stage,next,StringComparison.Ordinal))
                    {
                        SetStage(next,next);
                        trace.Note("package-index-stage","stage",step,"limit_seconds",60);
                    }
                }
                var state=Value(values,"STATE");
                trace.Note("poll","number",poll,"state",state,"mode",plan.Mode,"log_chars",plan.LastLog.Length,
                    "main_ssh_connected",_session.Tunnel.IsConnected);
                if(state=="failed")
                {
                    var downloadCode=Value(values,"DOWNLOADCODE64");
                    if(!plan.Windows && downloadCode.Length>0)
                        throw PackageDownloadFailure(plan,Decode(downloadCode).Trim(),Value(values,"DOWNLOADDETAIL64"),trace);
                    var indexCode=Value(values,"INDEXCODE64");
                    if(!applying && !plan.Windows && indexCode.Length>0)
                        throw PackageIndexFailure(plan,Decode(indexCode).Trim(),Value(values,"INDEXDETAIL64"),trace);
                    throw new InvalidOperationException(Text("Операция на сервере не выполнена. Подробности в журнале. Папка операции: ","The server operation failed. See the log. Operation directory: ")+plan.Directory);
                }
                if((!applying && (state=="prepared" || state=="nochange" || state=="desktop-choice")) || (applying && state=="complete"))return state;
            }
            // Poll healthy, short jobs more promptly. Keep the existing backoff
            // on unreadable state/restarts and for jobs lasting over 30 seconds.
            var promptPoll=values!=null && !string.IsNullOrWhiteSpace(Value(values,"STATE")) &&
                pollClock.Elapsed<TimeSpan.FromSeconds(30);
            var delayMs=promptPoll?1000:4000;
            trace.Note("delay","milliseconds",delayMs,"elapsed_ms",pollClock.ElapsedMilliseconds,
                "reason",promptPoll?"short-job":"long-job-or-unreadable-state");
            await Task.Delay(delayMs,token);
        }
        throw new TimeoutException(Text("Результат пока не подтверждён. Не запускайте обновление повторно; проверьте журнал на сервере: ",
            "The result has not been confirmed. Do not start another update; inspect the server log: ")+plan.Directory);
    }

    private static PackageDownloadException PackageDownloadFailure(ServerMaintenancePlan plan,string code,string encodedDetail,ClientDiagnostics.Scope trace)
    {
        var detail=encodedDetail.Length==0?"":Decode(encodedDetail).Trim();
        detail=Regex.Replace(detail,@"[\r\n\0]"," ");
        if(detail.Length>200)detail=detail.Substring(0,200);
        trace.Note("package-download-failed","code",code,"repository",detail,"limit_seconds",300,
            "log",plan.Directory+"/package-download.log");
        var reason=code switch
        {
            "missing-package"=>Text("Репозиторий вернул HTTP 404 для файлов пакетов. Успешное обновление индексов не гарантирует доступность указанных в них файлов.",
                "The repository returned HTTP 404 for package files. Successful index refresh does not guarantee the referenced files are available."),
            "download-timeout"=>Text("Превышен лимит 300 секунд на скачивание пакетов.",
                "The 300-second package download limit was exceeded."),
            _=>Text("APT не смог скачать все пакеты подтверждённого плана.",
                "APT could not download all packages in the confirmed plan.")
        };
        return new PackageDownloadException(Text("Ошибка загрузки пакетов. ","Package download error. ")+reason+
            (detail.Length==0?"":" "+Text("Репозиторий: ","Repository: ")+detail+".")+" "+
            Text("Установка пакетов и изменение служб не запускались. Журнал: ",
                "Package installation and service changes were not started. Log: ")+plan.Directory+"/package-download.log");
    }

    private static PackageIndexUpdateException PackageIndexFailure(ServerMaintenancePlan plan,string code,string encodedDetail,ClientDiagnostics.Scope trace)
    {
        var detail=encodedDetail.Length==0?"":Decode(encodedDetail).Trim();
        detail=Regex.Replace(detail,@"[\r\n\0]"," ");
        if(detail.Length>200)detail=detail.Substring(0,200);
        trace.Note("package-index-failed","code",code,"repository",detail,"limit_seconds",60);
        var reason=code switch
        {
            "timeout"=>Text("Превышен общий лимит 60 секунд на проверку репозиториев и обновление индексов.",
                "The shared 60-second limit for repository checks and index refresh was exceeded."),
            "archived-security"=>Text("Пакеты bullseye-security перенесены в официальный архив Debian. На прежнем адресе индексы могут оставаться доступными, но файлы пакетов возвращают HTTP 404. Нужен отдельно подтверждённый перенос этого источника, а не отключение security.",
                "Bullseye-security packages moved to the official Debian archive. The old URL may still provide indexes while package files return HTTP 404. A separately confirmed source migration is required, not disabling security."),
            "missing-release"=>Text("По указанному адресу отсутствует файл Release (HTTP 404). Ветка репозитория может быть устаревшей или адрес не соответствует выпуску системы.",
                "The configured URL has no Release file (HTTP 404). The repository suite may be obsolete or the URL may not match the OS release."),
            "repository-unavailable"=>Text("Репозиторий недоступен с этого сервера.",
                "A repository is unavailable from this server."),
            "repository-list"=>Text("APT не смог прочитать список настроенных репозиториев.",
                "APT could not read the configured repository list."),
            "no-repositories"=>Text("В конфигурации APT не найдены метаданные репозиториев для проверки.",
                "APT did not provide repository metadata targets to check."),
            "missing-timeout"=>Text("На сервере отсутствует команда timeout для безопасного ограничения проверки.",
                "The server has no timeout command to safely limit this check."),
            "missing-apt-helper"=>Text("На сервере отсутствует apt-helper для проверки репозиториев через APT.",
                "The server has no apt-helper to check repositories through APT."),
            _=>Text("APT не смог полностью обновить индексы. Проверка обновлений остановлена.",
                "APT could not fully refresh the indexes. The update check was stopped.")
        };
        return new PackageIndexUpdateException(plan.Directory,code,detail,(code=="archived-security"
            ? Text("Архивированный источник пакетов. ","Archived package source. ")
            : Text("Ошибка обновления индексов пакетов. ","Package index update error. "))+reason+
            (detail.Length==0?"":" "+Text("Репозиторий: ","Repository: ")+detail+".")+" "+
            Text("Установка или обновление пакетов не запускались. Журнал операции: ",
                "Package installation or upgrade was not started. Operation log: ")+plan.Directory);
    }

    private static string StatusCommand(ServerMaintenancePlan plan,bool applying)
    {
        if(plan.Windows)
        {
            var script="$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';"+
                "function ReadText([string]$p){"+
                "$f=[IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite);$r=$null;"+
                "try{$r=New-Object IO.StreamReader($f,[Text.Encoding]::UTF8);return $r.ReadToEnd()}"+
                "finally{try{if($null -ne $r){$r.Close()}}finally{$f.Close()}}};"+
                "try{$d="+Ps(plan.Directory)+";"+
                "[Console]::WriteLine('__FSRDP_STATE__='+(ReadText (Join-Path $d 'status.txt')).Trim());"+
                "foreach($pair in @(@('LOG64','log.txt'),@('PLAN64','plan.txt'),@('MODE64','mode'))){$p=Join-Path $d $pair[1];if(Test-Path -LiteralPath $p){$s=ReadText $p;if($s.Length -gt 262144){$s=$s.Substring(0,262144)};[Console]::WriteLine('__FSRDP_'+$pair[0]+'__='+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s)))}};"+
                "exit 0}catch{[Console]::WriteLine('__FSRDP_ERROR64__='+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_.Exception.Message)));exit 1}";
            // Redirect inside explicit cmd quotes, irrespective of the SSH default
            // shell. PowerShell 2.0 must not wait for interactive standard input.
            return "cmd.exe /d /s /c \"powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand "+
                Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script))+" < NUL\"";
        }
        var unit=Sh("fsrdp-maint-"+plan.Id+"-"+(applying?"apply":"prepare")+"-"+plan.LinuxDispatchSequence+".service");
        return "sh -c "+Sh("d="+Sh(plan.Directory)+";state=$(cat \"$d/status.txt\");"+
            "if [ \"$state\" = running ] && [ \"$(systemctl show -p ActiveState --value "+unit+" 2>/dev/null)\" = failed ]; then "+
            "state=failed;printf '__FSRDP_DIAGNOSTIC64__=';"+
            "systemctl show -p Id -p Result -p ExecMainCode -p ExecMainStatus "+unit+" 2>/dev/null | base64 | tr -d '\\n';printf '\\n';fi;"+
            "printf '__FSRDP_STATE__=%s\\n' \"$state\";"+
            "for item in LOG64:log.txt PLAN64:plan.txt MODE64:mode INDEXSTAGE64:package-index-stage INDEXCODE64:package-index-error-code INDEXDETAIL64:package-index-error-detail DOWNLOADCODE64:package-download-error-code DOWNLOADDETAIL64:package-download-error-detail DESKTOP64:desktop-options; do key=${item%%:*};file=${item#*:};if [ -r \"$d/$file\" ]; then printf '__FSRDP_%s__=' \"$key\";head -c 262144 \"$d/$file\" | base64 | tr -d '\\n';printf '\\n';fi;done");
    }

    private async Task<PackageSource> FindPackageAsync(string architecture,CancellationToken token)
    {
        using var trace=ClientDiagnostics.Begin("openssh.catalog","architecture",architecture);
        ServicePointManager.SecurityProtocol|=SecurityProtocolType.Tls12;
        using(var client=new HttpClient {Timeout=TimeSpan.FromSeconds(60)})
        {
            client.DefaultRequestHeaders.UserAgent.ParseAdd("FSRDP/0.26.0");
            using(var response=await client.GetAsync("https://api.github.com/repos/PowerShell/Win32-OpenSSH/releases?per_page=20",token))
            {
                trace.Note("http","status",(int)response.StatusCode);
                response.EnsureSuccessStatusCode();
                var releases=JArray.Parse(await response.Content.ReadAsStringAsync());
                foreach(var release in releases.OfType<JObject>())
                {
                    if((bool?)release["draft"]==true)continue;
                    foreach(var asset in (release["assets"] as JArray ?? new JArray()).OfType<JObject>())
                    {
                        var name=(string?)asset["name"]??"";
                        if(!name.StartsWith("OpenSSH-Win"+architecture+"-v",StringComparison.OrdinalIgnoreCase)||!name.EndsWith(".msi",StringComparison.OrdinalIgnoreCase))continue;
                        var url=(string?)asset["browser_download_url"]??"";
                        if(!Uri.TryCreate(url,UriKind.Absolute,out var uri)||uri.Scheme!="https"||!uri.Host.Equals("github.com",StringComparison.OrdinalIgnoreCase)||!uri.AbsolutePath.StartsWith("/PowerShell/Win32-OpenSSH/releases/download/",StringComparison.OrdinalIgnoreCase))
                            throw new InvalidOperationException("Unexpected OpenSSH package URL.");
                        var releaseName=(string?)release["tag_name"]??name;
                        var digest=(string?)asset["digest"]??"";
                        if(digest.Length>0 && !Regex.IsMatch(digest,@"^sha256:[0-9a-fA-F]{64}$"))
                            throw new InvalidOperationException("Unsupported OpenSSH package checksum.");
                        var versionMatch=Regex.Match(name,@"^OpenSSH-Win(?:32|64)-v(\d+\.\d+\.\d+\.\d+)\.msi$",RegexOptions.IgnoreCase);
                        Version? packageVersion=null;
                        if(versionMatch.Success && Version.TryParse(versionMatch.Groups[1].Value,out var parsedVersion))packageVersion=parsedVersion;
                        _log(Text("Найден официальный пакет: ","Official package found: ")+name+" ("+releaseName+")");
                        return new PackageSource {Url=url,Release=releaseName,Digest=digest.Length==0?"":digest.Substring(7),PackageVersion=packageVersion};
                    }
                }
            }
        }
        throw new InvalidOperationException(Text("Подходящий официальный MSI OpenSSH не найден.","No matching official OpenSSH MSI was found."));
    }
}
