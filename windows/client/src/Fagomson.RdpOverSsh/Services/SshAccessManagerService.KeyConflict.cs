using System.Text;
using System.Text.RegularExpressions;
using Newtonsoft.Json;
using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

internal sealed class ManagedKeyConflictException : InvalidOperationException
{
    internal ManagedKeyConflictException() : base(LocalizationService.IsEnglish
        ? "A different FSRDP key is already marked with this profile ID on the server."
        : "На сервере уже существует другой ключ FSRDP с идентификатором этого профиля.") { }
}

internal sealed class ManagedKeyConflict
{
    internal string ProfileId { get; set; } = "";
    internal string Host { get; set; } = "";
    internal string Username { get; set; } = "";
    internal int Port { get; set; }
    internal string Address { get; set; } = "";
    internal SshServerPlatform Platform { get; set; }
    internal string Tag { get; set; } = "";
    internal string Target { get; set; } = "";
    internal string Line { get; set; } = "";
    internal string Fingerprint { get; set; } = "";
    internal string Stamp { get; set; } = "";
    internal DateTime ObservedUtc { get; set; }
}

internal sealed class ManagedKeyReplacementResult
{
    internal string Fingerprint { get; set; } = "";
    internal string BackupPath { get; set; } = "";
    internal string RecoveryRecordPath { get; set; } = "";
}

public sealed partial class SshAccessManagerService
{
    private static string ConflictUi(string ru, string en) => LocalizationService.IsEnglish ? en : ru;

    // Called only after the install command reported the dedicated conflict marker.
    internal async Task<ManagedKeyConflict> InspectManagedKeyConflictAsync(CancellationToken token)
    {
        EnsureConnected();
        var inspection = await InspectAsync(token);
        var targetPath = RequireKeyTarget(inspection);
        var platform = inspection.Platform;
        var tag = "fsrdp:" + _profile.Id;
        var command = platform == SshServerPlatform.Windows
            ? EncodePowerShell(ConflictWindowsCommon + "$tag=D(" + PowerShellLiteral(ToBase64(tag)) + ")\n" + ConflictWindowsInspect)
            : "sh -lc " + ShellQuote("target=" + ShellQuote(targetPath) + "\ntag=" + ShellQuote(tag) + "\n" + ConflictUnixCommon + ConflictUnixInspect);
        var values = await RunMarkedAsync(command, token);
        var line = DecodeConflictField(values, "KEY_LINE64");
        var parts = line.Trim().Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 3 || parts[2] != tag ||
            !Regex.IsMatch(parts[0], @"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521))$") ||
            !Regex.IsMatch(parts[1], @"^[A-Za-z0-9+/]+={0,2}$") ||
            !Regex.IsMatch(Read(values, "KEY_STAMP"), @"^[a-fA-F0-9]{64}$"))
            throw new InvalidOperationException(ConflictUi(
                "Серверная запись неоднозначна или содержит дополнительные ограничения. Автоматическая замена запрещена; используйте отдельный профиль или проверьте ключи вручную.",
                "The server entry is ambiguous or has additional restrictions. Automatic replacement is blocked; use a separate profile or inspect the keys manually."));
        var target = DecodeConflictField(values, "KEY_TARGET64");
        if (string.IsNullOrWhiteSpace(target) || target.Any(char.IsControl))
            throw new InvalidDataException("Invalid authorized_keys path.");
        return new ManagedKeyConflict
        {
            ProfileId = _profile.Id, Host = _profile.SshHost, Username = _profile.Username, Port = _profile.SshPort,
            Address = _session.ActiveAddress?.ToString() ?? throw new InvalidOperationException("SSH endpoint is unknown."),
            Platform = platform, Tag = tag, Target = target, Line = line, Fingerprint = ComputeFingerprint(line),
            Stamp = Read(values, "KEY_STAMP").ToLowerInvariant(), ObservedUtc = DateTime.UtcNow
        };
    }

    private static string DecodeConflictField(IReadOnlyDictionary<string, string> values, string name)
    {
        var encoded = Read(values, name);
        if (encoded.Length > 32768) throw new InvalidDataException("Oversized key conflict response.");
        return new UTF8Encoding(false, true).GetString(Convert.FromBase64String(encoded));
    }

    private void RequireConflictTarget(ManagedKeyConflict conflict, bool requireFresh)
    {
        EnsureConnected();
        if (conflict.ProfileId != _profile.Id || conflict.Host != _profile.SshHost ||
            conflict.Port != _profile.SshPort || conflict.Username != _profile.Username ||
            conflict.Address != _session.ActiveAddress?.ToString() || conflict.Tag != "fsrdp:" + _profile.Id ||
            (requireFresh && (DateTime.UtcNow < conflict.ObservedUtc || DateTime.UtcNow - conflict.ObservedUtc > TimeSpan.FromMinutes(5))))
            throw new InvalidOperationException(ConflictUi(
                "Профиль, подключение или результат проверки изменились. Повторите создание ключа для новой проверки конфликта.",
                "The profile, connection or inspection changed. Start key creation again to inspect the conflict."));
    }

    internal async Task<ManagedKeyReplacementResult> ReplaceConflictingKeyAsync(ManagedKeyConflict conflict,
        ManagedKeyAlgorithm algorithm, string passphrase, string password, CancellationToken token, bool useProfileKey = false)
    {
        RequireConflictTarget(conflict, true);
        await RequireOwnKeyWriteAsync(token);
        // An existing SSH session or a saved checkbox is not proof of fallback access.
        await VerifyPasswordAsync(password, token);
        var inspection = await InspectAsync(token);
        if (inspection.Platform != conflict.Platform || inspection.PublicKeyAuthenticationEnabled != true ||
            !SupportsStandalonePublicKey(inspection.AuthenticationMethods))
            throw new InvalidOperationException(ConflictUi(
                "Политика SSH не подтверждает отдельный вход по ключу. Замена остановлена без изменения политики.",
                "SSH policy does not confirm standalone key authentication. Replacement stopped without changing policy."));
        RequireConflictTarget(conflict, true);
        GeneratedKey generated;
        if(useProfileKey)
        {
            var info=await Task.Run(() => SshLocalKeyService.OpenPrivateKeyInformation(_profile.PrivateKeyPath, passphrase), token);
            var path=PortableStorage.ResolvePath(_profile.PrivateKeyPath);
            if(string.IsNullOrWhiteSpace(path)||!File.Exists(path)||string.IsNullOrWhiteSpace(info.PublicKey)||string.IsNullOrWhiteSpace(info.Fingerprint))
                throw new InvalidOperationException("Выбранный закрытый ключ недоступен.");
            if(info.Fingerprint==conflict.Fingerprint)throw new InvalidOperationException("На сервере уже находится этот ключ. Повторите обычную проверку входа.");
            generated=new GeneratedKey(path,_profile.PrivateKeyPath,info.PublicKey,info.Fingerprint);
        }
        else generated=await GenerateLocalKeyAsync(algorithm,passphrase,token);
        var transaction = Guid.NewGuid().ToString("N");
        var pendingLine = NormalizePublicKey(generated.PublicKey, "fsrdp-pending:" + transaction);
        var finalLine = NormalizePublicKey(generated.PublicKey, conflict.Tag);
        var backup = conflict.Target + ".fsrdp-replace-" + transaction + ".bak";
        var recoveryDirectory = Path.Combine(PortableStorage.DataDirectory, "Backups");
        var recoveryPath = Path.Combine(recoveryDirectory, "key-replacement-" + transaction + ".json");
        try
        {
            Directory.CreateDirectory(recoveryDirectory);
            using (var file = new FileStream(recoveryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var writer = new StreamWriter(file, new UTF8Encoding(false)))
                writer.Write(JsonConvert.SerializeObject(new
                {
                    Operation = "managed-key-replacement", Transaction = transaction, conflict.ProfileId,
                    conflict.Host, conflict.Port, conflict.Username, conflict.Address, conflict.Target,
                    OldPublicKey = conflict.Line, OldFingerprint = conflict.Fingerprint, NewPublicKey = finalLine,
                    NewFingerprint = generated.Fingerprint, NewPrivateKeyPath = generated.RelativePrivateKeyPath,
                    ServerBackup = backup, PendingPublicKey = pendingLine, CreatedUtc = DateTime.UtcNow,
                    Note = "Recovery information, not proof of successful replacement. Contains no passwords or private key material."
                }, Formatting.Indented));
        }
        catch { if(!useProfileKey)TryDeleteGeneratedKey(generated.AbsolutePrivateKeyPath); throw; }

        _log(ConflictUi("Путь резервной копии серверных ключей: ", "Server key backup path: ") + backup);
        var newVerified = false;
        var committed = false;
        Exception? failure = null;
        try
        {
            RequireConflictTarget(conflict, true);
            token.ThrowIfCancellationRequested();
            var prepared = await RunConflictMutationAsync(conflict, "prepare", transaction, pendingLine, finalLine, conflict.Stamp, token);
            if (Read(prepared, "KEY_STATE") != "PREPARED") throw new InvalidOperationException("Key preparation was not confirmed.");
            var probe = CloneForAuthentication(_profile);
            probe.Authentication = AuthenticationMode.PrivateKeyFile;
            probe.PrivateKeyPath = generated.RelativePrivateKeyPath; probe.PrivateKeyPassphrase = passphrase;
            if (conflict.Platform == SshServerPlatform.Windows) await Task.Delay(750, token);
            RequireConflictTarget(conflict, false);
            await _session.Tunnel.VerifyAuthenticationAsync(probe, _log, token);
            newVerified = true;
            // Password access must still work immediately before revoking the old entry.
            await VerifyPasswordAsync(password, token);
            token.ThrowIfCancellationRequested();
            RequireConflictTarget(conflict, false);
            _log(ConflictUi("Новый ключ проверен. Заменяем только прежнюю запись этого профиля.",
                "The new key was verified. Replacing only this profile's previous entry."));
            // Do not interrupt the short commit in the middle of rewriting authorized_keys.
            var result = await RunConflictMutationAsync(conflict, "commit", transaction, pendingLine, finalLine,
                Read(prepared, "KEY_STAMP"), CancellationToken.None);
            committed = Read(result, "KEY_STATE") == "COMMITTED";
            if (!committed) throw new InvalidOperationException("Key replacement was not confirmed.");
        }
        catch (Exception ex)
        {
            failure = ex;
            try
            {
                RequireConflictTarget(conflict, false);
                using (var recovery = new CancellationTokenSource(TimeSpan.FromSeconds(60)))
                {
                    var state = await RunConflictMutationAsync(conflict, "abort", transaction, pendingLine, finalLine, "", recovery.Token);
                    // A reply may have been lost after a successful commit. Never revoke that new key blindly.
                    committed = newVerified && Read(state, "KEY_STATE") == "COMMITTED";
                    if (Read(state, "KEY_STATE") == "ABORTED")
                    {
                        if(!useProfileKey)TryDeleteGeneratedKey(generated.AbsolutePrivateKeyPath);
                        _log(ConflictUi("Замена отменена: прежняя запись сохранена, временный новый ключ удалён.",
                            "Replacement aborted: the previous entry was preserved and the temporary key removed."));
                    }
                }
            }
            catch (Exception recoveryError)
            {
                _log(ConflictUi("Состояние замены не подтверждено. Файлы нового ключа сохранены: ",
                    "Replacement state is unconfirmed. New key files were preserved: ") + generated.RelativePrivateKeyPath);
                _log(ConflictUi("Причина остановки восстановления: ", "Recovery stopped: ") + recoveryError.Message);
            }
        }
        if (!committed)
            throw new InvalidOperationException(ConflictUi(
                "Замена ключа не завершена или её результат не подтверждён. Парольная политика не изменялась. Сведения для проверки: ",
                "Replacement failed or its result is unconfirmed. Password policy was not changed. Recovery information: ") +
                recoveryPath + "\n" + failure?.Message, failure);

        // Only a verified, committed replacement may become the profile's current key.
        KnownInstallationCleanupService.ClearBinding(_profile, password);
        _profile.Authentication = AuthenticationMode.PrivateKeyFile;
        _profile.PrivateKeyPath = generated.RelativePrivateKeyPath; _profile.PrivateKeyPassphrase = passphrase;
        _profile.SshKeyId = ""; _profile.SshPassword = password;
        _profile.ManagedSshAccess = new ManagedSshAccessState
        {
            ServerPlatform = conflict.Platform.ToString(), KeyTag = conflict.Tag, KeyFingerprint = generated.Fingerprint,
            AuthorizedKeysPath = conflict.Target, AuthorizedKeysBackupPath = backup, AuthorizedKeysFileCreated = false,
            PreviousAuthentication = AuthenticationMode.Password, PreviousPrivateKeyPath = "",
            PasswordAuthenticationEnabled = true, LastChangedUtc = DateTime.UtcNow
        };
        _session.UpdateProfile(_profile);
        return new ManagedKeyReplacementResult
        {
            Fingerprint = generated.Fingerprint, BackupPath = backup, RecoveryRecordPath = recoveryPath
        };
    }

    private Task<Dictionary<string, string>> RunConflictMutationAsync(ManagedKeyConflict conflict, string mode,
        string transaction, string pendingLine, string finalLine, string stamp, CancellationToken token)
    {
        RequireConflictTarget(conflict, false);
        string command;
        if (conflict.Platform == SshServerPlatform.Windows)
        {
            var variables = "$tag=D(" + PowerShellLiteral(ToBase64(conflict.Tag)) + ");$expectedTarget=D(" +
                PowerShellLiteral(ToBase64(conflict.Target)) + ");$oldLine=D(" + PowerShellLiteral(ToBase64(conflict.Line)) +
                ");$pendingLine=D(" + PowerShellLiteral(ToBase64(pendingLine)) + ");$finalLine=D(" +
                PowerShellLiteral(ToBase64(finalLine)) + ");$expectedStamp=" + PowerShellLiteral(stamp) +
                ";$transaction=" + PowerShellLiteral(transaction) + ";$mode=" + PowerShellLiteral(mode) + "\n";
            var script = ConflictWindowsCommon + variables + ConflictWindowsMutate;
            command = EncodePowerShell(mode is "prepare" or "commit" ? GuardWindowsKeyWrite(script) : script);
        }
        else
        {
            var variables = "tag=" + ShellQuote(conflict.Tag) + "\nexpected_target=" + ShellQuote(conflict.Target) +
                "\nold_line=" + ShellQuote(conflict.Line) + "\npending_line=" + ShellQuote(pendingLine) +
                "\nfinal_line=" + ShellQuote(finalLine) + "\nexpected_stamp=" + ShellQuote(stamp) +
                "\ntransaction=" + ShellQuote(transaction) + "\nmode=" + ShellQuote(mode) + "\n";
            var guard = mode is "prepare" or "commit" ? GuardUnixKeyWrite : "";
            command = "sh -lc " + ShellQuote(guard + "target="+ShellQuote(conflict.Target)+"\n"+variables + ConflictUnixCommon + ConflictUnixMutate);
        }
        return RunMarkedAsync(command, token);
    }

    private static readonly string ConflictWindowsCommon = WindowsServerContext + @"$ErrorActionPreference='Stop'
function D([string]$s){[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s))}
function B([string]$s){[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s))}
function Hash([byte[]]$bytes){$sha=[Security.Cryptography.SHA256]::Create();try{([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}}
function SafePath([string]$path){$p=[IO.Path]::GetFullPath($path);while($p){if(([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'KEY_REPLACEMENT_REPARSE_POINT'};$parent=[IO.Directory]::GetParent($p);if($null -eq $parent){break};$p=$parent.FullName}}
if($adminFile){throw 'Shared administrators_authorized_keys cannot isolate an FSRDP key by account'}
function ReadBytes($stream){if($stream.Length -gt 262144){throw 'KEY_FILE_TOO_LARGE'};$bytes=New-Object byte[] ([int]$stream.Length);$offset=0;while($offset -lt $bytes.Length){$n=$stream.Read($bytes,$offset,$bytes.Length-$offset);if($n -le 0){throw 'KEY_FILE_READ_FAILED'};$offset+=$n};return ,$bytes}
function CountLine([string]$value){return @($lines | Where-Object {[string]::Equals($_,$value,[StringComparison]::Ordinal)}).Count}
function CountTag([string]$value){return @($lines | Where-Object { @($_.Trim() -split '\s+') -ccontains $value }).Count}
function ChangeLine([string]$source,[string]$line,[string]$replacement,[bool]$remove){
    $match=[Regex]::Match($source,'(?m)^'+[Regex]::Escape($line)+'(\r?\n|$)')
    if(!$match.Success){throw 'KEY_LINE_CHANGED'}
    $insert='';if(!$remove){$insert=$replacement+$match.Groups[1].Value}
    return $source.Substring(0,$match.Index)+$insert+$source.Substring($match.Index+$match.Length)
}
if(!$target){throw 'The effective AuthorizedKeysFile is unknown'}
SafePath $target
$encoding=New-Object Text.UTF8Encoding($false,$true)
";

    private const string ConflictWindowsInspect = @"$stream=[IO.File]::Open($target,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try{
    [byte[]]$bytes=ReadBytes $stream
    $text=$encoding.GetString($bytes);$lines=@([Regex]::Split($text,'\r?\n'))
    $marked=@($lines | Where-Object { @($_.Trim() -split '\s+') -ccontains $tag })
    if($marked.Count -ne 1){throw 'KEY_CONFLICT_NOT_UNIQUE'}
    Write-Output ('__FSRDP_KEY_TARGET64__='+(B $target))
    Write-Output ('__FSRDP_KEY_LINE64__='+(B $marked[0]))
    Write-Output ('__FSRDP_KEY_STAMP__='+(Hash $bytes))
}finally{$stream.Dispose()}
";

    private const string ConflictWindowsMutate = @"if(![string]::Equals([IO.Path]::GetFullPath($target),[IO.Path]::GetFullPath($expectedTarget),[StringComparison]::OrdinalIgnoreCase)){throw 'KEY_TARGET_CHANGED'}
$backup=$target+'.fsrdp-replace-'+$transaction+'.bak'
$originalAcl=[IO.File]::GetAccessControl($target)
$stream=[IO.File]::Open($target,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
try{
    [byte[]]$bytes=ReadBytes $stream
    $text=$encoding.GetString($bytes);$lines=@([Regex]::Split($text,'\r?\n'))
    $oldCount=CountLine $oldLine;$pendingCount=CountLine $pendingLine;$finalCount=CountLine $finalLine
    $blob=($pendingLine -split '\s+')[1]
    $newCount=@($lines | Where-Object { @($_.Trim() -split '\s+') -ccontains $blob }).Count
    $tagCount=CountTag $tag
    $outputText=$text;$state=''
    if($mode -eq 'prepare'){
        if((Hash $bytes) -cne $expectedStamp -or $oldCount -ne 1 -or $tagCount -ne 1 -or $newCount -ne 0){throw 'KEY_FILE_CHANGED'}
        $copy=[IO.File]::Open($backup,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$copy.Write($bytes,0,$bytes.Length);$copy.Flush()}finally{$copy.Dispose()}
        [IO.File]::SetAccessControl($backup,$originalAcl)
        $ending=[string][char]10;if($text.Contains(([string][char]13)+[char]10)){$ending=([string][char]13)+[char]10}
        if($outputText.Length -gt 0 -and !$outputText.EndsWith([string][char]10)){$outputText+=$ending}
        $outputText+=$pendingLine+$ending;$state='PREPARED'
    }elseif($mode -eq 'commit'){
        if((Hash $bytes) -cne $expectedStamp -or $oldCount -ne 1 -or $pendingCount -ne 1 -or $tagCount -ne 1 -or $newCount -ne 1){throw 'KEY_FILE_CHANGED'}
        $outputText=ChangeLine $text $oldLine '' $true
        $outputText=ChangeLine $outputText $pendingLine $finalLine $false
        $state='COMMITTED'
    }elseif($mode -eq 'abort'){
        if($oldCount -eq 0 -and $pendingCount -eq 0 -and $finalCount -eq 1 -and $tagCount -eq 1 -and $newCount -eq 1){$state='COMMITTED'}
        elseif($oldCount -eq 1 -and $pendingCount -eq 1 -and $tagCount -eq 1 -and $newCount -eq 1){$outputText=ChangeLine $text $pendingLine '' $true;$state='ABORTED'}
        elseif($oldCount -eq 1 -and $pendingCount -eq 0 -and $newCount -eq 0 -and $tagCount -eq 1){$state='ABORTED'}
        else{throw 'KEY_REPLACEMENT_STATE_UNCERTAIN'}
    }else{throw 'INVALID_KEY_REPLACEMENT_OPERATION'}
    [byte[]]$output=$encoding.GetBytes($outputText)
    if(![string]::Equals($text,$outputText,[StringComparison]::Ordinal)){
        try{$stream.Position=0;$stream.Write($output,0,$output.Length);$stream.SetLength($output.Length);$stream.Flush()}
        catch{try{$stream.Position=0;$stream.Write($bytes,0,$bytes.Length);$stream.SetLength($bytes.Length);$stream.Flush()}catch{};throw}
    }
    Write-Output ('__FSRDP_KEY_STATE__='+$state)
    Write-Output ('__FSRDP_KEY_STAMP__='+(Hash $output))
    Write-Output ('__FSRDP_KEY_BACKUP64__='+(B $backup))
}finally{$stream.Dispose()}
";

    private const string ConflictUnixCommon = @"set -eu
umask 077
dir=$(dirname ""$target"")
[ ! -L ""$HOME"" ] && [ ! -L ""$dir"" ] && [ ! -L ""$target"" ] && [ -f ""$target"" ] || { echo 'KEY_REPLACEMENT_UNSAFE_PATH' >&2; exit 81; }
[ ""$(stat -c %u ""$target"")"" = ""$(id -u)"" ] || { echo 'KEY_FILE_OWNER_MISMATCH' >&2; exit 81; }
[ ""$(wc -c < ""$target"")"" -le 262144 ] || { echo 'KEY_FILE_TOO_LARGE' >&2; exit 81; }
hash_file(){ sha256sum < ""$target"" | cut -d ' ' -f 1; }
count_line(){ awk -v value=""$1"" '{line=$0;sub(/\r$/,"""",line);if(line==value)n++}END{print n+0}' ""$target""; }
count_field(){ awk -v value=""$1"" '{for(i=1;i<=NF;i++){p=$i;sub(/\r$/,"""",p);if(p==value){n++;break}}}END{print n+0}' ""$target""; }
";

    private const string ConflictUnixInspect = @"[ ""$(count_field ""$tag"")"" = 1 ] || { echo 'KEY_CONFLICT_NOT_UNIQUE' >&2; exit 81; }
line=$(awk -v tag=""$tag"" '{for(i=1;i<=NF;i++){p=$i;sub(/\r$/,"""",p);if(p==tag){sub(/\r$/,"""");print;break}}}' ""$target"")
printf '__FSRDP_KEY_TARGET64__=';printf '%s' ""$target"" | base64 | tr -d '\r\n';printf '\n'
printf '__FSRDP_KEY_LINE64__=';printf '%s' ""$line"" | base64 | tr -d '\r\n';printf '\n'
printf '__FSRDP_KEY_STAMP__=%s\n' ""$(hash_file)""
";

    private const string ConflictUnixMutate = @"[ ""$target"" = ""$expected_target"" ] || { echo 'KEY_TARGET_CHANGED' >&2; exit 81; }
lock=""$dir/.fsrdp-key-operation.lock""
[ ! -L ""$lock"" ] || { echo 'KEY_REPLACEMENT_UNSAFE_LOCK' >&2; exit 81; }
exec 9>""$lock""
flock -w 5 9 || { echo 'KEY_FILE_BUSY' >&2; exit 81; }
[ ! -L ""$target"" ] && [ -f ""$target"" ] || exit 81
before=$(hash_file)
old_count=$(count_line ""$old_line"");pending_count=$(count_line ""$pending_line"");final_count=$(count_line ""$final_line"")
blob=$(printf '%s\n' ""$pending_line"" | awk '{print $2}')
new_count=$(count_field ""$blob"");tag_count=$(count_field ""$tag"")
backup=""$target.fsrdp-replace-$transaction.bak""
tmp=''
trap '[ -z ""$tmp"" ] || rm -f -- ""$tmp""' EXIT
make_tmp(){ tmp=$(mktemp ""$dir/.fsrdp-key-replacement.XXXXXXXX"");chmod --reference=""$target"" ""$tmp"";chgrp --reference=""$target"" ""$tmp""; }
case ""$mode"" in
prepare)
    [ ""$before"" = ""$expected_stamp"" ] && [ ""$old_count"" = 1 ] && [ ""$tag_count"" = 1 ] && [ ""$new_count"" = 0 ] || { echo 'KEY_FILE_CHANGED' >&2; exit 82; }
    [ ! -e ""$backup"" ] && [ ! -L ""$backup"" ] || exit 82
    cp -p -- ""$target"" ""$backup""
    make_tmp
    cat -- ""$target"" > ""$tmp""
    printf '\n%s\n' ""$pending_line"" >> ""$tmp""
    state=PREPARED
    ;;
commit)
    [ ""$before"" = ""$expected_stamp"" ] && [ ""$old_count"" = 1 ] && [ ""$tag_count"" = 1 ] && [ ""$pending_count"" = 1 ] && [ ""$new_count"" = 1 ] || { echo 'KEY_FILE_CHANGED' >&2; exit 82; }
    make_tmp
    awk -v old=""$old_line"" -v pending=""$pending_line"" -v final=""$final_line"" '{line=$0;sub(/\r$/,"""",line);if(line==old)next;if(line==pending){print final}else{print}}' ""$target"" > ""$tmp""
    state=COMMITTED
    ;;
abort)
    if [ ""$old_count"" = 0 ] && [ ""$pending_count"" = 0 ] && [ ""$final_count"" = 1 ] && [ ""$new_count"" = 1 ] && [ ""$tag_count"" = 1 ]; then
        state=COMMITTED
    elif [ ""$old_count"" = 1 ] && [ ""$pending_count"" = 1 ] && [ ""$new_count"" = 1 ] && [ ""$tag_count"" = 1 ]; then
        make_tmp
        awk -v pending=""$pending_line"" '{line=$0;sub(/\r$/,"""",line);if(line!=pending)print}' ""$target"" > ""$tmp""
        state=ABORTED
    elif [ ""$old_count"" = 1 ] && [ ""$pending_count"" = 0 ] && [ ""$new_count"" = 0 ] && [ ""$tag_count"" = 1 ]; then
        state=ABORTED
    else
        echo 'KEY_REPLACEMENT_STATE_UNCERTAIN' >&2;exit 83
    fi
    ;;
*) exit 81 ;;
esac
if [ -n ""$tmp"" ]; then
    [ ! -L ""$target"" ] && [ ""$before"" = ""$(hash_file)"" ] || { echo 'KEY_FILE_CHANGED' >&2; exit 83; }
    mv -f -- ""$tmp"" ""$target""
    tmp=''
fi
printf '__FSRDP_KEY_STATE__=%s\n__FSRDP_KEY_STAMP__=%s\n' ""$state"" ""$(hash_file)""
printf '__FSRDP_KEY_BACKUP64__=';printf '%s' ""$backup"" | base64 | tr -d '\r\n';printf '\n'
";
}
