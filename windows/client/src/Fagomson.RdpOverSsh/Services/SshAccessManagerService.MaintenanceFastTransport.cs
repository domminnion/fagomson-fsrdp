using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace Fagomson.RdpOverSsh.Services;

public sealed partial class SshAccessManagerService
{
    internal bool UseFastMaintenanceTransport { get; set; }

    private async Task<Dictionary<string, string>> RunMaintenancePowerShellTransportAsync(
        string wrappedScript, CancellationToken token)
    {
        var bytes = Encoding.UTF8.GetBytes(wrappedScript);
        var rawCommand = MaintenanceEncodedCommand(wrappedScript);
        var command = rawCommand;
        var payload = "";
        var digest = "";
        var decoder = "";
        var transport = "direct-closed-input";
        if (rawCommand.Length > SafeWindowsCommandLength)
        {
            using (var compressed = new MemoryStream())
            {
                using (var gzip = new GZipStream(compressed, CompressionMode.Compress, true))
                    gzip.Write(bytes, 0, bytes.Length);
                payload = Convert.ToBase64String(compressed.ToArray());
            }
            using (var sha = SHA256.Create())
                digest = BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
            decoder = MaintenanceInflateScript(bytes.Length, digest);
            command = MaintenanceEncodedCommand(MaintenanceGuard("$p='" + payload + "';" + decoder));
            transport = command.Length <= SafeWindowsCommandLength ? "gzip-direct" : "gzip-chunked";
        }

        using var trace = ClientDiagnostics.Begin("maintenance.powershell",
            "transport", transport, "script_bytes", bytes.Length,
            "original_command_chars", rawCommand.Length, "payload_chars", payload.Length,
            "closed_stdin", true, "sha256", digest);
        var commands = 0;
        var created = false;
        var executionStarted = false;
        var remoteFileName = "fsrdp-maint-" + Guid.NewGuid().ToString("N") + ".gz.b64";
        var path = "(Join-Path $env:TEMP '" + remoteFileName + "')";
        try
        {
            token.ThrowIfCancellationRequested();
            if (command.Length <= SafeWindowsCommandLength)
            {
                executionStarted = true;
                trace.Note("dispatch", "command_chars", command.Length);
                commands++;
                var result = await _session.Tunnel.ExecuteCommandAsync(command, TimeSpan.FromSeconds(35), token);
                return ParseMarkedCommandResult(result.Output, result.Error, result.Success, result.ExitStatus.ToString());
            }

            _log(LocalizationService.IsEnglish
                ? "Sending compressed maintenance commands over SSH."
                : "Передаём сжатые команды обслуживания через SSH.");
            for (var offset = 0; offset < payload.Length; offset += PowerShellTransferChunkLength)
            {
                token.ThrowIfCancellationRequested();
                var chunk = payload.Substring(offset, Math.Min(PowerShellTransferChunkLength, payload.Length - offset));
                var number = offset / PowerShellTransferChunkLength + 1;
                // The first write also creates the file, saving a separate process.
                var write = offset == 0 ? "WriteAllText" : "AppendAllText";
                var body = "[IO.File]::" + write + "(" + path + ",'" + chunk + "',[Text.Encoding]::ASCII);" +
                    "[Console]::WriteLine('__FSRDP_TRANSFER_CHUNK__=" + number + "');";
                var partCommand = MaintenanceEncodedCommand(MaintenanceGuard(body));
                if (partCommand.Length > SafeWindowsCommandLength)
                    throw new InvalidOperationException("The compressed transfer command exceeds the safe Windows command length.");
                created = true;
                commands++;
                var result = await _session.Tunnel.ExecuteCommandAsync(partCommand, TimeSpan.FromSeconds(15), token);
                var values = ParseMarkedCommandResult(result.Output, result.Error, result.Success, result.ExitStatus.ToString());
                if (Read(values, "TRANSFER_CHUNK") != number.ToString())
                    throw new InvalidOperationException("The server did not acknowledge the compressed command block.");
                trace.Note("chunk", "number", number, "payload_chars", chunk.Length, "command_chars", partCommand.Length);
            }

            // Once execution is dispatched, remote finally owns cleanup. A timeout
            // must not trigger a second execution or remove a file still in use.
            var runner = "$f=" + path + ";try{$p=[IO.File]::ReadAllText($f,[Text.Encoding]::ASCII);" +
                decoder + "}finally{Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue}";
            var runnerCommand = MaintenanceEncodedCommand(MaintenanceGuard(runner));
            if (runnerCommand.Length > SafeWindowsCommandLength)
                throw new InvalidOperationException("The compressed runner exceeds the safe Windows command length.");
            token.ThrowIfCancellationRequested();
            executionStarted = true;
            trace.Note("dispatch", "command_chars", runnerCommand.Length);
            commands++;
            var executed = await _session.Tunnel.ExecuteCommandAsync(runnerCommand, TimeSpan.FromSeconds(35), token);
            return ParseMarkedCommandResult(executed.Output, executed.Error, executed.Success, executed.ExitStatus.ToString());
        }
        catch (Exception ex)
        {
            trace.Failure(ex);
            throw;
        }
        finally
        {
            if (created && !executionStarted)
            {
                try
                {
                    var cleanup = MaintenanceEncodedCommand(
                        "Remove-Item -LiteralPath " + path + " -Force -ErrorAction SilentlyContinue");
                    commands++;
                    await _session.Tunnel.ExecuteCommandAsync(cleanup, TimeSpan.FromSeconds(8), CancellationToken.None);
                }
                catch (Exception ex) { trace.Failure(ex); }
            }
            trace.Note("transfer-summary", "commands", commands, "transport", transport,
                "script_bytes", bytes.Length, "payload_chars", payload.Length, "execution_dispatched", executionStarted);
        }
    }

    private static string MaintenanceEncodedCommand(string script) =>
        "cmd.exe /d /s /c \"powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand " +
        Convert.ToBase64String(Encoding.Unicode.GetBytes(script)) + " < NUL\"";

    private static string MaintenanceGuard(string body) =>
        "$ErrorActionPreference='Stop';try{" + body + "\n}catch{" +
        "[Console]::WriteLine('__FSRDP_ERROR64__='+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_.Exception.Message)));exit 1}";

    private static string MaintenanceInflateScript(int expectedBytes, string expectedHash) =>
        // Only APIs available in PowerShell 2.0 / CLR 2.0 are used remotely.
        // Close/Clear avoid the old runtime's explicit IDisposable methods.
        "$m=New-Object IO.MemoryStream;$g=$null;$r=$null;" +
        "try{$b=[Convert]::FromBase64String($p);$m.Write($b,0,$b.Length);$m.Position=0;" +
        "$g=New-Object IO.Compression.GZipStream($m,[IO.Compression.CompressionMode]::Decompress);" +
        "$r=New-Object IO.StreamReader($g,[Text.Encoding]::UTF8);$source=$r.ReadToEnd()}" +
        "finally{try{if($null -ne $r){$r.Close()}}finally{try{if($null -ne $g){$g.Close()}}finally{$m.Close()}}};" +
        "$b=[Text.Encoding]::UTF8.GetBytes($source);$h=[Security.Cryptography.SHA256]::Create();" +
        "try{$actual=[BitConverter]::ToString($h.ComputeHash($b)).Replace('-','').ToLowerInvariant()}finally{$h.Clear()};" +
        "if($b.Length -ne " + expectedBytes + " -or $actual -ne '" + expectedHash + "'){throw 'Transferred commands failed integrity verification.'};" +
        "& ([ScriptBlock]::Create($source));";
}
