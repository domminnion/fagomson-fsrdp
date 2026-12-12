using System.Security.Cryptography;
using System.Text;

namespace Fagomson.RdpOverSsh.Services;

public sealed partial class SshAccessManagerService
{
    private async Task<Dictionary<string, string>> MaintenanceRootChunkedAsync(
        string script, CancellationToken token, TimeSpan? timeout)
    {
        var bytes = Encoding.UTF8.GetBytes(script);
        var encoded = Convert.ToBase64String(bytes);
        string digest;
        using (var sha = SHA256.Create())
            digest = BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();

        const int chunkSize = 3072;
        var directory = "/tmp/fsrdp-command-" + Guid.NewGuid().ToString("N");
        var partPath = directory + "/payload.b64";
        var scriptPath = directory + "/payload.sh";
        var dir = ShellQuote(directory);
        var part = ShellQuote(partPath);
        var payload = ShellQuote(scriptPath);
        var cleanup = "rm -f -- " + part + " " + payload + "; rmdir -- " + dir + " 2>/dev/null || :";
        var created = false;
        var executionStarted = false;
        using var trace = ClientDiagnostics.Begin("maintenance.script-transfer",
            "script_bytes", bytes.Length, "chunks", (encoded.Length + chunkSize - 1) / chunkSize,
            "sha256", digest);
        try
        {
            token.ThrowIfCancellationRequested();
            await MaintenanceRootAsync(
                "umask 077; mkdir -- " + dir + " || exit $?; " +
                "if ! : > " + part + "; then rmdir -- " + dir + "; exit 1; fi; " +
                "printf '__FSRDP_TRANSFER_READY__=1\\n'", token, TimeSpan.FromSeconds(15));
            created = true;

            for (var offset = 0; offset < encoded.Length; offset += chunkSize)
            {
                token.ThrowIfCancellationRequested();
                var chunk = encoded.Substring(offset, Math.Min(chunkSize, encoded.Length - offset));
                await MaintenanceRootAsync(
                    "test -d " + dir + " && test ! -L " + dir + " && test -f " + part +
                    " && test ! -L " + part + " || exit 1; " +
                    "printf '%s' " + ShellQuote(chunk) + " >> " + part + " || exit $?; " +
                    "printf '__FSRDP_TRANSFER_CHUNK__=1\\n'", token, TimeSpan.FromSeconds(15));
                trace.Note("chunk", "number", offset / chunkSize + 1, "encoded_chars", chunk.Length);
            }

            // The remote shell owns cleanup once execution is dispatched. A local timeout
            // must not delete a script that the remote shell may still be reading.
            var execute = "set -e\numask 077\ntrap " + ShellQuote(cleanup) + " EXIT\n" +
                "base64 -d < " + part + " > " + payload + "\n" +
                "printf '%s\\n' " + ShellQuote(digest + "  " + scriptPath) +
                " | sha256sum -c --status\n" +
                "printf '__FSRDP_TRANSFER_SHA256__=%s\\n' " + ShellQuote(digest) + "\n" +
                "/bin/sh " + payload + "\n";
            token.ThrowIfCancellationRequested();
            executionStarted = true;
            trace.Note("execute", "script_bytes", bytes.Length);
            return await MaintenanceRootAsync(execute, token, timeout);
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
                    await MaintenanceRootAsync(cleanup + "\nprintf '__FSRDP_TRANSFER_CLEANED__=1\\n'",
                        CancellationToken.None, TimeSpan.FromSeconds(10));
                }
                catch (Exception ex)
                {
                    trace.Failure(ex);
                }
            }
        }
    }
}
