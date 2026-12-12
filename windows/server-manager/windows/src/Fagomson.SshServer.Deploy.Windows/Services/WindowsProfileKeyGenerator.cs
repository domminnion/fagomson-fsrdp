using Fagomson.SshServer.Deploy.Core.Localization;
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static class WindowsProfileKeyGenerator
{
    private static readonly UTF8Encoding Utf8 = new(false, true);

    public static void ValidatePassphrase(string passphrase)
    {
        if (passphrase.Any(char.IsControl))
            throw new ArgumentException(DeployLanguage.Text(
                "Пароль ключа не должен содержать переводы строк или управляющие символы.",
                "The key passphrase must not contain line breaks or control characters."));
        int length;
        try { length = Utf8.GetByteCount(passphrase); }
        catch (EncoderFallbackException)
        {
            throw new ArgumentException(DeployLanguage.Text(
                "Пароль ключа содержит некорректный символ Unicode.",
                "The key passphrase contains an invalid Unicode character."));
        }
        if (length > 512)
            throw new ArgumentException(DeployLanguage.Text(
                "Пароль ключа слишком длинный: допустимо до 512 байт UTF-8.",
                "The key passphrase is too long: at most 512 UTF-8 bytes are allowed."));
    }

    public static async Task CreateAsync(string keygenPath, string privateKeyPath, string keyTag,
        string passphrase, CancellationToken cancellationToken, Action<string>? progress = null)
    {
        ValidatePassphrase(passphrase);
        var encrypted = passphrase.Length > 0;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(90));
        var token = deadline.Token;
        var phase = DeployLanguage.Text("Генерация SSH-ключа", "Generating SSH key");
        try
        {
            // Process startup and redirected pipe setup must never block the WPF dispatcher.
            await Task.Run(async () =>
            {
                token.ThrowIfCancellationRequested();
                phase = encrypted
                    ? DeployLanguage.Text("Генерация SSH-ключа с паролем", "Generating passphrase-protected SSH key")
                    : DeployLanguage.Text("Генерация SSH-ключа", "Generating SSH key");
                progress?.Invoke(phase);
                var arguments = new List<string>
                {
                    "-q", "-t", "ed25519", "-a", "64", "-f", privateKeyPath, "-C", keyTag
                };
                if (!encrypted) arguments.AddRange(new[] { "-N", string.Empty });
                await RunAsync(keygenPath, arguments, passphrase, false, token).ConfigureAwait(false);

                token.ThrowIfCancellationRequested();
                RequireProtection(privateKeyPath, encrypted);
                phase = encrypted
                    ? DeployLanguage.Text("Проверка SSH-ключа с паролем", "Verifying passphrase-protected SSH key")
                    : DeployLanguage.Text("Проверка SSH-ключа", "Verifying SSH key");
                progress?.Invoke(phase);
                var publicKey = await RunAsync(keygenPath, new[] { "-y", "-f", privateKeyPath },
                    passphrase, true, token).ConfigureAwait(false);
                token.ThrowIfCancellationRequested();
                if (PublicIdentity(publicKey) != PublicIdentity(File.ReadAllText(privateKeyPath + ".pub")))
                    throw new InvalidDataException(DeployLanguage.Text(
                        "Закрытый и открытый ключи не совпадают. Комплект не выпущен.",
                        "The private and public keys do not match. No package was issued."));
                token.ThrowIfCancellationRequested();
            }, CancellationToken.None).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(DeployLanguage.Text(
                $"Превышено общее время генерации и проверки ключа (90 секунд). Этап: {phase}. Комплект не выпущен.",
                $"Key generation and verification exceeded the overall 90-second limit. Stage: {phase}. No package was issued."));
        }
    }

    private static async Task<string> RunAsync(string fileName, IEnumerable<string> arguments,
        string passphrase, bool captureOutput, CancellationToken token)
    {
        var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = fileName, UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
                StandardOutputEncoding = Utf8, StandardErrorEncoding = Utf8
            }
        };
        Task<string>? outputTask = null;
        Task? errorTask = null;
        Task? exitTask = null;
        var started = false;
        try
        {
            foreach (var argument in arguments) process.StartInfo.ArgumentList.Add(argument);
            WindowsKeygenAskpass.ClearEnvironment(process.StartInfo);
            process.StartInfo.Environment.Remove("SSH_ASKPASS");
            process.StartInfo.Environment.Remove("DISPLAY");
            process.StartInfo.Environment.Remove("WAYLAND_DISPLAY");
            process.StartInfo.Environment["SSH_ASKPASS_REQUIRE"] = "never";
            if (passphrase.Length > 0) WindowsKeygenAskpass.Configure(process.StartInfo, passphrase);
            token.ThrowIfCancellationRequested();
            if (!process.Start())
                throw new InvalidOperationException(DeployLanguage.Text(
                    "Не удалось запустить генератор ключей OpenSSH.", "Could not start the OpenSSH key generator."));
            started = true;
            process.StandardInput.Close();
            // Reads run off the dispatcher and are bounded by the same operation deadline.
            outputTask = Task.Run(() => ReadOutputAsync(process.StandardOutput, captureOutput));
            errorTask = Task.Run(() => process.StandardError.BaseStream.CopyToAsync(Stream.Null));
            ObserveFailure(outputTask);
            ObserveFailure(errorTask);
            exitTask = process.WaitForExitAsync(token);
            ObserveFailure(exitTask);
            await exitTask.WaitAsync(token).ConfigureAwait(false);
            await Task.WhenAll(outputTask, errorTask).WaitAsync(token).ConfigureAwait(false);
            if (process.ExitCode != 0)
                throw new InvalidOperationException(DeployLanguage.Text(
                    $"OpenSSH не смог создать или открыть ключ (код {process.ExitCode}). Комплект не выпущен; пароль ключа не записывался в журнал.",
                    $"OpenSSH could not create or unlock the key (exit {process.ExitCode}). No package was issued; the passphrase was not logged."));
            return await outputTask.ConfigureAwait(false);
        }
        finally
        {
            WindowsKeygenAskpass.ClearEnvironment(process.StartInfo);
            // Do not wait indefinitely for a failed child's pipes or shutdown.
            var cleanup = Task.Run(async () =>
            {
                try
                {
                    if (started)
                    {
                        try
                        {
                            if (!process.HasExited)
                            {
                                try { process.Kill(entireProcessTree: true); }
                                catch { try { if (!process.HasExited) process.Kill(); } catch { } }
                            }
                            await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                        }
                        catch { }
                    }
                }
                finally
                {
                    try { process.Dispose(); } catch { }
                }
            });
            ObserveFailure(cleanup);
            try { await cleanup.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false); }
            catch { }
        }
    }

    private static async Task<string> ReadOutputAsync(StreamReader reader, bool capture)
    {
        var buffer = new char[1024];
        var output = capture ? new StringBuilder() : null;
        try
        {
            int count;
            while ((count = await reader.ReadAsync(buffer.AsMemory()).ConfigureAwait(false)) > 0)
            {
                if (output is null) continue;
                if (output.Length + count > 4096)
                    throw new InvalidDataException("Unexpected OpenSSH key output size.");
                output.Append(buffer, 0, count);
            }
            return output?.ToString() ?? string.Empty;
        }
        finally { Array.Clear(buffer, 0, buffer.Length); }
    }

    private static void ObserveFailure(Task task)
    {
        _ = task.ContinueWith(completed => { _ = completed.Exception; },
            CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    private static string PublicIdentity(string text)
    {
        var parts = text.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2 || parts[0] != "ssh-ed25519")
            throw new InvalidDataException(DeployLanguage.Text(
                "OpenSSH вернул некорректный открытый ключ.", "OpenSSH returned an invalid public key."));
        return parts[0] + " " + parts[1];
    }

    private static void RequireProtection(string path, bool encrypted)
    {
        var pem = File.ReadAllText(path);
        if (!pem.StartsWith("-----BEGIN OPENSSH PRIVATE KEY-----", StringComparison.Ordinal))
            throw new InvalidDataException("Unexpected OpenSSH private-key format.");
        var body = string.Concat(pem.Split('\n').Where(line => !line.StartsWith("-----", StringComparison.Ordinal)));
        var data = Convert.FromBase64String(body);
        try
        {
            var magic = "openssh-key-v1\0"u8;
            if (!data.AsSpan().StartsWith(magic))
                throw new InvalidDataException("Invalid OpenSSH private-key header.");
            var offset = magic.Length;
            var cipher = ReadString(data, ref offset);
            var kdf = ReadString(data, ref offset);
            var actualEncrypted = cipher != "none" && kdf == "bcrypt";
            if (encrypted ? !actualEncrypted : cipher != "none" || kdf != "none")
                throw new InvalidDataException(DeployLanguage.Text(
                    "OpenSSH не применил выбранную защиту закрытого ключа. Выпуск остановлен; незащищённый комплект не будет выдан.",
                    "OpenSSH did not apply the requested private-key protection. Issuance stopped; no unprotected package will be released."));
        }
        finally { CryptographicOperations.ZeroMemory(data); }
    }

    private static string ReadString(byte[] data, ref int offset)
    {
        if (offset > data.Length - 4) throw new InvalidDataException("Incomplete OpenSSH key header.");
        var length = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(offset, 4));
        offset += 4;
        if (length > 256 || length > data.Length - offset)
            throw new InvalidDataException("Invalid OpenSSH key header field.");
        var value = Encoding.ASCII.GetString(data, offset, (int)length);
        offset += (int)length;
        return value;
    }
}
