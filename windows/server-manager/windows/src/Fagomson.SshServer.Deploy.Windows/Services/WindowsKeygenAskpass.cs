using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// No DPAPI dependency: public-key SSH logons may not have a usable DPAPI master key.
// The environment contains only a short-lived pipe capability, never the passphrase.
internal static class WindowsKeygenAskpass
{
    private const string ModeVariable = "FSRDP_KEYGEN_ASKPASS_MODE";
    private const string PayloadVariable = "FSRDP_KEYGEN_ASKPASS_PAYLOAD";
    private static readonly UTF8Encoding Utf8 = new(false, true);

    public static void Configure(ProcessStartInfo startInfo, string passphrase)
    {
        var executable = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(executable) ||
            !executable.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
            Path.GetFileName(executable).Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Для защищённого ввода пароля ключа нужен собранный EXE менеджера.");
        var password = Utf8.GetBytes(passphrase);
        if (password.Length is < 1 or > 512 || password.Any(value => value is 10 or 13))
        {
            CryptographicOperations.ZeroMemory(password);
            throw new ArgumentException("Недопустимый пароль SSH-ключа.");
        }
        var nonce = RandomNumberGenerator.GetBytes(32);
        var name = "FSRDP.Keygen." + Guid.NewGuid().ToString("N");
        NamedPipeServerStream pipe;
        try
        {
            // CurrentUserOnly also requires the same elevation on Windows.
            pipe = new NamedPipeServerStream(name, PipeDirection.InOut, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(password);
            CryptographicOperations.ZeroMemory(nonce);
            throw;
        }
        var capability = Environment.ProcessId + "|" + name + "|" + Convert.ToBase64String(nonce);
        startInfo.Environment[ModeVariable] = "pipe2";
        startInfo.Environment[PayloadVariable] = capability;
        startInfo.Environment["SSH_ASKPASS"] = executable;
        startInfo.Environment["SSH_ASKPASS_REQUIRE"] = "force";
        startInfo.Environment["DISPLAY"] = "fsrdp-askpass";
        startInfo.Environment.Remove("WAYLAND_DISPLAY");
        // Lifetime is independent of ClearEnvironment: the caller may clear its
        // ProcessStartInfo immediately after starting ssh-keygen.
        _ = ServeAsync(pipe, password, nonce, executable);
    }

    private static async Task ServeAsync(NamedPipeServerStream pipe, byte[] password, byte[] nonce, string executable)
    {
        using (pipe)
        using (var lifetime = new CancellationTokenSource(TimeSpan.FromMinutes(2)))
        {
            try
            {
                // ssh-keygen asks for the new passphrase and its confirmation.
                for (var attempt = 0; attempt < 2; attempt++)
                {
                    await pipe.WaitForConnectionAsync(lifetime.Token).ConfigureAwait(false);
                    using var request = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
                    request.CancelAfter(TimeSpan.FromSeconds(10));
                    if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid))
                        throw new IOException("Unknown askpass peer.");
                    using var peer = Process.GetProcessById(checked((int)pid));
                    using var self = Process.GetCurrentProcess();
                    if (peer.SessionId != self.SessionId ||
                        !string.Equals(peer.MainModule?.FileName, executable, StringComparison.OrdinalIgnoreCase))
                        throw new IOException("Unexpected askpass peer.");
                    var supplied = new byte[32];
                    try
                    {
                        await pipe.ReadExactlyAsync(supplied.AsMemory(), request.Token).ConfigureAwait(false);
                        if (!CryptographicOperations.FixedTimeEquals(nonce, supplied))
                            throw new IOException("Invalid askpass capability.");
                    }
                    finally { CryptographicOperations.ZeroMemory(supplied); }
                    var header = new byte[4];
                    BinaryPrimitives.WriteInt32LittleEndian(header, password.Length);
                    await pipe.WriteAsync(header.AsMemory(), request.Token).ConfigureAwait(false);
                    await pipe.WriteAsync(password.AsMemory(), request.Token).ConfigureAwait(false);
                    await pipe.FlushAsync(request.Token).ConfigureAwait(false);
                    var ack = new byte[1];
                    await pipe.ReadExactlyAsync(ack.AsMemory(), request.Token).ConfigureAwait(false);
                    if (ack[0] != 1) throw new IOException("Invalid askpass acknowledgement.");
                    pipe.Disconnect();
                }
            }
            catch { /* Helper failure is reported by ssh-keygen. Never log secrets. */ }
            finally
            {
                CryptographicOperations.ZeroMemory(password);
                CryptographicOperations.ZeroMemory(nonce);
            }
        }
    }

    public static void ClearEnvironment(ProcessStartInfo startInfo)
    {
        startInfo.Environment.Remove(ModeVariable);
        startInfo.Environment.Remove(PayloadVariable);
    }

    public static bool TryRun(string[] arguments, out int exitCode)
    {
        exitCode = 1;
        var mode = Environment.GetEnvironmentVariable(ModeVariable);
        if (mode is null) return false;
        var payload = Environment.GetEnvironmentVariable(PayloadVariable);
        Environment.SetEnvironmentVariable(ModeVariable, null);
        Environment.SetEnvironmentVariable(PayloadVariable, null);
        byte[]? nonce = null, password = null;
        try
        {
            if (mode != "pipe2" || arguments.Length != 1 || payload is null || payload.Length > 256) return true;
            var parts = payload.Split('|');
            if (parts.Length != 3 || !int.TryParse(parts[0], out var expectedPid) || expectedPid <= 0 ||
                !parts[1].StartsWith("FSRDP.Keygen.", StringComparison.Ordinal) ||
                parts[1].Length != "FSRDP.Keygen.".Length + 32 ||
                !parts[1]["FSRDP.Keygen.".Length..].All(Uri.IsHexDigit)) return true;
            nonce = Convert.FromBase64String(parts[2]);
            if (nonce.Length != 32) return true;
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            using var pipe = new NamedPipeClientStream(".", parts[1], PipeDirection.InOut,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            pipe.ConnectAsync(10000, timeout.Token).GetAwaiter().GetResult();
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var actualPid) || actualPid != expectedPid)
                return true;
            pipe.WriteAsync(nonce.AsMemory(), timeout.Token).AsTask().GetAwaiter().GetResult();
            pipe.FlushAsync(timeout.Token).GetAwaiter().GetResult();
            var header = new byte[4];
            pipe.ReadExactlyAsync(header.AsMemory(), timeout.Token).AsTask().GetAwaiter().GetResult();
            var count = BinaryPrimitives.ReadInt32LittleEndian(header);
            if (count is < 1 or > 512) return true;
            password = new byte[count];
            pipe.ReadExactlyAsync(password.AsMemory(), timeout.Token).AsTask().GetAwaiter().GetResult();
            _ = Utf8.GetCharCount(password);
            if (password.Any(value => value is 10 or 13)) return true;
            using var output = Console.OpenStandardOutput();
            if (output == Stream.Null) return true;
            output.Write(password);
            output.WriteByte((byte)'\n');
            output.Flush();
            pipe.WriteAsync(new byte[] { 1 }.AsMemory(), timeout.Token).AsTask().GetAwaiter().GetResult();
            pipe.FlushAsync(timeout.Token).GetAwaiter().GetResult();
            exitCode = 0;
        }
        catch { exitCode = 1; }
        finally
        {
            if (nonce is not null) CryptographicOperations.ZeroMemory(nonce);
            if (password is not null) CryptographicOperations.ZeroMemory(password);
        }
        return true;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint processId);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);
}
