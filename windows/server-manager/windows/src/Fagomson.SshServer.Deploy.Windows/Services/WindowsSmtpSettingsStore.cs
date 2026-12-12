using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed class WindowsSmtpSettings
{
    public string Host { get; set; } = string.Empty;
    public int Port { get; set; } = 587;
    public bool ImplicitTls { get; set; }
    public string Sender { get; set; } = string.Empty;
    public bool Authenticate { get; set; } = true;
    public string UserName { get; set; } = string.Empty;
    public bool RememberPassword { get; set; }
    public string ProtectedPassword { get; set; } = string.Empty;
}

internal static class WindowsSmtpSettingsStore
{
    private static readonly string DirectoryPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Fagomson", "SSHServerManager");
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Fagomson.SSHServerManager.SMTP.v1");
    private static readonly object SessionSync = new();
    private static string _sessionEndpoint = "", _sessionProtectedPassword = "";
    private static string Endpoint(WindowsSmtpSettings s) => s.Host.ToUpperInvariant() + "|" + s.Port + "|" + s.ImplicitTls + "|" + s.UserName + "|" + s.Authenticate;

    public static WindowsSmtpSettings Load(out string password, out bool passwordUnavailable)
    {
        password = string.Empty;
        passwordUnavailable = false;
        var path = Path.Combine(DirectoryPath, "smtp.json");
        if (!File.Exists(path)) return new WindowsSmtpSettings();
        var settings = JsonSerializer.Deserialize<WindowsSmtpSettings>(File.ReadAllText(path))
            ?? new WindowsSmtpSettings();
        if (settings.RememberPassword && settings.ProtectedPassword.Length > 0)
        {
            byte[]? clear = null;
            try
            {
                clear = ProtectedData.Unprotect(Convert.FromBase64String(settings.ProtectedPassword),
                    Entropy, DataProtectionScope.CurrentUser);
                password = Encoding.UTF8.GetString(clear);
            }
            catch
            {
                settings.RememberPassword = false;
                settings.ProtectedPassword = string.Empty;
                passwordUnavailable = true;
            }
            finally { if (clear is not null) CryptographicOperations.ZeroMemory(clear); }
        }
        lock (SessionSync)
        {
            if (password.Length == 0 && _sessionEndpoint == Endpoint(settings) && _sessionProtectedPassword.Length > 0)
            {
                byte[]? clear = null;
                try
                {
                    clear = ProtectedData.Unprotect(Convert.FromBase64String(_sessionProtectedPassword), Entropy, DataProtectionScope.CurrentUser);
                    password = Encoding.UTF8.GetString(clear);
                    passwordUnavailable = false;
                }
                catch { passwordUnavailable = true; }
                finally { if (clear is not null) CryptographicOperations.ZeroMemory(clear); }
            }
        }
        return settings;
    }

    public static void Save(WindowsSmtpSettings settings, string password)
    {
        settings.ProtectedPassword = string.Empty;
        if (settings.RememberPassword && settings.Authenticate)
        {
            var clear = Encoding.UTF8.GetBytes(password);
            try
            {
                settings.ProtectedPassword = Convert.ToBase64String(
                    ProtectedData.Protect(clear, Entropy, DataProtectionScope.CurrentUser));
            }
            finally { CryptographicOperations.ZeroMemory(clear); }
        }
        else settings.RememberPassword = false;
        Directory.CreateDirectory(DirectoryPath);
        var path = Path.Combine(DirectoryPath, "smtp.json");
        var temporary = Path.Combine(DirectoryPath, "smtp-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            File.WriteAllText(temporary, JsonSerializer.Serialize(settings,
                new JsonSerializerOptions { WriteIndented = true }), new UTF8Encoding(false));
            File.Move(temporary, path, true);
            lock (SessionSync)
            {
                _sessionEndpoint = Endpoint(settings);
                _sessionProtectedPassword = "";
                if (settings.Authenticate && password.Length > 0)
                {
                    var clear = Encoding.UTF8.GetBytes(password);
                    try { _sessionProtectedPassword = Convert.ToBase64String(ProtectedData.Protect(clear, Entropy, DataProtectionScope.CurrentUser)); }
                    finally { CryptographicOperations.ZeroMemory(clear); }
                }
            }
        }
        finally
        {
            try { if (File.Exists(temporary)) File.Delete(temporary); } catch { }
        }
    }
}
