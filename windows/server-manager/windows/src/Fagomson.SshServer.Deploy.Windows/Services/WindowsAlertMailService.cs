using Fagomson.SshServer.Deploy.Core.Localization;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
using System.Security.Authentication;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static class WindowsAlertMailService
{
    public static async Task SendAsync(string recipient, string body, int expectedRevision, CancellationToken token)
    {
        var submitted = false;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(90));
        token = deadline.Token;
        string password = "";
        try
        {
            EnsureEnabled(expectedRevision, token);
            var settings = WindowsSmtpSettingsStore.Load(out password, out var unavailable);
            WindowsPackageEmailService.ValidateSmtp(settings);
            if (unavailable || settings.Authenticate && password.Length == 0)
                throw new InvalidOperationException(DeployLanguage.Text(
                    "Пароль SMTP недоступен. Откройте настройки программы.", "SMTP password is unavailable. Open program settings."));
            using var message = new MimeMessage();
            message.From.Add(MailboxAddress.Parse(settings.Sender));
            message.To.Add(MailboxAddress.Parse(recipient));
            message.Subject = DeployLanguage.Text("SSH Manager: события сервера ", "SSH Manager: server events ") + Environment.MachineName;
            message.Body = new TextPart("plain") { Text = body };
            using var smtp = new SmtpClient { Timeout = 60000, CheckCertificateRevocation = true,
                SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 };
            await smtp.ConnectAsync(settings.Host, settings.Port,
                settings.ImplicitTls ? SecureSocketOptions.SslOnConnect : SecureSocketOptions.StartTls, token).ConfigureAwait(false);
            if (!smtp.IsSecure) throw new InvalidOperationException("SMTP TLS is required.");
            if (settings.Authenticate)
            {
                smtp.AuthenticationMechanisms.Remove("XOAUTH2");
                smtp.AuthenticationMechanisms.Remove("OAUTHBEARER");
                await smtp.AuthenticateAsync(settings.UserName, password, token).ConfigureAwait(false);
            }
            EnsureEnabled(expectedRevision, token);
            submitted = true;
            await smtp.SendAsync(message, token).ConfigureAwait(false);
            try { await smtp.DisconnectAsync(true, token).ConfigureAwait(false); } catch { }
        }
        catch (MailKit.Net.Smtp.SmtpCommandException error)
        {
            throw new InvalidOperationException("SMTP: " + (int)error.StatusCode);
        }
        catch (Exception) when (submitted) { throw new PackageEmailDeliveryUncertainException(); }
        finally { password = ""; }
    }
    private static void EnsureEnabled(int revision, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var settings = WindowsManagerSettingsStore.Current;
        if (!settings.EmailEnabled || !settings.AlertsEnabled || revision != WindowsManagerSettingsStore.Revision)
            throw new OperationCanceledException(token);
    }
}
