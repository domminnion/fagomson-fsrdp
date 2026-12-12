using Fagomson.SshServer.Deploy.Core.Localization;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
using System.Security.Authentication;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static class WindowsSmtpTestService
{
    // An explicit test uses a snapshot of the form, never saves settings or enables alerts.
    public static async Task SendAsync(WindowsSmtpSettings settings, string password, string recipient,
        CancellationToken cancellationToken)
    {
        WindowsPackageEmailService.ValidateSmtp(settings);
        if (recipient.Any(char.IsControl) || !MailboxAddress.TryParse(recipient, out var target) ||
            !target.Address.Equals(recipient, StringComparison.OrdinalIgnoreCase) || !target.Address.Contains('@'))
            throw new ArgumentException(DeployLanguage.Text("Укажите один email для теста.", "Enter one test recipient email."));
        if (settings.Authenticate && string.IsNullOrEmpty(password))
            throw new ArgumentException(DeployLanguage.Text("Введите пароль SMTP / пароль приложения.", "Enter the SMTP / app password."));
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromMinutes(2));
        var attempted = false;
        try
        {
            using var message = new MimeMessage();
            message.From.Add(MailboxAddress.Parse(settings.Sender));
            message.To.Add(target);
            message.Subject = DeployLanguage.Text("Fagomson SSH Server Manager: проверка SMTP", "Fagomson SSH Server Manager: SMTP test");
            message.Body = new TextPart("plain") { Text = DeployLanguage.Text(
                "Тестовое письмо по явному запросу администратора. Вложений и данных доступа нет. Отправка теста не включает автоматические оповещения.",
                "A test message explicitly requested by the administrator. No attachments or access credentials are included. Sending a test does not enable automatic alerts.") };
            using var smtp = new SmtpClient { Timeout = 60000, CheckCertificateRevocation = true,
                SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 };
            await smtp.ConnectAsync(settings.Host, settings.Port,
                settings.ImplicitTls ? SecureSocketOptions.SslOnConnect : SecureSocketOptions.StartTls, deadline.Token).ConfigureAwait(false);
            if (!smtp.IsSecure) throw new InvalidOperationException("TLS was not established.");
            if (settings.Authenticate)
            {
                smtp.AuthenticationMechanisms.Remove("XOAUTH2");
                smtp.AuthenticationMechanisms.Remove("OAUTHBEARER");
                await smtp.AuthenticateAsync(settings.UserName, password, deadline.Token).ConfigureAwait(false);
            }
            attempted = true;
            await smtp.SendAsync(message, deadline.Token).ConfigureAwait(false);
            try { await smtp.DisconnectAsync(true, deadline.Token).ConfigureAwait(false); } catch { }
        }
        catch (SmtpCommandException error)
        {
            throw new InvalidOperationException(DeployLanguage.Text(
                $"SMTP отклонил тест (код {(int)error.StatusCode}). Проверьте адреса и разрешение на отправку.",
                $"SMTP rejected the test (status {(int)error.StatusCode}). Check the addresses and permission to send."));
        }
        catch (Exception) when (attempted) { throw new PackageEmailDeliveryUncertainException(); }
        catch (MailKit.Security.AuthenticationException)
        {
            throw new InvalidOperationException(DeployLanguage.Text(
                "SMTP не принял авторизацию. Проверьте логин и пароль приложения.",
                "SMTP authentication failed. Check the user name and app password."));
        }
        catch (SslHandshakeException)
        {
            throw new InvalidOperationException(DeployLanguage.Text(
                "Не удалось установить TLS. Проверьте режим, порт, сертификат сервера и время Windows.",
                "TLS could not be established. Check the security mode, port, server certificate and Windows clock."));
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(DeployLanguage.Text(
                "Время подключения к SMTP истекло. Письмо не передавалось.",
                "The SMTP connection timed out. The message was not submitted."));
        }
        finally { password = string.Empty; }
    }
}
