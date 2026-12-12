using Fagomson.SshServer.Deploy.Core.Localization;
using ICSharpCode.SharpZipLib.Zip;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record WindowsEmailPackage(string Path)
{
    public string Label => (Path.StartsWith(WindowsPackageStorage.Root + System.IO.Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
        ? DeployLanguage.Text("Хранилище администратора", "Administrator vault")
        : DeployLanguage.Text("Папка выдачи пользователя", "User transfer folder"));
}

internal sealed class WindowsPackageEmailRequest
{
    public required string UserName { get; init; }
    public required string Sid { get; init; }
    public required string PackagePath { get; init; }
    public required string Recipient { get; init; }
    public string ExpectedPackageDigest { get; init; } = string.Empty;
    public string ConnectionHost { get; init; } = string.Empty;
    public int ConnectionPort { get; init; }
    public required WindowsSmtpSettings Smtp { get; init; }
    [JsonIgnore] public string SmtpPassword { get; set; } = string.Empty;
    [JsonIgnore] public string ArchivePassword { get; set; } = string.Empty;
    public bool ProtectArchive { get; init; } = true;
    [JsonIgnore] public bool UnprotectedSendConfirmed { get; set; }
}

internal sealed class PackageEmailDeliveryUncertainException : Exception
{
    public PackageEmailDeliveryUncertainException() : base(DeployLanguage.Text(
        "Не удалось подтвердить результат отправки. SMTP-сервер уже мог принять письмо. Проверьте почту получателя или журнал почтового сервера перед повторной отправкой.",
        "The sending outcome could not be confirmed. The SMTP server may already have accepted the message. Check the recipient's mailbox or mail-server log before sending again.")) { }
}

internal static class WindowsPackageEmailService
{
    private const long MaximumPackageBytes = 16 * 1024 * 1024;
    private const string InnerFileName = "FSRDP-Profile.zip";

    public static string ArchivePasswordRequirements => DeployLanguage.Text(
        "Требования: не менее 9 символов, хотя бы одна строчная и одна прописная буква, цифра и спецсимвол (не пробел). Рекомендуется длинный случайный уникальный пароль; выполнение минимума не гарантирует стойкость к подбору.",
        "Requirements: at least 9 characters, including a lowercase letter, an uppercase letter, a digit and a special character (not a space). A long, random, unique password is recommended; meeting the minimum does not guarantee resistance to guessing.");

    public static IReadOnlyList<WindowsEmailPackage> FindPackages(string userName, string expectedSid)
    {
        var directory = ResolveTransferDirectory(userName, expectedSid);
        return WindowsPackageStorage.AvailableIn(directory, expectedSid)
            .Concat(WindowsPackageStorage.AvailableIn(WindowsPackageStorage.AdministratorDirectory(expectedSid), expectedSid))
            .Select(path => new WindowsEmailPackage(path)).ToArray();
    }

    internal static string? ConfigurationProblem()
    {
        if (!WindowsManagerSettingsStore.Current.EmailEnabled)
            return DeployLanguage.Text("Включите отправку по почте в настройках менеджера.",
                "Enable email delivery in manager settings.");
        try
        {
            var settings = WindowsSmtpSettingsStore.Load(out var password, out var unavailable);
            ValidateSmtp(settings);
            if (!settings.Authenticate || !unavailable && password.Length > 0) return null;
        }
        catch { }
        return DeployLanguage.Text("Комплект готов. Настройте SMTP в настройках менеджера для отправки по почте.",
            "The package is ready. Configure SMTP in manager settings to send it by email.");
    }

    public static void ValidateSmtp(WindowsSmtpSettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.Host) || Uri.CheckHostName(settings.Host) == UriHostNameType.Unknown ||
            settings.Host.Any(char.IsControl))
            throw new ArgumentException(DeployLanguage.Text("Укажите имя или IP SMTP-сервера без протокола и пути.",
                "Enter an SMTP host name or IP address without a scheme or path."));
        if (settings.Port is < 1 or > 65535)
            throw new ArgumentException(DeployLanguage.Text("SMTP-порт должен быть от 1 до 65535.",
                "The SMTP port must be between 1 and 65535."));
        ParseAddress(settings.Sender);
        if (settings.Authenticate && string.IsNullOrWhiteSpace(settings.UserName))
            throw new ArgumentException(DeployLanguage.Text("Укажите имя пользователя SMTP.", "Enter the SMTP user name."));
    }

    public static void Validate(WindowsPackageEmailRequest request)
    {
        if (!WindowsManagerSettingsStore.Current.EmailEnabled)
            throw new InvalidOperationException(DeployLanguage.Text("Почтовая отправка выключена в настройках программы.", "Email delivery is disabled in program settings."));
        ValidateSmtp(request.Smtp);
        ParseAddress(request.Recipient);
        WindowsPackageEmailEndpoint.Validate(request.ConnectionHost, request.ConnectionPort);
        if (request.ExpectedPackageDigest.Length != 64 || !request.ExpectedPackageDigest.All(Uri.IsHexDigit))
            throw new ArgumentException(DeployLanguage.Text("Заново выберите комплект для отправки.",
                "Select the package again before sending."));
        if (request.Smtp.Authenticate && request.SmtpPassword.Length == 0)
            throw new ArgumentException(DeployLanguage.Text(
                "Введите пароль SMTP или пароль приложения почтового сервиса.",
                "Enter the SMTP password or your mail provider's app password."));
        if (request.ProtectArchive) ValidateArchivePassword(request.ArchivePassword);
        ResolvePackagePath(request.UserName, request.Sid, request.PackagePath);
    }

    public static void ValidateArchivePassword(string password)
    {
        var length = 0;
        var lower = false;
        var upper = false;
        var digit = false;
        var special = false;
        foreach (var rune in password.EnumerateRunes())
        {
            length++;
            lower |= Rune.IsLower(rune);
            upper |= Rune.IsUpper(rune);
            digit |= Rune.IsDigit(rune);
            special |= !Rune.IsLetterOrDigit(rune) && !Rune.IsWhiteSpace(rune) && !Rune.IsControl(rune);
        }
        if (length < 9 || !lower || !upper || !digit || !special)
            throw new ArgumentException(ArchivePasswordRequirements);
        if (password.Any(char.IsControl))
            throw new ArgumentException(DeployLanguage.Text("Пароль архива не должен содержать управляющие символы.",
                "The archive password must not contain control characters."));
        try
        {
            if (new UTF8Encoding(false, true).GetByteCount(password) > 512)
                throw new ArgumentException(DeployLanguage.Text(
                    "Пароль архива слишком длинный: максимум 512 байт UTF-8.",
                    "The archive password is too long: at most 512 UTF-8 bytes."));
        }
        catch (EncoderFallbackException)
        {
            throw new ArgumentException(DeployLanguage.Text(
                "Пароль архива содержит некорректный символ Unicode.",
                "The archive password contains an invalid Unicode character."));
        }
    }

    public static async Task<bool> SendAsync(WindowsPackageEmailRequest request,
        IProgress<string> progress, CancellationToken cancellationToken)
    {
        var deliveryAttempted = false;
        MemoryStream? archive = null;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromMinutes(2));
        var token = deadline.Token;
        try
        {
            using var packageLock = WindowsPackageStorage.AcquireMutationLock();
            Validate(request);
            if (!request.ProtectArchive && !request.UnprotectedSendConfirmed)
                throw new InvalidOperationException(DeployLanguage.Text(
                    "Отправка без шифрования архива требует отдельного подтверждения риска.",
                    "Sending without archive encryption requires explicit risk confirmation."));
            progress.Report(request.ProtectArchive
                ? DeployLanguage.Text("Готовим защищённую копию ZIP...", "Preparing the encrypted ZIP copy...")
                : DeployLanguage.Text("Готовим копию ZIP без шифрования архива...", "Preparing a ZIP copy without archive encryption..."));
            archive = request.ProtectArchive
                ? await BuildProtectedCopyAsync(request, token).ConfigureAwait(false)
                : await BuildUnprotectedCopyAsync(request, token).ConfigureAwait(false);
            using var message = new MimeMessage();
            message.From.Add(ParseAddress(request.Smtp.Sender));
            message.To.Add(ParseAddress(request.Recipient));
            message.Subject = request.ProtectArchive
                ? DeployLanguage.Text("FSRDP: защищённый комплект доступа", "FSRDP: protected access package")
                : DeployLanguage.Text("FSRDP: комплект доступа (архив без шифрования)", "FSRDP: access package (unencrypted archive)");
            message.Body = new Multipart("mixed")
            {
                new TextPart("plain")
                {
                    Text = (request.ProtectArchive
                        ? DeployLanguage.Text(
                            "Комплект доступа FSRDP.\n\n1. Получите пароль архива у администратора другим каналом. Откройте внешний ZIP архиватором с поддержкой ZIP AES, например 7-Zip, и извлеките FSRDP-Profile.zip.\n2. В клиенте нажмите «Загрузить профиль» и выберите извлечённый FSRDP-Profile.zip целиком. Внутренний ZIP распаковывать не нужно.",
                            "FSRDP access package.\n\n1. Obtain the archive password from your administrator through a separate channel. Open the outer ZIP with a ZIP AES-capable archiver, such as 7-Zip, and extract FSRDP-Profile.zip.\n2. In the client, choose Load profile and select the extracted FSRDP-Profile.zip as a whole. Do not unpack the inner ZIP.")
                        : DeployLanguage.Text(
                            "Комплект доступа FSRDP отправлен БЕЗ ШИФРОВАНИЯ АРХИВА по подтверждённому выбору администратора. Он содержит закрытый SSH-ключ.\n\nВ клиенте нажмите «Загрузить профиль» и выберите вложенный FSRDP-Profile.zip. Распаковывать его не нужно.",
                            "This FSRDP access package was sent WITHOUT ARCHIVE ENCRYPTION with the administrator's explicit confirmation. It contains a private SSH key.\n\nIn the client, choose Load profile and select the attached FSRDP-Profile.zip. Do not unpack it."))
                        + DeployLanguage.Text(
                            "\n\nПароль SSH-ключа, если задан, запрашивается отдельно при подключении и может отличаться от пароля архива. Получите его у администратора другим каналом.\n\nАдрес и порт подключения подготовлены администратором и уже включены в профиль. После импорта выберите профиль и подключитесь. Если подключение не удаётся, обратитесь к администратору.\n\nПароли в письмо не включены. Не пересылайте комплект посторонним.",
                            "\n\nThe SSH key passphrase, if set, is requested separately when connecting and may differ from the archive password. Obtain it from your administrator through a separate channel.\n\nThe administrator has prepared the connection address and port in the profile. After importing, select the profile and connect. If the connection fails, contact your administrator.\n\nPasswords are not included. Do not forward the package to others.")
                },
                new MimePart("application", "zip")
                {
                    Content = new MimeContent(archive, ContentEncoding.Default),
                    ContentDisposition = new ContentDisposition(ContentDisposition.Attachment),
                    ContentTransferEncoding = ContentEncoding.Base64,
                    FileName = request.ProtectArchive ? "FSRDP-Profile-Protected.zip" : InnerFileName
                }
            };
            using var smtp = new SmtpClient
            {
                Timeout = 60000,
                SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CheckCertificateRevocation = true
            };
            progress.Report(DeployLanguage.Text("Подключаемся к SMTP с обязательным TLS...",
                "Connecting to SMTP with mandatory TLS..."));
            await smtp.ConnectAsync(request.Smtp.Host, request.Smtp.Port,
                request.Smtp.ImplicitTls ? SecureSocketOptions.SslOnConnect : SecureSocketOptions.StartTls,
                token).ConfigureAwait(false);
            if (!smtp.IsSecure) throw new InvalidOperationException(
                DeployLanguage.Text("SMTP не установил защищённое соединение. Отправка запрещена.",
                    "SMTP did not establish a secure connection. Sending is blocked."));
            if (request.Smtp.Authenticate)
            {
                smtp.AuthenticationMechanisms.Remove("XOAUTH2");
                smtp.AuthenticationMechanisms.Remove("OAUTHBEARER");
                await smtp.AuthenticateAsync(request.Smtp.UserName, request.SmtpPassword, token).ConfigureAwait(false);
            }
            progress.Report(request.ProtectArchive
                ? DeployLanguage.Text("Передаём зашифрованное вложение...", "Sending the encrypted attachment...")
                : DeployLanguage.Text("Передаём вложение без шифрования архива по TLS...", "Sending the unencrypted archive over TLS..."));
            deliveryAttempted = true;
            await smtp.SendAsync(message, token).ConfigureAwait(false);
            var historyRecorded = WindowsPackageEmailHistory.TryRecordAccepted(request.Sid, request.PackagePath);
            // An error while closing after SMTP acceptance must not encourage a duplicate send.
            try { await smtp.DisconnectAsync(true, token).ConfigureAwait(false); } catch { }
            return historyRecorded;
        }
        catch (SmtpCommandException error)
        {
            throw new InvalidOperationException(DeployLanguage.Text(
                $"SMTP-сервер отклонил операцию (код {(int)error.StatusCode}). Проверьте адреса и настройки сервера.",
                $"The SMTP server rejected the operation (status {(int)error.StatusCode}). Check the addresses and server settings."));
        }
        catch (Exception) when (deliveryAttempted)
        {
            throw new PackageEmailDeliveryUncertainException();
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(DeployLanguage.Text(
                "Превышено время подготовки или подключения к SMTP. Письмо не передавалось.",
                "Preparation or SMTP connection timed out. The message was not submitted."));
        }
        finally
        {
            request.ArchivePassword = string.Empty;
            request.SmtpPassword = string.Empty;
            request.UnprotectedSendConfirmed = false;
            if (archive is not null)
            {
                if (!request.ProtectArchive && archive.TryGetBuffer(out var clear))
                    CryptographicOperations.ZeroMemory(clear.AsSpan());
                archive.Dispose();
            }
        }
    }

    public static async Task<WindowsEmailEndpointSnapshot> ReadEndpointAsync(string userName, string sid, string packagePath)
    {
        var source = await ReadSourceCopyAsync(userName, sid, packagePath, CancellationToken.None).ConfigureAwait(false);
        try { return WindowsPackageEmailEndpoint.Read(source, userName, packagePath); }
        finally { WindowsPackageEmailEndpoint.ClearAndDispose(source); }
    }

    private static async Task<MemoryStream> BuildUnprotectedCopyAsync(WindowsPackageEmailRequest request,
        CancellationToken token)
    {
        var source = await ReadSourceCopyAsync(request.UserName, request.Sid, request.PackagePath, token).ConfigureAwait(false);
        try { return WindowsPackageEmailEndpoint.Prepare(source, request, token); }
        finally { WindowsPackageEmailEndpoint.ClearAndDispose(source); }
    }

    private static async Task<MemoryStream> ReadSourceCopyAsync(string userName, string sid, string packagePath,
        CancellationToken token)
    {
        var path = ResolvePackagePath(userName, sid, packagePath);
        var output = new MemoryStream();
        var buffer = new byte[65536];
        try
        {
            using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                buffer.Length, FileOptions.Asynchronous | FileOptions.SequentialScan);
            EnsureOpenedPath(input.SafeFileHandle, path);
            var expectedLength = input.Length;
            if (expectedLength <= 0 || expectedLength > MaximumPackageBytes)
                throw new InvalidOperationException(DeployLanguage.Text(
                    "Размер исходного комплекта должен быть больше нуля и не более 16 МиБ.",
                    "The source package must be nonempty and at most 16 MiB."));
            output.Capacity = checked((int)expectedLength);
            long total = 0;
            int count;
            while ((count = await input.ReadAsync(buffer.AsMemory(), token).ConfigureAwait(false)) > 0)
            {
                total += count;
                if (total > expectedLength)
                    throw new InvalidDataException("The package changed while reading.");
                await output.WriteAsync(buffer.AsMemory(0, count), token).ConfigureAwait(false);
            }
            if (total != expectedLength)
                throw new InvalidDataException("The package changed while reading.");
            output.Position = 0;
            return output;
        }
        catch
        {
            if (output.TryGetBuffer(out var clear)) CryptographicOperations.ZeroMemory(clear.AsSpan());
            output.Dispose();
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }

    private static async Task<MemoryStream> BuildProtectedCopyAsync(WindowsPackageEmailRequest request,
        CancellationToken token)
    {
        MemoryStream? input = null;
        var output = new MemoryStream();
        var buffer = new byte[65536];
        try
        {
            byte[] expectedHash;
            long expectedLength;
            input = await BuildUnprotectedCopyAsync(request, token).ConfigureAwait(false);
            using (var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                expectedLength = input.Length;
                if (expectedLength <= 0 || expectedLength > MaximumPackageBytes)
                    throw new InvalidOperationException(DeployLanguage.Text(
                        "Размер исходного комплекта должен быть больше нуля и не более 16 МиБ.",
                        "The source package must be nonempty and at most 16 MiB."));
                using var zip = new ZipOutputStream(output)
                {
                    IsStreamOwner = false, Password = request.ArchivePassword, UseZip64 = UseZip64.Off
                };
                zip.SetLevel(0);
                zip.PutNextEntry(new ZipEntry(InnerFileName)
                {
                    AESKeySize = 256, IsUnicodeText = true, Size = expectedLength, DateTime = DateTime.Now
                });
                int count;
                while ((count = await input.ReadAsync(buffer.AsMemory(), token).ConfigureAwait(false)) > 0)
                {
                    hash.AppendData(buffer, 0, count);
                    await zip.WriteAsync(buffer, 0, count, token).ConfigureAwait(false);
                }
                await zip.FinishAsync(token).ConfigureAwait(false);
                expectedHash = hash.GetHashAndReset();
            }

            // Fail closed: confirm AES and exact round-trip bytes before any SMTP connection.
            output.Position = 0;
            using (var check = new ICSharpCode.SharpZipLib.Zip.ZipFile(output)
                { IsStreamOwner = false, Password = request.ArchivePassword })
            {
                if (check.Count != 1 || check[0].Name != InnerFileName ||
                    !check[0].IsCrypted || check[0].AESKeySize != 256 || check[0].Size != expectedLength)
                    throw new InvalidDataException("Encrypted archive validation failed.");
                using var clear = check.GetInputStream(check[0]);
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                long total = 0;
                int count;
                while ((count = await clear.ReadAsync(buffer.AsMemory(), token).ConfigureAwait(false)) > 0)
                {
                    total += count;
                    if (total > MaximumPackageBytes) throw new InvalidDataException("Unexpected archive size.");
                    hash.AppendData(buffer, 0, count);
                }
                if (total != expectedLength || !CryptographicOperations.FixedTimeEquals(expectedHash, hash.GetHashAndReset()))
                    throw new InvalidDataException("Encrypted archive content validation failed.");
            }
            output.Position = 0;
            return output;
        }
        catch { output.Dispose(); throw; }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            if (input is not null) WindowsPackageEmailEndpoint.ClearAndDispose(input);
        }
    }

    private static MailboxAddress ParseAddress(string address)
    {
        if (address.Any(char.IsControl) || !MailboxAddress.TryParse(address, out var mailbox) ||
            mailbox.Address.Length == 0 || !mailbox.Address.Contains('@'))
            throw new ArgumentException(DeployLanguage.Text(
                "Укажите один корректный адрес электронной почты.", "Enter one valid email address."));
        return mailbox;
    }

    private static string ResolveTransferDirectory(string userName, string expectedSid)
    {
        if (!WindowsAccountService.GetAccountSid(userName).Equals(expectedSid, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException(DeployLanguage.Text(
                "Учётная запись изменилась. Обновите список пользователей.",
                "The account changed. Refresh the user list."));
        var profile = WindowsFsrdpProfileService.ReadProfileDirectory(expectedSid);
        if (string.IsNullOrWhiteSpace(profile) || profile.StartsWith(@"\\", StringComparison.Ordinal) ||
            !Path.IsPathFullyQualified(profile))
            throw new InvalidOperationException(DeployLanguage.Text(
                "Не найден локальный зарегистрированный профиль пользователя.",
                "A registered local user profile was not found."));
        return Path.GetFullPath(Path.Combine(profile, "FSRDP-Profile-Transfer"));
    }

    private static string ResolvePackagePath(string userName, string sid, string packagePath)
    {
        var fullPath = Path.GetFullPath(packagePath);
        if (!FindPackages(userName, sid).Any(package => package.Path.Equals(fullPath, StringComparison.OrdinalIgnoreCase)))
            throw new FileNotFoundException(DeployLanguage.Text(
                "Действующий комплект недоступен: уже получен, удалён или заменён. Обновите список. Автоматический перевыпуск не выполняется.",
                "The current package is unavailable: retrieved, deleted or replaced. Refresh the list. No automatic reissue is performed."));
        EnsureNoReparsePoints(fullPath);
        return fullPath;
    }

    private static bool IsPackageName(string path)
    {
        var name = Path.GetFileName(path);
        const string prefix = "FSRDP-Profile-";
        return name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
            name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase) &&
            Guid.TryParseExact(name.Substring(prefix.Length, name.Length - prefix.Length - 4), "N", out _);
    }

    private static void EnsureOpenedPath(SafeFileHandle handle, string expectedPath)
    {
        var text = new StringBuilder(32768);
        var length = GetFinalPathNameByHandle(handle, text, (uint)text.Capacity, 0);
        if (length == 0 || length >= text.Capacity)
            throw new IOException("Could not resolve the opened package path.");
        var actual = text.ToString();
        if (actual.StartsWith(@"\\?\", StringComparison.Ordinal)) actual = actual.Substring(4);
        if (!actual.Equals(Path.GetFullPath(expectedPath), StringComparison.OrdinalIgnoreCase))
            throw new IOException("The package path changed while opening the file.");
    }

    [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder path, uint length, uint flags);

    private static void EnsureNoReparsePoints(string path)
    {
        for (string? current = Path.GetFullPath(path); current is not null; current = Path.GetDirectoryName(current))
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException(DeployLanguage.Text(
                    "Папка или файл комплекта является ссылкой. Автоматическая отправка запрещена.",
                    "The package file or directory is a link. Automatic sending is blocked."));
    }
}
