using System.Net.Sockets;
using Fagomson.RdpOverSsh.Models;
using Renci.SshNet.Common;

namespace Fagomson.RdpOverSsh.Services;

internal static class SshDiagnosticFormatter
{
    private const int MaxDepth = 8;
    private const int MaxMessageLength = 360;

    public static string Format(Exception exception)
    {
        if (exception == null) return FormatTechnical(exception!);
        var chain = Enumerate(exception).ToArray();
        var context = chain.OfType<SshConnectionFailureException>().FirstOrDefault();
        if (context != null)
        {
            var text = FormatConnection(context.InnerException ?? context, context.Authentication);
            if (context.OtherEndpointFailures)
                text += "\n\n" + LocalizationService.Translate("В этой попытке также были ошибки на других адресах. Подробности по каждому адресу приведены в журнале.");
            return text;
        }
        if (chain.Any(item => item is SshAuthenticationException ||
            item is SshOperationTimeoutException || item is SshConnectionException ||
            item is SocketException) || IsLocalCredentialFailure(exception) ||
            chain.Any(item => item.Message == "Ни один SSH-адрес не отвечает." ||
                item.Message == "Для сервера не найдено ни одного IPv4-адреса."))
            return FormatConnection(exception);
        return FormatTechnical(exception);
    }

    internal static string FormatConnection(Exception exception, AuthenticationMode? authentication = null)
    {
        var chain = Enumerate(exception).ToArray();
        if (chain.Any(item => item.Message == "Введите пароль SSH для выбранного профиля."))
            return LocalizationService.Translate("Пароль SSH не задан. Введите его в настройках профиля; это не пароль RDP и не парольная фраза ключа.");
        if (chain.Any(item => item.Message == "Файл закрытого SSH-ключа не найден."))
            return LocalizationService.Translate("Закрытый SSH-ключ не найден. Выберите существующий файл ключа или восстановите комплект профиля. Вход на сервер с этим ключом не выполнялся.");
        if (chain.Any(item => item.Message == "Не удалось открыть ключ. Проверьте формат и парольную фразу."))
            return LocalizationService.Translate("Не удалось открыть закрытый SSH-ключ.") + "\n\n" + LocalizationService.Translate("Проверьте файл, его формат и парольную фразу, если ключ зашифрован. Это ошибка подготовки ключа на клиенте, а не отказ сервера в доступе.");

        var rejected = chain.OfType<SshAuthenticationException>().FirstOrDefault();
        if (rejected != null)
        {
            if (rejected.Message.StartsWith("No suitable authentication method found", StringComparison.Ordinal) ||
                rejected.Message.StartsWith("No authentication methods defined", StringComparison.Ordinal))
                return LocalizationService.Translate("SSH-сервер не предложил выбранный способ входа или требует дополнительную аутентификацию.") + "\n\n" + LocalizationService.Translate("Проверьте способ входа в профиле и настройки сервера. Это не подтверждает ошибку пароля или ключа.");
            if (authentication == AuthenticationMode.Password)
                return LocalizationService.Translate("SSH-сервер отклонил вход по паролю.") + "\n\n" + LocalizationService.Translate("Проверьте имя пользователя, пароль SSH, раскладку клавиатуры и Caps Lock. Сервер также может запрещать парольный вход или доступ этой учётной записи.") + "\n\n" + LocalizationService.Translate("Ответ SSH не позволяет достоверно отличить неверное имя пользователя от неверного пароля или запрета входа.");
            if (authentication == AuthenticationMode.PrivateKeyFile)
                return LocalizationService.Translate("SSH-сервер отклонил вход по ключу.") + "\n\n" + LocalizationService.Translate("Проверьте имя пользователя и выбранный закрытый ключ. Соответствующий открытый ключ должен быть разрешён для этого пользователя на сервере. Парольная фраза ключа не является паролем учётной записи.");
            return LocalizationService.Translate("SSH-сервер отклонил вход выбранным способом.") + "\n\n" + LocalizationService.Translate("Проверьте имя пользователя, данные выбранного способа входа и разрешения на сервере. Точная причина отказа в ответе сервера не указана.");
        }

        var socket = chain.OfType<SocketException>().FirstOrDefault();
        if (chain.Any(item => item is SshOperationTimeoutException || item is TimeoutException) ||
            socket?.SocketErrorCode == SocketError.TimedOut)
            return LocalizationService.Translate("Истекло время ожидания ответа SSH-сервера.") + "\n\n" + LocalizationService.Translate("Сервер не завершил запрос вовремя. Проверьте сеть, SSH-порт и время ожидания. Тайм-аут сам по себе не означает, что логин, пароль или ключ неверны.");
        if (chain.Any(item => item.Message == "Ни один SSH-адрес не отвечает."))
            return LocalizationService.Translate("Не удалось подключиться к SSH-порту ни по одному адресу. Проверьте адрес, порт, VPN и брандмауэр. На этом этапе пароль и ключ ещё не проверялись.");
        if (chain.Any(item => item.Message == "Для сервера не найдено ни одного IPv4-адреса.") ||
            socket?.SocketErrorCode == SocketError.HostNotFound ||
            socket?.SocketErrorCode == SocketError.NoData ||
            socket?.SocketErrorCode == SocketError.TryAgain)
            return LocalizationService.Translate("Не удалось получить IPv4-адрес SSH-сервера. Проверьте имя сервера и DNS.");
        if (socket?.SocketErrorCode == SocketError.ConnectionRefused)
            return LocalizationService.Translate("Соединение с SSH-портом отклонено. Проверьте порт, запуск службы SSH и правила брандмауэра. Это не отказ проверки пароля.");
        if (socket?.SocketErrorCode == SocketError.HostUnreachable ||
            socket?.SocketErrorCode == SocketError.NetworkUnreachable ||
            socket?.SocketErrorCode == SocketError.NetworkDown)
            return LocalizationService.Translate("SSH-сервер недоступен по сети. Проверьте подключение, маршрут и VPN; данные входа этим не проверяются.");
        if (chain.Any(item => item is SshConnectionException) ||
            socket?.SocketErrorCode == SocketError.ConnectionReset ||
            socket?.SocketErrorCode == SocketError.ConnectionAborted)
            return LocalizationService.Translate("SSH-соединение было прервано. Проверьте журнал и состояние сервера. Это само по себе не подтверждает неверный пароль.");
        return FormatTechnical(exception);
    }

    internal static bool IsLocalCredentialFailure(Exception exception)
    {
        return Enumerate(exception).Any(item =>
            item.Message == "Введите пароль SSH для выбранного профиля." ||
            item.Message == "Файл закрытого SSH-ключа не найден." ||
            item.Message == "Не удалось открыть ключ. Проверьте формат и парольную фразу.");
    }

    // Keep library exception details in the log, separate from the user-facing explanation.
    public static string FormatTechnical(Exception exception)
    {
        if (exception == null) return "неизвестная ошибка SSH";

        var chain = Enumerate(exception).ToArray();
        var combinedMessages = string.Join(" ", chain.Select(x => x.Message));
        if (combinedMessages.IndexOf("passphrase", StringComparison.OrdinalIgnoreCase) >= 0 ||
            combinedMessages.IndexOf("decrypt", StringComparison.OrdinalIgnoreCase) >= 0)
            return "ключ защищён: укажите правильный пароль";

        var technical = chain.Where(IsUsefulTechnicalException).Select(FormatSingle).Where(x => !string.IsNullOrWhiteSpace(x)).Distinct().ToArray();
        if (technical.Length > 0) return string.Join(" → ", technical);

        var cause = chain.LastOrDefault() ?? exception;
        return FormatSingle(cause);
    }

    private static IEnumerable<Exception> Enumerate(Exception exception)
    {
        var current = exception;
        for (var depth = 0; current != null && depth < MaxDepth; depth++)
        {
            yield return current;
            current = current.InnerException;
        }
    }

    private static bool IsUsefulTechnicalException(Exception exception)
    {
        return exception is SshAuthenticationException ||
               exception is SshConnectionException ||
               exception is SshOperationTimeoutException ||
               exception is SocketException ||
               exception is PlatformNotSupportedException ||
               exception is TypeInitializationException ||
               exception is DllNotFoundException ||
               exception is EntryPointNotFoundException;
    }

    private static string FormatSingle(Exception exception)
    {
        var message = Clean(exception.Message);
        if (exception is SshAuthenticationException)
            return "SshAuthenticationException" + Suffix(message);
        if (exception is SshConnectionException connection)
        {
            var reason = connection.DisconnectReason == Renci.SshNet.Messages.Transport.DisconnectReason.None
                ? string.Empty
                : " [" + connection.DisconnectReason + "]";
            return "SshConnectionException" + reason + Suffix(message);
        }
        if (exception is SshOperationTimeoutException)
            return "SshOperationTimeoutException" + Suffix(message);
        if (exception is SocketException socket)
            return "SocketException [" + socket.SocketErrorCode + "/" + socket.ErrorCode + "]" + Suffix(message);

        return exception.GetType().Name + Suffix(message);
    }

    private static string Suffix(string message)
    {
        return string.IsNullOrWhiteSpace(message) ? string.Empty : ": " + message;
    }

    private static string Clean(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        var text = string.Join(" ", value.Split(new[] { '\r', '\n', '\t' }, StringSplitOptions.RemoveEmptyEntries)).Trim();
        return text.Length <= MaxMessageLength ? text : text.Substring(0, MaxMessageLength) + "…";
    }
}
