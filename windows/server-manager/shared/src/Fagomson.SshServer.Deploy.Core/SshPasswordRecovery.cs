using System.Text.RegularExpressions;

namespace Fagomson.SshServer.Deploy.Core;

public sealed class SshPasswordRecoveryRequest
{
    public bool Confirmed { get; init; }
    public bool Enable { get; init; } = true;
}

public sealed class SshPasswordRecoveryResult
{
    public bool AlreadyConfigured { get; init; }
    public bool AlreadyEnabled { get; init; }
    public bool Enabled { get; init; }
    public string BackupDirectory { get; init; } = string.Empty;
}

public static class SshPasswordRecoveryPolicy
{
    public const string Title = "Вернуть парольный доступ";
    public const string Success = "Парольный вход SSH разрешён. Проверьте подключение из клиента.";
    public const string AlreadyEnabled = "Парольный вход SSH уже разрешён. Настройки не изменены.";
    public const string Stopped = "Восстановление парольного входа остановлено.";
    public const string FollowUp = "После восстановления ключевого доступа отключите парольный вход из клиента.";
    public const string ConfirmRequired = "Восстановление парольного входа не подтверждено.";
    public const string DisableTitle = "Запретить парольный доступ";
    public const string DisableSuccess = "Парольный вход SSH запрещён. Для следующего удалённого подключения используйте ключ.";
    public const string AlreadyDisabled = "Парольный вход SSH уже запрещён. Настройки не изменены.";
    public const string DisableStopped = "Запрет парольного входа остановлен.";
    public const string DisableConfirmRequired = "Запрет парольного входа не подтверждён.";
    public const string DisableFollowUp = "Текущая консоль остаётся доступной; перед удалённым подключением убедитесь, что рабочий закрытый ключ сохранён.";
    public const string UnsupportedPolicy = "Дополнительные ограничения SSH требуют ручной проверки. Настройки не изменены.";

    public static string TitleFor(bool enable) => enable ? Title : DisableTitle;
    public static string SuccessFor(bool enable) => enable ? Success : DisableSuccess;
    public static string AlreadyFor(bool enable) => enable ? AlreadyEnabled : AlreadyDisabled;
    public static string StoppedFor(bool enable) => enable ? Stopped : DisableStopped;
    public static string FollowUpFor(bool enable) => enable ? FollowUp : DisableFollowUp;
    public static string ConfirmRequiredFor(bool enable) => enable ? ConfirmRequired : DisableConfirmRequired;

    // Only the global PasswordAuthentication setting is changed. Match blocks,
    // keys, account restrictions and other authentication methods are untouched.
    public static string EnableGlobalPassword(string source) => SetGlobalPasswordAccess(source, true);

    public static string SetGlobalPasswordAccess(string source, bool enable)
    {
        var newline = source.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        var lines = source.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        var result = new List<string> { "PasswordAuthentication " + (enable ? "yes" : "no") };
        if (!enable) result.Add("KbdInteractiveAuthentication no");
        var inMatch = false;
        foreach (var line in lines)
        {
            if (Regex.IsMatch(line, @"^\s*Match(?:\s+|=)", RegexOptions.IgnoreCase))
                inMatch = true;
            if (!inMatch &&
                (Regex.IsMatch(line, @"^\s*PasswordAuthentication(?:\s+|=)", RegexOptions.IgnoreCase) ||
                 !enable && Regex.IsMatch(line, @"^\s*KbdInteractiveAuthentication(?:\s+|=)", RegexOptions.IgnoreCase)))
                continue;
            result.Add(line);
        }
        return string.Join(newline, result);
    }

    public static bool IsEnabled(string effective) => Value(effective, "passwordauthentication") == "yes";
    public static bool IsConfigured(string effective, bool enable) => enable
        ? IsEnabled(effective)
        : !IsEnabled(effective) && Value(effective, "kbdinteractiveauthentication") != "yes";

    public static void RequireCompatiblePolicy(string effective)
    {
        var methods = Value(effective, "authenticationmethods")
            .Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (!(methods.Contains("any", StringComparer.Ordinal) || methods.Contains("password", StringComparer.Ordinal)) ||
            Value(effective, "permitemptypasswords") != "no")
            throw new InvalidOperationException(UnsupportedPolicy);
    }

    public static void RequireOnlyPasswordChanged(string before, string after, bool enable = true)
    {
        if (enable) RequireCompatiblePolicy(after);
        if (!IsConfigured(after, enable))
            throw new InvalidOperationException(enable
                ? "SSH не подтвердил разрешение парольного входа."
                : "SSH не подтвердил запрет парольного входа.");
        var expected = string.Join("\n", before.Split('\n').Select(line =>
        {
            var trimmed = line.TrimStart();
            if (trimmed.StartsWith("passwordauthentication ", StringComparison.Ordinal))
                return "passwordauthentication " + (enable ? "yes" : "no");
            if (!enable && trimmed.StartsWith("kbdinteractiveauthentication ", StringComparison.Ordinal))
                return "kbdinteractiveauthentication no";
            return line;
        }));
        SshMaintenancePolicy.RequireUnchanged(expected, after);
    }

    public static void RequireOriginalFile(string path, byte[] original)
    {
        RejectLinks(path);
        if (!File.ReadAllBytes(path).AsSpan().SequenceEqual(original))
            throw new InvalidOperationException("Конфигурация SSH изменилась параллельно. Повторите операцию.");
    }

    public static void RejectLinks(string path)
    {
        for (string? current = Path.GetFullPath(path); current != null; current = Path.GetDirectoryName(current))
        {
            FileSystemInfo info = Directory.Exists(current) ? new DirectoryInfo(current) : new FileInfo(current);
            if (info.LinkTarget != null || (info.Exists && (info.Attributes & FileAttributes.ReparsePoint) != 0))
                throw new InvalidOperationException("SSH recovery does not follow symbolic links: " + current);
        }
    }

    private static string Value(string effective, string key) =>
        effective.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .FirstOrDefault(line => line.StartsWith(key + " ", StringComparison.Ordinal))?[ (key.Length + 1)..] ?? "";
}
