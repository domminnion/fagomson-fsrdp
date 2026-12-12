using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security;
using System.Security.Principal;
using System.Text.Json;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// Only bounded metadata crosses the helper pipe or enters the audit.
// Exception messages, arguments, permission XML, file contents and pixels are not collected.
internal sealed record RecordingDiagnosticError(string Type, string HResult, int? Win32, string Reason, string[] Frames);
internal sealed record RecordingDiagnosticInfo(int Version, string Id, string Operation, string Role,
    string Stage, RecordingDiagnosticError[] Errors);

internal sealed class RecordingDiagnosticException : Exception
{
    internal RecordingDiagnosticInfo Info { get; }
    internal RecordingDiagnosticException(RecordingDiagnosticInfo info, Exception? inner = null)
        : base(WindowsRecordingDiagnostics.Describe(info), inner) => Info = info;
}

internal sealed class RecordingDiagnosticAttempt
{
    internal string Id { get; }
    internal string Operation { get; }
    internal string Role { get; }
    internal string Stage { get; private set; } = "begin";
    internal string? User { get; private set; }
    internal string? Sid { get; private set; }
    internal RecordingDiagnosticAttempt(string operation, string role = "manager", string? id = null,
        string? user = null, string? sid = null)
    {
        Id = id ?? Guid.NewGuid().ToString("N");
        if (!Guid.TryParseExact(Id, "N", out _)) throw new ArgumentException("Invalid recording diagnostic identity.");
        Operation = operation; Role = role; User = user; Sid = sid;
    }
    internal void Target(string user, string sid) { User = user; Sid = sid; }
    internal void Mark(string stage, bool write = true)
    {
        Stage = stage;
        if (write) WindowsRecordingDiagnostics.Write(this, "observation.phase",
            "format=1;id=" + Id + ";role=" + Role + ";stage=" + stage);
    }
    internal void Detail(string field, string value) => WindowsRecordingDiagnostics.Detail(this, field, value);
    internal RecordingDiagnosticException Fail(Exception error)
    {
        if (error is RecordingDiagnosticException known && known.Info.Id == Id) return known;
        var info = WindowsRecordingDiagnostics.Capture(this, error);
        info = WindowsRecordingDiagnostics.Report(this, info);
        return new RecordingDiagnosticException(info, error);
    }
    internal RecordingDiagnosticException Remote(string payload)
    {
        var info = WindowsRecordingDiagnostics.Decode(payload, Id);
        if (info is null)
        {
            var type = WindowsRecordingDiagnostics.Symbol(payload, 96);
            info = new(1, Id, Operation, Role, Stage,
                [new(type.Length > 0 ? type : "RecorderFailure", "unavailable", null, "remote-detail-unavailable", [])]);
        }
        info = WindowsRecordingDiagnostics.Report(this, info);
        return new RecordingDiagnosticException(info);
    }
}

internal static class WindowsRecordingDiagnostics
{
    private const string Prefix = "recording-diagnostic-v1:";
    private static readonly object Sync = new();
    private static readonly Dictionary<string, (DateTime At, string Id)> Recent = new(StringComparer.Ordinal);

    internal static string Symbol(string value, int maximum = 128) =>
        new(value.Take(maximum).Where(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' or '+' or '<' or '>').ToArray());

    internal static RecordingDiagnosticInfo Capture(RecordingDiagnosticAttempt attempt, Exception error)
    {
        var causes = new List<RecordingDiagnosticError>();
        for (Exception? cause = error; cause is not null && causes.Count < 4; cause = cause.InnerException)
        {
            string[] frames;
            try
            {
                frames = new StackTrace(cause, false).GetFrames().Take(8).Select(frame =>
                {
                    var method = frame.GetMethod();
                    return Symbol((method?.DeclaringType?.FullName ?? "unknown") + "." + (method?.Name ?? "unknown"));
                }).ToArray();
            }
            catch { frames = []; }
            causes.Add(new(Symbol(cause.GetType().FullName ?? cause.GetType().Name),
                "0x" + unchecked((uint)cause.HResult).ToString("X8", CultureInfo.InvariantCulture),
                cause is Win32Exception native ? native.NativeErrorCode : null, Reason(cause), frames));
        }
        return new(1, attempt.Id, attempt.Operation, attempt.Role, attempt.Stage, causes.ToArray());
    }

    // Stable allowlisted reason codes, never a raw exception message.
    private static string Reason(Exception error)
    {
        var message = error.Message;
        if (message.StartsWith("Protected storage has an untrusted owner", StringComparison.Ordinal)) return "storage-owner-or-acl";
        if (message.StartsWith("Protected storage can be modified by an untrusted identity", StringComparison.Ordinal)) return "storage-writable-by-untrusted-identity";
        if (message.StartsWith("Reparse point in protected storage", StringComparison.Ordinal)) return "storage-reparse-point";
        if (message.StartsWith("Protected storage ancestor is missing", StringComparison.Ordinal)) return "storage-ancestor-missing";
        return message switch
        {
            "Recording authorization is incomplete." => "authorization-incomplete",
            "The original administrator session changed." => "administrator-logon-changed",
            "Unexpected recording administrator." => "administrator-process-mismatch",
            "Recording control requires elevation." or "An elevated administrator is required." => "administrator-not-elevated",
            "Target logon or recording policy changed." => "target-logon-or-policy-changed",
            "Unexpected recording controller." or "The observation controller changed." => "controller-identity-mismatch",
            "Recording job changed." => "job-identity-mismatch",
            "Recording agent is in another session." => "agent-session-mismatch",
            "Recording storage limit reached." => "storage-limit",
            "Another recording is already active." => "recording-already-active",
            "Stop the current observation before starting another one." => "observation-already-active",
            "The user declined recording or did not answer." => "consent-declined-or-timeout",
            "Required input guard privilege is unavailable." => "required-system-privilege-unavailable",
            "Could not start the selected-session input agent." => "create-process-as-user-failed",
            _ => error switch
            {
                SecurityException => "security-check-rejected",
                UnauthorizedAccessException => "access-denied",
                Win32Exception => "native-api-failure",
                OperationCanceledException => "cancelled-or-deadline",
                TimeoutException => "deadline",
                IOException => "io-or-protocol-failure",
                _ => "operation-failed"
            }
        };
    }

    internal static string Encode(RecordingDiagnosticInfo info) => Prefix + JsonSerializer.Serialize(info);

    internal static RecordingDiagnosticInfo? Decode(string payload, string expectedId)
    {
        if (payload.Length > 8192 || !payload.StartsWith(Prefix, StringComparison.Ordinal)) return null;
        try
        {
            var value = JsonSerializer.Deserialize<RecordingDiagnosticInfo>(payload[Prefix.Length..]);
            if (value is null || value.Version != 1 || value.Id != expectedId || value.Errors is null ||
                value.Errors.Length is < 1 or > 4 || value.Errors.Any(item =>
                    item is null || item.Type is null || item.Type.Length > 128 || item.HResult is null ||
                    item.HResult.Length > 32 || item.Reason is null || item.Reason.Length > 96 ||
                    item.Frames is null || item.Frames.Length > 8 || item.Frames.Any(frame => frame is null || frame.Length > 128)))
                return null;
            return value with
            {
                Operation = Symbol(value.Operation ?? "", 32), Role = Symbol(value.Role ?? "", 24),
                Stage = Symbol(value.Stage ?? "", 96),
                Errors = value.Errors.Select(item => item with { Type = Symbol(item.Type),
                    HResult = Symbol(item.HResult, 32), Reason = Symbol(item.Reason, 96),
                    Frames = item.Frames.Select(frame => Symbol(frame)).ToArray() }).ToArray()
            };
        }
        catch (JsonException) { return null; }
    }

    internal static void ReportStored(ObservationState state)
    {
        var info = Decode(state.Error, state.Job.Id);
        if (info is null) return;
        var attempt = new RecordingDiagnosticAttempt(info.Operation, info.Role, info.Id, state.Job.User, state.Job.TargetSid);
        Report(attempt, info);
    }

    internal static void Write(RecordingDiagnosticAttempt attempt, string action, string outcome, string? type = null)
    {
        try { WindowsManagerAudit.Write(action, outcome, attempt.User, attempt.Sid, Environment.ProcessId, type); }
        catch { } // Diagnostics must never replace the original error or authorize an operation.
    }

    internal static void Detail(RecordingDiagnosticAttempt attempt, string field, string value)
    {
        const int partLength = 80;
        value = value[..Math.Min(value.Length, 2048)];
        var parts = Math.Max(1, (value.Length + partLength - 1) / partLength);
        for (var part = 0; part < parts; part++)
        {
            var offset = part * partLength;
            var item = value.Substring(offset, Math.Min(partLength, value.Length - offset));
            Write(attempt, "observation.diagnostic",
                "id=" + attempt.Id + ";field=" + Symbol(field, 40) + ";part=" + (part + 1) + "/" + parts + ";value=" + item);
        }
    }

    internal static RecordingDiagnosticInfo Report(RecordingDiagnosticAttempt attempt, RecordingDiagnosticInfo info)
    {
        // List refresh is periodic. Retain correlation without flooding the rotating log.
        if (attempt.Operation == "list" || info.Role.StartsWith("helper", StringComparison.Ordinal))
        {
            var key = attempt.Operation + "|" + info.Id + "|" + info.Stage + "|" + info.Errors[0].Type + "|" + info.Errors[0].HResult;
            if (attempt.Operation == "list") key = "list|" + info.Stage + "|" + info.Errors[0].Type + "|" + info.Errors[0].HResult;
            lock (Sync)
            {
                var now = DateTime.UtcNow;
                if (Recent.TryGetValue(key, out var previous) && now - previous.At < TimeSpan.FromMinutes(1))
                    return info with { Id = previous.Id };
                if (Recent.Count >= 128) Recent.Clear();
                Recent[key] = (now, info.Id);
            }
        }
        Write(attempt, "observation.failed", "format=1;id=" + info.Id + ";role=" + info.Role + ";stage=" + info.Stage,
            info.Errors[0].Type);
        Detail(attempt, "operation", info.Operation);
        Detail(attempt, "role", info.Role);
        Detail(attempt, "stage", info.Stage);
        for (var i = 0; i < info.Errors.Length; i++)
        {
            var error = info.Errors[i];
            Detail(attempt, "cause." + i + ".type", error.Type);
            Detail(attempt, "cause." + i + ".hresult", error.HResult);
            if (error.Win32.HasValue) Detail(attempt, "cause." + i + ".win32", error.Win32.Value.ToString(CultureInfo.InvariantCulture));
            Detail(attempt, "cause." + i + ".reason", error.Reason);
            for (var j = 0; j < error.Frames.Length; j++) Detail(attempt, "cause." + i + ".frame." + j, error.Frames[j]);
        }
        return info;
    }

    internal static void EnvironmentDetails(RecordingDiagnosticAttempt attempt)
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            using var process = Process.GetCurrentProcess();
            Detail(attempt, "environment", "os=" + Environment.OSVersion.Version + ";x64=" + Environment.Is64BitProcess +
                ";interactive=" + Environment.UserInteractive + ";session=" + process.SessionId +
                ";administrator=" + new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator));
            Detail(attempt, "storage", "recordingRootExists=" + Directory.Exists(WindowsSessionRecording.Root) +
                ";helperExists=" + File.Exists(WindowsLegacyShadowBridge.HelperPath));
        }
        catch (Exception error) { Detail(attempt, "environment-unavailable", Symbol(error.GetType().Name)); }
    }

    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);
    internal static string Describe(RecordingDiagnosticInfo info)
    {
        var error = info.Errors[0];
        var security = error.Reason is "security-check-rejected" or "access-denied" or
            "storage-owner-or-acl" or "storage-writable-by-untrusted-identity" or "storage-reparse-point";
        var stage = info.Stage.Contains("scheduler", StringComparison.Ordinal) ? T("Регистрация служебного процесса", "Registering the helper") :
            info.Stage.Contains("pipe", StringComparison.Ordinal) ? T("Защищённый канал к служебному процессу", "Protected helper channel") :
            info.Stage.Contains("payload", StringComparison.Ordinal) ? T("Проверка установленного пакета", "Checking the installed payload") :
            info.Stage.Contains("validate", StringComparison.Ordinal) || info.Stage.Contains("authorization", StringComparison.Ordinal) ?
                T("Проверка полномочий и сеанса", "Checking authorization and the session") :
            info.Stage.Contains("storage", StringComparison.Ordinal) || info.Stage.Contains("status", StringComparison.Ordinal) ?
                T("Защищённое хранилище записи", "Protected recording storage") :
            info.Stage.Contains("consent", StringComparison.Ordinal) ? T("Подтверждение пользователя", "User consent") :
            info.Stage.Contains("agent", StringComparison.Ordinal) ? T("Запуск процесса в сеансе пользователя", "Starting the target-session process") :
                T("Операция наблюдения", "Observation operation");
        return T("Операция записи не выполнена.", "The recording operation failed.") + Environment.NewLine +
            T("Этап: ", "Stage: ") + stage + " [" + info.Stage + "]" + Environment.NewLine +
            (security ? T("Проверка безопасности отклонила действие.", "A security check rejected the operation.") :
                T("Не удалось завершить этот этап.", "This stage could not complete.")) + Environment.NewLine +
            error.Type + " | HRESULT " + error.HResult + (error.Win32.HasValue ? " | Win32 " + error.Win32 : "") +
            Environment.NewLine + T("Код диагностики: ", "Diagnostic ID: ") + info.Id +
            Environment.NewLine + T("Подробности записаны в журнал менеджера, если журналирование включено.",
                "Details are in the manager log if logging is enabled.");
    }
}

