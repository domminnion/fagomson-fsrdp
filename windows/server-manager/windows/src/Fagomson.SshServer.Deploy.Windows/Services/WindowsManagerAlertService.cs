using Fagomson.SshServer.Deploy.Core.Localization;
using Microsoft.Win32.SafeHandles;
using System.Globalization;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Fagomson.SshServer.Deploy.Windows.Services;

// Application-lifetime observer. Opt-in, no Windows service, no firewall/audit-policy changes, no historical mail flood.
internal static class WindowsManagerAlertService
{
    private sealed record Notice(DateTimeOffset Time, string Kind, string User, string Sid, string Detail);
    private sealed record PublicFile(string Digest, string[] Lines);
    private sealed record KeyTarget(string Sid, string User, string Path);
    private static readonly Regex Accepted = new(@"\bAccepted (?<method>\S+) for (?<user>.+?) from (?<ip>\S+) port (?<port>\d+)\b",
        RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
    private static readonly Regex Failed = new(@"\bFailed (?:password|publickey|keyboard-interactive(?:/pam)?) for (?:invalid user )?(?<user>.+?) from (?<ip>\S+) port (?<port>\d+)\b",
        RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
    private static readonly Regex Fingerprint = new(@"\bSHA256:[A-Za-z0-9+/]{20,}={0,2}",
        RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
    private static readonly Regex PublicKey = new(@"\b(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521))\s+(?<key>[A-Za-z0-9+/=]+)(?:\s|$)",
        RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
    private static readonly object Sync = new();
    private static CancellationTokenSource? _shutdown, _iteration;
    private static Task? _worker;
    private static string _status = "", _delivery = "";
    public static string Status => Volatile.Read(ref _status);
    public static string LastDelivery => Volatile.Read(ref _delivery);
    private static readonly List<Notice> Pending = [];
    private static readonly Dictionary<string, Queue<DateTimeOffset>> Failures = new(StringComparer.Ordinal);
    private static readonly Dictionary<string, DateTimeOffset> LastBrute = new(StringComparer.Ordinal);
    private static readonly Dictionary<string, PublicFile> KeyFiles = new(StringComparer.OrdinalIgnoreCase);
    private static readonly HashSet<string> UsedKeys = new(StringComparer.Ordinal);
    private static readonly Dictionary<string, DateTimeOffset> ManagedFingerprints = new(StringComparer.Ordinal);
    private static long? _sshCursor, _securityCursor;
    private static int _revision = -1, _omitted;
    private static DateTimeOffset _lastAttempt, _started;
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    public static void Start()
    {
        lock (Sync)
        {
            if (_worker is not null) return;
            _shutdown = new CancellationTokenSource();
            WindowsManagerSettingsStore.Changed += SettingsChanged;
            _worker = Task.Run(() => LoopAsync(_shutdown.Token));
        }
    }
    public static void Stop()
    {
        WindowsManagerSettingsStore.Changed -= SettingsChanged;
        lock (Sync) { _iteration?.Cancel(); _shutdown?.Cancel(); }
    }
    private static void SettingsChanged() { lock (Sync) _iteration?.Cancel(); }
    private static async Task LoopAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            using var iteration = CancellationTokenSource.CreateLinkedTokenSource(token);
            lock (Sync) _iteration = iteration;
            try { await PollAsync(iteration.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { }
            catch (Exception error)
            {
                _status = T("Мониторинг: данные недоступны. ", "Monitoring: data unavailable. ") + error.GetType().Name;
                WindowsManagerAudit.Write("alerts.poll", "failed", errorType: error.GetType().Name);
            }
            finally { lock (Sync) _iteration = null; }
            try { await Task.Delay(TimeSpan.FromSeconds(10), token).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }
    private static async Task PollAsync(CancellationToken token)
    {
        var options = WindowsManagerSettingsStore.Current;
        var revision = WindowsManagerSettingsStore.Revision;
        if (!options.EmailEnabled || !options.AlertsEnabled)
        {
            _revision = -1;
            _status = T("Почтовые оповещения выключены.", "Email alerts are off.");
            return;
        }
        if (_revision != revision)
        {
            _revision = revision; _started = DateTimeOffset.UtcNow;
            _sshCursor = _securityCursor = null; Pending.Clear(); Failures.Clear(); LastBrute.Clear();
            KeyFiles.Clear(); UsedKeys.Clear(); ManagedFingerprints.Clear(); _omitted = 0;
        }
        var accounts = WindowsAccountService.GetLocalAccounts();
        var warnings = new List<string>();
        if (options.AlertKeyChanges || options.AlertPackageKeyUse)
        {
            try { ReadKeys(options, accounts, warnings); }
            catch { warnings.Add(T("Наблюдение за ключами временно недоступно", "Key monitoring is temporarily unavailable")); }
        }
        token.ThrowIfCancellationRequested();
        if (options.AlertLogins || options.AlertBruteForce || options.AlertPackageKeyUse)
        {
            try
            {
                var events = WindowsAlertEventReader.ReadNew("OpenSSH/Operational", ref _sshCursor, out var reset);
                if (reset) warnings.Add("OpenSSH: " + T("журнал очищен", "log cleared"));
                foreach (var entry in events)
                {
                    token.ThrowIfCancellationRequested();
                    if (entry.Time >= _started) ProcessSsh(entry, options, accounts);
                }
                if (events.Count == 512) warnings.Add(T("OpenSSH: обрабатывается очередь событий", "OpenSSH: processing event backlog"));
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception error) { warnings.Add("OpenSSH: " + T("журнал недоступен", "log unavailable") + " (" + error.GetType().Name + ")"); }
        }
        if (options.AlertLogins || options.AlertPasswordChanges)
        {
            try
            {
                var events = WindowsAlertEventReader.ReadNew("Security", ref _securityCursor, out var reset);
                if (reset) warnings.Add("Security: " + T("журнал очищен", "log cleared"));
                foreach (var entry in events)
                {
                    token.ThrowIfCancellationRequested();
                    if (entry.Time >= _started) ProcessSecurity(entry, options, accounts);
                }
                if (events.Count == 512) warnings.Add(T("Security: обрабатывается очередь событий", "Security: processing event backlog"));
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception error) { warnings.Add("Security: " + T("журнал недоступен", "log unavailable") + " (" + error.GetType().Name + ")"); }
        }
        _status = T("Наблюдение включено; проверено ", "Monitoring enabled; checked ") + DateTime.Now.ToString("HH:mm:ss") +
            (warnings.Count == 0 ? "" : Environment.NewLine + string.Join("; ", warnings.Distinct()));
        if (Pending.Count == 0 || DateTimeOffset.UtcNow - _lastAttempt < TimeSpan.FromMinutes(1)) return;
        token.ThrowIfCancellationRequested();
        if (revision != WindowsManagerSettingsStore.Revision) return;
        var notices = Pending.ToArray();
        var omitted = _omitted;
        Pending.Clear(); _omitted = 0; _lastAttempt = DateTimeOffset.UtcNow;
        var body = T("Сервер: ", "Server: ") + Safe(Environment.MachineName) + Environment.NewLine +
            string.Join(Environment.NewLine + Environment.NewLine, notices.Select(n =>
                $"{n.Time.ToLocalTime():yyyy-MM-dd HH:mm:ss zzz} | {n.Kind}\n{T("Пользователь: ", "User: ")}{Safe(n.User)}\n{n.Detail}")) +
            (omitted > 0 ? Environment.NewLine + T($"Дополнительных событий не включено: {omitted}. Проверьте журнал сервера.",
                $"Additional events omitted: {omitted}. Check the server log.") : "") +
            Environment.NewLine + Environment.NewLine +
            T("Автоматическое оповещение SSH Server Manager. Отправлено по выбранным правилам; пароли и закрытые ключи не включены.",
                "Automatic SSH Server Manager alert. Sent according to selected rules; passwords and private keys are not included.");
        try
        {
            await WindowsAlertMailService.SendAsync(options.AlertRecipient, body, revision, token).ConfigureAwait(false);
            _delivery = T("Последнее письмо принято SMTP: ", "Last message accepted by SMTP: ") + DateTime.Now.ToString("HH:mm:ss");
            WindowsManagerAudit.Write("alerts.mail", "smtp-accepted");
        }
        catch (PackageEmailDeliveryUncertainException)
        {
            _delivery = T("Результат отправки неизвестен. Автоповтора нет; проверьте почту.",
                "Delivery outcome is uncertain. No automatic retry; check the mailbox.");
            WindowsManagerAudit.Write("alerts.mail", "uncertain");
        }
        catch (Exception error)
        {
            _delivery = T("Письмо не отправлено; автоповтора нет. Проверьте SMTP. ", "Message not sent; no automatic retry. Check SMTP. ") +
                error.GetType().Name;
            WindowsManagerAudit.Write("alerts.mail", "failed", errorType: error.GetType().Name);
        }
    }

    private static WindowsLocalAccount? Account(string user, IReadOnlyList<WindowsLocalAccount> accounts) =>
        accounts.FirstOrDefault(a => a.Name.Equals(user, StringComparison.OrdinalIgnoreCase) ||
            (Environment.MachineName + "\\" + a.Name).Equals(user, StringComparison.OrdinalIgnoreCase) ||
            (".\\" + a.Name).Equals(user, StringComparison.OrdinalIgnoreCase));
    private static bool Watches(WindowsManagerSettings options, string sid) =>
        options.WatchAllUsers || sid.Length > 0 && options.WatchedSids.Contains(sid, StringComparer.OrdinalIgnoreCase);
    private static string Safe(string value) => new(value.Where(c => !char.IsControl(c)).Take(240).ToArray());
    private static string Address(string value) => IPAddress.TryParse(value, out var address) ? address.ToString() : "?";
    private static void Add(Notice notice)
    {
        WindowsManagerAudit.Write("alert.event", notice.Kind, notice.User, notice.Sid);
        if (Pending.Count < 100) Pending.Add(notice); else _omitted++;
    }
    private static void ProcessSsh(WindowsAlertEvent entry, WindowsManagerSettings options, IReadOnlyList<WindowsLocalAccount> accounts)
    {
        if (!entry.Provider.Equals("OpenSSH", StringComparison.OrdinalIgnoreCase) || entry.Message.Length > 32768) return;
        var accepted = Accepted.Match(entry.Message);
        if (accepted.Success)
        {
            var user = accepted.Groups["user"].Value; var account = Account(user, accounts); var sid = account?.Sid ?? "";
            if (!Watches(options, sid)) return;
            var endpoint = "SSH | IP " + Address(accepted.Groups["ip"].Value) + " | " +
                T("порт клиента ", "client port ") + Safe(accepted.Groups["port"].Value);
            if (options.AlertLogins)
                Add(new(entry.Time, T("Успешный вход SSH", "Successful SSH login"), account?.Name ?? user, sid, endpoint));
            if (options.AlertPackageKeyUse && accepted.Groups["method"].Value == "publickey")
            {
                var fingerprint = Fingerprint.Match(entry.Message).Value.TrimEnd('=');
                var key = sid + "|" + fingerprint;
                if (fingerprint.Length > 0 && ManagedFingerprints.TryGetValue(key, out var issued) &&
                    entry.Time >= issued && UsedKeys.Add(key))
                    Add(new(entry.Time, T("Вход по ключу из комплекта", "Login using a package key"), account?.Name ?? user, sid,
                        endpoint + Environment.NewLine + fingerprint + Environment.NewLine +
                        T("Первый обнаруженный вход по этому ключу за время наблюдения. Это не подтверждение импорта ZIP клиентом.",
                            "First observed login using this key during monitoring. This does not confirm ZIP import by a client.")));
            }
            return;
        }
        if (!options.AlertBruteForce) return;
        var failed = Failed.Match(entry.Message);
        if (!failed.Success) return;
        var attemptedUser = failed.Groups["user"].Value; var target = Account(attemptedUser, accounts);
        if (!Watches(options, target?.Sid ?? "")) return;
        var ip = Address(failed.Groups["ip"].Value);
        if (ip == "?") return;
        if (!Failures.TryGetValue(ip, out var queue))
        {
            if (Failures.Count >= 512)
            { var remove = Failures.Keys.First(); Failures.Remove(remove); LastBrute.Remove(remove); }
            Failures[ip] = queue = new();
        }
        var oldest = entry.Time.AddMinutes(-options.FailureWindowMinutes);
        while (queue.Count > 0 && queue.Peek() < oldest) queue.Dequeue();
        queue.Enqueue(entry.Time);
        while (queue.Count > options.FailureThreshold) queue.Dequeue();
        if (queue.Count >= options.FailureThreshold &&
            (!LastBrute.TryGetValue(ip, out var last) || entry.Time - last >= TimeSpan.FromMinutes(15)))
        {
            LastBrute[ip] = entry.Time;
            Add(new(entry.Time, T("Возможный перебор паролей SSH", "Possible SSH authentication guessing"),
                target?.Name ?? attemptedUser, target?.Sid ?? "",
                T($"IP {ip}: не менее {options.FailureThreshold} отказов за {options.FailureWindowMinutes} мин. Последнее имя указано выше. Это признак, не доказательство атаки.",
                    $"IP {ip}: at least {options.FailureThreshold} failures in {options.FailureWindowMinutes} min. The last attempted user is shown above. This is an indicator, not proof of an attack.")));
        }
    }
    private static void ProcessSecurity(WindowsAlertEvent entry, WindowsManagerSettings options, IReadOnlyList<WindowsLocalAccount> accounts)
    {
        if (entry.Provider != "Microsoft-Windows-Security-Auditing" || !entry.AuditSuccess) return;
        var sid = entry.Value("TargetUserSid");
        if (sid.Length == 0) sid = entry.Value("TargetSid");
        var user = entry.Value("TargetUserName");
        var account = accounts.FirstOrDefault(a => a.Sid.Equals(sid, StringComparison.OrdinalIgnoreCase));
        if (!Watches(options, sid)) return;
        if (options.AlertLogins && entry.EventId == 4624 && entry.Value("LogonType") == "10")
            Add(new(entry.Time, T("Успешный вход RDP", "Successful RDP login"), account?.Name ?? user, sid,
                "IP " + Address(entry.Value("IpAddress")) + " | Security 4624"));
        if (options.AlertPasswordChanges && entry.EventId == 4723)
            Add(new(entry.Time, sid == entry.Value("SubjectUserSid")
                ? T("Пользователь изменил свой пароль", "User changed their password")
                : T("Подтверждённое изменение пароля", "Confirmed password change"), account?.Name ?? user, sid,
                "Security 4723 | " + T("Инициатор: ", "Actor: ") + Safe(entry.Value("SubjectUserName"))));
    }

    private static void ReadKeys(WindowsManagerSettings options, IReadOnlyList<WindowsLocalAccount> accounts, List<string> warnings)
    {
        var targets = new List<KeyTarget>();
        foreach (var account in accounts.Where(a => !a.ServiceAccount && Watches(options, a.Sid)))
        {
            try
            {
                var profile = WindowsAccountService.GetProfileDirectory(account.Name);
                if (!string.IsNullOrWhiteSpace(profile))
                    targets.Add(new(account.Sid, account.Name, Path.Combine(profile, ".ssh", "authorized_keys")));
                if (WindowsAccountService.IsAdministrator(account.Name))
                    targets.Add(new(account.Sid, account.Name, Path.Combine(
                        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ssh", "administrators_authorized_keys")));
            }
            catch { warnings.Add(T("Не все профили доступны для наблюдения за ключами", "Some profiles are unavailable for key monitoring")); }
        }
        var registrations = WindowsManagedKeyRegistry.GetMonitoringKeys();
        foreach (var record in registrations.Where(r => Watches(options, r.UserSid)))
            if (accounts.Any(a => a.Sid == record.UserSid))
                targets.Add(new(record.UserSid, record.UserName, record.AuthorizedKeysPath));
        ManagedFingerprints.Clear();
        foreach (var group in targets.GroupBy(t => Path.GetFullPath(t.Path), StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                var current = ReadPublicFile(group.Key);
                if (options.AlertKeyChanges && KeyFiles.TryGetValue(group.Key, out var previous) && previous.Digest != current.Digest)
                {
                    var users = group.DistinctBy(t => t.Sid).ToArray();
                    Add(new(DateTimeOffset.UtcNow, T("Изменён список SSH-ключей", "SSH authorized keys changed"),
                        string.Join(", ", users.Select(u => u.User)), users.Length == 1 ? users[0].Sid : "",
                        Path.GetFileName(group.Key) + Environment.NewLine +
                        T("Обнаружено изменение файла. Инициатор не установлен; для общего файла администраторов нельзя приписать изменение одному пользователю.",
                            "A file change was observed. The actor is unknown; a shared administrator file cannot be attributed to one user.")));
                }
                KeyFiles[group.Key] = current;
                foreach (var record in registrations.Where(r => Path.GetFullPath(r.AuthorizedKeysPath).Equals(group.Key, StringComparison.OrdinalIgnoreCase)))
                foreach (var line in current.Lines.Where(l => WindowsManagedKeyRegistry.LineHasTag(l, record.KeyTag)))
                {
                    var match = PublicKey.Match(line);
                    if (!match.Success) continue;
                    try
                    {
                        var fingerprint = "SHA256:" + Convert.ToBase64String(SHA256.HashData(
                            Convert.FromBase64String(match.Groups["key"].Value))).TrimEnd('=');
                        ManagedFingerprints[record.UserSid + "|" + fingerprint] = record.IssuedUtc;
                    }
                    catch (FormatException) { }
                }
            }
            catch { warnings.Add(T("Часть файлов authorized_keys недоступна или нестандартна", "Some authorized_keys files are unavailable or unsupported")); }
        }
    }
    private static PublicFile ReadPublicFile(string path)
    {
        path = Path.GetFullPath(path);
        if (Path.GetFileName(path) is not ("authorized_keys" or "administrators_authorized_keys"))
            throw new InvalidOperationException("Unsupported key file name.");
        try
        {
            for (var current = path; !string.IsNullOrEmpty(current); current = Path.GetDirectoryName(current))
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidOperationException("Reparse points are not supported.");
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var opened = new StringBuilder(32768);
            var length = GetFinalPathNameByHandle(stream.SafeFileHandle, opened, (uint)opened.Capacity, 0);
            var resolved = opened.ToString();
            if (resolved.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) resolved = @"\\" + resolved[8..];
            else if (resolved.StartsWith(@"\\?\", StringComparison.Ordinal)) resolved = resolved[4..];
            if (length == 0 || length >= opened.Capacity || !resolved.Equals(path, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Opened path changed.");
            if (stream.Length > 1024 * 1024) throw new InvalidOperationException("Key file too large.");
            using var data = new MemoryStream();
            var buffer = new byte[8192];
            int read;
            while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
            {
                if (data.Length + read > 1024 * 1024) throw new InvalidOperationException("Key file too large.");
                data.Write(buffer, 0, read);
            }
            var bytes = data.ToArray();
            return new(Convert.ToHexString(SHA256.HashData(bytes)),
                Encoding.UTF8.GetString(bytes).Split('\n'));
        }
        catch (FileNotFoundException) { return new("missing", []); }
        catch (DirectoryNotFoundException) { return new("missing", []); }
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder path, uint length, uint flags);
}
