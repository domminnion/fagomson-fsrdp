using System.Globalization;
using System.Text;

namespace Fagomson.SshServer.Deploy.Cli;

internal sealed class CliUsageException(string message) : Exception(message) { }

internal sealed class CliArguments
{
    private readonly Dictionary<string, string?> _values = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _environmentSecrets = new(StringComparer.OrdinalIgnoreCase);
    private static readonly List<string> Secrets = [];
    private static readonly HashSet<string> Flags = new(
        ["yes", "administrator", "ask-password", "ask-key-passphrase", "ask-archive-password", "ask-recovery-key",
         "ask-smtp-password", "unprotected", "acknowledge-disconnect", "delete-managed-account",
         "delete-profile-data", "remove-transfer", "remove-firewall"], StringComparer.Ordinal);

    public static CliArguments Parse(string[] args, string allowedOptions)
    {
        var allowed = allowedOptions.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);
        var parsed = new CliArguments();
        for (var i = 0; i < args.Length; i++)
        {
            var text = args[i];
            if (!text.StartsWith("--", StringComparison.Ordinal))
                throw new CliUsageException("Expected a named --option. Run --help.");
            var name = text[2..];
            if (!allowed.Contains(name))
                throw new CliUsageException("Unknown or misplaced option. Run --help for this command.");
            if (parsed._values.ContainsKey(name))
                throw new CliUsageException("Duplicate option: --" + name);
            string? value = null;
            if (!Flags.Contains(name))
            {
                if (++i >= args.Length || args[i].StartsWith("--", StringComparison.Ordinal))
                    throw new CliUsageException("Missing value for --" + name);
                value = args[i];
            }
            parsed._values.Add(name, value);
        }
        return parsed;
    }

    public bool Has(string name) => _values.ContainsKey(name);
    public string? Optional(string name) => _values.GetValueOrDefault(name);
    public string Required(string name) => !string.IsNullOrWhiteSpace(Optional(name))
        ? Optional(name)! : throw new CliUsageException("Required option: --" + name);

    public int Port(string name)
    {
        var value = PositiveInt(name);
        if (value > 65535) throw new CliUsageException("--" + name + " must be between 1 and 65535.");
        return value;
    }
    public int PositiveInt(string name) => int.TryParse(Required(name), NumberStyles.None,
        CultureInfo.InvariantCulture, out var value) && value > 0
        ? value : throw new CliUsageException("--" + name + " must be a positive integer.");
    public long PositiveLong(string name) => long.TryParse(Required(name), NumberStyles.None,
        CultureInfo.InvariantCulture, out var value) && value > 0
        ? value : throw new CliUsageException("--" + name + " must be a positive integer.");

    public void RequireConfirmation()
    {
        if (!Has("yes"))
            throw new CliUsageException("No changes made. This command requires explicit --yes confirmation.");
    }
    public void RequireDisconnectAcknowledgement()
    {
        if (!Has("acknowledge-disconnect"))
            throw new CliUsageException("This operation can stop your SSH connection. Arrange independent recovery access and add --acknowledge-disconnect.");
    }

    public void CaptureEnvironmentSecrets()
    {
        foreach (var pair in _values.Where(p => p.Key.EndsWith("-env", StringComparison.Ordinal)))
        {
            var name = pair.Value!;
            if (string.IsNullOrWhiteSpace(name) || name.Contains('=') || name.Any(char.IsControl))
                throw new CliUsageException("Invalid secret environment variable name.");
            if (!_environmentSecrets.ContainsKey(name))
            {
                var value = Environment.GetEnvironmentVariable(name)
                    ?? throw new CliUsageException("The requested secret environment variable is not set.");
                _environmentSecrets.Add(name, value);
                RememberSecret(value);
            }
        }
        foreach (var name in _environmentSecrets.Keys)
            Environment.SetEnvironmentVariable(name, null);
    }

    public string Secret(string name, bool required = false)
    {
        var env = Optional(name + "-env");
        var prompt = Has("ask-" + name);
        if (env is not null && prompt)
            throw new CliUsageException("Use either --" + name + "-env or --ask-" + name + ", not both.");
        string value;
        if (env is not null)
        {
            if (string.IsNullOrWhiteSpace(env) || env.Contains('=') || env.Any(char.IsControl))
                throw new CliUsageException("Invalid secret environment variable name.");
            value = _environmentSecrets.TryGetValue(env, out var captured)
                ? captured : throw new CliUsageException("The requested secret environment variable is not set.");
        }
        else if (prompt)
        {
            if (Console.IsInputRedirected)
                throw new CliUsageException("Hidden interactive input is unavailable. Use --" + name + "-env.");
            Console.Error.Write(name + ": ");
            var builder = new StringBuilder();
            try
            {
                while (true)
                {
                    var key = Console.ReadKey(intercept: true);
                    if (key.Key == ConsoleKey.Enter) break;
                    if (key.Key == ConsoleKey.Escape) throw new OperationCanceledException("Secret entry cancelled.");
                    if (key.Key == ConsoleKey.Backspace) { if (builder.Length > 0) builder.Length--; continue; }
                    if (char.IsControl(key.KeyChar)) continue;
                    if (builder.Length >= 4096) throw new CliUsageException("Secret is too long.");
                    builder.Append(key.KeyChar);
                }
                value = builder.ToString();
            }
            finally { builder.Clear(); Console.Error.WriteLine(); }
        }
        else
        {
            if (required)
                throw new CliUsageException("Supply --ask-" + name + " or --" + name + "-env.");
            value = "";
        }
        RememberSecret(value);
        if (required && value.Length == 0)
            throw new CliUsageException("A nonempty " + name + " is required.");
        return value;
    }

    public static void RememberSecret(string value)
    {
        if (value.Length == 0) return;
        lock (Secrets) { if (!Secrets.Contains(value, StringComparer.Ordinal)) Secrets.Add(value); }
    }
    public static string Redact(string text)
    {
        lock (Secrets)
            foreach (var secret in Secrets.OrderByDescending(s => s.Length))
                text = text.Replace(secret, "[redacted]", StringComparison.Ordinal);
        return text;
    }
    public void ClearSecrets()
    {
        lock (Secrets) Secrets.Clear();
        _environmentSecrets.Clear();
        _values.Clear();
    }
}
