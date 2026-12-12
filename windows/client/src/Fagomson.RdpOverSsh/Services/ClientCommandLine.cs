using System.Globalization;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Fagomson.RdpOverSsh.Models;
using Newtonsoft.Json;

namespace Fagomson.RdpOverSsh.Services;

// Console entry point in the same assembly as the GUI's importer and SSH services.
// Uses isolated CLI profiles but the same receive/verify/save/delete workflow as the GUI.
public static class ClientCommandLine
{
    private const long MaximumPackageBytes = 64L * 1024 * 1024;
    private static readonly string[] Commands =
        { "help", "profiles", "import", "import-check", "ssh-check", "exec", "rdp-check", "tunnel", "fetch-package", "self-test" };

    private static bool _humanOutput;

    public static int Run(string[] args)
    {
        _humanOutput = args.Any(value => value == "text") && args.Contains("--format");
        Console.OutputEncoding = new UTF8Encoding(false);
        ClientDiagnostics.Configure(false);
        LocalizationService.Initialize("ru");
        Options? options = null;
        Context? context = null;
        try
        {
            options = Options.Parse(args);
            _humanOutput = options.Get("format") == "text";
            if (options.Command == "help") { Console.WriteLine(Help); return 0; }
            var parent = options.Get("data-dir") ??
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Fagomson");
            var storage = Path.Combine(Path.GetFullPath(parent), "FSRDP-Cli");
            using var identity = WindowsIdentity.GetCurrent();
            var sid = identity.User?.Value ?? throw new InvalidOperationException("Windows SID is unavailable.");
            string gateKey;
            using (var sha = SHA256.Create())
                gateKey = BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(sid + "|" + storage.ToLowerInvariant()))).Replace("-", "");
            using var gate = new Mutex(false, @"Local\FSRDP.Cli." + gateKey);
            var owned = false;
            try
            {
                try { owned = gate.WaitOne(0); } catch (AbandonedMutexException) { owned = true; }
                if (!owned) throw new CliFailure(7, "Another CLI command is using this CLI data directory.");
                CreatePrivateDirectory(storage);
                PortableStorage.DataDirectoryOverride = storage;
                context = new Context(options, storage);
                context.ReadSecrets();
                using var cancellation = new CancellationTokenSource();
                ConsoleCancelEventHandler cancel = (_, e) => { e.Cancel = true; _ = Task.Run(() => cancellation.Cancel()); };
                Console.CancelKeyPress += cancel;
                try
                {
                    var lifetime = options.Timeout + (options.Command == "tunnel" ? options.Hold : 0);
                    var work = Task.Run(() => context.RunAsync(cancellation.Token));
                    var deadline = Task.Delay(TimeSpan.FromSeconds(lifetime));
                    var interrupted = Task.Delay(Timeout.Infinite, cancellation.Token);
                    var completed = Task.WhenAny(work, deadline, interrupted).GetAwaiter().GetResult();
                    if (completed != work)
                    {
                        _ = Task.Run(() => cancellation.Cancel());
                        try { Task.WhenAny(work, Task.Delay(1500)).GetAwaiter().GetResult(); } catch { }
                        var code = completed == interrupted ? 130 : 4;
                        Emit(options.Command, code, null, code == 130 ? "Cancelled." : "Command timed out.");
                        return code;
                    }
                    var result = work.GetAwaiter().GetResult();
                    Emit(options.Command, result.Code, result.Data, result.Error);
                    return result.Code;
                }
                finally { Console.CancelKeyPress -= cancel; }
            }
            finally { if (owned) gate.ReleaseMutex(); }
        }
        catch (Exception error)
        {
            var failure = error as CliFailure;
            var code = failure?.Code ?? (error is OperationCanceledException ? 130 : error is ArgumentException ? 2 : 3);
            var message = error is JsonException ? "Invalid profile JSON." : error.Message;
            Emit(options?.Command ?? "arguments", code, failure?.Details, context?.Redact(message) ?? message);
            return code;
        }
    }

    private static void Emit(string command, int code, object? data, string? error)
    {
        var json = JsonConvert.SerializeObject(new { ok = code == 0, code, command, data, error }, Formatting.None);
        if (_humanOutput) CliTextOutput.Write(json);
        else Console.WriteLine(json);
    }

    private static void CreatePrivateDirectory(string path)
    {
        if (Directory.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("CLI storage must not be a reparse point.");
        using var identity = WindowsIdentity.GetCurrent();
        var user = identity.User ?? throw new InvalidOperationException("Windows SID is unavailable.");
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        foreach (var sid in new[] { user, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null) })
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        Directory.CreateDirectory(path, security);
        Directory.SetAccessControl(path, security);
    }

    private sealed class Outcome
    {
        public Outcome(int code, object? data, string? error = null) { Code = code; Data = data; Error = error; }
        public int Code { get; }
        public object? Data { get; }
        public string? Error { get; }
    }

    private sealed class CliFailure : Exception
    {
        public CliFailure(int code, string message, object? details = null) : base(message) { Code = code; Details = details; }
        public int Code { get; }
        public object? Details { get; }
    }

    private sealed class Context
    {
        private readonly Options _options;
        private readonly string _storage;
        private string _password = "", _passphrase = "", _packagePassphrase = "";
        private HostKeyCheckResult? _rejectedHost, _observedHost;

        public Context(Options options, string storage)
        { _options = options; _storage = storage; }

        public void ReadSecrets()
        {
            _password = Secret("password-env", "ask-password", "SSH password: ");
            _passphrase = Secret("passphrase-env", "ask-passphrase", "Private key passphrase: ");
            _packagePassphrase = _options.Has("package-passphrase-env") || _options.Has("ask-package-passphrase")
                ? Secret("package-passphrase-env", "ask-package-passphrase", "Received key passphrase: ") : _passphrase;
        }

        private string Secret(string environmentOption, string promptOption, string prompt)
        {
            var name = _options.Get(environmentOption);
            if (name != null)
            {
                var value = Environment.GetEnvironmentVariable(name);
                if (string.IsNullOrEmpty(value)) throw new CliFailure(2, "The requested secret environment variable is empty.");
                return value;
            }
            if (!_options.Has(promptOption)) return "";
            if (Console.IsInputRedirected) throw new CliFailure(2, "Secret prompts require an interactive console. Use an environment-variable option.");
            Console.Error.Write(prompt);
            var result = new StringBuilder();
            while (true)
            {
                var key = Console.ReadKey(true);
                if (key.Key == ConsoleKey.Enter) { Console.Error.WriteLine(); return result.ToString(); }
                if (key.Key == ConsoleKey.Escape) throw new OperationCanceledException();
                if (key.Key == ConsoleKey.Backspace) { if (result.Length > 0) result.Length--; }
                else if (!char.IsControl(key.KeyChar)) result.Append(key.KeyChar);
            }
        }

        public string Redact(string value)
        {
            foreach (var secret in new[] { _password, _passphrase, _packagePassphrase })
                if (!string.IsNullOrEmpty(secret)) value = value.Replace(secret, "[secret]");
            return value.Length <= 3000 ? value : value.Substring(0, 3000);
        }

        private void Log(string value) => Console.Error.WriteLine(Redact(value));

        public async Task<Outcome> RunAsync(CancellationToken token)
        {
            if (_options.Command == "self-test")
                return new Outcome(0, await CliReceiveSelfTests.RunAsync(_storage, token));
            if (_options.Command == "profiles")
                return new Outcome(0, new { profiles = ServerPackageReceiveService.ReadProfiles().Select(Describe).ToArray(),
                    source = PortableStorage.ProfilesPath });
            var profile = await ReadProfileAsync();
            var original = new { host = profile.SshHost, port = profile.SshPort, user = profile.Username };
            if (_options.Get("host") is string host) profile.SshHost = host;
            if (_options.Get("port") is string port) profile.SshPort = ParseNumber(port, 1, 65535, "port");
            if (_options.Get("user") is string user) profile.Username = user;
            if (_options.Get("key") is string key)
            { profile.PrivateKeyPath = Path.GetFullPath(key); profile.Authentication = AuthenticationMode.PrivateKeyFile; }
            var storedAuthentication = profile.Authentication;
            if (_options.Has("password-env") || _options.Has("ask-password"))
            { profile.Authentication = AuthenticationMode.Password; profile.SshPassword = _password; }
            profile.PrivateKeyPassphrase = _passphrase;
            if (_options.Get("name") is string name) profile.Name = name;
            if (_options.Command == "import")
            {
                await ServerPackageReceiveService.PersistAsync(profile, profile, true, true, token);
                return new Outcome(0, new { profile = Describe(profile), cliStorage = _storage, guiProfileChanged = false });
            }
            if (_options.Command == "import-check")
                return new Outcome(0, new { profile = Describe(profile), originalEndpoint = original,
                    cliStorage = _storage, guiProfileChanged = false, networkChecked = false });

            ValidateConnection(profile);
            var wantsRdp = _options.Command == "rdp-check" || _options.Command == "tunnel";
            if (wantsRdp && !profile.RdpEnabled && !_options.Has("rdp-port"))
                throw new CliFailure(2, "RDP is disabled. Specify --rdp-port and optionally --rdp-host to test an explicit target.");
            var connectionProfile = ServerPackageReceiveService.Clone(profile);
            profile.Authentication = storedAuthentication;
            connectionProfile.RdpEnabled = wantsRdp;
            if (_options.Get("rdp-host") is string rdpHost) connectionProfile.DestinationHost = rdpHost;
            if (_options.Get("rdp-port") is string rdpPort) connectionProfile.DestinationPort = ParseNumber(rdpPort, 1, 65535, "rdp-port");
            connectionProfile.LocalPort = _options.Get("local-port") is string localPort ? ParseNumber(localPort, 0, 65535, "local-port") : 0;
            connectionProfile.SshTimeoutSeconds = Math.Min(_options.Timeout, 15);
            using var tunnel = new SshTunnelService { HostKeyPolicy = HostKeyAllowed };
            using var cancelConnection = token.Register(() => { try { tunnel.StopAsync().GetAwaiter().GetResult(); } catch { } });
            using var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            connectTimeout.CancelAfter(TimeSpan.FromSeconds(_options.Timeout));
            var boundPort = await ConnectAsync(tunnel, connectionProfile, connectTimeout.Token);
            connectTimeout.CancelAfter(Timeout.Infinite);
            var endpoint = new { host = profile.SshHost, port = profile.SshPort, user = profile.Username,
                sshImplementation = tunnel.Capabilities.Implementation.ToString(), ip = tunnel.CurrentEndpoint?.ToString(), hostKey = _observedHost?.PresentedFingerprint,
                authentication = connectionProfile.Authentication.ToString() };
            switch (_options.Command)
            {
                case "ssh-check":
                {
                    if (_options.Has("auth-only"))
                        return new Outcome(0, new { endpoint, originalEndpoint = original, authenticated = true,
                            commandChannelVerified = false, tunnelChecked = false, authenticationOnly = true });
                    try
                    {
                        var marker = "FSRDP_CHECK_" + Guid.NewGuid().ToString("N");
                        var probe = await tunnel.ExecuteCommandAsync(tunnel.IsRouterOs ? ":put \"" + marker + "\"" : "echo " + marker,
                            TimeSpan.FromSeconds(_options.Timeout), token);
                        var usable = probe.Success && probe.Output.IndexOf(marker, StringComparison.Ordinal) >= 0;
                        return new Outcome(usable ? 0 : 3, new { endpoint, originalEndpoint = original, authenticated = true,
                            commandChannelVerified = usable, tunnelChecked = false, authenticationOnly = false },
                            usable ? null : "SSH authentication succeeded, but command execution was not confirmed. Use rdp-check to test forwarding.");
                    }
                    catch (OperationCanceledException) { throw; }
                    catch (Exception error)
                    {
                        return new Outcome(3, new { endpoint, originalEndpoint = original, authenticated = true,
                            commandChannelVerified = false, tunnelChecked = false, authenticationOnly = false },
                            "SSH authentication succeeded, but the command channel failed: " + Redact(error.Message));
                    }
                }
                case "exec":
                    var command = _options.Get("command");
                    if (_options.Get("command-file") is string commandFile)
                    {
                        if (new FileInfo(commandFile).Length > 1024 * 1024) throw new CliFailure(2, "Command file exceeds 1 MiB.");
                        command = File.ReadAllText(commandFile);
                    }
                    var execution = await tunnel.ExecuteCommandAsync(command!, TimeSpan.FromSeconds(_options.Timeout), token);
                    return new Outcome(execution.Success ? 0 : 5, new { endpoint, remoteExitCode = execution.ExitStatus,
                        stdout = execution.Output, stderr = execution.Error }, execution.Success ? null : "Remote command returned a nonzero exit status.");
                case "rdp-check":
                    var available = await tunnel.ProbeRdpAsync(boundPort, TimeSpan.FromSeconds(Math.Min(10, _options.Timeout)), token);
                    return new Outcome(available ? 0 : 8, new { endpoint, rdpAvailable = available,
                        target = connectionProfile.DestinationHost, targetPort = connectionProfile.DestinationPort, localPort = boundPort,
                        desktopLoginTested = false }, available ? null : "RDP protocol response was not received through the tunnel.");
                case "tunnel":
                    if (boundPort == 0) throw new CliFailure(8, "This endpoint does not support the requested RDP tunnel.");
                    Emit("tunnel", 0, new { state = "connected", endpoint, localHost = "127.0.0.1", localPort = boundPort,
                        target = connectionProfile.DestinationHost, targetPort = connectionProfile.DestinationPort, holdSeconds = _options.Hold }, null);
                    for (var second = 0; second < _options.Hold; second++)
                    {
                        await Task.Delay(1000, token);
                        if (!tunnel.IsConnected) throw new CliFailure(3, "SSH connection closed while holding the tunnel.");
                    }
                    return new Outcome(0, new { state = "closed", endpoint });
                case "fetch-package":
                    return await FetchPackageAsync(tunnel, profile, endpoint, token);
                default:
                    throw new CliFailure(2, "Unsupported command.");
            }
        }

        private async Task<ConnectionProfile> ReadProfileAsync()
        {
            if (_options.Get("package") is string package)
            {
                if (!File.Exists(package)) throw new FileNotFoundException("Package was not found.", package);
                if (new FileInfo(package).Length > MaximumPackageBytes) throw new InvalidDataException("Package exceeds 64 MiB.");
                var profiles = await PortableProfilePackage.ImportAsync(Path.GetFullPath(package));
                if (profiles.Count != 1) throw new InvalidDataException("Exactly one profile is required in the package.");
                return profiles[0];
            }
            if (_options.Get("profile") is string selector)
            {
                var profiles = ServerPackageReceiveService.ReadProfiles();
                var byId = profiles.Where(profile => string.Equals(profile.Id, selector, StringComparison.OrdinalIgnoreCase)).ToArray();
                var selected = byId.Length > 0 ? byId :
                    profiles.Where(profile => string.Equals(profile.Name, selector, StringComparison.OrdinalIgnoreCase)).ToArray();
                if (selected.Length != 1) throw new CliFailure(2, "Select one CLI profile by its ID or unique name. Use import or fetch-package first.");
                return selected[0];
            }
            return new ConnectionProfile { Name = (_options.Get("user") ?? "user") + "@" + (_options.Get("host") ?? "host"), SshHost = _options.Get("host") ?? "",
                SshPort = _options.Get("port") is string value ? ParseNumber(value, 1, 65535, "port") : 22,
                Username = _options.Get("user") ?? "", RdpEnabled = true };
        }

        private static void ValidateConnection(ConnectionProfile profile)
        {
            if (profile.TransportMode != ConnectionTransportMode.SshTunnel)
                throw new CliFailure(2, "This CLI version supports SSH profiles, not direct RDP.");
            profile.SshHost = EndpointAddressList.Normalize(profile.SshHost);
            if (profile.SshPort < 1 || profile.SshPort > 65535 || string.IsNullOrWhiteSpace(profile.Username))
                throw new CliFailure(2, "A valid SSH host, port and username are required.");
        }

        private bool HostKeyAllowed(HostKeyCheckResult result)
        {
            _observedHost = result;
            var expected = _options.Get("host-key");
            var pinned = expected != null && string.Equals(
                expected.Trim().TrimEnd('='), result.PresentedFingerprint.TrimEnd('='), StringComparison.Ordinal);
            var allowed = result.Decision != HostKeyDecision.Changed &&
                (expected != null ? pinned : result.Decision == HostKeyDecision.Trusted || _options.Has("trust-new-host"));
            if (!allowed) _rejectedHost = result;
            return allowed;
        }

        private async Task<int> ConnectAsync(SshTunnelService tunnel, ConnectionProfile profile, CancellationToken token)
        {
            var resolver = new EndpointResolver();
            var addresses = await resolver.ResolveAsync(profile.SshHost, token);
            if (addresses.Count == 0) throw new CliFailure(3, "DNS returned no IPv4 addresses.");
            var candidates = await resolver.ProbeAsync(addresses, profile.SshPort,
                TimeSpan.FromSeconds(Math.Min(3, _options.Timeout)), Log, token);
            Exception? last = null;
            foreach (var candidate in candidates)
            {
                token.ThrowIfCancellationRequested(); _rejectedHost = null;
                try { return await tunnel.ConnectAsync(profile, candidate.Address, Log, token); }
                catch (OperationCanceledException) { throw; }
                catch (HostKeyChangedException changed)
                {
                    throw new CliFailure(6, "The stored SSH host key changed. Automatic replacement is not allowed.",
                        new { previous = changed.Change.PreviousFingerprint, presented = changed.Change.PresentedFingerprint });
                }
                catch (Exception error)
                {
                    if (_rejectedHost != null) throw new CliFailure(6,
                        "SSH host key is not approved. Verify it and pass --host-key SHA256:...; --trust-new-host is first-use trust only.",
                        new { host = _rejectedHost.Host, port = _rejectedHost.Port, fingerprint = _rejectedHost.PresentedFingerprint });
                    last = error;
                    if (SshTunnelService.IsCredentialFailure(error)) throw;
                    Log(candidate.Address + ": " + error.Message);
                }
            }
            throw new CliFailure(3, last == null ? "No SSH endpoint responded." : Redact(last.Message));
        }

        private async Task<Outcome> FetchPackageAsync(SshTunnelService tunnel, ConnectionProfile current,
            object endpoint, CancellationToken token)
        {
            string? destination = null;
            string? publish = null;
            string? staged = null;
            if (_options.Get("out") is string outputPath)
            {
                destination = Path.GetFullPath(outputPath);
                if (!destination.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                    throw new CliFailure(2, "--out must name a ZIP file.");
                if (File.Exists(destination) || Directory.Exists(destination))
                    throw new CliFailure(2, "Output already exists; it will not be overwritten.");
                var parent = Path.GetDirectoryName(destination)!;
                if (!Directory.Exists(parent)) throw new CliFailure(2, "The output directory must already exist.");
                publish = Path.Combine(parent, ".fsrdp-cli-" + Guid.NewGuid().ToString("N"));
                CreatePrivateDirectory(publish);
                staged = Path.Combine(publish, "profile.zip");
            }
            var work = Path.Combine(_storage, "receive-" + Guid.NewGuid().ToString("N"));
            CreatePrivateDirectory(work);
            var downloaded = Path.Combine(work, "received.zip");
            try
            {
                using var sftp = await tunnel.CreateSftpClientAsync(Log, token);
                sftp.OperationTimeout = TimeSpan.FromSeconds(_options.Timeout);
                using var cancelSftp = token.Register(() => { try { sftp.Dispose(); } catch { } });
                var package = await ServerPackageReceiveService.DownloadAsync(sftp, current, downloaded, token);
                var imported = package.Profile;
                var sourceEndpoint = new { host = imported.SshHost, port = imported.SshPort };
                var portDiffers = imported.SshPort != current.SshPort;
                var differs = portDiffers || !string.Equals(imported.SshHost, current.SshHost, StringComparison.OrdinalIgnoreCase);
                if (portDiffers && !_options.Has("use-connected-endpoint"))
                    throw new CliFailure(2, "Package port differs. Pass --use-connected-endpoint to retain the authenticated address and port.",
                        new { packageEndpoint = sourceEndpoint, connectedEndpoint = endpoint, serverCopyDeleted = false });
                ServerPackageReceiveService.UseConnectedEndpoint(imported, current);
                imported.PrivateKeyPassphrase = _packagePassphrase;
                var incomingFingerprint = SshLocalKeyService.OpenPrivateKeyInformation(
                    imported.PrivateKeyPath, imported.PrivateKeyPassphrase).Fingerprint;
                var currentFingerprint = ServerPackageReceiveService.CurrentFingerprint(current);
                var sameKey = ServerPackageReceiveService.KeysMatch(currentFingerprint, incomingFingerprint);
                var details = new { currentFingerprint, incomingFingerprint, sameKey,
                    packageEndpoint = sourceEndpoint, connectedEndpoint = endpoint, serverCopyDeleted = false };
                if (!Confirm(sameKey
                    ? "The key is unchanged. Verify, save the CLI profile and remove the one-time server copy?"
                    : "Verify the new key, save it in the CLI profile and remove the one-time server copy?", details))
                    throw new OperationCanceledException("Package retrieval declined; the server copy was not removed.");
                var result = await ServerPackageReceiveService.CompleteAsync(current, imported, sameKey,
                    (candidate, ct) => tunnel.VerifyAuthenticationAsync(candidate, Log, ct),
                    async (candidate, ct) =>
                    {
                        if (staged != null)
                        {
                            PortableProfilePackage.Export(candidate, staged);
                            ct.ThrowIfCancellationRequested();
                            File.Move(staged, destination!);
                        }
                        await ServerPackageReceiveService.PersistAsync(candidate, current, sameKey, true, ct);
                    },
                    ct => ServerPackageReceiveService.DeleteUnchangedAsync(sftp, package, ct), token,
                    initializeRdpFromPackage: !_options.Has("profile") && !_options.Has("package"));
                return new Outcome(result.ServerCopyDeleted ? 0 : 9,
                    new { endpoint, packageEndpoint = sourceEndpoint, output = destination, profile = Describe(current),
                        keyAuthenticationVerified = true, endpointUpdated = differs, sameKey,
                        keyReplaced = result.KeyReplaced, profileSaved = true, serverCopyDeleted = result.ServerCopyDeleted,
                        guiProfileChanged = false, cleanupError = Redact(result.CleanupError) },
                    result.ServerCopyDeleted ? null : "The profile was saved, but server copy removal was not confirmed.");
            }
            finally
            {
                foreach (var file in new[] { downloaded, staged })
                    if (file != null) { try { if (File.Exists(file)) File.Delete(file); } catch { } }
                foreach (var directory in new[] { work, publish })
                    if (directory != null) { try { Directory.Delete(directory, false); } catch { } }
            }
        }

        private bool Confirm(string message, object details)
        {
            if (_options.Has("yes")) return true;
            if (Console.IsInputRedirected)
                throw new CliFailure(2, message + " Pass --yes to confirm this operation.", details);
            Console.Error.WriteLine(JsonConvert.SerializeObject(details));
            Console.Error.Write(message + " [y/N] ");
            return string.Equals(Console.ReadLine()?.Trim(), "y", StringComparison.OrdinalIgnoreCase);
        }

        private static object Describe(ConnectionProfile profile) => new
        {
            id = profile.Id, name = profile.Name, host = profile.SshHost, port = profile.SshPort,
            user = profile.Username, transport = profile.TransportMode.ToString(),
            authentication = profile.Authentication.ToString(),
            privateKeyPresent = !string.IsNullOrWhiteSpace(profile.PrivateKeyPath) && File.Exists(PortableStorage.ResolvePath(profile.PrivateKeyPath)),
            rdpEnabled = profile.RdpEnabled, rdpHost = profile.DestinationHost, rdpPort = profile.DestinationPort
        };
    }

    private static int ParseNumber(string value, int minimum, int maximum, string name)
    {
        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var result) ||
            result < minimum || result > maximum) throw new CliFailure(2, "Invalid --" + name + ".");
        return result;
    }

    private sealed class Options
    {
        private readonly Dictionary<string, string?> _values = new Dictionary<string, string?>(StringComparer.Ordinal);
        private static readonly HashSet<string> Flags = new HashSet<string>(new[]
            { "ask-password", "ask-passphrase", "ask-package-passphrase", "trust-new-host", "use-connected-endpoint", "yes", "auth-only" }, StringComparer.Ordinal);
        private static readonly HashSet<string> Values = new HashSet<string>(new[]
            { "package", "profile", "host", "port", "user", "key", "host-key", "password-env", "passphrase-env",
              "command", "command-file", "out", "timeout", "hold", "rdp-host", "rdp-port", "local-port", "data-dir", "name", "package-passphrase-env", "format" }, StringComparer.Ordinal);
        public string Command { get; private set; } = "help";
        public int Timeout { get; private set; } = 30;
        public int Hold { get; private set; } = 60;
        public bool Has(string name) => _values.ContainsKey(name);
        public string? Get(string name) => _values.TryGetValue(name, out var value) ? value : null;

        public static Options Parse(string[] args)
        {
            var options = new Options();
            if (args.Length == 0 || args[0] == "--help" || args[0] == "-h") return options;
            options.Command = args[0].ToLowerInvariant();
            if (!Commands.Contains(options.Command)) throw new CliFailure(2, "Unknown command. Run FSRDP.Cli.exe help.");
            for (var i = 1; i < args.Length; i++)
            {
                var token = args[i];
                if (!token.StartsWith("--", StringComparison.Ordinal)) throw new CliFailure(2, "Expected a named option.");
                var name = token.Substring(2);
                if (options._values.ContainsKey(name) || (!Flags.Contains(name) && !Values.Contains(name)))
                    throw new CliFailure(2, "Unknown or duplicate option: --" + name);
                if (Flags.Contains(name)) options._values.Add(name, null);
                else
                {
                    if (++i == args.Length || args[i].Length == 0) throw new CliFailure(2, "Missing value for --" + name);
                    options._values.Add(name, args[i]);
                }
            }
            if (options.Get("format") is string format && format != "text" && format != "json")
                throw new CliFailure(2, "--format must be text or json.");
            if (options.Has("auth-only") && options.Command != "ssh-check")
                throw new CliFailure(2, "--auth-only requires ssh-check.");
            if (options.Get("timeout") is string timeout) options.Timeout = ParseNumber(timeout, 1, 300, "timeout");
            if (options.Get("hold") is string hold) options.Hold = ParseNumber(hold, 1, 3600, "hold");
            if (options.Has("package") && options.Has("profile")) throw new CliFailure(2, "Choose --package or --profile.");
            if (options.Has("password-env") && options.Has("ask-password") ||
                options.Has("passphrase-env") && options.Has("ask-passphrase") ||
                options.Has("package-passphrase-env") && options.Has("ask-package-passphrase"))
                throw new CliFailure(2, "Choose a secret prompt or environment variable, not both.");
            if (options.Has("key") && (options.Has("password-env") || options.Has("ask-password")))
                throw new CliFailure(2, "Choose key or password authentication.");
            if (options.Command == "exec" && options.Has("command") == options.Has("command-file"))
                throw new CliFailure(2, "exec requires exactly one of --command or --command-file.");
            if (options.Command != "exec" && (options.Has("command") || options.Has("command-file")))
                throw new CliFailure(2, "Remote commands require exec.");
            if (options.Command != "fetch-package" && (options.Has("yes") || options.Has("out") ||
                options.Has("use-connected-endpoint") || options.Has("package-passphrase-env") || options.Has("ask-package-passphrase")))
                throw new CliFailure(2, "Receive confirmation and output options require fetch-package.");
            if (options.Command == "import" && !options.Has("package"))
                throw new CliFailure(2, "import requires --package.");
            if (options.Command == "import-check" && !options.Has("package") && !options.Has("profile"))
                throw new CliFailure(2, "import-check requires --package or --profile.");
            return options;
        }
    }

    private static readonly string Help = "FSRDP CLI " + ProductVersion.Display + @"
Commands:
  profiles          List isolated CLI profiles.
  import            Import and save one FSRDP ZIP in CLI storage.
  import-check      Validate/import one ZIP; do not save a profile or connect.
  ssh-check         Authenticate and verify command execution; no tunnel claim.
  exec              Run one remote command, then disconnect.
  rdp-check         Probe RDP through SSH; no desktop login.
  tunnel            Hold a loopback RDP tunnel (default 60 seconds).
  fetch-package     Verify, save profile, then delete one-time server copy.
  self-test         Local receive workflow/import tests; no server connections.

Profile source:
  --package FILE.zip | --profile CLI_ID_OR_UNIQUE_NAME
  Or: --host DNS_OR_IP --port PORT --user USER --key KEYFILE
  --host / --port / --user override the selected endpoint for this operation.
  --name NAME sets the imported/received profile name. GUI data is never changed.

Authentication:
  --password-env NAME | --ask-password
  --passphrase-env NAME | --ask-passphrase
  --package-passphrase-env NAME | --ask-package-passphrase (received key)
  --host-key SHA256:FINGERPRINT   Independently verified server fingerprint.
  --trust-new-host               First-use trust only; never replaces a changed key.

Receive:
  --yes                          Confirm applying the key and deleting server ZIP.
  --use-connected-endpoint       Confirm a port mismatch; keep connected host/port.
  --out FILE.zip                 Optional additional export; must not already exist.
  Without --yes: console confirmation, or code 2 for redirected stdin.
  Failed verification or local save leaves the server copy intact.

Other options:
  --format text|json             Readable Russian output or JSON (default).
  --auth-only                    ssh-check: authentication only, no channel test.
  --command TEXT | --command-file FILE        exec only
  --rdp-host HOST --rdp-port PORT --local-port PORT
  --timeout SECONDS (1..300, default 30) --hold SECONDS (1..3600, default 60)
  --data-dir PARENT   Isolated data is placed in PARENT\FSRDP-Cli.

Output: JSON stdout, progress stderr. tunnel emits connected and closed results.
Codes: 0 success, 2 arguments/confirmation, 3 connection/import, 4 timeout,
       5 remote command failed, 6 host key, 7 storage busy, 8 RDP unavailable,
       9 local commit succeeded but server cleanup unconfirmed, 130 cancelled.
Use the inner FSRDP ZIP, not an encrypted email envelope.
Local self-tests do not prove SSH/SFTP/NAT interoperability on a real server.";
}
