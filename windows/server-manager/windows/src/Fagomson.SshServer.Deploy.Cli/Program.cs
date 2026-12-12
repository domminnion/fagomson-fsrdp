using System.ComponentModel;
using System.Globalization;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Nodes;
using Fagomson.SshServer.Deploy.Core;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows;
using Fagomson.SshServer.Deploy.Windows.Models;
using Fagomson.SshServer.Deploy.Windows.Services;

namespace Fagomson.SshServer.Deploy.Cli;

internal static class Program
{
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() }
    };
    private static readonly Dictionary<string, string> Commands = new(StringComparer.Ordinal)
    {
        ["ownership-status"] = "",
        ["ssh-personal-status"] = "",
        ["ssh-personal-migrate"] = "revision bindings acknowledge-disconnect yes",
        ["panel-uninstall-plan"] = "",
        ["panel-uninstall-rollback"] = "revision acknowledge-disconnect yes",
        ["ownership-initialize"] = "owner-sid state recovery-out yes",
        ["administrator-grant"] = "user sid scope users revision yes",
        ["administrator-revoke"] = "user sid revision yes",
        ["ownership-transfer"] = "user sid revision yes",
        ["ownership-transfer-cancel"] = "revision yes",
        ["ownership-transfer-accept"] = "revision recovery-out yes",
        ["ownership-recover"] = "recovery-key-env ask-recovery-key recovery-out yes",
        ["status"] = "",
        ["users"] = "",
        ["user-info"] = "user",
        ["user-adopt-plan"] = "user sid",
        ["user-adopt"] = "user sid profile revision yes",
        ["activity"] = "user",
        ["packages"] = "user",
        ["cleanup-list"] = "",
        ["session-shadow-check"] = "user",
        ["shadow-policy"] = "",
        ["shadow-policy-set"] = "mode consent expected yes",
        ["user-create"] = "user name administrator password-env ask-password key-passphrase-env ask-key-passphrase yes",
        ["package-issue"] = "user sid name password-env ask-password key-passphrase-env ask-key-passphrase yes",
        ["user-enable"] = "user sid yes",
        ["user-disable"] = "user sid yes",
        ["user-password"] = "user sid password-env ask-password yes",
        ["user-revoke"] = "user sid yes",
        ["user-delete"] = "user sid profile-data yes",
        ["package-deliver"] = "user sid yes",
        ["package-reserve"] = "user sid yes",
        ["package-export"] = "user sid out yes",
        ["package-port"] = "user sid source port yes",
        ["package-email"] = "user sid source to host port smtp-password-env ask-smtp-password archive-password-env ask-archive-password unprotected yes",
        ["session-end"] = "user sid session-id yes",
        ["sessions-end-all"] = "user sid yes",
        ["process-end"] = "user sid pid created yes",
        ["cleanup-retry"] = "sid operation-id yes",
        ["server-port"] = "port acknowledge-disconnect yes",
        ["server-install"] = "user sid port name password-env ask-password key-passphrase-env ask-key-passphrase acknowledge-disconnect yes",
        ["server-remove"] = "mode user sid delete-managed-account delete-profile-data remove-transfer remove-firewall acknowledge-disconnect yes"
    };
    private static readonly HashSet<string> ReadCommands =
        new(["ownership-status", "ssh-personal-status", "panel-uninstall-plan", "status", "users", "user-info", "activity", "packages", "cleanup-list", "session-shadow-check", "shadow-policy", "user-adopt-plan"], StringComparer.Ordinal);
    private sealed record Result(int Code, object Data);

    private static bool _humanOutput;

    [STAThread]
    private static int Main(string[] args)
    {
        // OpenSSH starts this same EXE for the protected askpass exchange.
        // It must run before JSON, locks, privilege checks or normal CLI parsing.
        if (WindowsKeygenAskpass.TryRun(args, out var helperCode)) return helperCode;
        if (WindowsSshdSystemCheck.TryRun(args, out var checkerCode)) return checkerCode;
        Console.OutputEncoding = new UTF8Encoding(false);
        try { args = ReadOutputFormat(args); }
        catch (CliUsageException error) { return WriteResult("arguments", 2, null, error.Message); }
        var command = args.Length == 0 ? "help" : args[0].ToLowerInvariant();
        if (command == "--setup-runtime-check" && args.Length == 1)
        {
            try
            {
                var text = new System.Windows.Controls.TextBlock { Text = DeployBuildInfo.DisplayVersion };
                text.Measure(new System.Windows.Size(280, 40));
                Console.WriteLine("FSRDP-MANAGER-RUNTIME-READY " + DeployBuildInfo.DisplayVersion);
                return 0;
            }
            catch (Exception error)
            {
                Console.Error.WriteLine(error.GetType().Name + ": " + error.Message);
                return 1;
            }
        }
        if (command is "help" or "--help" or "-h")
        {
            PrintHelp();
            return 0;
        }
        if (command is "version" or "--version")
        {
            WriteResult(command, 0, new { version = DeployBuildInfo.DisplayVersion });
            return 0;
        }

        CliArguments? options = null;
        try
        {
            if (!Commands.TryGetValue(command, out var allowed))
                throw new CliUsageException("Unknown command. Run --help.");
            options = CliArguments.Parse(args.Skip(1).ToArray(), allowed);
            if (!ReadCommands.Contains(command))
                options.RequireConfirmation();
            options.CaptureEnvironmentSecrets();
            using var identity = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                throw new UnauthorizedAccessException("Run CLI from an elevated terminal or an administrator SSH session. CLI never opens a UAC window.");

            // Keep mutex acquisition and release on Main's thread, not an async continuation.
            using var instance = new WindowsManagerInstanceService();
            if (!instance.IsPrimary || instance.FindLegacyInstance() is not null)
                return WriteResult(command, 7, null, "Close the running manager before using CLI.");
            using var operation = new WindowsManagerOperationGate();
            if (!operation.IsAcquired)
                return WriteResult(command, 7, null, "Another GUI or CLI manager is running on this computer.");

            DeployLanguage.Initialize();
            if (command is "ssh-personal-status" or "ssh-personal-migrate" or "panel-uninstall-plan" or "panel-uninstall-rollback" or
                "administrator-grant" or "administrator-revoke" or "ownership-transfer" or
                "ownership-transfer-cancel" or "server-remove" or
                "shadow-policy-set" or "cleanup-retry" or "user-adopt-plan" or "user-adopt")
                WindowsManagerOwnership.RequireOwner();
            else if (command is not ("ownership-status" or "ownership-initialize" or
                "ownership-transfer-accept" or "ownership-recover"))
                WindowsManagerOwnership.RequirePanelAccess();
            using var stop = new CancellationTokenSource();
            ConsoleCancelEventHandler handler = (_, e) => { e.Cancel = true; stop.Cancel(); };
            Console.CancelKeyPress += handler;
            try
            {
                WindowsManagerAudit.Write("cli." + command, "requested");
                var result = RunAsync(command, options, stop.Token).GetAwaiter().GetResult();
                WindowsManagerAudit.Write("cli." + command, result.Code == 0 ? "success" : "partial");
                return WriteResult(command, result.Code, result.Data,
                    result.Code == 0 ? null : "Completed with warnings or pending work. Inspect data before retrying.");
            }
            finally { Console.CancelKeyPress -= handler; }
        }
        catch (Exception error)
        {
            var code = error switch
            {
                CliUsageException or ArgumentException => 2,
                UnauthorizedAccessException => 5,
                Win32Exception { NativeErrorCode: 5 } => 5,
                OperationCanceledException => 130,
                PackageEmailDeliveryUncertainException => 9,
                _ => 3
            };
            if (code != 2)
                WindowsManagerAudit.Write("cli." + command, "failed", errorType: error.GetType().Name);
            return WriteResult(command, code, null, CliArguments.Redact(error.Message));
        }
        finally { options?.ClearSecrets(); }
    }

    private static int WriteResult(string command, int code, object? data, string? error = null)
    {
        var node = JsonSerializer.SerializeToNode(
            new { ok = code == 0, code, command, version = DeployBuildInfo.DisplayVersion, data, error }, Json)!;
        RedactStrings(node);
        if (_humanOutput) CliTextOutput.Write(node.ToJsonString(Json));
        else Console.WriteLine(node.ToJsonString(Json));
        return code;
    }

    private static string[] ReadOutputFormat(string[] args)
    {
        var result = new List<string>();
        var seen = false;
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] != "--format") { result.Add(args[i]); continue; }
            if (seen || ++i >= args.Length || args[i] is not ("json" or "text"))
                throw new CliUsageException("--format: СѓРєР°Р¶РёС‚Рµ text РёР»Рё json РѕРґРёРЅ СЂР°Р·.");
            seen = true;
            _humanOutput = args[i] == "text";
        }
        return result.ToArray();
    }

    private static void RedactStrings(JsonNode? node)
    {
        if (node is JsonObject obj)
        {
            foreach (var pair in obj.ToArray())
                if (pair.Value is JsonValue value && value.TryGetValue<string>(out var text))
                    obj[pair.Key] = CliArguments.Redact(text);
                else RedactStrings(pair.Value);
        }
        else if (node is JsonArray array)
        {
            for (var i = 0; i < array.Count; i++)
                if (array[i] is JsonValue value && value.TryGetValue<string>(out var text))
                    array[i] = CliArguments.Redact(text);
                else RedactStrings(array[i]);
        }
    }

    private static IProgress<string> TextProgress() =>
        new InlineProgress<string>(message => Console.Error.WriteLine(CliArguments.Redact(message)));
    private static IProgress<DeploymentProgress> DeploymentProgress() =>
        new InlineProgress<DeploymentProgress>(p =>
            Console.Error.WriteLine(CliArguments.Redact($"[{p.Percent}%] {p.Step}: {p.Message}")));
    private static Result Complete(object data, bool partial = false) => new(partial ? 9 : 0, data);

    private static WindowsLocalAccount Account(string user) =>
        WindowsAccountService.GetLocalAccounts().SingleOrDefault(
            a => a.Name.Equals(user, StringComparison.OrdinalIgnoreCase))
        ?? throw new CliUsageException("Local account not found. Run users.");

    private static WindowsLocalAccount Target(CliArguments a, bool protect = false)
    {
        var account = Account(a.Required("user"));
        var sid = a.Required("sid");
        WindowsUserAccountActions.RequireTarget(account.Name, sid, protect);
        return account;
    }

    private static OpenSshInstallationState ManagedServer()
    {
        var state = WindowsOpenSshInstallationProbe.Inspect();
        if (!state.CanManage)
            throw new InvalidOperationException("A verified manageable OpenSSH installation is required. Run status.");
        return state;
    }

    private static WindowsUserActivity Activity(WindowsLocalAccount account)
    {
        var snapshot = WindowsUserSessionService.Capture(WindowsAccountService.GetLocalAccounts());
        if (!snapshot.Users.TryGetValue(account.Sid, out var activity) || !activity.Known)
            throw new InvalidOperationException("User activity is incomplete. Refresh activity before changing sessions or processes.");
        return activity;
    }

    private static string Source(CliArguments a, bool allowBoth)
    {
        var source = a.Required("source");
        if (source is not ("vault" or "transfer") && !(allowBoth && source == "both"))
            throw new CliUsageException(allowBoth ? "--source must be vault, transfer or both." : "--source must be vault or transfer.");
        return source;
    }

    private static async Task<Result> RunAsync(string command, CliArguments a, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        switch (command)
        {
            case "ssh-personal-status":
                return Complete(WindowsPersonalSshAccess.Inspect());
            case "panel-uninstall-plan":
                return Complete(WindowsPersonalSshAccess.InspectUninstallRollback());
            case "panel-uninstall-rollback":
                a.RequireDisconnectAcknowledgement();
                return Complete(new { uninstallStarted = true,
                    preservedBackup = await WindowsPersonalSshAccess.RestoreAndStartPanelUninstallAsync(a.Required("revision"), true, token) });
            case "ssh-personal-migrate":
            {
                a.RequireDisconnectAcknowledgement();
                var path = System.IO.Path.GetFullPath(a.Required("bindings"));
                WindowsPackageStorage.RequirePlainPath(path);
                using var input = new System.IO.FileStream(path, System.IO.FileMode.Open,
                    System.IO.FileAccess.Read, System.IO.FileShare.Read);
                if (input.Length is <= 0 or > 1024 * 1024)
                    throw new CliUsageException("Invalid SSH assignment file size.");
                var bindings = JsonSerializer.Deserialize<WindowsPersonalSshAssignment[]>(input,
                    new JsonSerializerOptions { PropertyNameCaseInsensitive = true, MaxDepth = 8 })
                    ?? throw new CliUsageException("The assignment file must contain an array of identity/SID pairs.");
                if (bindings.Any(binding => binding is null))
                    throw new CliUsageException("SSH assignments must not contain null entries.");
                return Complete(await WindowsPersonalSshAccess.MigrateAsync(a.Required("revision"),
                    bindings, true, token));
            }
            case "ownership-status":
                return Complete(WindowsManagerOwnership.Inspect());
            case "ownership-initialize":
                return Complete(WindowsManagerOwnership.Initialize(a.Required("owner-sid"), a.Required("state"),
                    a.Required("recovery-out"), true));
            case "administrator-grant":
            {
                var scope = a.Required("scope");
                if (scope is not ("all" or "selected")) throw new CliUsageException("--scope must be all or selected.");
                if (scope == "all" && a.Has("users")) throw new CliUsageException("--users cannot accompany --scope all.");
                var users = scope == "all" ? Array.Empty<string>() :
                    (a.Optional("users") ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                WindowsManagerOwnership.GrantAdministrator(a.Required("user"), a.Required("sid"),
                    a.PositiveLong("revision"), scope == "all", users);
                return Complete(WindowsManagerOwnership.Inspect());
            }
            case "administrator-revoke":
                if (a.Has("user")) WindowsManagerOwnership.RevokeAdministrator(a.Required("user"), a.Required("sid"), a.PositiveLong("revision"));
                else WindowsManagerOwnership.RevokeAdministratorIdentity(a.Required("sid"), a.PositiveLong("revision"));
                return Complete(WindowsManagerOwnership.Inspect());
            case "ownership-transfer":
                WindowsManagerOwnership.BeginTransfer(a.Required("user"), a.Required("sid"), a.PositiveLong("revision"));
                return Complete(WindowsManagerOwnership.Inspect());
            case "ownership-transfer-cancel":
                WindowsManagerOwnership.CancelTransfer(a.PositiveLong("revision"));
                return Complete(WindowsManagerOwnership.Inspect());
            case "ownership-transfer-accept":
                return Complete(WindowsManagerOwnership.AcceptTransfer(a.PositiveLong("revision"), a.Required("recovery-out")));
            case "ownership-recover":
                return Complete(WindowsManagerOwnership.Recover(a.Secret("recovery-key", required: true),
                    a.Required("recovery-out"), true));
            case "status":
            {
                var state = WindowsOpenSshInstallationProbe.Inspect();
                return Complete(new
                {
                    installation = state,
                    passwordAuthentication = WindowsOpenSshInstallationProbe.ReadPasswordAuthentication(state),
                    managedAccount = WindowsOpenSshDeploymentService.GetManagedAccountName(),
                    note = "Configured port only; external NAT and client reachability are not probed."
                });
            }
            case "users":
                return Complete(WindowsAccountService.GetLocalAccounts().Select(account => new
                {
                    account.Name, account.Sid, account.Disabled, account.LockedOut,
                    account.BuiltIn, account.ServiceAccount,
                    protectedAccount = WindowsUserSessionService.IsProtected(account.Name, account.Sid) ||
                        WindowsManagerOwnership.IsOwnerSid(account.Sid),
                    windowsAdministrator = WindowsAccountService.IsAdministrator(account.Name),
                    panelRole = WindowsManagerOwnership.RoleFor(account.Sid)
                }).ToArray());
            case "user-info":
            {
                var account = Account(a.Required("user"));
                return Complete(new { account, status = WindowsUserLifecycleService.Inspect(account.Name) });
            }
            case "activity":
            {
                var accounts = WindowsAccountService.GetLocalAccounts();
                var user = a.Optional("user");
                var target = user is null ? null : Account(user);
                var snapshot = WindowsUserSessionService.Capture(accounts);
                return Complete(new
                {
                    snapshot.Complete, snapshot.Warning,
                    users = snapshot.Users.Where(p => target is null || p.Key == target.Sid)
                        .ToDictionary(p => p.Key, p => p.Value),
                    unassigned = snapshot.Unassigned
                }, !snapshot.Complete);
            }
            case "packages":
            {
                var scan = WindowsPackagePortService.Find();
                var user = a.Optional("user");
                var account = user is null ? null : Account(user);
                return Complete(new
                {
                    items = scan.Items.Where(p => account is null || p.Sid == account.Sid).ToArray(),
                    scan.Warnings
                }, scan.Warnings.Count > 0);
            }
            case "shadow-policy":
                return Complete(WindowsShadowPolicyService.Inspect());
            case "shadow-policy-set":
                return Complete(WindowsShadowPolicyService.Apply(
                    WindowsShadowPolicyService.Encode(a.Required("mode"), a.Optional("consent")), a.Required("expected")));
            case "session-shadow-check":
            {
                var accounts = WindowsAccountService.GetLocalAccounts();
                var target = a.Optional("user") is string user ? Account(user) : null;
                var snapshot = WindowsUserSessionService.Capture(accounts);
                return Complete(new
                {
                    snapshot.Complete, snapshot.Warning,
                    sessions = snapshot.Users.Where(pair => target is null || pair.Key == target.Sid)
                        .SelectMany(pair => pair.Value.Sessions).Select(session => new
                        {
                            session.Id, session.Sid, session.Kind, session.State,
                            capability = WindowsSessionShadowService.Inspect(session)
                        }).ToArray(),
                    note = "Read-only capability check; no desktop connection or policy changes."
                }, !snapshot.Complete);
            }
            case "cleanup-list":
                return Complete(WindowsProfileCleanupService.ReadPending());
            case "user-create":
            case "package-issue":
            case "server-install":
                return await ProvisionAsync(command, a, token);
            case "user-enable":
            case "user-disable":
            {
                var account = Target(a, protect: true);
                WindowsUserAccountActions.SetEnabled(account.Name, account.Sid, command == "user-enable");
                return Complete(new { account.Name, account.Sid, enabled = command == "user-enable" });
            }
            case "user-password":
            {
                var account = Target(a, protect: true);
                WindowsUserAccountActions.ResetPassword(account.Name, account.Sid, a.Secret("password", required: true));
                return Complete(new { account.Name, account.Sid, passwordChanged = true });
            }
            case "user-adopt-plan":
                return Complete(WindowsManagerOwnership.PlanAccountAdoption(a.Required("user"), a.Required("sid")));
            case "user-adopt":
            {
                var revision = a.PositiveLong("revision");
                var plan = new WindowsAccountAdoptionPlan(a.Required("user"), a.Required("sid"), a.Optional("profile") ?? string.Empty, revision);
                WindowsManagerOwnership.AdoptAccount(plan, true);
                return Complete(new { accepted = true, plan.Sid, plan.UserName });
            }
            case "user-revoke":
            {
                var account = Target(a, protect: true);
                var result = WindowsUserLifecycleService.RevokeAccess(account.Name, false, account.Sid);
                return Complete(result, result.Warnings.Count > 0);
            }
            case "user-delete":
            {
                var account = Target(a, protect: true);
                var policy = a.Required("profile-data");
                if (policy is not ("keep" or "delete"))
                    throw new CliUsageException("--profile-data must explicitly be keep or delete.");
                var result = WindowsUserLifecycleService.DeleteManagedUser(account.Name, false,
                    account.Sid, deleteProfileData: policy == "delete", cleanupProgress: TextProgress());
                return Complete(result, result.Warnings.Count > 0 || (policy == "delete" && !result.ProfileDeleted));
            }
            case "package-deliver":
            case "package-reserve":
            case "package-export":
            {
                var account = Target(a);
                var destination = command == "package-export" ? a.Required("out") : null;
                var expected = command == "package-reserve"
                    ? WindowsPackageDeliveryService.DescribeTransfer(account.Name, account.Sid)
                    : WindowsPackageDeliveryService.Describe(account.Name, account.Sid);
                var result = command switch
                {
                    "package-reserve" => WindowsPackageDeliveryService.Archive(account.Name, account.Sid, expected),
                    "package-export" => WindowsPackageDeliveryService.Export(account.Name, account.Sid, expected, destination!),
                    _ => await WindowsPackageDeliveryService.PlaceForRetrievalAsync(account.Name, account.Sid, expected)
                };
                return Complete(result, result.Warnings.Count > 0);
            }
            case "package-port":
            {
                var account = Target(a);
                var source = Source(a, allowBoth: true);
                var port = a.Port("port");
                var scan = WindowsPackagePortService.Find();
                if (scan.Warnings.Count > 0)
                    return Complete(new { changed = false, scan.Warnings }, partial: true);
                var items = scan.Items.Where(p => p.Sid == account.Sid &&
                    (source == "both" || p.InVault == (source == "vault"))).ToArray();
                if (items.Length == 0) throw new InvalidOperationException("No active packages found for the requested source.");
                var selected = items.Where(p => p.Port != port).ToArray();
                var message = selected.Length == 0 ? "Selected copies already use this port."
                    : WindowsPackagePortService.Apply(selected, port);
                return Complete(new { updated = selected.Length, port, message });
            }
            case "package-email":
                return await SendEmailAsync(a, token);
            case "session-end":
            case "sessions-end-all":
            {
                var account = Target(a);
                WindowsSessionEntry? session = null;
                if (command == "session-end")
                {
                    var sessionId = a.Required("session-id");
                    session = Activity(account).Sessions.SingleOrDefault(s => s.Id == sessionId)
                        ?? throw new InvalidOperationException("Selected session no longer exists. Refresh activity.");
                    if (!session.CanEnd || session.Current)
                        throw new InvalidOperationException("The selected session is protected or cannot be safely ended.");
                }
                await WindowsUserSessionService.TerminateAsync(account.Name, account.Sid, session, requireNoProcesses: false);
                return Complete(new { account.Name, account.Sid, ended = command == "session-end" ? session!.Id : "all-verified-sessions" });
            }
            case "process-end":
            {
                var account = Target(a);
                var pid = a.PositiveInt("pid");
                var created = a.PositiveLong("created");
                var process = Activity(account).Processes.SingleOrDefault(p => p.Id == pid && p.Created == created)
                    ?? throw new InvalidOperationException("Process identity changed. Refresh activity; PID alone is not sufficient.");
                WindowsProcessControlService.Terminate(account.Name, account.Sid, process);
                return Complete(new { account.Name, account.Sid, pid, created, terminated = true });
            }
            case "cleanup-retry":
            {
                var sid = a.Required("sid");
                var operationId = a.Required("operation-id");
                var item = WindowsProfileCleanupService.ReadPending().SingleOrDefault(p =>
                    p.Sid == sid && p.OperationId == operationId)
                    ?? throw new InvalidOperationException("Pending cleanup identity changed. Run cleanup-list.");
                var warning = WindowsProfileCleanupService.TryFinish(item, TextProgress());
                return Complete(new { item.OperationId, item.Sid, item.UserName, completed = warning is null, warning },
                    warning is not null);
            }
            case "server-port":
            {
                a.RequireDisconnectAcknowledgement();
                var state = ManagedServer();
                var port = a.Port("port");
                var current = state.ConfiguredPort ?? throw new InvalidOperationException("Configured SSH port is unknown.");
                var result = await new WindowsSshPortChangeService(TextProgress()).RunAsync(
                    new SshPortChangeRequest { CurrentPort = current, NewPort = port, Confirmed = true }, token);
                return Complete(new { result, packagesUpdated = false,
                    note = "Use package-port explicitly for stored client copies; NAT may use a different external port." });
            }
            case "server-remove":
                return await RemoveAsync(a, token);
            default:
                throw new CliUsageException("Unsupported command.");
        }
    }

    private static async Task<Result> ProvisionAsync(string command, CliArguments a, CancellationToken token)
    {
        var install = command == "server-install";
        var create = command == "user-create";
        var account = create ? null : Target(a);
        var user = account?.Name ?? a.Required("user");
        OpenSshInstallationState state;
        int port;
        if (install)
        {
            a.RequireDisconnectAcknowledgement();
            state = WindowsOpenSshInstallationProbe.Inspect();
            if (!state.CanDeploy)
                throw new InvalidOperationException("Clean installation is unavailable: OpenSSH or remnants already exist. Use the GUI recovery workflow.");
            port = a.Port("port");
        }
        else
        {
            state = ManagedServer();
            port = state.ConfiguredPort ?? throw new InvalidOperationException("Configured SSH port is unknown.");
        }
        if (create && WindowsAccountService.UserExists(user))
            throw new InvalidOperationException("Account already exists. Use package-issue with its SID.");
        var request = new WindowsDeploymentRequest
        {
            UserProvisioningOnly = !install,
            CreateAccount = create,
            CreateAsAdministrator = create && a.Has("administrator"),
            UserName = user,
            ExpectedUserSid = account?.Sid ?? "",
            DisplayName = a.Optional("name") ?? Environment.MachineName,
            Password = a.Secret("password", required: install || create),
            KeyPassphrase = a.Secret("key-passphrase"),
            SshPort = port,
            StoreInAdministratorVault = false,
            CopyToAdministratorVault = true,
            MigrateLegacySharedKeys = false
        };
        try
        {
            var result = await new WindowsOpenSshDeploymentService(DeploymentProgress()).DeployAsync(request, token);
            return Complete(result, result.PackageCleanupWarnings.Count > 0);
        }
        finally { request.Password = ""; request.KeyPassphrase = ""; }
    }

    private static async Task<Result> SendEmailAsync(CliArguments a, CancellationToken token)
    {
        var account = Target(a);
        var source = Source(a, allowBoth: false);
        var recipient = a.Required("to");
        var package = source == "vault"
            ? WindowsPackageDeliveryService.Describe(account.Name, account.Sid)
            : WindowsPackageDeliveryService.DescribeTransfer(account.Name, account.Sid);
        var endpoint = await WindowsPackageEmailService.ReadEndpointAsync(account.Name, account.Sid, package.Source);
        var smtp = WindowsSmtpSettingsStore.Load(out var storedPassword, out _);
        var suppliedPassword = a.Secret("smtp-password");
        var smtpPassword = suppliedPassword.Length > 0 ? suppliedPassword : storedPassword;
        CliArguments.RememberSecret(smtpPassword);
        var protect = !a.Has("unprotected");
        if (!protect && (a.Has("archive-password-env") || a.Has("ask-archive-password")))
            throw new CliUsageException("--unprotected cannot be combined with archive-password options.");
        var request = new WindowsPackageEmailRequest
        {
            UserName = account.Name, Sid = account.Sid, PackagePath = package.Source,
            Recipient = recipient,
            ExpectedPackageDigest = endpoint.Digest,
            ConnectionHost = WindowsPackageEmailEndpoint.NormalizeHost(a.Optional("host") ?? endpoint.Host),
            ConnectionPort = a.Has("port") ? a.Port("port") : endpoint.Port,
            Smtp = smtp, SmtpPassword = smtpPassword, ProtectArchive = protect,
            ArchivePassword = protect ? a.Secret("archive-password", required: true) : "",
            UnprotectedSendConfirmed = !protect
        };
        try
        {
            await WindowsPackageEmailService.SendAsync(request, TextProgress(), token);
            return Complete(new { recipient, source,
                host = request.ConnectionHost, port = request.ConnectionPort,
                protectedArchive = protect, submittedToSmtp = true, sourcePackageChanged = false });
        }
        finally { request.SmtpPassword = ""; request.ArchivePassword = ""; }
    }

    private static async Task<Result> RemoveAsync(CliArguments a, CancellationToken token)
    {
        a.RequireDisconnectAcknowledgement();
        ManagedServer();
        var mode = a.Required("mode") switch
        {
            "full" => WindowsUninstallMode.Full,
            "preserve-profile" => WindowsUninstallMode.PreserveSshProfile,
            "remove-server" => WindowsUninstallMode.RemoveOpenSshServer,
            _ => throw new CliUsageException("--mode must be full, preserve-profile or remove-server.")
        };
        var deleteAccount = a.Has("delete-managed-account");
        var account = deleteAccount ? Target(a, protect: true) : null;
        if (!deleteAccount && (a.Has("user") || a.Has("sid") || a.Has("delete-profile-data")))
            throw new CliUsageException("Account and profile deletion options require --delete-managed-account.");
        if (mode == WindowsUninstallMode.PreserveSshProfile &&
            (deleteAccount || a.Has("remove-transfer") || a.Has("remove-firewall")))
            throw new CliUsageException("preserve-profile cannot be combined with deletion options.");
        var request = new WindowsRemovalRequest
        {
            Mode = mode,
            UserName = account?.Name ?? WindowsOpenSshDeploymentService.GetManagedAccountName(),
            DeleteCreatedAccount = deleteAccount,
            DeleteCreatedAccountProfile = a.Has("delete-profile-data"),
            RemoveProfileTransferPackage = a.Has("remove-transfer"),
            RemoveKnownOpenSshFirewallRules = a.Has("remove-firewall")
        };
        var result = await new WindowsOpenSshDeploymentService(DeploymentProgress()).RemoveAsync(request, token);
        return Complete(result, result.Warnings.Count > 0 || result.RebootRequired);
    }

    private static void PrintHelp() => Console.WriteLine("""
Fagomson SSH Server Manager CLI
Usage: Fagomson.SSH.Server.Manager.Cli.exe COMMAND [options]
GUI and CLI use the same service implementations. Close GUI before running CLI.
Run management commands from an elevated terminal. No automatic UAC or GUI windows.
stdout: one JSON result by default; --format text gives readable Russian output. stderr: progress. No command echoes passwords or key content.

Read commands:
  ownership-status
  ssh-personal-status
  panel-uninstall-plan
  panel-uninstall-rollback --revision REVISION --acknowledge-disconnect --yes
  ssh-personal-migrate --revision PLAN_HASH --bindings KEY_SID_PAIRS.json --acknowledge-disconnect --yes
  status
  users
  user-info --user NAME
  activity [--user NAME]
  packages [--user NAME]
  cleanup-list
  user-adopt-plan --user NAME --sid SID
  session-shadow-check [--user NAME]
  shadow-policy

Human-readable example: Fagomson.SSH.Server.Manager.Cli.exe status --format text
GUI administrator panel only: Fagomson.SSH.Server.Manager.exe --admin-panel

Ownership setup and recovery are explicit; upgrades never appoint the SSH deployment account:
  ownership-initialize --owner-sid CURRENT_SID --state new|migration --recovery-out NEW_FILE.txt --yes
  administrator-grant --user NAME --sid SID --scope all|selected [--users SID1,SID2]
      --revision REVISION_FROM_OWNERSHIP_STATUS --yes
  administrator-revoke [--user NAME] --sid SID --revision REVISION --yes
  ownership-transfer --user NAME --sid SID --revision REVISION --yes
  ownership-transfer-cancel --revision REVISION --yes
  ownership-transfer-accept --revision REVISION --recovery-out NEW_FILE.txt --yes
  ownership-recover --ask-recovery-key --recovery-out NEW_FILE.txt --yes
Only the proposed new owner's Windows identity can accept a transfer.
Recovery cannot replace a healthy owner and clears previous panel appointments.
Recovery keys are saved privately to new files, never returned in JSON or printed.

Every modifying command requires --yes.
Existing-account changes also require --user NAME --sid SID (from users).
  user-create --user NAME --ask-password [--administrator] [--name TITLE]
  package-issue --user NAME --sid SID [--ask-password] [--name TITLE]
  user-enable | user-disable | user-revoke --user NAME --sid SID
  user-password --user NAME --sid SID --ask-password
  user-delete --user NAME --sid SID --profile-data keep|delete
  package-deliver | package-reserve --user NAME --sid SID
  package-export --user NAME --sid SID --out FILE.zip
  package-port --user NAME --sid SID --source vault|transfer|both --port PORT
  package-email --user NAME --sid SID --source vault|transfer --to EMAIL
      [--host DNS_OR_IP] [--port PORT] --ask-archive-password [--ask-smtp-password]
      Optional --unprotected explicitly sends an unencrypted ZIP instead.
      Uses the same saved SMTP settings and Email enabled preference as GUI.
  shadow-policy-set --mode disabled|default --expected TOKEN_FROM_SHADOW_POLICY --yes
  shadow-policy-set --mode view|control --consent required|not-required
      --expected TOKEN_FROM_SHADOW_POLICY --yes
      Changes this computer's local Shadow policy, not SSH or RDP Wrapper.
      Domain/MDM-managed computers are read-only. No service restart or session logoff.
  session-end --user NAME --sid SID --session-id ID
  sessions-end-all --user NAME --sid SID
  process-end --user NAME --sid SID --pid PID --created TIMESTAMP_FROM_ACTIVITY
  user-adopt --user NAME --sid SID --profile PATH_FROM_PLAN --revision REVISION_FROM_PLAN
  cleanup-retry --sid SID --operation-id ID_FROM_CLEANUP_LIST

These commands ALSO require --acknowledge-disconnect and independent recovery access:
  server-port --port PORT
  server-install --user NAME --sid SID --port PORT --ask-password [--name TITLE]
  server-remove --mode full|preserve-profile|remove-server
      [--delete-managed-account --user NAME --sid SID [--delete-profile-data]]
      [--remove-transfer] [--remove-firewall]
      The last two flags require remove-server. No automatic reboot is performed.

Secrets: --ask-password, --ask-key-passphrase, --ask-archive-password,
         --ask-smtp-password. Key passphrase is optional during create/issue/install.
For scripts replace --ask-X with --X-env ENVIRONMENT_VARIABLE_NAME.
Secrets are read from this process environment, then removed before child processes.
New/reissued packages are created in both transfer and administrator storage.
Reissue replaces the managed key. Re-delivery does not rotate it.
Use package-port explicitly after server-port; external NAT may require another port.
No arbitrary command execution, settings export, or private-key output is provided.
SSH reinstall, password-policy recovery and reboot/resume UI remain GUI workflows.

Exit codes: 0 success; 2 arguments/confirmation; 3 operation failed; 5 access denied;
7 manager busy; 9 partial/pending work or uncertain email delivery; 130 cancelled.
Do not blindly retry a changing command, especially email, after a nonzero exit.
Read CLI.md for examples and limitations.
""");

    private sealed class InlineProgress<T>(Action<T> report) : IProgress<T>
    {
        public void Report(T value) => report(value);
    }
}
