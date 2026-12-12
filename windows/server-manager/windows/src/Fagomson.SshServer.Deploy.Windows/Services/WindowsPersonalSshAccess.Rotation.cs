using System.IO;
using Fagomson.SshServer.Deploy.Core;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record WindowsPersonalSshRotationPlan(string Revision, string OwnerSid, WindowsLocalAccount[] Accounts,
    WindowsBulkAdoptionPlan Adoption);

internal sealed record WindowsPersonalSshRotationResult(int Packages, int AdoptedAccounts, string BackupDirectory,
    IReadOnlyList<string> DeliveryWarnings);

internal static partial class WindowsPersonalSshAccess
{
    private sealed record RotationRequest(WindowsPersonalSshRotationPlan Plan, string[] Sids, IProgress<string> Progress);

    private sealed class RotationPackages : IDisposable
    {
        internal readonly List<WindowsMonitoredKey> Keys = [];
        internal readonly List<string> VaultFiles = [];
        internal bool Keep;

        public void Dispose()
        {
            if (Keep) return;
            foreach (var path in VaultFiles)
            {
                try { File.Delete(path); }
                catch (Exception error) { WindowsManagerAudit.Write("ssh.rotation.package-cleanup", "failed", errorType: error.GetType().Name); }
            }
        }
    }

    internal static WindowsPersonalSshRotationPlan InspectRotation()
    {
        using var diagnostics = WindowsPersonalSshMigrationDiagnostics.Begin("rotation.inspect");
        try
        {
            var owner = WindowsManagerOwnership.RequireOwner();
            var result = new WindowsPersonalSshRotationPlan(TakeCapture(reviewBindings: false).Plan.Revision,
                owner.ActorSid, RotationAccounts(owner.ActorSid), WindowsManagerOwnership.PlanBulkAccountAdoption());
            diagnostics.Success();
            return result;
        }
        catch (Exception error) { diagnostics.Failure(error); throw; }
    }

    internal static bool UsesSharedAdministratorKeys() =>
        Read(Config) is { } config && HasSharedPolicy(Utf8.GetString(config).TrimStart('\uFEFF'));

    internal static async Task<WindowsPersonalSshRotationResult> RotateAsync(WindowsPersonalSshRotationPlan plan,
        string[] selected, bool vaultOnly, bool confirmed, IProgress<string> progress, CancellationToken token)
    {
        using var diagnostics = WindowsPersonalSshMigrationDiagnostics.Begin("rotation");
        try
        {
            var result = await MigrateCoreAsync(plan.Revision, [], confirmed, token, new RotationRequest(plan, selected, progress));
            var warnings = new List<string>();
            try { WindowsManagerOwnership.CompleteInitialAccountSetup(); }
            catch (Exception error)
            {
                warnings.Add(T("Переход применён. Не удалось сохранить отметку о завершении первичной настройки. ",
                    "Migration was applied. The initial setup completion flag could not be saved. ") + error.Message);
                WindowsManagerAudit.Write("accounts.setup.completed", "failed", errorType: error.GetType().Name);
            }
            foreach (var account in vaultOnly ? [] : plan.Accounts.Where(account => selected.Contains(account.Sid, StringComparer.OrdinalIgnoreCase)))
            {
                try
                {
                    progress.Report(T("Размещаем комплект для ", "Preparing pickup for ") + account.Name);
                    var package = WindowsPackageDeliveryService.Describe(account.Name, account.Sid);
                    var delivery = await WindowsPackageDeliveryService.PlaceForRetrievalAsync(account.Name, account.Sid, package);
                    warnings.AddRange(delivery.Warnings.Select(warning => account.Name + " — " + warning));
                }
                catch (Exception error)
                {
                    // SSH and the vault already committed. The exact same ZIP can be placed again from the vault.
                    warnings.Add(account.Name + " — " + error.Message);
                    WindowsManagerAudit.Write("ssh.rotation.pickup", "failed", account.Name, account.Sid, errorType: error.GetType().Name);
                }
            }
            diagnostics.Success();
            return new(result.MigratedKeys, result.AdoptedAccounts, result.BackupDirectory, warnings);
        }
        catch (Exception error) { diagnostics.Failure(error); throw; }
    }

    private static WindowsLocalAccount[] RotationAccounts(string ownerSid)
    {
        var serviceUsers = WindowsBulkAccountAdoption.ReadLocalServiceUsers();
        return WindowsAccountService.GetLocalAccounts()
            .Where(account => account.Sid == ownerSid && !account.Disabled && !account.LockedOut ||
                WindowsBulkAccountAdoption.CanIssueDuringMigration(account, serviceUsers))
            .OrderByDescending(account => account.Sid == ownerSid).ThenBy(account => account.Name, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private static WindowsLocalAccount[] ResolveRotationAccounts(RotationRequest request, string ownerSid)
    {
        var selected = request.Sids.ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (ownerSid != request.Plan.OwnerSid || selected.Count != request.Sids.Length || !selected.Contains(ownerSid))
            throw new InvalidOperationException(T("Включите владельца панели в перевыпуск и проверьте список.",
                "Include the panel owner in reissue and review the selection."));
        var chosen = request.Plan.Accounts.Where(account => selected.Contains(account.Sid)).ToArray();
        var current = RotationAccounts(ownerSid).ToDictionary(account => account.Sid, StringComparer.OrdinalIgnoreCase);
        if (chosen.Length != selected.Count || chosen.Any(account =>
            !current.TryGetValue(account.Sid, out var now) || now != account))
            throw new InvalidOperationException(T("Список доступных учёток изменился. Обновите план перехода.",
                "Eligible accounts changed. Refresh the migration plan."));
        var adoptionSids = request.Plan.Adoption.Candidates.Where(account => selected.Contains(account.Sid)).Select(account => account.Sid).ToArray();
        if (adoptionSids.Length > 0)
            WindowsBulkAccountAdoption.ResolveSelection(request.Plan.Adoption, adoptionSids, WindowsManagerOwnership.PlanBulkAccountAdoption());
        return chosen;
    }

    private static async Task<Capture> PrepareRotationProfiles(Capture capture, WindowsLocalAccount[] accounts, CancellationToken token)
    {
        var missing = accounts.Where(account => !capture.Profiles.ContainsKey(account.Sid)).ToArray();
        if (missing.Length == 0) return capture;
        foreach (var account in missing)
        {
            WindowsPersonalSshMigrationDiagnostics.Mark("rotation.prepare-profile:" + account.Name);
            await WindowsFsrdpProfileService.EnsureUserProfileDirectoryAsync(account.Name, "", account.Sid, token, useNativeCreation: true);
        }
        foreach (var entry in capture.Files) RequireUnchanged(entry.Key, entry.Value);
        var updated = TakeCapture(reviewBindings: false);
        if (accounts.Any(account => !updated.Profiles.ContainsKey(account.Sid)))
            throw new IOException("Windows did not register the selected profile directories.");
        return updated;
    }

    private static int AdoptRotatedAccounts(RotationRequest rotation, IReadOnlySet<string> selected)
    {
        var sids = rotation.Plan.Adoption.Candidates.Where(account => selected.Contains(account.Sid)).Select(account => account.Sid).ToArray();
        if (sids.Length == 0) return 0;
        // Profile registration may have been created as part of preparation. Identity and the
        // adoption revision were validated before any writes and must still match.
        var current = WindowsManagerOwnership.PlanBulkAccountAdoption();
        var reviewed = rotation.Plan.Adoption;
        var previous = reviewed.Candidates.ToDictionary(account => account.Sid, StringComparer.OrdinalIgnoreCase);
        if (reviewed.Revision != current.Revision ||
            current.Candidates.Where(account => selected.Contains(account.Sid) && previous.ContainsKey(account.Sid)).Count() != sids.Length ||
            current.Candidates.Any(account => selected.Contains(account.Sid) && previous.TryGetValue(account.Sid, out var old) &&
                (!account.UserName.Equals(old.UserName, StringComparison.OrdinalIgnoreCase) ||
                 old.ProfileDirectory.Length > 0 && !account.ProfileDirectory.Equals(old.ProfileDirectory, StringComparison.OrdinalIgnoreCase))))
            throw new InvalidOperationException(T("Перед принятием изменился список пользователей. Обновите план.",
                "The adoption list changed before commit. Refresh the plan."));
        return WindowsManagerOwnership.AdoptAccounts(current, sids, true);
    }

    private static void RequireRotationAuthentication(string effective, string userName)
    {
        var lines = effective.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        string ReadValue(string directive) => lines.FirstOrDefault(line =>
            line.StartsWith(directive + " ", StringComparison.Ordinal))?[(directive.Length + 1)..] ?? "";
        var methods = ReadValue("authenticationmethods").Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (!SshPasswordRecoveryPolicy.IsEnabled(effective) || ReadValue("pubkeyauthentication") != "yes" ||
            !methods.Contains("any", StringComparer.Ordinal) &&
                !(methods.Contains("password", StringComparer.Ordinal) && methods.Contains("publickey", StringComparer.Ordinal)))
            throw new InvalidOperationException(T("SSH не подтвердил вход по паролю и новому ключу для ",
                "SSH did not permit both password and public-key sign-in for ") + userName);
        if (ReadValue("authorizedkeyscommand") is not ("" or "none") || ReadValue("trustedusercakeys") is not ("" or "none"))
            throw new InvalidOperationException(T("Для учётки настроен дополнительный источник ключей: ",
                "An additional SSH key source is configured for ") + userName);
    }

    private static async Task PrepareRotationPackages(RotationPackages packages, WindowsLocalAccount[] accounts,
        Capture capture, string daemon, int port, string backup, Dictionary<string, byte[]?> replacements,
        IProgress<string> progress, CancellationToken token)
    {
        var keygen = Path.Combine(Path.GetDirectoryName(daemon)!, "ssh-keygen.exe");
        WindowsPackageStorage.RequirePlainPath(keygen);
        if (!File.Exists(keygen)) throw new FileNotFoundException("The active OpenSSH installation is missing ssh-keygen.exe.", keygen);
        var endpoint = WindowsOpenSshDeploymentService.GetLocalIpv4Addresses().FirstOrDefault() ?? "127.0.0.1";
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var hostKey = await WindowsOpenSshDeploymentService.ReadHostFingerprintAsync(programData, keygen, token);
        if (capture.Files[Shared] is not null) replacements[Shared] = [];
        foreach (var account in accounts)
        {
            progress.Report(T("Готовим новый комплект для ", "Preparing a new package for ") + account.Name);
            WindowsUserAccountActions.RequireTarget(account.Name, account.Sid);
            var directory = Path.Combine(capture.Profiles[account.Sid], ".ssh");
            var authorized = Path.Combine(directory, "authorized_keys");
            var secondary = Path.Combine(directory, "authorized_keys2");
            WindowsPersonalSshMigrationDiagnostics.Mark("rotation.stage-package:" + account.Name, authorized);
            var id = Guid.NewGuid().ToString("N");
            var tag = "fsrdp:" + id;
            var vault = WindowsPackageStorage.AdministratorDirectory(account.Sid);
            WindowsProtectedStorage.EnsureDirectory(vault);
            var zip = Path.Combine(vault, "FSRDP-Profile-" + id + ".zip");
            var work = Path.Combine(backup, "package-work-" + id);
            WindowsProtectedStorage.EnsureDirectory(work);
            try
            {
                var keyPath = Path.Combine(work, "fsrdp-" + id);
                await WindowsProfileKeyGenerator.CreateAsync(keygen, keyPath, tag, "", token);
                var publicPath = keyPath + ".pub";
                var publicKey = WindowsFsrdpProfileService.NormalizePublicKey(File.ReadAllText(publicPath), tag);
                var fingerprint = await ProcessRunner.RunAsync(keygen, ["-l", "-E", "sha256", "-f", publicPath],
                    TimeSpan.FromSeconds(30), token);
                if (fingerprint.ExitCode != 0) throw new IOException("Could not fingerprint the newly generated SSH key.");
                packages.VaultFiles.Add(zip);
                WindowsFsrdpProfileService.ExportPackage(new WindowsFsrdpProfileRequest
                {
                    DisplayName = Environment.MachineName, UserName = account.Name, Password = "",
                    SshHost = endpoint, SshPort = port, HostKeyFingerprint = hostKey, SshKeygenPath = keygen,
                    SshConfigPath = Config, SshConfigBackupPath = "", BackupDirectory = backup,
                    PasswordAuthenticationEnabled = true, RdpEnabled = false
                }, id, tag, WindowsFsrdpProfileService.ExtractFingerprint(fingerprint.StandardOutput), authorized,
                    "", capture.Files[authorized] is null, keyPath, publicPath, zip, work);
                WindowsProtectedStorage.RequireFile(zip);
                packages.Keys.Add(new WindowsMonitoredKey(account.Sid, account.Name, tag, authorized, DateTimeOffset.UtcNow));
                replacements[authorized] = Utf8.GetBytes(publicKey + Environment.NewLine);
                if (capture.Files[secondary] is not null) replacements[secondary] = [];
            }
            finally
            {
                WindowsPackageStorage.RequirePlainPath(work);
                if (Directory.Exists(work)) Directory.Delete(work, recursive: true);
            }
        }
    }
}
