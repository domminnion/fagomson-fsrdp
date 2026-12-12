using Fagomson.RdpOverSsh.Models;
using Newtonsoft.Json;

namespace Fagomson.RdpOverSsh.Services;

public sealed class ProfileStore
{
    private readonly string _path;
    private static readonly SemaphoreSlim _saveGate = KeyStateWriteGate.Gate;

    public ProfileStore(string? path = null)
    {
        _path = string.IsNullOrWhiteSpace(path) ? PortableStorage.ProfilesPath : Path.GetFullPath(path);
    }

    public Task<List<ConnectionProfile>> LoadAsync()
    {
        using var trace = ClientDiagnostics.Begin("profiles.load", "path", _path);
        try
        {
            if (!File.Exists(_path)) { trace.Note("missing"); return Task.FromResult(new List<ConnectionProfile>()); }
            var profiles = JsonConvert.DeserializeObject<List<ConnectionProfile>>(File.ReadAllText(_path)) ?? new List<ConnectionProfile>();
            var changed = false;
            foreach (var profile in profiles)
            {
                if (string.IsNullOrWhiteSpace(profile.Id)) { profile.Id = Guid.NewGuid().ToString("N"); changed = true; }
                if (profile.ManagedSshAccess == null) { profile.ManagedSshAccess = new ManagedSshAccessState(); changed = true; }
                if (Path.IsPathRooted(profile.PrivateKeyPath) && File.Exists(profile.PrivateKeyPath))
                {
                    profile.PrivateKeyPath = PortableStorage.ImportKey(profile.PrivateKeyPath);
                    changed = true;
                }
                if (Path.IsPathRooted(profile.BitviseSourceProfilePath) && File.Exists(profile.BitviseSourceProfilePath))
                {
                    profile.BitviseSourceProfilePath = PortableStorage.ImportBitviseProfile(profile.BitviseSourceProfilePath);
                    changed = true;
                }
                if (NormalizeCredentials(profile)) changed = true;
            }
            if (changed) File.WriteAllText(_path, JsonConvert.SerializeObject(profiles, Formatting.Indented));
            trace.Note("completed", "count", profiles.Count, "normalized", changed);
            return Task.FromResult(profiles);
        }
        catch (Exception ex) { trace.Failure(ex); trace.Note("fallback", "result", "empty profiles"); return Task.FromResult(new List<ConnectionProfile>()); }
    }

    public Task<List<ConnectionProfile>> LoadFromFileAsync(string sourcePath)
    {
        using var trace = ClientDiagnostics.Begin("profiles.import", "path", sourcePath);
        var profiles = JsonConvert.DeserializeObject<List<ConnectionProfile>>(File.ReadAllText(sourcePath)) ?? new List<ConnectionProfile>();
        var sourceDirectory = Path.GetDirectoryName(Path.GetFullPath(sourcePath))!;
        var packageDirectory = Directory.GetParent(sourceDirectory)?.FullName ?? sourceDirectory;
        foreach (var profile in profiles)
        {
            if (string.IsNullOrWhiteSpace(profile.Id)) profile.Id = Guid.NewGuid().ToString("N");
            if (profile.ManagedSshAccess == null) profile.ManagedSshAccess = new ManagedSshAccessState();
            var storedPath = profile.PrivateKeyPath;
            profile.PendingBitviseKey = null;
            if (!string.IsNullOrWhiteSpace(storedPath))
            {
                var keyName = Path.GetFileName(storedPath);
                var candidates = new List<string>();
                if (Path.IsPathRooted(storedPath)) candidates.Add(storedPath);
                else
                {
                    candidates.Add(Path.Combine(sourceDirectory, storedPath));
                    candidates.Add(Path.Combine(packageDirectory, storedPath));
                }
                candidates.Add(Path.Combine(sourceDirectory, "Keys", keyName));
                candidates.Add(Path.Combine(packageDirectory, "Data", "Keys", keyName));
                var existing = candidates.FirstOrDefault(File.Exists);
                if (!string.IsNullOrWhiteSpace(existing)) profile.PrivateKeyPath = PortableStorage.ImportKey(existing);
            }
            var bitvisePath = profile.BitviseSourceProfilePath;
            if (!string.IsNullOrWhiteSpace(bitvisePath))
            {
                var bitviseName = Path.GetFileName(bitvisePath);
                var bitviseCandidates = new List<string>();
                if (Path.IsPathRooted(bitvisePath)) bitviseCandidates.Add(bitvisePath);
                else { bitviseCandidates.Add(Path.Combine(sourceDirectory, bitvisePath)); bitviseCandidates.Add(Path.Combine(packageDirectory, bitvisePath)); }
                bitviseCandidates.Add(Path.Combine(sourceDirectory, "BitviseProfiles", bitviseName));
                bitviseCandidates.Add(Path.Combine(packageDirectory, "Data", "BitviseProfiles", bitviseName));
                var source = bitviseCandidates.FirstOrDefault(File.Exists);
                if (!string.IsNullOrWhiteSpace(source)) profile.BitviseSourceProfilePath = PortableStorage.ImportBitviseProfile(source);
            }
            NormalizeCredentials(profile);
        }
        trace.Note("completed", "count", profiles.Count);
        return Task.FromResult(profiles);
    }

    public async Task SaveAsync(IEnumerable<ConnectionProfile> profiles)
    {
        using var trace = ClientDiagnostics.Begin("profiles.save", "path", _path);
        trace.Note("gate.wait");
        await _saveGate.WaitAsync();
        trace.Note("gate.acquired");
        try
        {
            var profileList = profiles.ToList();
            trace.Note("normalize", "count", profileList.Count);
            foreach (var profile in profileList) NormalizeCredentials(profile);
            var json = JsonConvert.SerializeObject(profileList, Formatting.Indented);
            await Task.Run(() =>
            {
                var directory = Path.GetDirectoryName(_path)!;
                Directory.CreateDirectory(directory);
                var temporary = Path.Combine(directory, "profiles-" + Guid.NewGuid().ToString("N") + ".tmp");
                try
                {
                    File.WriteAllText(temporary, json);
                    if (File.Exists(_path))
                    {
                        try { File.Replace(temporary, _path, null); }
                        catch (IOException ex) { trace.Failure(ex); trace.Note("replace.fallback", "method", "copy"); File.Copy(temporary, _path, true); File.Delete(temporary); }
                        catch (PlatformNotSupportedException ex) { trace.Failure(ex); trace.Note("replace.fallback", "method", "copy"); File.Copy(temporary, _path, true); File.Delete(temporary); }
                    }
                    else File.Move(temporary, _path);
                }
                finally { try { if (File.Exists(temporary)) File.Delete(temporary); } catch (Exception ex) { trace.Failure(ex); } }
            });
            trace.Note("completed", "count", profileList.Count);
        }
        catch (Exception ex) { trace.Failure(ex); throw; }
        finally { _saveGate.Release(); }
    }

    private static bool NormalizeCredentials(ConnectionProfile profile)
    {
        var changed = false;
        if (profile.FormatVersion != ConnectionProfile.CurrentFormatVersion)
        {
            profile.FormatVersion = ConnectionProfile.CurrentFormatVersion;
            changed = true;
        }

        if (profile.RememberRdpPassword)
        {
            var local = CredentialProtector.Unprotect(profile.ProtectedRdpPassword);
            var portable = CredentialProtector.UnprotectPortableRdpPasswordCurrent(
                profile.PortableProtectedRdpPassword, profile.PortableCredentialKeyId);
            var legacy = string.IsNullOrEmpty(portable)
                ? CredentialProtector.UnprotectPortableRdpPassword(profile.PortableProtectedRdpPassword, profile.PortableCredentialKey)
                : "";
            var password = FirstNotEmpty(profile.RdpPassword, local, portable, legacy);
            if (!string.IsNullOrEmpty(password))
            {
                profile.RdpPassword = password;
                if (string.IsNullOrEmpty(local) && TryProtectLocal(password, false, out var protectedLocal))
                {
                    profile.ProtectedRdpPassword = protectedLocal;
                    changed = true;
                }
                if (profile.PortableCredentialKeyId != CredentialProtector.CurrentPortableKeyId || portable != password)
                {
                    profile.PortableCredentialKeyId = CredentialProtector.CurrentPortableKeyId;
                    profile.PortableProtectedRdpPassword = CredentialProtector.ProtectPortableRdpPasswordCurrent(password);
                    changed = true;
                }
                if (!string.IsNullOrEmpty(profile.PortableCredentialKey))
                {
                    profile.PortableCredentialKey = "";
                    changed = true;
                }
            }
        }
        else if (!string.IsNullOrEmpty(profile.ProtectedRdpPassword) ||
                 !string.IsNullOrEmpty(profile.PortableProtectedRdpPassword))
        {
            profile.ProtectedRdpPassword = "";
            profile.PortableProtectedRdpPassword = "";
            changed = true;
        }

        if (profile.Authentication == AuthenticationMode.Password && profile.RememberSshPassword)
        {
            var local = CredentialProtector.UnprotectSshPassword(profile.ProtectedSshPassword);
            var portable = CredentialProtector.UnprotectPortableSshPasswordCurrent(
                profile.PortableProtectedSshPassword, profile.PortableCredentialKeyId);
            var password = FirstNotEmpty(profile.SshPassword, local, portable);
            if (!string.IsNullOrEmpty(password))
            {
                profile.SshPassword = password;
                if (string.IsNullOrEmpty(local) && TryProtectLocal(password, true, out var protectedLocal))
                {
                    profile.ProtectedSshPassword = protectedLocal;
                    changed = true;
                }
                if (profile.PortableCredentialKeyId != CredentialProtector.CurrentPortableKeyId || portable != password)
                {
                    profile.PortableCredentialKeyId = CredentialProtector.CurrentPortableKeyId;
                    profile.PortableProtectedSshPassword = CredentialProtector.ProtectPortableSshPasswordCurrent(password);
                    changed = true;
                }
            }
        }
        else if (!profile.RememberSshPassword &&
                 (!string.IsNullOrEmpty(profile.ProtectedSshPassword) || !string.IsNullOrEmpty(profile.PortableProtectedSshPassword)))
        {
            profile.ProtectedSshPassword = "";
            profile.PortableProtectedSshPassword = "";
            changed = true;
        }

        if (!profile.RememberRdpPassword && !profile.RememberSshPassword &&
            !string.IsNullOrEmpty(profile.PortableCredentialKeyId))
        {
            profile.PortableCredentialKeyId = "";
            changed = true;
        }

        return changed;
    }

    private static string FirstNotEmpty(params string[] values)
    {
        return values.FirstOrDefault(value => !string.IsNullOrEmpty(value)) ?? "";
    }

    private static bool TryProtectLocal(string password, bool ssh, out string protectedValue)
    {
        try
        {
            protectedValue = ssh
                ? CredentialProtector.ProtectSshPassword(password)
                : CredentialProtector.Protect(password);
            return !string.IsNullOrEmpty(protectedValue);
        }
        catch (Exception ex)
        {
            ClientDiagnostics.Failure("profiles.credential-protection", ex, includeMessage: false);
            ClientDiagnostics.Event("profiles.credential-protection.result", "kind", ssh ? "ssh" : "rdp", "success", false);
            protectedValue = "";
            return false;
        }
    }
}
