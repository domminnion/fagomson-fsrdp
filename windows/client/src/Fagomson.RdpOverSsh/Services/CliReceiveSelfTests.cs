using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

// Local deterministic tests of the shared receive workflow. No remote access.
internal static class CliReceiveSelfTests
{
    internal static async Task<object> RunAsync(string storage, CancellationToken token)
    {
        var results = new List<string>();
        var folder = Path.Combine(storage, "self-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        var originalStorage = PortableStorage.DataDirectoryOverride;
        PortableStorage.DataDirectoryOverride = folder;
        try
        {
            ConnectionProfile Current() => new ConnectionProfile { Name = "keep-name", Username = "tester",
                SshHost = "localhost", SshPort = 22044, PrivateKeyPath = "old-key",
                SshKeyId = "old-id", FullScreen = false, RedirectClipboard = false, RdpEnabled = false };
            ConnectionProfile Incoming() => new ConnectionProfile { Name = "server-name", Username = "tester",
                SshHost = "127.0.0.1", SshPort = 22, PrivateKeyPath = "new-key",
                SshKeyId = "new-id", RdpEnabled = true, DestinationPort = 3390 };
            void Assert(bool condition, string message) { if (!condition) throw new InvalidOperationException("SELF-TEST: " + message); }
            foreach (PanelKeyPolicy policy in Enum.GetValues(typeof(PanelKeyPolicy)))
            foreach (ServerProfilePresence presence in Enum.GetValues(typeof(ServerProfilePresence)))
            {
                var expected = (policy == PanelKeyPolicy.Independent || policy == PanelKeyPolicy.Absent) &&
                    presence == ServerProfilePresence.Missing;
                Assert(SshAccessManagerService.AllowsOwnKeyWrite(policy, presence) == expected,
                    "key policy must require confirmed independence and no pending package");
            }
            Assert(SshAccessManagerService.ParsePanelKeyPolicy("FSRDP-KEY-POLICY:1:managed\r\n") == PanelKeyPolicy.Managed &&
                SshAccessManagerService.ParsePanelKeyPolicy("FSRDP-KEY-POLICY:2:independent") == PanelKeyPolicy.Unknown &&
                SshAccessManagerService.ParsePanelKeyPolicy("FSRDP-KEY-POLICY:1:managed\nFSRDP-KEY-POLICY:1:absent") == PanelKeyPolicy.Unknown,
                "the client accepts one understood server policy response");
            results.Add("server-key-policy-fails-closed");
            async Task MustFail(Func<Task> action, string name)
            {
                var failed = false;
                try { await action(); } catch (Exception error) when (!(error is OperationCanceledException && token.IsCancellationRequested)) { failed = true; }
                Assert(failed, name + " must fail"); results.Add(name);
            }
            Task Nothing(CancellationToken ct) { ct.ThrowIfCancellationRequested(); return Task.CompletedTask; }
            Task SaveNothing(ConnectionProfile candidate, CancellationToken ct) => Nothing(ct);
            Task VerifyNothing(ConnectionProfile candidate, CancellationToken ct) => Nothing(ct);

            var order = new List<string>();
            var current = Current();
            current.RdpEnabled = true;
            current.DestinationHost = "::1";
            current.DestinationPort = 3395;
            current.RdpUsername = @"LAB\desktop-user";
            current.RememberRdpPassword = true;
            var rdpFixturePassword = Guid.NewGuid().ToString("N");
            current.RdpPassword = rdpFixturePassword;
            await new ProfileStore().SaveAsync(new[] { current });
            var incoming = Incoming();
            incoming.RdpEnabled = false;
            incoming.RememberRdpPassword = true;
            void AssertRdpSettings(ConnectionProfile profile) => Assert(profile.RdpEnabled &&
                profile.DestinationHost == "::1" && profile.DestinationPort == 3395 &&
                profile.RdpUsername == @"LAB\desktop-user" && profile.RememberRdpPassword &&
                profile.RdpPassword == rdpFixturePassword && !string.IsNullOrEmpty(profile.PortableProtectedRdpPassword),
                "receiving an SSH key must preserve the existing RDP destination and credentials");

            var outcome = await ServerPackageReceiveService.CompleteAsync(current, incoming, false,
                (candidate, ct) => { Assert(candidate.SshHost == current.SshHost && candidate.SshPort == 22044,
                    "authenticated endpoint must win"); order.Add("verify"); return Nothing(ct); },
                async (candidate, ct) => { Assert(candidate.Name == "keep-name" && !candidate.FullScreen && !candidate.RedirectClipboard,
                    "local preferences must survive"); Assert(candidate.PrivateKeyPath == "new-key", "new key not applied");
                    AssertRdpSettings(candidate);
                    await ServerPackageReceiveService.PersistAsync(candidate, current, false, false, ct);
                    order.Add("save"); },
                ct => { order.Add("delete"); return Nothing(ct); }, token);
            Assert(string.Join(",", order) == "verify,save,delete" && outcome.KeyReplaced &&
                outcome.ServerCopyDeleted && current.PrivateKeyPath == "new-key", "new key commit sequence");
            AssertRdpSettings(current);
            var reopened = (await new ProfileStore().LoadAsync()).Single();
            AssertRdpSettings(reopened);
            Assert(reopened.PrivateKeyPath == "new-key", "new key must be durable");
            results.Add("new-key: verify -> save -> delete, local RDP destination and saved credentials survive reload");

            var sharedCredentials = Current();
            sharedCredentials.Authentication = AuthenticationMode.Password;
            sharedCredentials.RdpEnabled = true;
            sharedCredentials.UseSshCredentialsForRdp = true;
            sharedCredentials.RememberSshPassword = true;
            var sshFixturePassword = Guid.NewGuid().ToString("N");
            sharedCredentials.SshPassword = sshFixturePassword;
            await new ProfileStore().SaveAsync(new[] { sharedCredentials });
            await ServerPackageReceiveService.CompleteAsync(sharedCredentials, Incoming(), false, VerifyNothing,
                (candidate, ct) => ServerPackageReceiveService.PersistAsync(candidate, sharedCredentials, false, false, ct),
                Nothing, token);
            var sharedReopened = (await new ProfileStore().LoadAsync()).Single();
            Assert(sharedReopened.UseSshCredentialsForRdp && sharedReopened.RememberSshPassword &&
                sharedReopened.Authentication == AuthenticationMode.PrivateKeyFile && sharedReopened.PrivateKeyPath == "new-key" &&
                RdpCredentialResolver.TryPrepare(sharedReopened, out _) &&
                sharedReopened.EffectiveRdpUsername == "tester" && sharedReopened.EffectiveRdpPassword == sshFixturePassword,
                "RDP must still resolve the saved SSH credentials after switching SSH to key authentication");
            results.Add("new-key: reuse of saved SSH username and password for RDP survives reload");

            var fresh = Current();
            await ServerPackageReceiveService.CompleteAsync(fresh, Incoming(), false, VerifyNothing,
                SaveNothing, Nothing, token, initializeRdpFromPackage: true);
            Assert(fresh.RdpEnabled && fresh.DestinationPort == 3390, "a new CLI profile must use the package RDP defaults");
            results.Add("new CLI profile: adopts package RDP defaults");

            current = Current();
            outcome = await ServerPackageReceiveService.CompleteAsync(current, Incoming(), true,
                VerifyNothing, (candidate, ct) => { Assert(candidate.PrivateKeyPath == "old-key" &&
                    candidate.SshKeyId == "old-id" && !candidate.RdpEnabled, "same key must not replace profile fields"); return Nothing(ct); },
                Nothing, token);
            Assert(!outcome.KeyReplaced && outcome.ServerCopyDeleted && current.PrivateKeyPath == "old-key", "same key behavior");
            results.Add("same-key: current key path and settings retained, redundant server copy deleted");

            var saved = false; var deleted = false;
            await MustFail(() => ServerPackageReceiveService.CompleteAsync(Current(), Incoming(), false,
                (candidate, ct) => throw new IOException("verification failed"),
                (candidate, ct) => { saved = true; return Nothing(ct); },
                ct => { deleted = true; return Nothing(ct); }, token), "verification failure");
            Assert(!saved && !deleted, "verification failure must not save or delete");

            current = Current(); deleted = false;
            await MustFail(() => ServerPackageReceiveService.CompleteAsync(current, Incoming(), false,
                VerifyNothing, (candidate, ct) => throw new IOException("save failed"),
                ct => { deleted = true; return Nothing(ct); }, token), "save failure");
            Assert(!deleted && current.PrivateKeyPath == "old-key", "save failure must not apply or delete");

            current = Current();
            outcome = await ServerPackageReceiveService.CompleteAsync(current, Incoming(), false,
                VerifyNothing, SaveNothing, ct => throw new IOException("server cleanup failed"), token);
            Assert(!outcome.ServerCopyDeleted && outcome.KeyReplaced && outcome.CleanupError.Length > 0 &&
                current.PrivateKeyPath == "new-key", "delete failure must report local commit");
            results.Add("delete failure: saved key retained and partial success reported");

            using (var cancelled = new CancellationTokenSource())
            {
                cancelled.Cancel(); deleted = false;
                await MustFail(() => ServerPackageReceiveService.CompleteAsync(Current(), Incoming(), false,
                    VerifyNothing, SaveNothing, ct => { deleted = true; return Task.CompletedTask; }, cancelled.Token),
                    "cancellation before commit");
                Assert(!deleted, "cancelled operation must not delete");
            }

            var wrongUser = Incoming(); wrongUser.Username = "someone-else";
            await MustFail(() => Task.FromResult(ServerPackageReceiveService.ValidateProfile(new[] { wrongUser }, Current())),
                "wrong account rejected");
            await MustFail(() => Task.FromResult(ServerPackageReceiveService.ValidateProfile(new[] { Incoming(), Incoming() }, Current())),
                "multiple profiles rejected");
            var wrongMode = Incoming(); wrongMode.Authentication = AuthenticationMode.Password;
            await MustFail(() => Task.FromResult(ServerPackageReceiveService.ValidateProfile(new[] { wrongMode }, Current())),
                "non-key profile rejected");
            Assert(ServerPackageReceiveService.KeysMatch("SHA256:abc", "SHA256:abc") &&
                !ServerPackageReceiveService.KeysMatch("", "") &&
                !ServerPackageReceiveService.KeysMatch("SHA256:abc", "SHA256:def"), "fingerprint comparison");
            results.Add("fingerprints: equal, different, unknown");

            var keyPath = Path.Combine(folder, "fixture-rsa");
            using (var rsa = new RSACryptoServiceProvider(2048))
            {
                rsa.PersistKeyInCsp = false;
                var key = rsa.ExportParameters(true);
                var body = Sequence(Integer(new byte[] { 0 }), Integer(key.Modulus!), Integer(key.Exponent!),
                    Integer(key.D!), Integer(key.P!), Integer(key.Q!), Integer(key.DP!), Integer(key.DQ!), Integer(key.InverseQ!));
                File.WriteAllText(keyPath, "-----BEGIN RSA PRIVATE KEY-----\n" +
                    Convert.ToBase64String(body, Base64FormattingOptions.InsertLineBreaks) +
                    "\n-----END RSA PRIVATE KEY-----\n", Encoding.ASCII);
            }
            var fingerprint = SshLocalKeyService.OpenPrivateKeyInformation(keyPath, "").Fingerprint;
            Assert(fingerprint.StartsWith("SHA256:", StringComparison.Ordinal), "actual private key fingerprint");
            var profile = Current(); profile.PrivateKeyPath = keyPath;
            // A forged companion must not affect identity comparison.
            File.WriteAllText(keyPath + ".pub", "not-a-valid-public-key", Encoding.ASCII);
            Assert(ServerPackageReceiveService.CurrentFingerprint(profile) == fingerprint, "sidecar must not override private key");
            results.Add("actual private key identity ignores untrusted public sidecar");

            var zip = Path.Combine(folder, "roundtrip.zip");
            PortableProfilePackage.Export(profile, zip);
            var imported = await PortableProfilePackage.ImportAsync(zip);
            Assert(imported.Count == 1 &&
                SshLocalKeyService.OpenPrivateKeyInformation(imported[0].PrivateKeyPath, "").Fingerprint == fingerprint,
                "package round trip key identity");
            Assert(Path.IsPathRooted(imported[0].PrivateKeyPath), "CLI key path must survive executable moves");
            results.Add("real ZIP export/import and stable isolated key path");

            var importedPath = imported[0].PrivateKeyPath;
            var oldTime = new DateTime(2020, 1, 2, 3, 4, 6, DateTimeKind.Utc);
            File.SetLastWriteTimeUtc(importedPath, oldTime);
            File.SetLastWriteTimeUtc(importedPath + ".pub", oldTime);
            File.SetAttributes(importedPath, FileAttributes.ReadOnly);
            File.SetAttributes(importedPath + ".pub", FileAttributes.ReadOnly);
            try
            {
                var again = await PortableProfilePackage.ImportAsync(zip);
                Assert(again[0].PrivateKeyPath == importedPath &&
                    File.GetLastWriteTimeUtc(importedPath) == oldTime &&
                    File.GetLastWriteTimeUtc(importedPath + ".pub") == oldTime,
                    "identical imports must retain both key files without writing");
            }
            finally
            {
                File.SetAttributes(importedPath, FileAttributes.Normal);
                File.SetAttributes(importedPath + ".pub", FileAttributes.Normal);
            }
            results.Add("same ZIP reimport preserves read-only private/public files and timestamps");
            File.WriteAllText(keyPath, "different-key-content");
            var firstCollision = PortableStorage.ImportKey(keyPath);
            File.WriteAllText(keyPath, "third-key-content");
            var secondCollision = PortableStorage.ImportKey(keyPath);
            Assert(firstCollision != secondCollision && File.ReadAllText(firstCollision) == "different-key-content" &&
                SshLocalKeyService.OpenPrivateKeyInformation(importedPath, "").Fingerprint == fingerprint,
                "same-second filename collisions must never overwrite prior keys");
            results.Add("key-name collisions preserve every previous private key");
            Assert(RdpLauncher.ShouldRetainWindowlessProcess(false, false, TimeSpan.FromSeconds(5)) &&
                !RdpLauncher.ShouldRetainWindowlessProcess(false, false, TimeSpan.FromMinutes(2)) &&
                RdpLauncher.ShouldRetainWindowlessProcess(false, true, TimeSpan.FromDays(3)) &&
                !RdpLauncher.ShouldRetainWindowlessProcess(true, true, TimeSpan.Zero),
                "RDP process lifetime guard");
            results.Add("RDP startup grace, stale windowless process, existing window, exited process");

            var unrelated = Current(); unrelated.Name = "unrelated";
            await new ProfileStore().SaveAsync(new[] { unrelated });
            await ServerPackageReceiveService.PersistAsync(imported[0], imported[0], true, true, token);
            var stored = ServerPackageReceiveService.ReadProfiles();
            Assert(stored.Count == 2 && stored.Any(item => item.Id == unrelated.Id), "save must preserve other profiles");
            Assert(stored.Single(item => item.Id == imported[0].Id).PrivateKeyPath == imported[0].PrivateKeyPath, "profile persistence");
            results.Add("durable CLI profile save preserves unrelated profiles");

            var lockedFile = Path.Combine(folder, "read-handle.zip");
            File.WriteAllText(lockedFile, "disposable test payload", Encoding.ASCII);
            var held = new FileStream(lockedFile, FileMode.Open, FileAccess.Read, FileShare.None);
            var digest = ServerPackageReceiveService.ReadDigestAndClose(() => held, token);
            Assert(!held.CanRead && !string.IsNullOrWhiteSpace(digest), "read handle must close before deletion");
            File.Delete(lockedFile);
            Assert(!File.Exists(lockedFile), "verified file must be deletable after reading");
            results.Add("verification read handle closes before Windows file deletion");

            var badZip = Path.Combine(folder, "traversal.zip");
            using (var file = new FileStream(badZip, FileMode.CreateNew))
            using (var archive = new ZipArchive(file, ZipArchiveMode.Create))
            using (var writer = new StreamWriter(archive.CreateEntry("../escape.txt").Open()))
                writer.Write("fixture");
            await MustFail(() => PortableProfilePackage.ImportAsync(badZip), "ZIP traversal rejected");
            Assert(!File.Exists(Path.Combine(storage, "escape.txt")), "ZIP traversal wrote outside target");

            return new { passed = results.Count, tests = results, networkTested = false, guiTested = false };
        }
        finally
        {
            PortableStorage.DataDirectoryOverride = originalStorage;
            // Only this test's generated directory is removed, never the user's CLI data.
            var root = Path.GetFullPath(storage).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            var owned = Path.GetFullPath(folder);
            if (owned.StartsWith(root, StringComparison.OrdinalIgnoreCase) &&
                (File.GetAttributes(owned) & FileAttributes.ReparsePoint) == 0)
                Directory.Delete(owned, true);
        }
    }

    private static byte[] Integer(byte[] bytes)
    {
        var value = bytes.SkipWhile((b, index) => b == 0 && index < bytes.Length - 1).ToArray();
        if ((value[0] & 0x80) != 0) value = new byte[] { 0 }.Concat(value).ToArray();
        return Encoded(2, value);
    }
    private static byte[] Sequence(params byte[][] values) => Encoded(0x30, values.SelectMany(value => value).ToArray());
    private static byte[] Encoded(byte tag, byte[] value)
    {
        var bytes = new List<byte> { tag };
        if (value.Length < 128) bytes.Add((byte)value.Length);
        else
        {
            var length = new List<byte>(); var remaining = value.Length;
            while (remaining > 0) { length.Insert(0, (byte)(remaining & 255)); remaining >>= 8; }
            bytes.Add((byte)(0x80 | length.Count)); bytes.AddRange(length);
        }
        bytes.AddRange(value); return bytes.ToArray();
    }
}
