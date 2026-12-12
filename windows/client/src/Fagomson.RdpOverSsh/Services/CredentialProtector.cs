using System.Security.Cryptography;
using System.Text;

namespace Fagomson.RdpOverSsh.Services;

public static class CredentialProtector
{
    public const string CurrentPortableKeyId = "fsrdp-2026-01";
    private const string LegacyPortableKeyId = "ipline-2026-01";

    // These compatibility values are intentionally frozen. Changing them would
    // make passwords saved by previous IP-Line and FSRDP builds unreadable.
    private static readonly byte[] RdpEntropy = Encoding.UTF8.GetBytes("IP-Line.RemoteDesktop.RDP");
    private static readonly byte[] SshEntropy = Encoding.UTF8.GetBytes("IP-Line.RemoteDesktop.SSH");

    // New releases may add a key but must retain older entries so an updated
    // application can continue to open previously exported profiles.
    private static readonly IReadOnlyDictionary<string, string> PortableKeyRing =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            { CurrentPortableKeyId, "0pi/Fh8dqlEq/AM7kTJL8qysjK+i/VGO2/tqM7IjJRI=" },
            { LegacyPortableKeyId, "0pi/Fh8dqlEq/AM7kTJL8qysjK+i/VGO2/tqM7IjJRI=" }
        };

    public static string Protect(string value)
    {
        return string.IsNullOrEmpty(value) ? "" : ProtectForCurrentUser(value, RdpEntropy);
    }

    public static string Unprotect(string value)
    {
        return string.IsNullOrEmpty(value) ? "" : UnprotectForCurrentUser(value, RdpEntropy);
    }

    public static string ProtectSshPassword(string value)
    {
        return string.IsNullOrEmpty(value) ? "" : ProtectForCurrentUser(value, SshEntropy);
    }

    public static string UnprotectSshPassword(string value)
    {
        return string.IsNullOrEmpty(value) ? "" : UnprotectForCurrentUser(value, SshEntropy);
    }

    public static string ProtectPortableRdpPasswordCurrent(string value, string? keyId = null)
    {
        return ProtectApplicationPortable(value, keyId ?? CurrentPortableKeyId, "RDP");
    }

    public static string UnprotectPortableRdpPasswordCurrent(string value, string keyId)
    {
        return UnprotectApplicationPortable(value, keyId, "RDP");
    }

    public static string ProtectPortableSshPasswordCurrent(string value, string? keyId = null)
    {
        return ProtectApplicationPortable(value, keyId ?? CurrentPortableKeyId, "SSH");
    }

    public static string UnprotectPortableSshPasswordCurrent(string value, string keyId)
    {
        return UnprotectApplicationPortable(value, keyId, "SSH");
    }

    // Legacy v1 API. It is intentionally retained for one-way migration of
    // profiles that stored a random portable key in the same JSON document.
    public static string CreatePortableKey()
    {
        var key = new byte[32];
        using (var random = RandomNumberGenerator.Create()) random.GetBytes(key);
        return Convert.ToBase64String(key);
    }

    public static string ProtectPortableRdpPassword(string value, string portableKey)
    {
        return ProtectLegacyPortable(value, portableKey, "RDP");
    }

    public static string UnprotectPortableRdpPassword(string value, string portableKey)
    {
        return UnprotectLegacyPortable(value, portableKey, "RDP");
    }

    public static string ToRdpPasswordBlob(string password)
    {
        var encrypted = ProtectedData.Protect(Encoding.Unicode.GetBytes(password + "\0"), null, DataProtectionScope.CurrentUser);
        return BitConverter.ToString(encrypted).Replace("-", "");
    }

    private static string ProtectForCurrentUser(string value, byte[] entropy)
    {
        return Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(value), entropy, DataProtectionScope.CurrentUser));
    }

    private static string UnprotectForCurrentUser(string value, byte[] entropy)
    {
        try
        {
            return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(value), entropy, DataProtectionScope.CurrentUser));
        }
        catch
        {
            return "";
        }
    }

    private static string ProtectApplicationPortable(string value, string keyId, string purpose)
    {
        if (string.IsNullOrEmpty(value)) return "";
        var masterKey = GetApplicationKey(keyId);
        var salt = new byte[16];
        using (var random = RandomNumberGenerator.Create()) random.GetBytes(salt);
        var keys = DeriveApplicationKeys(masterKey, salt, purpose);

        using (var aes = Aes.Create())
        {
            aes.KeySize = 256;
            aes.BlockSize = 128;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = keys.EncryptionKey;
            aes.GenerateIV();

            var plain = Encoding.UTF8.GetBytes(value);
            byte[] cipher;
            using (var encryptor = aes.CreateEncryptor())
                cipher = encryptor.TransformFinalBlock(plain, 0, plain.Length);

            var body = new byte[1 + salt.Length + aes.IV.Length + cipher.Length];
            body[0] = 2;
            Buffer.BlockCopy(salt, 0, body, 1, salt.Length);
            Buffer.BlockCopy(aes.IV, 0, body, 1 + salt.Length, aes.IV.Length);
            Buffer.BlockCopy(cipher, 0, body, 1 + salt.Length + aes.IV.Length, cipher.Length);
            return AppendAuthenticationTag(body, keys.AuthenticationKey);
        }
    }

    private static string UnprotectApplicationPortable(string value, string keyId, string purpose)
    {
        if (string.IsNullOrEmpty(value) || string.IsNullOrEmpty(keyId)) return "";
        try
        {
            var data = Convert.FromBase64String(value);
            if (data.Length < 81 || data[0] != 2) return "";
            var body = GetBody(data, out var suppliedTag);
            var salt = new byte[16];
            Buffer.BlockCopy(body, 1, salt, 0, salt.Length);
            var keys = DeriveApplicationKeys(GetApplicationKey(keyId), salt, purpose);
            if (!TagsEqual(ComputeTag(body, keys.AuthenticationKey), suppliedTag)) return "";

            var iv = new byte[16];
            Buffer.BlockCopy(body, 17, iv, 0, iv.Length);
            var cipher = new byte[body.Length - 33];
            Buffer.BlockCopy(body, 33, cipher, 0, cipher.Length);
            using (var aes = Aes.Create())
            {
                aes.KeySize = 256;
                aes.BlockSize = 128;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = keys.EncryptionKey;
                aes.IV = iv;
                byte[] plain;
                using (var decryptor = aes.CreateDecryptor())
                    plain = decryptor.TransformFinalBlock(cipher, 0, cipher.Length);
                return Encoding.UTF8.GetString(plain);
            }
        }
        catch
        {
            return "";
        }
    }

    private static string ProtectLegacyPortable(string value, string portableKey, string purpose)
    {
        if (string.IsNullOrEmpty(value) || string.IsNullOrEmpty(portableKey)) return "";
        var keys = DeriveLegacyKeys(portableKey, purpose);
        using (var aes = Aes.Create())
        {
            aes.KeySize = 256;
            aes.BlockSize = 128;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = keys.EncryptionKey;
            aes.GenerateIV();
            var plain = Encoding.UTF8.GetBytes(value);
            byte[] cipher;
            using (var encryptor = aes.CreateEncryptor())
                cipher = encryptor.TransformFinalBlock(plain, 0, plain.Length);
            var body = new byte[1 + aes.IV.Length + cipher.Length];
            body[0] = 1;
            Buffer.BlockCopy(aes.IV, 0, body, 1, aes.IV.Length);
            Buffer.BlockCopy(cipher, 0, body, 1 + aes.IV.Length, cipher.Length);
            return AppendAuthenticationTag(body, keys.AuthenticationKey);
        }
    }

    private static string UnprotectLegacyPortable(string value, string portableKey, string purpose)
    {
        if (string.IsNullOrEmpty(value) || string.IsNullOrEmpty(portableKey)) return "";
        try
        {
            var data = Convert.FromBase64String(value);
            if (data.Length < 65 || data[0] != 1) return "";
            var body = GetBody(data, out var suppliedTag);
            var keys = DeriveLegacyKeys(portableKey, purpose);
            if (!TagsEqual(ComputeTag(body, keys.AuthenticationKey), suppliedTag)) return "";
            var iv = new byte[16];
            Buffer.BlockCopy(body, 1, iv, 0, iv.Length);
            var cipher = new byte[body.Length - 17];
            Buffer.BlockCopy(body, 17, cipher, 0, cipher.Length);
            using (var aes = Aes.Create())
            {
                aes.KeySize = 256;
                aes.BlockSize = 128;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = keys.EncryptionKey;
                aes.IV = iv;
                byte[] plain;
                using (var decryptor = aes.CreateDecryptor())
                    plain = decryptor.TransformFinalBlock(cipher, 0, cipher.Length);
                return Encoding.UTF8.GetString(plain);
            }
        }
        catch
        {
            return "";
        }
    }

    private static byte[] GetApplicationKey(string keyId)
    {
        string encoded;
        if (!PortableKeyRing.TryGetValue(keyId, out encoded))
            throw new CryptographicException("Unknown FSRDP portable credential key: " + keyId);
        var key = Convert.FromBase64String(encoded);
        if (key.Length != 32) throw new CryptographicException("Invalid FSRDP portable credential key.");
        return key;
    }

    private static PortableKeys DeriveApplicationKeys(byte[] masterKey, byte[] salt, string purpose)
    {
        // Frozen legacy derivation label: both key IDs must decrypt old data.
        var purposeBytes = Encoding.UTF8.GetBytes("IP-Line.Profile.v2/" + purpose);
        var input = new byte[purposeBytes.Length + 1 + salt.Length];
        Buffer.BlockCopy(purposeBytes, 0, input, 0, purposeBytes.Length);
        Buffer.BlockCopy(salt, 0, input, purposeBytes.Length + 1, salt.Length);
        byte[] material;
        using (var hmac = new HMACSHA512(masterKey)) material = hmac.ComputeHash(input);
        return SplitKeys(material);
    }

    private static PortableKeys DeriveLegacyKeys(string portableKey, string purpose)
    {
        var rawKey = Convert.FromBase64String(portableKey);
        if (rawKey.Length != 32) throw new CryptographicException("Invalid legacy portable credential key.");
        var purposeBytes = Encoding.UTF8.GetBytes(purpose);
        var input = new byte[rawKey.Length + purposeBytes.Length];
        Buffer.BlockCopy(rawKey, 0, input, 0, rawKey.Length);
        Buffer.BlockCopy(purposeBytes, 0, input, rawKey.Length, purposeBytes.Length);
        byte[] material;
        using (var sha = SHA512.Create()) material = sha.ComputeHash(input);
        return SplitKeys(material);
    }

    private static PortableKeys SplitKeys(byte[] material)
    {
        var encryptionKey = new byte[32];
        var authenticationKey = new byte[32];
        Buffer.BlockCopy(material, 0, encryptionKey, 0, 32);
        Buffer.BlockCopy(material, 32, authenticationKey, 0, 32);
        return new PortableKeys(encryptionKey, authenticationKey);
    }

    private static string AppendAuthenticationTag(byte[] body, byte[] authenticationKey)
    {
        var tag = ComputeTag(body, authenticationKey);
        var result = new byte[body.Length + tag.Length];
        Buffer.BlockCopy(body, 0, result, 0, body.Length);
        Buffer.BlockCopy(tag, 0, result, body.Length, tag.Length);
        return Convert.ToBase64String(result);
    }

    private static byte[] GetBody(byte[] data, out byte[] suppliedTag)
    {
        var bodyLength = data.Length - 32;
        var body = new byte[bodyLength];
        suppliedTag = new byte[32];
        Buffer.BlockCopy(data, 0, body, 0, bodyLength);
        Buffer.BlockCopy(data, bodyLength, suppliedTag, 0, suppliedTag.Length);
        return body;
    }

    private static byte[] ComputeTag(byte[] body, byte[] key)
    {
        using (var hmac = new HMACSHA256(key)) return hmac.ComputeHash(body);
    }

    private static bool TagsEqual(byte[] left, byte[] right)
    {
        if (left.Length != right.Length) return false;
        var difference = 0;
        for (var i = 0; i < left.Length; i++) difference |= left[i] ^ right[i];
        return difference == 0;
    }

    private sealed class PortableKeys
    {
        public PortableKeys(byte[] encryptionKey, byte[] authenticationKey)
        {
            EncryptionKey = encryptionKey;
            AuthenticationKey = authenticationKey;
        }

        public byte[] EncryptionKey { get; }
        public byte[] AuthenticationKey { get; }
    }
}
