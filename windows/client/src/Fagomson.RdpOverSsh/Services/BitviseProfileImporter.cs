using System.Net;
using System.Security.Cryptography;
using System.Text;
using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

public sealed class BitviseProfileImportResult
{
    public BitviseProfileImportResult(ConnectionProfile profile, string notice, bool rdpPasswordInputRequired, bool sshPasswordInputRequired)
    {
        Profile = profile;
        Notice = notice;
        RdpPasswordInputRequired = rdpPasswordInputRequired;
        SshPasswordInputRequired = sshPasswordInputRequired;
    }

    public ConnectionProfile Profile { get; }
    public string Notice { get; }
    public bool RdpPasswordInputRequired { get; }
    public bool SshPasswordInputRequired { get; }
}

public static class BitviseProfileImporter
{
    public static BitviseProfileImportResult Import(string path, string keyPassphrase = "")
    {
        var bytes = File.ReadAllBytes(path);
        var fields = ReadStrings(bytes);
        if (fields.Count == 0 ||
            (fields[0].Value.IndexOf("Tunnelier", StringComparison.OrdinalIgnoreCase) < 0 &&
             fields[0].Value.IndexOf("Bitvise", StringComparison.OrdinalIgnoreCase) < 0))
            throw new InvalidDataException("Файл не похож на профиль Bitvise TLP/BSCP.");

        var host = fields.FirstOrDefault(x => x.PrefixOffset > fields[0].EndOffset && x.PrefixOffset < 256 && LooksLikeHost(x.Value));
        if (host == null) throw new InvalidDataException("В профиле Bitvise не найден SSH-сервер.");
        var sshPort = ReadPortAfter(bytes, host, 22);
        var username = fields.FirstOrDefault(x => x.PrefixOffset >= host.EndOffset + 4 && x.PrefixOffset < host.EndOffset + 96 && LooksLikeUsername(x.Value));
        if (username == null) throw new InvalidDataException("В профиле Bitvise не найден пользователь SSH.");

        StringField? rdpHost = null;
        var rdpPort = 3389;
        foreach (var candidate in fields.Where(x => x.PrefixOffset > username.EndOffset && x.PrefixOffset < 2048 && LooksLikeHost(x.Value)))
        {
            var port = ReadPortAfter(bytes, candidate, 0);
            if (port == 0) continue;
            rdpHost = candidate;
            rdpPort = port;
            break;
        }

        var rdpUsername = "";
        if (rdpHost != null)
        {
            var field = fields.FirstOrDefault(x => x.PrefixOffset >= rdpHost.EndOffset + 4 && x.PrefixOffset < rdpHost.EndOffset + 160 && LooksLikeUsername(x.Value));
            if (field != null) rdpUsername = field.Value;
        }

        // A Bitvise file can contain the word "password" for unrelated settings
        // (notably RDP). Prefer an available or embedded client key; only fall
        // back to password authentication when no usable key can be recovered.
        var key = FindAndImportSiblingKey(path, keyPassphrase);
        if (string.IsNullOrWhiteSpace(key.Path))
        {
            var extracted = BitviseProfileKeyExtractor.TryExtract(path, username.EndOffset);
            key = new KeyImport(extracted.Path, extracted.Notice);
        }
        var protectedRdpPassword = rdpHost == null ? "" : ImportRdpPassword(bytes, fields, rdpHost);
        var portableRdpPasswordPresent = rdpHost != null && HasPortableSecret(bytes, fields, rdpHost);
        var rdpPasswordInputRequired = portableRdpPasswordPresent && string.IsNullOrEmpty(protectedRdpPassword);
        var rdpPassword = CredentialProtector.Unprotect(protectedRdpPassword);
        var sshPasswordInputRequired = string.IsNullOrWhiteSpace(key.Path);
        var profile = new ConnectionProfile
        {
            FormatVersion = ConnectionProfile.CurrentFormatVersion,
            Name = Path.GetFileNameWithoutExtension(path),
            SshHost = host.Value,
            SshPort = sshPort,
            Username = username.Value,
            Authentication = sshPasswordInputRequired ? AuthenticationMode.Password : AuthenticationMode.PrivateKeyFile,
            PrivateKeyPath = key.Path,
            RdpEnabled = rdpHost != null,
            DestinationHost = rdpHost?.Value ?? "127.0.0.1",
            DestinationPort = rdpPort,
            RdpUsername = rdpUsername,
            ProtectedRdpPassword = protectedRdpPassword,
            PortableCredentialKeyId = string.IsNullOrEmpty(rdpPassword) ? "" : CredentialProtector.CurrentPortableKeyId,
            PortableProtectedRdpPassword = CredentialProtector.ProtectPortableRdpPasswordCurrent(rdpPassword),
            RememberRdpPassword = protectedRdpPassword.Length > 0,
            FullScreen = true,
            RedirectClipboard = true,
            BitviseSourceProfilePath = PortableStorage.ImportBitviseProfile(path)
        };
        var notice = key.Notice;
        if (sshPasswordInputRequired) notice += " Профиль переведён в парольный режим FSRDP; введите известный пароль SSH один раз.";
        if (protectedRdpPassword.Length > 0) notice += " Сохранённый пароль RDP импортирован и подготовлен для переносимого автозаполнения.";
        return new BitviseProfileImportResult(profile, notice, rdpPasswordInputRequired, sshPasswordInputRequired);
    }

    public static void Export(ConnectionProfile profile, string outputPath, string rdpPassword)
    {
        var templatePath = PortableStorage.ResolvePath(profile.BitviseSourceProfilePath);
        if (string.IsNullOrWhiteSpace(templatePath) || !File.Exists(templatePath))
            throw new InvalidOperationException("Для настоящего TLP нужен исходный профиль Bitvise. Сначала загрузите .tlp/.bscp, затем его можно изменять и экспортировать обратно.");

        ExportFromTemplate(profile, templatePath, outputPath, rdpPassword);
    }

    public static void ExportFromTemplate(ConnectionProfile profile, string templatePath, string outputPath, string rdpPassword)
    {
        if (string.IsNullOrWhiteSpace(templatePath) || !File.Exists(templatePath))
            throw new FileNotFoundException("Не найден шаблон профиля Bitvise.", templatePath);

        var bytes = File.ReadAllBytes(templatePath);
        var fields = ReadStrings(bytes);
        if (fields.Count == 0) throw new InvalidDataException("Не удалось прочитать исходный профиль Bitvise.");
        var host = fields.FirstOrDefault(x => x.PrefixOffset > fields[0].EndOffset && x.PrefixOffset < 256 && LooksLikeHost(x.Value));
        if (host == null) throw new InvalidDataException("В шаблоне Bitvise не найден SSH-сервер.");
        var username = fields.FirstOrDefault(x => x.PrefixOffset >= host.EndOffset + 4 && x.PrefixOffset < host.EndOffset + 96 && LooksLikeUsername(x.Value));
        if (username == null) throw new InvalidDataException("В шаблоне Bitvise не найден пользователь SSH.");
        var rdpHost = fields.FirstOrDefault(x => x.PrefixOffset > username.EndOffset && x.PrefixOffset < 2048 && LooksLikeHost(x.Value) && ReadPortAfter(bytes, x, 0) > 0);
        if (rdpHost == null) throw new InvalidDataException("В шаблоне Bitvise не найдены параметры RDP.");
        var rdpUser = fields.FirstOrDefault(x => x.PrefixOffset >= rdpHost.EndOffset + 4 && x.PrefixOffset < rdpHost.EndOffset + 160 && LooksLikeUsername(x.Value));
        if (rdpUser == null) throw new InvalidDataException("В шаблоне Bitvise не найден пользователь RDP.");

        var passwordLength = ReadUInt32(bytes, rdpUser.EndOffset);
        var passwordEnd = rdpUser.EndOffset + 4L + passwordLength;
        if (passwordLength > 4096 || passwordEnd > bytes.Length) throw new InvalidDataException("В шаблоне Bitvise повреждено поле пароля RDP.");
        var passwordBlob = profile.RememberRdpPassword && !string.IsNullOrEmpty(rdpPassword)
            ? ProtectedData.Protect(Encoding.UTF8.GetBytes(rdpPassword), null, DataProtectionScope.CurrentUser)
            : Array.Empty<byte>();

        var mutations = new[]
        {
            new Mutation(rdpUser.PrefixOffset, (int)passwordEnd, Join(EncodeString(profile.RdpUsername), EncodeBlock(passwordBlob))),
            new Mutation(rdpHost.PrefixOffset, rdpHost.EndOffset + 4, Join(EncodeString(profile.DestinationHost), EncodeUInt32((uint)profile.DestinationPort))),
            new Mutation(username.PrefixOffset, username.EndOffset, EncodeString(profile.Username)),
            new Mutation(host.PrefixOffset, host.EndOffset + 4, Join(EncodeString(profile.SshHost), EncodeUInt32((uint)profile.SshPort)))
        };
        var mainBlockLengthOffset = fields[0].EndOffset + 8;
        if (mainBlockLengthOffset + 4 > bytes.Length) throw new InvalidDataException("В шаблоне Bitvise не найден основной блок профиля.");
        var mainBlockLength = ReadUInt32(bytes, mainBlockLengthOffset);
        var mainBlockStart = mainBlockLengthOffset + 4;
        var mainBlockEnd = mainBlockStart + (long)mainBlockLength;
        var mainBlockDelta = mutations.Where(x => x.Start >= mainBlockStart && x.Start < mainBlockEnd).Sum(x => x.Data.Length - (x.End - x.Start));
        var result = bytes.ToList();
        foreach (var mutation in mutations.OrderByDescending(x => x.Start))
        {
            result.RemoveRange(mutation.Start, mutation.End - mutation.Start);
            result.InsertRange(mutation.Start, mutation.Data);
        }
        if (mainBlockDelta != 0)
        {
            var adjustedLength = checked((uint)(mainBlockLength + mainBlockDelta));
            var encodedLength = EncodeUInt32(adjustedLength);
            for (var i = 0; i < encodedLength.Length; i++) result[mainBlockLengthOffset + i] = encodedLength[i];
        }
        File.WriteAllBytes(outputPath, result.ToArray());
    }

    private static byte[] EncodeString(string value) => EncodeBlock(Encoding.UTF8.GetBytes(value ?? ""));
    private static byte[] EncodeBlock(byte[] value) => Join(EncodeUInt32((uint)value.Length), value);
    private static byte[] EncodeUInt32(uint value) => new[] { (byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value };
    private static byte[] Join(params byte[][] parts)
    {
        var result = new byte[parts.Sum(x => x.Length)]; var offset = 0;
        foreach (var part in parts) { Buffer.BlockCopy(part, 0, result, offset, part.Length); offset += part.Length; }
        return result;
    }

    private static string ImportRdpPassword(byte[] bytes, IReadOnlyList<StringField> fields, StringField rdpHost)
    {
        var rdpUser = fields.FirstOrDefault(x => x.PrefixOffset >= rdpHost.EndOffset + 4 && x.PrefixOffset < rdpHost.EndOffset + 160 && LooksLikeUsername(x.Value));
        if (rdpUser == null || rdpUser.EndOffset + 12 > bytes.Length) return "";
        var length = ReadUInt32(bytes, rdpUser.EndOffset);
        var start = rdpUser.EndOffset + 4;
        if (length < 16 || length > 4096 || start + length > bytes.Length) return "";
        if (bytes[start] != 1 || bytes[start + 4] != 0xD0 || bytes[start + 5] != 0x8C || bytes[start + 6] != 0x9D || bytes[start + 7] != 0xDF) return "";
        try
        {
            var blob = new byte[length];
            Buffer.BlockCopy(bytes, start, blob, 0, (int)length);
            var plain = ProtectedData.Unprotect(blob, null, DataProtectionScope.CurrentUser);
            var unicode = plain.Length >= 2 && plain.Length % 2 == 0 && Enumerable.Range(0, plain.Length / 2).All(i => plain[i * 2 + 1] == 0);
            var password = (unicode ? Encoding.Unicode : Encoding.UTF8).GetString(plain).TrimEnd('\0');
            return CredentialProtector.Protect(password);
        }
        catch { return ""; }
    }

    internal static string ReadProtectedRdpPassword(string path)
    {
        var bytes = File.ReadAllBytes(path);
        var fields = ReadStrings(bytes);
        if (fields.Count == 0) return "";
        var host = fields.FirstOrDefault(x => x.PrefixOffset > fields[0].EndOffset && x.PrefixOffset < 256 && LooksLikeHost(x.Value));
        if (host == null) return "";
        var username = fields.FirstOrDefault(x => x.PrefixOffset >= host.EndOffset + 4 && x.PrefixOffset < host.EndOffset + 96 && LooksLikeUsername(x.Value));
        if (username == null) return "";
        var rdpHost = fields.FirstOrDefault(x => x.PrefixOffset > username.EndOffset && x.PrefixOffset < 2048 && LooksLikeHost(x.Value) && ReadPortAfter(bytes, x, 0) > 0);
        return rdpHost == null ? "" : ImportRdpPassword(bytes, fields, rdpHost);
    }

    private static bool HasPortableSecret(byte[] bytes, IReadOnlyList<StringField> fields, StringField rdpHost)
    {
        var rdpUser = fields.FirstOrDefault(x => x.PrefixOffset >= rdpHost.EndOffset + 4 && x.PrefixOffset < rdpHost.EndOffset + 160 && LooksLikeUsername(x.Value));
        if (rdpUser == null || rdpUser.EndOffset + 9 > bytes.Length) return false;
        var length = ReadUInt32(bytes, rdpUser.EndOffset);
        var start = rdpUser.EndOffset + 4;
        if (length < 5 || length > 4096 || start + length > bytes.Length) return false;
        return bytes[start] == 0 && bytes[start + 1] == 0 && bytes[start + 2] == 0 && bytes[start + 3] == 0 && bytes[start + 4] == 0;
    }

    private static KeyImport FindAndImportSiblingKey(string profilePath, string passphrase)
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(profilePath))!;
        var stem = Path.GetFileNameWithoutExtension(profilePath);
        var exact = new[] { stem + ".bkp", stem + ".ppk", stem + ".pem", stem + ".key", stem }
            .Select(name => Path.Combine(directory, name)).FirstOrDefault(File.Exists);
        if (!string.IsNullOrWhiteSpace(exact)) return ImportKey(exact, passphrase);

        var backups = Directory.GetFiles(directory, "*.bkp");
        if (backups.Length == 1) return ImportKey(backups[0], passphrase);

        var directKeys = Directory.GetFiles(directory).Where(SshLocalKeyService.IsDirectPrivateKey).ToArray();
        if (directKeys.Length == 1) return ImportKey(directKeys[0], passphrase);

        return new KeyImport("", "Параметры TLP загружены. Ключ Bitvise Global/Profile нельзя однозначно выбрать из нескольких файлов — нажмите «Выбрать ключ…».");
    }

    private static KeyImport ImportKey(string path, string passphrase)
    {
        var imported = path.EndsWith(".bkp", StringComparison.OrdinalIgnoreCase)
            ? BitviseKeyImporter.Import(path, passphrase)
            : PortableStorage.ImportKey(path);
        return new KeyImport(imported, "Параметры TLP и соседний закрытый ключ «" + Path.GetFileName(path) + "» импортированы автоматически.");
    }

    private static List<StringField> ReadStrings(byte[] bytes)
    {
        var result = new List<StringField>();
        for (var offset = 0; offset <= bytes.Length - 5; offset++)
        {
            var length = ReadUInt32(bytes, offset);
            if (length < 1 || length > 4096 || offset + 4L + length > bytes.Length) continue;
            var printable = true;
            for (var i = offset + 4; i < offset + 4 + length; i++)
                if (bytes[i] < 32 || bytes[i] > 126) { printable = false; break; }
            if (!printable) continue;
            result.Add(new StringField(offset, (int)length, Encoding.ASCII.GetString(bytes, offset + 4, (int)length)));
            offset += (int)length + 3;
        }
        return result;
    }

    private static int ReadPortAfter(byte[] bytes, StringField field, int fallback)
    {
        if (field.EndOffset + 4 > bytes.Length) return fallback;
        var value = ReadUInt32(bytes, field.EndOffset);
        return value >= 1 && value <= 65535 ? (int)value : fallback;
    }

    private static uint ReadUInt32(byte[] bytes, int offset)
    {
        return ((uint)bytes[offset] << 24) | ((uint)bytes[offset + 1] << 16) | ((uint)bytes[offset + 2] << 8) | bytes[offset + 3];
    }

    private static bool LooksLikeHost(string value)
    {
        IPAddress ignored;
        if (IPAddress.TryParse(value, out ignored)) return true;
        if (value.Equals("localhost", StringComparison.OrdinalIgnoreCase)) return true;
        return value.Length <= 253 && value.IndexOf('.') > 0 && value.IndexOfAny(new[] { ' ', '%', '/', '\\', ':', ',' }) < 0;
    }

    private static bool LooksLikeUsername(string value)
    {
        if (value.Length < 1 || value.Length > 128 || value.Equals("xterm", StringComparison.OrdinalIgnoreCase)) return false;
        return value.All(ch => char.IsLetterOrDigit(ch) || ch == '_' || ch == '-' || ch == '.' || ch == '@' || ch == '\\');
    }

    private sealed class StringField
    {
        public StringField(int prefixOffset, int length, string value) { PrefixOffset = prefixOffset; Length = length; Value = value; }
        public int PrefixOffset { get; }
        public int Length { get; }
        public int EndOffset => PrefixOffset + 4 + Length;
        public string Value { get; }
    }

    private sealed class KeyImport
    {
        public KeyImport(string path, string notice) { Path = path; Notice = notice; }
        public string Path { get; }
        public string Notice { get; }
    }

    private sealed class Mutation
    {
        public Mutation(int start, int end, byte[] data) { Start = start; End = end; Data = data; }
        public int Start { get; }
        public int End { get; }
        public byte[] Data { get; }
    }
}
