using Fagomson.SshServer.Deploy.Core.Localization;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record WindowsEmailEndpointSnapshot(string Host, int Port, string Digest);

internal static class WindowsPackageEmailEndpoint
{
    private const long MaxEntryBytes = 16L * 1024 * 1024;
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    public static string NormalizeHost(string value)
    {
        var host = value.Trim();
        if (host.StartsWith("[", StringComparison.Ordinal) && host.EndsWith("]", StringComparison.Ordinal) &&
            IPAddress.TryParse(host[1..^1], out var bracketed) &&
            bracketed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            host = host[1..^1];
        if (host.Length is 0 or > 253 || host.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)) ||
            Uri.CheckHostName(host) == UriHostNameType.Unknown)
            throw new ArgumentException(T("Укажите одно DNS-имя или IP-адрес без протокола, пути и порта.",
                "Enter one DNS name or IP address without a scheme, path or port."));
        return host;
    }

    public static void Validate(string host, int port)
    {
        if (!string.Equals(host, NormalizeHost(host), StringComparison.Ordinal))
            throw new ArgumentException(T("Проверьте адрес подключения.", "Check the connection address."));
        if (port is < 1 or > 65535)
            throw new ArgumentException(T("SSH-порт должен быть от 1 до 65535.", "The SSH port must be between 1 and 65535."));
    }

    public static string Display(string host, int port) =>
        (host.Contains(':') && !host.StartsWith("[", StringComparison.Ordinal) ? "[" + host + "]" : host) + ":" + port;

    private static string Digest(MemoryStream stream) =>
        Convert.ToHexString(SHA256.HashData(stream.GetBuffer().AsSpan(0, checked((int)stream.Length))));

    public static WindowsEmailEndpointSnapshot Read(MemoryStream stream, string userName, string path)
    {
        stream.Position = 0;
        using var zip = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);
        var profile = ReadProfile(zip, userName, path)[0]!.AsObject();
        var host = profile["SshHost"]?.GetValue<string>() ?? "";
        var port = profile["SshPort"]?.GetValue<int>() ?? 0;
        Validate(NormalizeHost(host), port);
        return new WindowsEmailEndpointSnapshot(host, port, Digest(stream));
    }

    private static JsonArray ReadProfile(ZipArchive zip, string userName, string path)
    {
        if (zip.Entries.Count is 0 or > 128 ||
            zip.Entries.Any(e => e.Length < 0 || e.Length > MaxEntryBytes) ||
            zip.Entries.Sum(e => e.Length) > 64L * 1024 * 1024 ||
            zip.Entries.GroupBy(e => e.FullName, StringComparer.OrdinalIgnoreCase).Any(g => g.Count() > 1))
            throw new InvalidDataException(T("Структура комплекта не поддерживается.", "Unsupported package structure."));
        var entry = zip.GetEntry("profile.json") ??
            throw new InvalidDataException(T("В комплекте нет profile.json.", "The package has no profile.json."));
        var profiles = JsonNode.Parse(ReadText(entry)) as JsonArray;
        if (profiles?.Count != 1 || profiles[0] is not JsonObject profile)
            throw new InvalidDataException(T("Ожидается ровно один профиль.", "Exactly one profile is required."));
        var name = Path.GetFileNameWithoutExtension(path);
        const string prefix = "FSRDP-Profile-";
        if (!name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
            !Guid.TryParseExact(name[prefix.Length..], "N", out var expectedId) ||
            !Guid.TryParse(profile["Id"]?.GetValue<string>(), out var profileId) ||
            profileId != expectedId ||
            !string.Equals(profile["Username"]?.GetValue<string>(), userName, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(profile["ManagedSshAccess"]?["KeyTag"]?.GetValue<string>(),
                "fsrdp:" + expectedId.ToString("N"), StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException(T("Пользователь или идентификатор комплекта не совпадает.",
                "The package account or identity does not match."));
        return profiles;
    }

    private static string ReadText(ZipArchiveEntry entry)
    {
        if (entry.Length > 1024 * 1024)
            throw new InvalidDataException(T("Метаданные комплекта слишком велики.", "Package metadata is too large."));
        using var source = entry.Open();
        var bytes = new byte[checked((int)entry.Length)];
        try
        {
            source.ReadExactly(bytes);
            if (source.ReadByte() != -1) throw new InvalidDataException("Unexpected metadata length.");
            return new UTF8Encoding(false, true).GetString(bytes).TrimStart('\uFEFF');
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public static MemoryStream Prepare(MemoryStream source, WindowsPackageEmailRequest request, CancellationToken token)
    {
        Validate(request.ConnectionHost, request.ConnectionPort);
        if (!string.Equals(Digest(source), request.ExpectedPackageDigest, StringComparison.Ordinal))
            throw new InvalidOperationException(T(
                "Комплект изменился после выбора. Обновите список и проверьте реквизиты заново; письмо не отправлено.",
                "The package changed after selection. Refresh the list and review the connection details; no email was sent."));
        source.Position = 0;
        using var input = new ZipArchive(source, ZipArchiveMode.Read, leaveOpen: true);
        var profiles = ReadProfile(input, request.UserName, request.PackagePath);
        profiles[0]!["SshHost"] = request.ConnectionHost;
        profiles[0]!["SshPort"] = request.ConnectionPort;
        var endpoint = Display(request.ConnectionHost, request.ConnectionPort);
        var output = new MemoryStream();
        var buffer = new byte[65536];
        try
        {
            using (var zip = new ZipArchive(output, ZipArchiveMode.Create, leaveOpen: true))
            {
                foreach (var original in input.Entries)
                {
                    token.ThrowIfCancellationRequested();
                    var entry = zip.CreateEntry(original.FullName, CompressionLevel.Optimal);
                    entry.LastWriteTime = original.LastWriteTime;
                    entry.ExternalAttributes = original.ExternalAttributes;
                    using var destination = entry.Open();
                    if (original.FullName == "profile.json")
                    {
                        using var writer = new StreamWriter(destination, new UTF8Encoding(false));
                        writer.Write(profiles.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
                    }
                    else if (original.FullName == "SERVER-INFO.txt")
                    {
                        var info = ReadText(original);
                        const string pattern = @"^SSH endpoint: [^\r\n]*";
                        info = Regex.IsMatch(info, pattern, RegexOptions.Multiline)
                            ? Regex.Replace(info, pattern, _ => "SSH endpoint: " + endpoint, RegexOptions.Multiline)
                            : "SSH endpoint: " + endpoint + "\n" + info;
                        info = info.Replace(
                            "The automatically selected SSH address may be local. Edit the host or external port in FSRDP before connecting from another network.",
                            "The administrator prepared this connection address and port for the email recipient.");
                        using var writer = new StreamWriter(destination, new UTF8Encoding(false));
                        writer.Write(info);
                    }
                    else
                    {
                        using var entrySource = original.Open();
                        long total = 0;
                        int count;
                        while ((count = entrySource.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            token.ThrowIfCancellationRequested();
                            total += count;
                            if (total > original.Length || total > MaxEntryBytes)
                                throw new InvalidDataException("Unexpected package entry size.");
                            destination.Write(buffer, 0, count);
                        }
                        if (total != original.Length) throw new InvalidDataException("Incomplete package entry.");
                    }
                }
            }
            if (output.Length > MaxEntryBytes)
                throw new InvalidDataException(T("Подготовленный комплект превышает 16 МиБ.", "The prepared package exceeds 16 MiB."));
            output.Position = 0;
            return output;
        }
        catch { ClearAndDispose(output); throw; }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }

    internal static void ClearAndDispose(MemoryStream stream)
    {
        if (stream.TryGetBuffer(out var bytes)) CryptographicOperations.ZeroMemory(bytes.AsSpan());
        stream.Dispose();
    }
}