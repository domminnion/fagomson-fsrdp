using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace Fagomson.RdpOverSsh.Services;

internal static class SshCommandMarkerReader
{
    private static readonly Regex Header = new Regex(@"^__FSRDP_([A-Z0-9_]+)__=(.*)$", RegexOptions.CultureInvariant);

    internal static Dictionary<string, string> Parse(string? text)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        string? pendingKey = null;
        StringBuilder? pendingValue = null;

        void FinishValue()
        {
            if (pendingKey != null && pendingValue != null)
                values[pendingKey] = pendingValue.ToString();
            pendingKey = null;
            pendingValue = null;
        }

        using (var reader = new StringReader(text ?? ""))
        {
            string? source;
            while ((source = reader.ReadLine()) != null)
            {
                var line = source.Trim().TrimStart('\uFEFF');
                var match = Header.Match(line);
                if (match.Success)
                {
                    FinishValue();
                    var key = match.Groups[1].Value;
                    var value = match.Groups[2].Value.Trim();
                    if (key.EndsWith("64", StringComparison.Ordinal) && IsBase64Fragment(value))
                    {
                        pendingKey = key;
                        pendingValue = new StringBuilder(value);
                    }
                    else values[key] = value;
                    continue;
                }
                if (pendingValue == null || line.Length == 0) continue;
                if (IsBase64Fragment(line)) pendingValue.Append(line);
                else FinishValue();
            }
        }
        FinishValue();
        return values;
    }

    private static bool IsBase64Fragment(string value)
    {
        if (value.Length == 0) return false;
        foreach (var c in value)
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '='))
                return false;
        return true;
    }
}
