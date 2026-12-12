using System;
using System.IO;
using System.Linq;

namespace Fagomson.SshServer.Deploy.Windows.Services
{
    // OpenSSH versions differ in keyword casing. Never normalize path values.
    internal static class WindowsSshdEffectiveOutput
    {
        private const string AuthorizedKeys = "authorizedkeysfile ";

        private static string[] Lines(string output)
        {
            return output.Split('\n').Select(line => line.TrimEnd('\r')).ToArray();
        }

        private static bool IsAuthorizedKeys(string line)
        {
            return line.StartsWith(AuthorizedKeys, StringComparison.OrdinalIgnoreCase);
        }

        internal static string[] RequirePersonalKeyPaths(string output)
        {
            // Duplicate directives remain an error, including mixed-case duplicates.
            var line = Lines(output).SingleOrDefault(IsAuthorizedKeys);
            var paths = line == null ? null : line.Substring(AuthorizedKeys.Length).Trim()
                .Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
            if (paths == null || !paths.Contains(".ssh/authorized_keys", StringComparer.Ordinal) ||
                paths.Any(path => path != ".ssh/authorized_keys" && path != ".ssh/authorized_keys2"))
                throw new InvalidDataException("The daemon did not confirm an account-local authorized_keys path.");
            return paths;
        }

        internal static string WithoutAuthorizedKeys(string output)
        {
            return string.Join("\n", Lines(output).Where(line => !IsAuthorizedKeys(line)));
        }
    }
}
