using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static class WindowsInstallerMetadata
{
    private const uint MoreData = 234;
    private const uint NoMoreItems = 259;
    internal const string DeferSshStartProperty = "FAGOMSON_DEFER_SSH_START";

    internal static bool IsPackageRegistered(string packagePath)
    {
        using var database = OpenReadOnly(packagePath);
        return Native.MsiQueryProductStateW(ReadGuid(database, "ProductCode")) == 5;
    }

    internal static void CreateDeferredStartTransform(string source, string workDatabase, string transform)
    {
        File.Copy(source, workDatabase, overwrite: false);
        try
        {
            using var original = OpenReadOnly(source);
            RequireSuccess(Native.MsiOpenDatabaseW(workDatabase, new IntPtr(1), out var handle), "MsiOpenDatabaseW");
            using var modified = new MsiHandle(handle);
            string condition;
            using (var view = OpenView(modified, "SELECT `Condition` FROM `InstallExecuteSequence` WHERE `Action`='StartServices'"))
            using (var row = Fetch(view))
            {
                if (row is null) throw new InvalidOperationException("В MSI отсутствует действие StartServices.");
                condition = ReadRecordString(row, 1);
            }
            var deferred = condition.Length == 0 ? "NOT " + DeferSshStartProperty :
                "(" + condition + ") AND NOT " + DeferSshStartProperty;
            using (OpenView(modified, "UPDATE `InstallExecuteSequence` SET `Condition`='" +
                Escape(deferred) + "' WHERE `Action`='StartServices'")) { }
            string? properties;
            using (var view = OpenView(modified, "SELECT `Value` FROM `Property` WHERE `Property`='SecureCustomProperties'"))
            using (var row = Fetch(view))
                properties = row is null ? null : ReadRecordString(row, 1);
            var secure = string.IsNullOrEmpty(properties) ? DeferSshStartProperty : properties + ";" + DeferSshStartProperty;
            using (OpenView(modified, properties is null
                ? "INSERT INTO `Property` (`Property`, `Value`) VALUES ('SecureCustomProperties','" + Escape(secure) + "')"
                : "UPDATE `Property` SET `Value`='" + Escape(secure) + "' WHERE `Property`='SecureCustomProperties'")) { }
            RequireSuccess(Native.MsiDatabaseCommit(modified.Value), "MsiDatabaseCommit");
            RequireSuccess(Native.MsiDatabaseGenerateTransformW(modified.Value, original.Value, transform, 0, 0), "MsiDatabaseGenerateTransformW");
            RequireSuccess(Native.MsiCreateTransformSummaryInfoW(modified.Value, original.Value, transform, 0, 2),
                "MsiCreateTransformSummaryInfoW"); // MSITRANSFORM_VALIDATE_PRODUCT
        }
        finally { File.Delete(workDatabase); }

        File.Copy(source, workDatabase, overwrite: false);
        try
        {
            RequireSuccess(Native.MsiOpenDatabaseW(workDatabase, new IntPtr(1), out var handle), "MsiOpenDatabaseW");
            using var verified = new MsiHandle(handle);
            RequireSuccess(Native.MsiDatabaseApplyTransformW(verified.Value, transform, 0), "MsiDatabaseApplyTransformW");
            using var view = OpenView(verified, "SELECT `Condition` FROM `InstallExecuteSequence` WHERE `Action`='StartServices'");
            using var row = Fetch(view);
            if (row is null || !ReadRecordString(row, 1).EndsWith("NOT " + DeferSshStartProperty, StringComparison.Ordinal) ||
                !ReadProperty(verified, "SecureCustomProperties").Split(';').Contains(DeferSshStartProperty, StringComparer.Ordinal))
                throw new InvalidOperationException("MSI: отложенный запуск службы не подтверждён.");
        }
        finally { File.Delete(workDatabase); }
    }

    private static string Escape(string value) => value.Replace("'", "''", StringComparison.Ordinal);

    public static string ReadSshdFileVersion(string packagePath)
    {
        using var database = OpenReadOnly(packagePath);
        using var view = OpenView(database, "SELECT `FileName`, `Version` FROM `File`");
        string? version = null;
        while (true)
        {
            using var record = Fetch(view);
            if (record is null) break;
            if (!ReadRecordString(record, 1).Split('|')[^1].Equals("sshd.exe", StringComparison.OrdinalIgnoreCase))
                continue;
            if (version is not null)
                throw new InvalidOperationException("Ambiguous sshd.exe MSI entry.");
            version = ReadRecordString(record, 2);
        }
        if (string.IsNullOrEmpty(version))
            throw new InvalidOperationException("Missing sshd.exe MSI version.");
        return version;
    }

    public static bool ShouldRepairInstalledPackage(string packagePath)
    {
        string code, upgrade;
        Version candidate;
        using (var database = OpenReadOnly(packagePath))
        {
            code = ReadGuid(database, "ProductCode");
            upgrade = ReadGuid(database, "UpgradeCode");
            if (!Version.TryParse(ReadProperty(database, "ProductVersion"), out var version))
                throw new InvalidOperationException("Invalid MSI ProductVersion.");
            candidate = version;
        }

        // Enumerate synchronously on one thread, as required by Windows Installer.
        for (uint index = 0; ; index++)
        {
            var product = new StringBuilder(39);
            var result = Native.MsiEnumRelatedProductsW(upgrade, 0, index, product);
            if (result == NoMoreItems) break;
            RequireSuccess(result, "MsiEnumRelatedProductsW");
            var installed = ReadRegisteredProductVersion(product.ToString());
            if (installed > candidate)
                throw new InvalidOperationException($"A newer OpenSSH is installed: {installed} > {candidate}");
        }
        return IsServerFeatureInstalled(code);
    }

    internal static Version ReadRegisteredProductVersion(string productCode)
    {
        var value = ReadString(
            (StringBuilder buffer, ref uint length) => Native.MsiGetProductInfoW(productCode, "VersionString", buffer, ref length),
            "MsiGetProductInfoW");
        if (!Version.TryParse(value, out var version))
            throw new InvalidOperationException("Invalid installed MSI version: " + value);
        return version;
    }

    internal static bool IsServerFeatureInstalled(string productCode)
    {
        var productState = Native.MsiQueryProductStateW(productCode);
        if (productState < -1)
            throw new InvalidOperationException("Cannot determine MSI product state: " + productState);
        if (productState != 5) return false; // INSTALLSTATE_DEFAULT
        var featureState = Native.MsiQueryFeatureStateW(productCode, "Server");
        if (featureState < -1)
            throw new InvalidOperationException("Cannot determine MSI Server feature state: " + featureState);
        return featureState == 3; // INSTALLSTATE_LOCAL
    }

    private static string ReadGuid(MsiHandle database, string name)
    {
        if (!Guid.TryParse(ReadProperty(database, name), out var value))
            throw new InvalidOperationException("Invalid MSI property: " + name);
        return value.ToString("B").ToUpperInvariant();
    }

    private static string ReadProperty(MsiHandle database, string name)
    {
        using var view = OpenView(database,
            "SELECT `Value` FROM `Property` WHERE `Property`='" + name.Replace("'", "''") + "'");
        using var record = Fetch(view);
        if (record is null)
            throw new InvalidOperationException("Missing MSI property: " + name);
        var value = ReadRecordString(record, 1);
        if (string.IsNullOrWhiteSpace(value))
            throw new InvalidOperationException("Missing MSI property: " + name);
        return value;
    }

    private static MsiHandle OpenReadOnly(string path)
    {
        // MSIDBOPEN_READONLY is zero. No product is installed or reconfigured here.
        RequireSuccess(Native.MsiOpenDatabaseW(Path.GetFullPath(path), IntPtr.Zero, out var handle), "MsiOpenDatabaseW");
        return new MsiHandle(handle);
    }

    private static MsiHandle OpenView(MsiHandle database, string query)
    {
        RequireSuccess(Native.MsiDatabaseOpenViewW(database.Value, query, out var handle), "MsiDatabaseOpenViewW");
        var view = new MsiHandle(handle);
        try
        {
            RequireSuccess(Native.MsiViewExecute(view.Value, 0), "MsiViewExecute");
            return view;
        }
        catch
        {
            view.Dispose();
            throw;
        }
    }

    private static MsiHandle? Fetch(MsiHandle view)
    {
        var result = Native.MsiViewFetch(view.Value, out var handle);
        if (result == NoMoreItems) return null;
        RequireSuccess(result, "MsiViewFetch");
        return new MsiHandle(handle);
    }

    private static string ReadRecordString(MsiHandle record, uint field) =>
        ReadString((StringBuilder buffer, ref uint length) =>
            Native.MsiRecordGetStringW(record.Value, field, buffer, ref length), "MsiRecordGetStringW");

    private delegate uint StringReader(StringBuilder buffer, ref uint length);

    private static string ReadString(StringReader read, string operation)
    {
        var buffer = new StringBuilder(128);
        while (true)
        {
            var length = (uint)buffer.Capacity;
            var result = read(buffer, ref length);
            if (result == MoreData)
            {
                buffer.EnsureCapacity(checked((int)length + 1));
                continue;
            }
            RequireSuccess(result, operation);
            return buffer.ToString();
        }
    }

    private static void RequireSuccess(uint code, string operation)
    {
        if (code != 0)
            throw new InvalidOperationException(
                $"{operation}: {new Win32Exception(unchecked((int)code)).Message} (MSI {code}).");
    }

    private sealed class MsiHandle : SafeHandle
    {
        public MsiHandle(uint value) : base(IntPtr.Zero, true) =>
            SetHandle(new IntPtr(unchecked((int)value)));
        public override bool IsInvalid => handle == IntPtr.Zero;
        public uint Value => unchecked((uint)handle.ToInt64());
        protected override bool ReleaseHandle() => Native.MsiCloseHandle(unchecked((uint)handle.ToInt64())) == 0;
    }

    private static class Native
    {
        [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern uint MsiOpenDatabaseW(string path, IntPtr persist, out uint database);
        [DllImport("msi.dll", ExactSpelling = true)]
        internal static extern uint MsiDatabaseCommit(uint database);
        [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern uint MsiDatabaseGenerateTransformW(uint database, uint reference, string transform, int reserved1, int reserved2);
        [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern uint MsiCreateTransformSummaryInfoW(uint database, uint reference, string transform, int suppressedErrors, int validation);
        [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern uint MsiDatabaseApplyTransformW(uint database, string transform, int suppressedErrors);
        [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern uint MsiDatabaseOpenViewW(uint database, string query, out uint view);
        [DllImport("msi.dll", ExactSpelling = true)]
        internal static extern uint MsiViewExecute(uint view, uint record);
        [DllImport("msi.dll", ExactSpelling = true)]
        internal static extern uint MsiViewFetch(uint view, out uint record);
        [DllImport("msi.dll", ExactSpelling = true)]
        internal static extern uint MsiCloseHandle(uint handle);
        [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern uint MsiRecordGetStringW(uint record, uint field, [Out] StringBuilder value, ref uint length);
        [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern uint MsiEnumRelatedProductsW(string upgradeCode, uint reserved, uint index, [Out] StringBuilder productCode);
        [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern uint MsiGetProductInfoW(string productCode, string property, [Out] StringBuilder value, ref uint length);
        [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern int MsiQueryProductStateW(string productCode);
        [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        internal static extern int MsiQueryFeatureStateW(string productCode, string feature);
    }
}
