using System.Diagnostics;
using Microsoft.Win32;

namespace Fagomson.RdpOverSsh.Services;

internal static class UninstallLauncher
{
    private const string BundleUpgradeCode="3B195901-29B2-49F2-9909-B9D454E8DB5D";
    private const string UninstallKeyPath=@"Software\Microsoft\Windows\CurrentVersion\Uninstall";

    public static bool TryLaunch()
    {
        var registration=FindRegistration();
        if(registration==null)return false;
        Process.Start(new ProcessStartInfo
        {
            FileName=registration.FileName,
            Arguments=registration.Arguments,
            WorkingDirectory=Path.GetDirectoryName(registration.FileName)??Environment.CurrentDirectory,
            UseShellExecute=true
        });
        return true;
    }

    private static UninstallRegistration? FindRegistration()
    {
        foreach(var hive in new[]{RegistryHive.CurrentUser,RegistryHive.LocalMachine})
        foreach(var view in new[]{RegistryView.Registry32,RegistryView.Registry64})
        {
            try
            {
                using var root=RegistryKey.OpenBaseKey(hive,view);
                using var uninstall=root.OpenSubKey(UninstallKeyPath,false);
                if(uninstall==null)continue;
                foreach(var keyName in uninstall.GetSubKeyNames())
                {
                    using var key=uninstall.OpenSubKey(keyName,false);
                    if(key==null||!IsSupportedBundle(key))continue;
                    var cachePath=key.GetValue("BundleCachePath") as string;
                    if(!string.IsNullOrWhiteSpace(cachePath)&&File.Exists(cachePath))return new UninstallRegistration(cachePath!,"-uninstall");
                    var uninstallString=key.GetValue("UninstallString") as string;
                    var parsed=ParseCommand(uninstallString);
                    if(parsed!=null&&File.Exists(parsed.FileName))return parsed;
                }
            }
            catch(PlatformNotSupportedException){}
            catch(UnauthorizedAccessException){}
            catch(IOException){}
        }
        return null;
    }

    private static bool IsSupportedBundle(RegistryKey key)
    {
        var upgradeCodes=key.GetValue("BundleUpgradeCode");
        if(upgradeCodes is string single&&ContainsUpgradeCode(single))return true;
        if(upgradeCodes is string[] many&&many.Any(ContainsUpgradeCode))return true;
        var displayName=(key.GetValue("DisplayName") as string??"").Trim();
        var publisher=(key.GetValue("Publisher") as string??"").Trim();
        var current=displayName.Equals(ProductIdentity.InstallerDisplayName,StringComparison.OrdinalIgnoreCase)
            &&publisher.Equals(ProductIdentity.CompanyName,StringComparison.OrdinalIgnoreCase);
        var legacy=displayName.Equals(ProductIdentity.LegacyInstallerDisplayName,StringComparison.OrdinalIgnoreCase)
            &&publisher.Equals(ProductIdentity.LegacyCompanyName,StringComparison.OrdinalIgnoreCase);
        return (current||legacy)
            &&key.GetValue("BundleCachePath") is string;
    }

    private static bool ContainsUpgradeCode(string value)
    {
        return (value??"").IndexOf(BundleUpgradeCode,StringComparison.OrdinalIgnoreCase)>=0;
    }

    private static UninstallRegistration? ParseCommand(string? command)
    {
        command=(command??"").Trim();
        if(command.Length==0)return null;
        if(command[0]=='\"')
        {
            var closing=command.IndexOf('\"',1);
            if(closing<0)return null;
            return new UninstallRegistration(command.Substring(1,closing-1),command.Substring(closing+1).Trim());
        }
        var separator=command.IndexOf(' ');
        return separator<0?new UninstallRegistration(command,""):new UninstallRegistration(command.Substring(0,separator),command.Substring(separator+1).Trim());
    }

    private sealed class UninstallRegistration
    {
        public UninstallRegistration(string fileName,string arguments){FileName=fileName;Arguments=arguments;}
        public string FileName{get;}
        public string Arguments{get;}
    }
}
