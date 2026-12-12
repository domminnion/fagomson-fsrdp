using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

public static class DesktopShortcutService
{
    private const string GeneralShortcutName = ProductIdentity.GeneralShortcutFileName;
    private const string TunnelIconResourceName = ProductIdentity.TunnelIconResourceName;

    public static string GetApplicationShortcutPath() => Path.Combine(GetDesktopDirectory(), GeneralShortcutName);

    public static string GetProfileShortcutPath(ConnectionProfile profile,IEnumerable<ConnectionProfile>? profiles=null)=>GetProfileShortcutPath(profile,ProfileShortcutTool.Rdp,profiles);

    public static string GetProfileShortcutPath(ConnectionProfile profile,ProfileShortcutTool tool,IEnumerable<ConnectionProfile>? profiles=null)
    {
        var names=BuildProfileShortcutNames(NormalizeProfiles(profile,profiles));
        var rdpName=names.TryGetValue(profile.Id,out var resolved)?resolved:GetProfileShortcutDisplayName(profile);
        var displayName=GetToolShortcutDisplayName(rdpName,tool);
        return ResolveAvailableShortcutPath(GetDesktopDirectory(),displayName,profile.Id,GetExecutablePath(),tool);
    }

    public static string GetProfileShortcutDisplayName(ConnectionProfile profile)
    {
        var source=!string.IsNullOrWhiteSpace(profile.RdpUsername)
            ?profile.RdpUsername
            :!string.IsNullOrWhiteSpace(profile.Username)
                ?profile.Username
                :profile.Name;
        var username=GetFriendlyUsername(source);
        if(string.IsNullOrWhiteSpace(username))username="Подключение";
        return username.EndsWith(" RDP",StringComparison.OrdinalIgnoreCase)?username:username+" RDP";
    }

    public static string CreateApplicationShortcut()
    {
        var path=GetApplicationShortcutPath();
        CreateShortcut(path,GetExecutablePath(),"",ProductIdentity.Name+" — "+ProductIdentity.RussianDescription);
        return path;
    }

    public static string CreateProfileShortcut(ConnectionProfile profile,IEnumerable<ConnectionProfile>? profiles=null)=>CreateProfileShortcut(profile,ProfileShortcutTool.Rdp,profiles);

    public static string CreateProfileShortcut(ConnectionProfile profile,ProfileShortcutTool tool,IEnumerable<ConnectionProfile>? profiles=null)
    {
        if(string.IsNullOrWhiteSpace(profile.Id))throw new ArgumentException("У профиля отсутствует идентификатор.");
        if(profile.TransportMode==ConnectionTransportMode.DirectRdp&&tool!=ProfileShortcutTool.Rdp)throw new InvalidOperationException("Терминал и SFTP доступны только для профилей с SSH-туннелем.");
        var executable=GetExecutablePath();
        var desktopDirectory=GetDesktopDirectory();
        var normalizedProfiles=NormalizeProfiles(profile,profiles);
        var names=BuildProfileShortcutNames(normalizedProfiles);
        if(tool==ProfileShortcutTool.Rdp)ReconcileProfileShortcutNames(desktopDirectory,executable,names);
        var displayName=GetToolShortcutDisplayName(names[profile.Id],tool);
        var path=ResolveAvailableShortcutPath(desktopDirectory,displayName,profile.Id,executable,tool);
        var arguments="--profile-id \""+profile.Id.Replace("\"","")+"\" "+GetToolArgument(tool);
        var tunnelIcon=EnsureTunnelIconFile(executable);
        CreateShortcut(path,executable,arguments,GetToolDescription(profile,tool,displayName),tunnelIcon);
        NotifyDesktopChanged(desktopDirectory);
        return path;
    }

    public static int RemoveOwnedDesktopShortcuts()
    {
        return RemoveOwnedDesktopShortcuts(GetDesktopDirectory(),GetExecutablePath());
    }

    public static int MigrateLegacyDesktopShortcuts(string legacyExecutable)
    {
        var desktopDirectory=GetDesktopDirectory();
        if(string.IsNullOrWhiteSpace(legacyExecutable)||!Directory.Exists(desktopDirectory))return 0;
        var executable=GetExecutablePath();
        var migrated=0;
        string? tunnelIcon=null;
        foreach(var shortcutPath in Directory.EnumerateFiles(desktopDirectory,"*.lnk",SearchOption.TopDirectoryOnly))
        {
            try
            {
                var shortcut=ReadShortcut(shortcutPath);
                if(!PathsEqual(shortcut.TargetPath,legacyExecutable))continue;
                var launch=ParseShortcutArguments(shortcut.Arguments);
                if(!launch.HasAction||string.IsNullOrWhiteSpace(launch.ProfileId))continue;
                tunnelIcon=tunnelIcon??EnsureTunnelIconFile(executable);
                CreateShortcut(shortcutPath,executable,shortcut.Arguments,ProductIdentity.Name+" — профиль",tunnelIcon);
                migrated++;
            }
            catch
            {
                // A foreign or damaged shortcut must not block first-run migration.
            }
        }
        if(migrated>0)NotifyDesktopChanged(desktopDirectory);
        return migrated;
    }

    internal static DesktopShortcutLaunchRequest ParseLaunchArguments(IEnumerable<string> arguments)
    {
        var args=arguments.ToArray();var request=new DesktopShortcutLaunchRequest();
        for(var i=0;i<args.Length;i++)
        {
            if((args[i].Equals("--profile-id",StringComparison.OrdinalIgnoreCase)||args[i].Equals("--profile",StringComparison.OrdinalIgnoreCase))&&i+1<args.Length)request.ProfileId=args[++i].Trim();
            else if(args[i].Equals("--connect-rdp",StringComparison.OrdinalIgnoreCase)||args[i].Equals("--connect",StringComparison.OrdinalIgnoreCase))request.Tool=ProfileShortcutTool.Rdp;
            else if(args[i].Equals("--open-terminal",StringComparison.OrdinalIgnoreCase))request.Tool=ProfileShortcutTool.Terminal;
            else if(args[i].Equals("--open-sftp",StringComparison.OrdinalIgnoreCase))request.Tool=ProfileShortcutTool.Sftp;
        }
        return request;
    }

    internal static void CreateShortcutForTest(string shortcutPath,string executable,string arguments)
    {
        CreateShortcut(shortcutPath,executable,arguments,ProductIdentity.Name+" shortcut test");
    }

    internal static string CreateProfileShortcutForTest(string shortcutPath,string executable,ConnectionProfile profile,string iconDirectory)
    {
        var arguments="--profile-id \""+profile.Id.Replace("\"","")+"\" --connect-rdp";
        var tunnelIcon=ExtractTunnelIcon(Path.Combine(iconDirectory,ProductIdentity.TunnelIconFileName));
        CreateShortcut(shortcutPath,executable,arguments,"Защищённый RDP через SSH — "+GetProfileShortcutDisplayName(profile),tunnelIcon);
        return tunnelIcon;
    }

    internal static DesktopShortcutInfo ReadShortcutForTest(string shortcutPath)
    {
        return ReadShortcut(shortcutPath);
    }

    internal static int RemoveOwnedDesktopShortcutsForTest(string desktopDirectory,string executable)
    {
        return RemoveOwnedDesktopShortcuts(desktopDirectory,executable);
    }

    internal static string CreateManagedProfileShortcutForTest(string desktopDirectory,string executable,ConnectionProfile profile,IEnumerable<ConnectionProfile> profiles,string iconDirectory)
    {
        var normalizedProfiles=NormalizeProfiles(profile,profiles);
        var names=BuildProfileShortcutNames(normalizedProfiles);
        ReconcileProfileShortcutNames(desktopDirectory,executable,names);
        var displayName=names[profile.Id];
        var path=ResolveAvailableShortcutPath(desktopDirectory,displayName,profile.Id,executable);
        var arguments="--profile-id \""+profile.Id.Replace("\"","")+"\" --connect-rdp";
        var tunnelIcon=ExtractTunnelIcon(Path.Combine(iconDirectory,ProductIdentity.TunnelIconFileName));
        CreateShortcut(path,executable,arguments,"Защищённый RDP через SSH — "+displayName,tunnelIcon);
        return path;
    }

    private static DesktopShortcutInfo ReadShortcut(string shortcutPath)
    {
        var shellType=Type.GetTypeFromProgID("WScript.Shell")??throw new InvalidOperationException("Компонент ярлыков Windows недоступен.");
        object? shell=null;object? shortcut=null;
        try
        {
            shell=Activator.CreateInstance(shellType)??throw new InvalidOperationException("Не удалось запустить компонент ярлыков Windows.");
            shortcut=shellType.InvokeMember("CreateShortcut",BindingFlags.InvokeMethod,null,shell,new object[]{shortcutPath})??throw new InvalidOperationException("Windows не открыла ярлык.");
            var type=shortcut.GetType();
            return new DesktopShortcutInfo
            {
                TargetPath=(string?)type.InvokeMember("TargetPath",BindingFlags.GetProperty,null,shortcut,null)??"",
                Arguments=(string?)type.InvokeMember("Arguments",BindingFlags.GetProperty,null,shortcut,null)??"",
                IconLocation=(string?)type.InvokeMember("IconLocation",BindingFlags.GetProperty,null,shortcut,null)??""
            };
        }
        finally
        {
            if(shortcut!=null&&Marshal.IsComObject(shortcut))Marshal.FinalReleaseComObject(shortcut);
            if(shell!=null&&Marshal.IsComObject(shell))Marshal.FinalReleaseComObject(shell);
        }
    }

    private static int RemoveOwnedDesktopShortcuts(string desktopDirectory,string executable)
    {
        if(string.IsNullOrWhiteSpace(desktopDirectory)||!Directory.Exists(desktopDirectory))return 0;
        var removed=0;
        foreach(var shortcutPath in Directory.EnumerateFiles(desktopDirectory,"*.lnk",SearchOption.TopDirectoryOnly))
        {
            try
            {
                var shortcut=ReadShortcut(shortcutPath);
                if(!PathsEqual(shortcut.TargetPath,executable))continue;
                File.Delete(shortcutPath);
                NotifyShortcutDeleted(shortcutPath);
                removed++;
            }
            catch
            {
                // A malformed or unrelated shortcut must never block uninstallation.
            }
        }
        if(removed>0)NotifyDesktopChanged(desktopDirectory);
        return removed;
    }

    private static IReadOnlyList<ConnectionProfile> NormalizeProfiles(ConnectionProfile selected,IEnumerable<ConnectionProfile>? profiles)
    {
        var result=new List<ConnectionProfile>();
        var ids=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(var profile in profiles??Array.Empty<ConnectionProfile>())
        {
            if(string.IsNullOrWhiteSpace(profile.Id)||!ids.Add(profile.Id))continue;
            result.Add(profile);
        }
        if(!string.IsNullOrWhiteSpace(selected.Id)&&ids.Add(selected.Id))result.Add(selected);
        return result;
    }

    private static Dictionary<string,string> BuildProfileShortcutNames(IReadOnlyList<ConnectionProfile> profiles)
    {
        var result=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        foreach(var group in profiles.GroupBy(GetProfileShortcutDisplayName,StringComparer.OrdinalIgnoreCase))
        {
            var items=group.ToList();
            if(items.Count==1){result[items[0].Id]=group.Key;continue;}
            var stem=RemoveRdpSuffix(group.Key);
            Dictionary<string,string>? candidates=null;
            for(var detail=0;detail<=4;detail++)
            {
                candidates=items.ToDictionary(profile=>profile.Id,profile=>BuildQualifiedShortcutName(stem,profile,detail),StringComparer.OrdinalIgnoreCase);
                if(candidates.Values.Distinct(StringComparer.OrdinalIgnoreCase).Count()==items.Count)break;
            }
            foreach(var candidate in candidates!)result[candidate.Key]=candidate.Value;
        }
        return result;
    }

    private static string BuildQualifiedShortcutName(string stem,ConnectionProfile profile,int detail)
    {
        var sshHost=string.IsNullOrWhiteSpace(profile.SshHost)?"сервер":profile.SshHost.Trim();
        var qualifier=sshHost;
        if(detail>=1&&profile.SshPort>0)qualifier+=":"+profile.SshPort;
        if(detail>=2)
        {
            var rdpHost=string.IsNullOrWhiteSpace(profile.DestinationHost)?"RDP":profile.DestinationHost.Trim();
            qualifier+=" — "+rdpHost+(profile.DestinationPort>0?":"+profile.DestinationPort:"");
        }
        if(detail>=3&&!string.IsNullOrWhiteSpace(profile.Name))qualifier+=" — "+profile.Name.Trim();
        if(detail>=4)qualifier+=" — "+ShortProfileId(profile.Id);
        return stem+" — "+qualifier+" RDP";
    }

    private static string RemoveRdpSuffix(string value)
    {
        return value.EndsWith(" RDP",StringComparison.OrdinalIgnoreCase)?value.Substring(0,value.Length-4).TrimEnd():value;
    }

    private static string ShortProfileId(string value)
    {
        value=(value??"").Trim();
        return value.Length<=8?value:value.Substring(0,8);
    }

    private static void ReconcileProfileShortcutNames(string desktopDirectory,string executable,IReadOnlyDictionary<string,string> names)
    {
        if(!Directory.Exists(desktopDirectory))return;
        foreach(var shortcutPath in Directory.EnumerateFiles(desktopDirectory,"*.lnk",SearchOption.TopDirectoryOnly).ToArray())
        {
            try
            {
                var shortcut=ReadShortcut(shortcutPath);
                if(!PathsEqual(shortcut.TargetPath,executable))continue;
                var launch=ParseShortcutArguments(shortcut.Arguments);
                if(!launch.ConnectRdp||string.IsNullOrWhiteSpace(launch.ProfileId)||!names.TryGetValue(launch.ProfileId,out var displayName))continue;
                var desiredPath=Path.Combine(desktopDirectory,SanitizeFileName(displayName)+".lnk");
                if(PathsEqual(shortcutPath,desiredPath))continue;
                if(File.Exists(desiredPath))
                {
                    var desired=ReadShortcut(desiredPath);
                    var desiredLaunch=ParseShortcutArguments(desired.Arguments);
                    if(PathsEqual(desired.TargetPath,executable)&&desiredLaunch.ProfileId.Equals(launch.ProfileId,StringComparison.OrdinalIgnoreCase))File.Delete(shortcutPath);
                    continue;
                }
                File.Move(shortcutPath,desiredPath);
                NotifyShortcutDeleted(shortcutPath);
            }
            catch
            {
                // A foreign or damaged shortcut must not prevent creating the requested profile shortcut.
            }
        }
    }

    private static string ResolveAvailableShortcutPath(string desktopDirectory,string displayName,string profileId,string executable,ProfileShortcutTool tool=ProfileShortcutTool.Rdp)
    {
        var baseName=SanitizeFileName(displayName);
        for(var suffix=1;suffix<1000;suffix++)
        {
            var name=suffix==1?baseName:baseName+" ("+suffix+")";
            var path=Path.Combine(desktopDirectory,name+".lnk");
            if(!File.Exists(path))return path;
            try
            {
                var shortcut=ReadShortcut(path);
                var launch=ParseShortcutArguments(shortcut.Arguments);
                if(PathsEqual(shortcut.TargetPath,executable)&&launch.ProfileId.Equals(profileId,StringComparison.OrdinalIgnoreCase)&&launch.Tool==tool)return path;
            }
            catch{}
        }
        throw new IOException("Не удалось подобрать свободное имя для ярлыка профиля.");
    }

    private static DesktopShortcutLaunchRequest ParseShortcutArguments(string arguments)
    {
        var request=new DesktopShortcutLaunchRequest();
        if(string.IsNullOrWhiteSpace(arguments))return request;
        var match=Regex.Match(arguments,"(?:^|\\s)--profile(?:-id)?\\s+(?:\\\"(?<quoted>[^\\\"]+)\\\"|(?<plain>\\S+))",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
        if(match.Success)request.ProfileId=(match.Groups["quoted"].Success?match.Groups["quoted"].Value:match.Groups["plain"].Value).Trim();
        if(Regex.IsMatch(arguments,@"(?:^|\s)--connect(?:-rdp)?(?:\s|$)",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant))request.Tool=ProfileShortcutTool.Rdp;
        else if(Regex.IsMatch(arguments,@"(?:^|\s)--open-terminal(?:\s|$)",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant))request.Tool=ProfileShortcutTool.Terminal;
        else if(Regex.IsMatch(arguments,@"(?:^|\s)--open-sftp(?:\s|$)",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant))request.Tool=ProfileShortcutTool.Sftp;
        return request;
    }

    private static string GetToolShortcutDisplayName(string rdpName,ProfileShortcutTool tool)
    {
        if(tool==ProfileShortcutTool.Rdp)return rdpName;
        var label=tool==ProfileShortcutTool.Terminal?"Терминал":"SFTP";
        var marker=rdpName.IndexOf(" RDP",StringComparison.OrdinalIgnoreCase);
        return marker<0?rdpName+" "+label:rdpName.Substring(0,marker)+" "+label+rdpName.Substring(marker+4);
    }

    private static string GetToolArgument(ProfileShortcutTool tool)
    {
        return tool==ProfileShortcutTool.Terminal?"--open-terminal":tool==ProfileShortcutTool.Sftp?"--open-sftp":"--connect-rdp";
    }

    private static string GetToolDescription(ConnectionProfile profile,ProfileShortcutTool tool,string displayName)
    {
        if(tool==ProfileShortcutTool.Terminal)return "SSH-терминал: "+displayName;
        if(tool==ProfileShortcutTool.Sftp)return "Файлы SFTP: "+displayName;
        return profile.TransportMode==ConnectionTransportMode.DirectRdp?"Подключение к удалённому компьютеру: "+displayName:"Защищённый RDP через SSH: "+displayName;
    }

    private static void NotifyShortcutDeleted(string shortcutPath)
    {
        try{SHChangeNotify(ShcneDelete,ShcnfPathW,shortcutPath,null);}catch{}
    }

    private static void NotifyDesktopChanged(string desktopDirectory)
    {
        try{SHChangeNotify(ShcneUpdateDir,ShcnfPathW,desktopDirectory,null);}catch{}
    }

    private static bool PathsEqual(string first,string second)
    {
        if(string.IsNullOrWhiteSpace(first)||string.IsNullOrWhiteSpace(second))return false;
        try
        {
            var firstPath=Path.GetFullPath(Environment.ExpandEnvironmentVariables(first.Trim().Trim('"'))).TrimEnd(Path.DirectorySeparatorChar,Path.AltDirectorySeparatorChar);
            var secondPath=Path.GetFullPath(Environment.ExpandEnvironmentVariables(second.Trim().Trim('"'))).TrimEnd(Path.DirectorySeparatorChar,Path.AltDirectorySeparatorChar);
            return string.Equals(firstPath,secondPath,StringComparison.OrdinalIgnoreCase);
        }
        catch{return false;}
    }

    private static string GetExecutablePath()
    {
        var executablePath=System.Diagnostics.Process.GetCurrentProcess().MainModule?.FileName;
        if(string.IsNullOrWhiteSpace(executablePath)||!File.Exists(executablePath))throw new InvalidOperationException("Не удалось определить путь к исполняемому файлу "+ProductIdentity.Name+".");
        return executablePath!;
    }

    private static void CreateShortcut(string shortcutPath,string executable,string arguments,string description,string? iconLocation=null)
    {
        if(string.IsNullOrWhiteSpace(executable)||!File.Exists(executable))throw new FileNotFoundException("Исполняемый файл ярлыка не найден.",executable);
        Directory.CreateDirectory(Path.GetDirectoryName(shortcutPath)!);
        var shellType=Type.GetTypeFromProgID("WScript.Shell")??throw new InvalidOperationException("Компонент создания ярлыков Windows недоступен.");
        object? shell=null;object? shortcut=null;
        try
        {
            shell=Activator.CreateInstance(shellType)??throw new InvalidOperationException("Не удалось запустить компонент создания ярлыков Windows.");
            shortcut=shellType.InvokeMember("CreateShortcut",BindingFlags.InvokeMethod,null,shell,new object[]{shortcutPath})??throw new InvalidOperationException("Windows не создала объект ярлыка.");
            var shortcutType=shortcut.GetType();
            SetProperty(shortcutType,shortcut,"TargetPath",executable);
            SetProperty(shortcutType,shortcut,"Arguments",arguments);
            SetProperty(shortcutType,shortcut,"WorkingDirectory",Path.GetDirectoryName(executable)!);
            SetProperty(shortcutType,shortcut,"Description",description);
            SetProperty(shortcutType,shortcut,"IconLocation",string.IsNullOrWhiteSpace(iconLocation)?executable+",0":iconLocation+",0");
            SetProperty(shortcutType,shortcut,"WindowStyle",1);
            shortcutType.InvokeMember("Save",BindingFlags.InvokeMethod,null,shortcut,null);
        }
        finally
        {
            if(shortcut!=null&&Marshal.IsComObject(shortcut))Marshal.FinalReleaseComObject(shortcut);
            if(shell!=null&&Marshal.IsComObject(shell))Marshal.FinalReleaseComObject(shell);
        }
    }

    private static void SetProperty(Type type,object target,string name,object value)
    {
        type.InvokeMember(name,BindingFlags.SetProperty,null,target,new[]{value});
    }

    private static string GetDesktopDirectory()
    {
        var path=Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        if(string.IsNullOrWhiteSpace(path))throw new InvalidOperationException("Windows не вернула путь к рабочему столу.");
        return path;
    }

    private static string EnsureTunnelIconFile(string executable)
    {
        var directory=Path.Combine(Path.GetDirectoryName(executable)!,"Data","Assets");
        return ExtractTunnelIcon(Path.Combine(directory,ProductIdentity.TunnelIconFileName));
    }

    private static string ExtractTunnelIcon(string iconPath)
    {
        using var resource=typeof(DesktopShortcutService).Assembly.GetManifestResourceStream(TunnelIconResourceName)
            ??throw new InvalidOperationException("В сборке отсутствует иконка защищённого туннеля.");
        using var memory=new MemoryStream();
        resource.CopyTo(memory);
        var iconBytes=memory.ToArray();
        if(File.Exists(iconPath)&&File.ReadAllBytes(iconPath).SequenceEqual(iconBytes))return iconPath;
        Directory.CreateDirectory(Path.GetDirectoryName(iconPath)!);
        File.WriteAllBytes(iconPath,iconBytes);
        return iconPath;
    }

    private static string GetFriendlyUsername(string value)
    {
        value=(value??"").Trim();
        var separator=Math.Max(value.LastIndexOf('\\'),value.LastIndexOf('/'));
        if(separator>=0&&separator<value.Length-1)value=value.Substring(separator+1).Trim();
        return value;
    }

    private static string SanitizeFileName(string value)
    {
        foreach(var character in Path.GetInvalidFileNameChars())value=value.Replace(character,'_');
        value=value.Trim().TrimEnd('.');
        if(value.Length>100)value=value.Substring(0,100).TrimEnd();
        return string.IsNullOrWhiteSpace(value)?ProductIdentity.Name+" — профиль":value;
    }

    private const uint ShcneDelete=0x00000004;
    private const uint ShcneUpdateDir=0x00001000;
    private const uint ShcnfPathW=0x0005;

    [DllImport("shell32.dll",CharSet=CharSet.Unicode)]
    private static extern void SHChangeNotify(uint eventId,uint flags,string? item1,string? item2);
}

internal sealed class DesktopShortcutLaunchRequest
{
    public string ProfileId { get; set; } = "";
    public ProfileShortcutTool? Tool { get; set; }
    public bool ConnectRdp { get { return Tool==ProfileShortcutTool.Rdp; } set { if(value)Tool=ProfileShortcutTool.Rdp; } }
    public bool HasAction => Tool.HasValue;
}

public enum ProfileShortcutTool
{
    Rdp = 0,
    Terminal = 1,
    Sftp = 2
}

internal sealed class DesktopShortcutInfo
{
    public string TargetPath { get; set; } = "";
    public string Arguments { get; set; } = "";
    public string IconLocation { get; set; } = "";
}
