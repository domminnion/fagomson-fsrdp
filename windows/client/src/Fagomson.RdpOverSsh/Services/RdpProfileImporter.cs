namespace Fagomson.RdpOverSsh.Services;

using Fagomson.RdpOverSsh.Models;
using System.Globalization;
using System.IO;
using System.Text;

public sealed class RdpProfileImportResult
{
    public RdpProfileImportResult(ConnectionProfile profile,IReadOnlyList<string> notices){Profile=profile;Notices=notices;}
    public ConnectionProfile Profile { get; }
    public IReadOnlyList<string> Notices { get; }
}

public static class RdpProfileImporter
{
    public static RdpProfileImportResult Import(string path)
    {
        if(!File.Exists(path))throw new FileNotFoundException("Файл RDP не найден.",path);
        var values=ReadValues(path);
        if(ReadInt(values,"remoteapplicationmode",0)!=0)throw new NotSupportedException("Профили RemoteApp пока не поддерживаются. Используйте обычный профиль удалённого рабочего стола.");
        if(ReadInt(values,"gatewayusagemethod",0)!=0&&!string.IsNullOrWhiteSpace(Read(values,"gatewayhostname")))throw new NotSupportedException("Импорт профилей через RD Gateway пока не поддерживается. На первом этапе доступно прямое подключение к серверу по LAN или VPN.");

        var address=Read(values,"full address");
        if(string.IsNullOrWhiteSpace(address))throw new InvalidDataException("В файле RDP отсутствует параметр «full address».");
        var endpoint=ParseEndpoint(address);
        var username=Read(values,"username");var domain=Read(values,"domain");
        if(!string.IsNullOrWhiteSpace(domain)&&!string.IsNullOrWhiteSpace(username)&&!username.Contains('\\')&&!username.Contains('@'))username=domain+"\\"+username;

        var profile=new ConnectionProfile
        {
            FormatVersion=ConnectionProfile.CurrentFormatVersion,Name=Path.GetFileNameWithoutExtension(path),TransportMode=ConnectionTransportMode.DirectRdp,
            RdpEnabled=true,DestinationHost=endpoint.Host,DestinationPort=endpoint.Port,RdpUsername=username,
            FullScreen=ReadInt(values,"screen mode id",2)==2,RedirectClipboard=ReadInt(values,"redirectclipboard",1)!=0,RedirectMicrophone=ReadInt(values,"audiocapturemode",0)==1,
            RedirectPrinters=ReadInt(values,"redirectprinters",0)!=0,RedirectSmartCards=ReadInt(values,"redirectsmartcards",0)!=0,
            RdpAudioMode=ReadInt(values,"audiomode",0),AutoReconnectRdp=ReadInt(values,"autoreconnection enabled",1)!=0,LocalPort=0,SshPort=22
        };

        var notices=new List<string>();
        if(values.ContainsKey("password 51"))notices.Add("Сохранённый пароль Windows не импортирован из соображений безопасности.");
        if(values.ContainsKey("desktopwidth")||values.ContainsKey("desktopheight"))notices.Add("Размер рабочего стола подстроится под окно FSRDP, значения ширины и высоты из файла не используются.");
        if(ReadInt(values,"use multimon",0)!=0)notices.Add("Режим нескольких мониторов пока не переносится.");
        if(IsLoopback(endpoint.Host))notices.Add("В файле указан локальный адрес "+endpoint.Host+". Обычно это адрес временного туннеля другой программы. Перед сохранением укажите реальный адрес компьютера или VPN-адрес.");
        if(string.IsNullOrWhiteSpace(username))notices.Add("В файле не указано имя пользователя Windows. Его нужно заполнить перед первым подключением.");
        else notices.Add("Проверьте имя пользователя. Сохранённые Windows учётные данные для этого адреса могут иметь приоритет до появления окна входа.");
        return new RdpProfileImportResult(profile,notices);
    }

    private static Dictionary<string,string> ReadValues(string path)
    {
        var result=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        using var reader=new StreamReader(path,Encoding.UTF8,true);string? line;
        while((line=reader.ReadLine())!=null)
        {
            var first=line.IndexOf(':');if(first<=0)continue;var second=line.IndexOf(':',first+1);if(second<0)continue;
            var key=line.Substring(0,first).Trim();var value=line.Substring(second+1).Trim();if(key.Length>0)result[key]=value;
        }
        return result;
    }

    private static (string Host,int Port) ParseEndpoint(string value)
    {
        value=value.Trim();
        if(value.StartsWith("[",StringComparison.Ordinal))
        {
            var closing=value.IndexOf(']');if(closing<2)throw new InvalidDataException("В файле RDP указан некорректный адрес сервера.");
            var host=value.Substring(1,closing-1);var port=3389;
            if(closing+1<value.Length&&value[closing+1]==':'&&!int.TryParse(value.Substring(closing+2),NumberStyles.None,CultureInfo.InvariantCulture,out port))throw new InvalidDataException("В файле RDP указан некорректный порт.");
            ValidatePort(port);return(host,port);
        }
        var firstColon=value.IndexOf(':');var lastColon=value.LastIndexOf(':');
        if(firstColon>0&&firstColon==lastColon&&int.TryParse(value.Substring(lastColon+1),NumberStyles.None,CultureInfo.InvariantCulture,out var parsedPort))
        {
            ValidatePort(parsedPort);return(value.Substring(0,lastColon),parsedPort);
        }
        if(string.IsNullOrWhiteSpace(value))throw new InvalidDataException("В файле RDP указан пустой адрес сервера.");
        return(value,3389);
    }

    private static void ValidatePort(int port){if(port<1||port>65535)throw new InvalidDataException("Порт RDP должен быть от 1 до 65535.");}
    private static bool IsLoopback(string host){return host.Equals("localhost",StringComparison.OrdinalIgnoreCase)||host=="127.0.0.1"||host=="::1";}
    private static string Read(IReadOnlyDictionary<string,string> values,string key)=>values.TryGetValue(key,out var value)?value:"";
    private static int ReadInt(IReadOnlyDictionary<string,string> values,string key,int fallback)=>int.TryParse(Read(values,key),NumberStyles.Integer,CultureInfo.InvariantCulture,out var value)?value:fallback;
}
