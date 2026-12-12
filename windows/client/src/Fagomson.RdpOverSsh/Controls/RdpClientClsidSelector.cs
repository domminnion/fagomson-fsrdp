using Microsoft.Win32;

namespace Fagomson.RdpOverSsh.Controls;

internal static class RdpClientClsidSelector
{
    private const string Client9="{8B918B82-7985-4C24-89DF-C33AD2BBFBCD}";
    private const string Client8="{A3BC03A0-041D-42E3-AD22-882B7865C9C5}";
    private const string Client7="{54D38BF7-B1EF-4479-9674-1BD6EA465258}";

    public static readonly string Current=SelectBestAvailableClient();

    private static string SelectBestAvailableClient()
    {
        if(IsRegistered(Client9))return Client9;
        if(IsRegistered(Client8))return Client8;
        return Client7;
    }

    private static bool IsRegistered(string clsid)
    {
        try
        {
            using RegistryKey? key=Registry.ClassesRoot.OpenSubKey(@"CLSID\"+clsid);
            return key!=null;
        }
        catch
        {
            return false;
        }
    }
}
