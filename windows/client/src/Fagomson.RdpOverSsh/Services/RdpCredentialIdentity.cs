namespace Fagomson.RdpOverSsh.Services;

public sealed class RdpCredentialIdentity
{
    private RdpCredentialIdentity(string userName,string domain,string qualifiedName)
    {
        UserName=userName;Domain=domain;QualifiedName=qualifiedName;
    }

    public string UserName { get; }
    public string Domain { get; }
    public string QualifiedName { get; }
    public bool HasValue => !string.IsNullOrWhiteSpace(UserName);

    public static RdpCredentialIdentity Parse(string? value)
    {
        var source=(value??"").Trim();
        if(source.Length==0)return new RdpCredentialIdentity("","","");
        var slash=source.IndexOf('\\');
        if(slash>0&&slash<source.Length-1)
        {
            var domain=source.Substring(0,slash).Trim();var user=source.Substring(slash+1).Trim();
            return new RdpCredentialIdentity(user,domain,domain+"\\"+user);
        }
        if(source.Contains("@"))return new RdpCredentialIdentity(source,"",source);
        return new RdpCredentialIdentity(source,".",".\\"+source);
    }
}
