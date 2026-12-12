using System.Text;
using Fagomson.RdpOverSsh.Models;
using Newtonsoft.Json;

namespace Fagomson.RdpOverSsh.Services;

public sealed class SshKeyCatalogStore
{
    private static readonly SemaphoreSlim _gate=KeyStateWriteGate.Gate;

    public async Task<SshKeyCatalogDocument> LoadAsync()
    {
        await _gate.WaitAsync();
        try
        {
            if(!File.Exists(PortableStorage.SshKeyCatalogPath))return new SshKeyCatalogDocument();
            var document=JsonConvert.DeserializeObject<SshKeyCatalogDocument>(File.ReadAllText(PortableStorage.SshKeyCatalogPath,Encoding.UTF8))??throw new InvalidDataException("Каталог ключей пуст или повреждён.");
            if(document.Keys==null||document.Deployments==null)throw new InvalidDataException("Структура каталога ключей повреждена.");
            return document;
        }
        catch(Exception ex){throw new InvalidOperationException("Не удалось прочитать хранилище SSH-ключей. Исходный файл не изменён. Не создавайте пустое хранилище поверх него; восстановите резервную копию Data или устраните ошибку доступа.",ex);}
        finally{_gate.Release();}
    }

    public async Task SaveAsync(SshKeyCatalogDocument document)
    {
        await _gate.WaitAsync();
        try
        {
            Directory.CreateDirectory(PortableStorage.DataDirectory);
            var temporary=PortableStorage.SshKeyCatalogPath+"."+Guid.NewGuid().ToString("N")+".tmp";
            File.WriteAllText(temporary,JsonConvert.SerializeObject(document,Formatting.Indented),new UTF8Encoding(false));
            if(File.Exists(PortableStorage.SshKeyCatalogPath))
            {
                File.Replace(temporary,PortableStorage.SshKeyCatalogPath,null);
            }
            else File.Move(temporary,PortableStorage.SshKeyCatalogPath);
        }
        finally{_gate.Release();}
    }

    public async Task<bool> SynchronizeProfilesAsync(SshKeyCatalogDocument document,IEnumerable<ConnectionProfile> profiles)
    {
        var changed=false;
        foreach(var profile in profiles.Where(item=>item.TransportMode==ConnectionTransportMode.SshTunnel&&!string.IsNullOrWhiteSpace(item.PrivateKeyPath)))
        {
            var key=FindKey(document,profile.SshKeyId,profile.PrivateKeyPath);
            var info=await SshLocalKeyService.EnsurePublicInformationAsync(profile.PrivateKeyPath,profile.PrivateKeyPassphrase,CancellationToken.None);
            if(key==null)
            {
                key=new SshKeyRecord
                {
                    Name=profile.Name+" — SSH",PrivateKeyPath=profile.PrivateKeyPath,PublicKeyPath=info.PublicKeyPath,PublicKey=info.PublicKey,
                    Algorithm=info.Algorithm,Fingerprint=FirstNotEmpty(profile.ManagedSshAccess?.KeyFingerprint,info.Fingerprint,"Отпечаток не определён"),Origin="Из профиля",PassphraseProtected=!string.IsNullOrEmpty(profile.PrivateKeyPassphrase)
                };
                document.Keys.Add(key);changed=true;
            }
            else
            {
                if(!string.IsNullOrWhiteSpace(info.PublicKey)&&!string.Equals(key.PublicKey,info.PublicKey,StringComparison.Ordinal)){key.PublicKey=info.PublicKey;changed=true;}
                if(!string.IsNullOrWhiteSpace(info.PublicKeyPath)&&!string.Equals(key.PublicKeyPath,info.PublicKeyPath,StringComparison.OrdinalIgnoreCase)){key.PublicKeyPath=info.PublicKeyPath;changed=true;}
                if(IsUnknown(key.Algorithm)&&!IsUnknown(info.Algorithm)){key.Algorithm=info.Algorithm;changed=true;}
                if(IsUnknownFingerprint(key.Fingerprint)&&!string.IsNullOrWhiteSpace(info.Fingerprint)){key.Fingerprint=info.Fingerprint;changed=true;}
            }
            if(profile.SshKeyId!=key.Id){profile.SshKeyId=key.Id;changed=true;}
            var state=profile.ManagedSshAccess;
            if(state?.HasManagedKey==true&&!string.IsNullOrWhiteSpace(state.AuthorizedKeysPath))
            {
                // Imported history is not a live server check. Never reactivate a revoked record.
                var deployment=document.Deployments.FirstOrDefault(item=>item.ProfileId==profile.Id&&item.KeyId==key.Id&&
                    item.Host==profile.SshHost&&item.Port==profile.SshPort&&item.Username==profile.Username&&
                    (string.IsNullOrWhiteSpace(item.KeyTag)||item.KeyTag==state.KeyTag));
                if(deployment==null)
                {
                    deployment=new SshKeyDeploymentRecord{KeyId=key.Id,KeyTag=state.KeyTag,ProfileId=profile.Id,ProfileName=profile.Name,
                        Host=profile.SshHost,Port=profile.SshPort,Username=profile.Username,Platform=state.ServerPlatform,
                        AuthorizedKeysPath=state.AuthorizedKeysPath,InstalledUtc=state.LastChangedUtc??DateTime.UtcNow,
                        LastVerifiedUtc=null,Status=SshKeyDeploymentStatus.Unknown};
                    document.Deployments.Add(deployment);changed=true;
                }
                else
                {
                    if(deployment.ProfileName!=profile.Name){deployment.ProfileName=profile.Name;changed=true;}
                    if(string.IsNullOrWhiteSpace(deployment.KeyTag)){deployment.KeyTag=state.KeyTag;changed=true;}
                }
            }
        }
        if(changed)await SaveAsync(document);return changed;
    }

    public async Task<string> RecordVerifiedRevocationAsync(ConnectionProfile profile,string keyId,string keyPath,string keyTag)
    {
        var document=await LoadAsync();var key=FindKey(document,keyId,keyPath);var changed=false;
        if(key!=null)foreach(var installation in document.Deployments.Where(item=>item.ProfileId==profile.Id&&item.KeyId==key.Id&&
            item.Host==profile.SshHost&&item.Port==profile.SshPort&&item.Username==profile.Username&&
            (string.IsNullOrWhiteSpace(item.KeyTag)||item.KeyTag==keyTag)))
        {
            installation.Status=SshKeyDeploymentStatus.Revoked;installation.RevokedUtc=DateTime.UtcNow;
            installation.LastVerifiedUtc=DateTime.UtcNow;changed=true;
        }
        if(changed)await SaveAsync(document);
        return string.IsNullOrWhiteSpace(profile.PrivateKeyPath)?"":FindKey(document,"",profile.PrivateKeyPath)?.Id??"";
    }

    public SshKeyRecord? FindKey(SshKeyCatalogDocument document,string keyId,string privateKeyPath)
    {
        if(!string.IsNullOrWhiteSpace(keyId))
        {
            var byId=document.Keys.FirstOrDefault(item=>item.Id.Equals(keyId,StringComparison.OrdinalIgnoreCase));if(byId!=null)return byId;
        }
        var resolved=ResolveSafe(privateKeyPath);
        return document.Keys.FirstOrDefault(item=>ResolveSafe(item.PrivateKeyPath).Equals(resolved,StringComparison.OrdinalIgnoreCase));
    }

    public async Task<SshKeyRecord> RegisterExistingPathAsync(SshKeyCatalogDocument document,string privateKeyPath,string name,string origin,string fingerprint="")
    {
        var existing=FindKey(document,"",privateKeyPath);if(existing!=null)return existing;
        var info=await SshLocalKeyService.EnsurePublicInformationAsync(privateKeyPath,"",CancellationToken.None);
        var record=new SshKeyRecord{Name=string.IsNullOrWhiteSpace(name)?Path.GetFileName(privateKeyPath):name,PrivateKeyPath=privateKeyPath,PublicKeyPath=info.PublicKeyPath,PublicKey=info.PublicKey,Algorithm=info.Algorithm,Fingerprint=FirstNotEmpty(fingerprint,info.Fingerprint,"Отпечаток не определён"),Origin=origin};
        document.Keys.Add(record);await SaveAsync(document);return record;
    }

    private static string ResolveSafe(string path)
    {
        try{return Path.GetFullPath(PortableStorage.ResolvePath(path)??"");}catch{return path??"";}
    }

    private static bool IsUnknown(string value){return string.IsNullOrWhiteSpace(value)||value.StartsWith("Не определ",StringComparison.OrdinalIgnoreCase);}
    private static bool IsUnknownFingerprint(string value){return string.IsNullOrWhiteSpace(value)||value.StartsWith("Отпечаток",StringComparison.OrdinalIgnoreCase);}
    private static string FirstNotEmpty(params string?[] values){return values.FirstOrDefault(value=>!string.IsNullOrWhiteSpace(value))??"";}
}
