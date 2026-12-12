using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Fagomson.RdpOverSsh.Models;
using Renci.SshNet;

namespace Fagomson.RdpOverSsh.Services;

public sealed class SshPublicKeyInformation
{
    public string PublicKeyPath { get; set; } = "";
    public string PublicKey { get; set; } = "";
    public string Algorithm { get; set; } = "Не определён";
    public string Fingerprint { get; set; } = "";
}

public static class SshLocalKeyService
{
    internal static bool IsDirectPrivateKey(string path)
    {
        if (!File.Exists(path) || path.EndsWith(".pub", StringComparison.OrdinalIgnoreCase) ||
            path.EndsWith(".tlp", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".bscp", StringComparison.OrdinalIgnoreCase)) return false;
        try
        {
            using var reader = File.OpenText(path);
            var first = reader.ReadLine() ?? "";
            return first.StartsWith("PuTTY-User-Key-File-2:", StringComparison.OrdinalIgnoreCase) ||
                   first.StartsWith("PuTTY-User-Key-File-3:", StringComparison.OrdinalIgnoreCase) ||
                   first.IndexOf("PRIVATE KEY", StringComparison.OrdinalIgnoreCase) >= 0;
        }
        catch (IOException) { return false; }
        catch (UnauthorizedAccessException) { return false; }
    }

    public static async Task<SshKeyRecord> GenerateAsync(string name,ManagedKeyAlgorithm algorithm,string passphrase,CancellationToken token)
    {
        var executable=FindSshKeygen();if(string.IsNullOrWhiteSpace(executable))throw new FileNotFoundException(SshKeygenLocator.MissingMessage);
        Directory.CreateDirectory(PortableStorage.KeysDirectory);
        var stem="fsrdp-"+SafeFileName(name)+"-"+DateTime.Now.ToString("yyyyMMdd-HHmmss");var privatePath=UniquePath(Path.Combine(PortableStorage.KeysDirectory,stem));
        var type=algorithm==ManagedKeyAlgorithm.Ed25519?"ed25519":"rsa";var bits=algorithm==ManagedKeyAlgorithm.Rsa3072?" -b 3072":"";
        var result=await RunAsync(executable,"-q -t "+type+bits+" -a 64 -f "+Quote(privatePath)+" -N "+Quote(passphrase)+" -C "+Quote("FSRDP "+name),token);
        if(result.ExitCode!=0)throw new InvalidOperationException("Не удалось создать SSH-ключ: "+FirstNotEmpty(result.Error,result.Output));
        var relative=PortableStorage.ToRelativePath(privatePath);var info=ReadPublicInformation(relative);
        return new SshKeyRecord{Name=name,Algorithm=info.Algorithm,Fingerprint=info.Fingerprint,PrivateKeyPath=relative,PublicKeyPath=info.PublicKeyPath,PublicKey=info.PublicKey,Origin="Создан FSRDP",PassphraseProtected=!string.IsNullOrEmpty(passphrase)};
    }

    public static async Task<SshKeyRecord> ImportAsync(string sourcePath,string name,string passphrase,CancellationToken token)
    {
        if(!File.Exists(sourcePath))throw new FileNotFoundException("Файл ключа не найден.",sourcePath);
        if(sourcePath.EndsWith(".pub",StringComparison.OrdinalIgnoreCase))throw new InvalidOperationException("Выбран публичный ключ. Для подключения нужен закрытый ключ.");
        string stored;
        if(sourcePath.EndsWith(".bkp",StringComparison.OrdinalIgnoreCase))stored=BitviseKeyImporter.Import(sourcePath,passphrase);
        else stored=PortableStorage.ImportKey(sourcePath);
        var resolved=PortableStorage.ResolvePath(stored);
        try{using(var key=string.IsNullOrEmpty(passphrase)?new PrivateKeyFile(resolved):new PrivateKeyFile(resolved,passphrase)){} }catch(Exception ex){throw new InvalidOperationException("Закрытый ключ не открывается. Проверьте формат и парольную фразу.",ex);}
        var info=ReadPublicInformation(stored);
        if(string.IsNullOrWhiteSpace(info.PublicKey))
        {
            var executable=FindSshKeygen();
            if(!string.IsNullOrWhiteSpace(executable))
            {
                var derived=await RunAsync(executable,"-y -P "+Quote(passphrase)+" -f "+Quote(resolved),token);
                if(derived.ExitCode==0&&!string.IsNullOrWhiteSpace(derived.Output)){File.WriteAllText(resolved+".pub",derived.Output.Trim()+Environment.NewLine,Encoding.ASCII);info=ReadPublicInformation(stored);}
            }
        }
        return new SshKeyRecord{Name=string.IsNullOrWhiteSpace(name)?Path.GetFileNameWithoutExtension(sourcePath):name,Algorithm=info.Algorithm,Fingerprint=string.IsNullOrWhiteSpace(info.Fingerprint)?"Отпечаток будет определён при проверке":info.Fingerprint,PrivateKeyPath=stored,PublicKeyPath=info.PublicKeyPath,PublicKey=info.PublicKey,Origin="Импортирован из "+Path.GetFileName(sourcePath),PassphraseProtected=!string.IsNullOrEmpty(passphrase)};
    }

    public static SshPublicKeyInformation OpenPrivateKeyInformation(string privateKeyPath,string passphrase)
    {
        // Read the actual public half of the private key, not an untrusted .pub sidecar.
        // The passphrase stays in-process and is never passed to ssh-keygen arguments.
        var resolved=PortableStorage.ResolvePath(privateKeyPath);
        using(var key=string.IsNullOrEmpty(passphrase)?new PrivateKeyFile(resolved):new PrivateKeyFile(resolved,passphrase))
        {
            var data=key.HostKeyAlgorithms.First().Data;
            if(data.Length<4)throw new InvalidDataException("Invalid SSH public key.");
            var length=((uint)data[0]<<24)|((uint)data[1]<<16)|((uint)data[2]<<8)|data[3];
            if(length==0||length>(uint)(data.Length-4))throw new InvalidDataException("Invalid SSH public key algorithm.");
            var algorithm=Encoding.ASCII.GetString(data,4,(int)length);
            var encoded=Convert.ToBase64String(data);
            return new SshPublicKeyInformation
            {
                PublicKey=algorithm+" "+encoded,
                Algorithm=FriendlyAlgorithm(algorithm),
                Fingerprint=ComputeFingerprint(encoded)
            };
        }
    }

    public static SshPublicKeyInformation ReadPublicInformation(string privateKeyPath)
    {
        var result=new SshPublicKeyInformation();
        try
        {
            var resolved=PortableStorage.ResolvePath(privateKeyPath);var publicPath=resolved+".pub";
            if(!File.Exists(publicPath))return result;
            var publicKey=File.ReadAllText(publicPath,Encoding.ASCII).Trim();var parts=publicKey.Split((char[])null,StringSplitOptions.RemoveEmptyEntries);
            if(parts.Length<2)return result;
            result.PublicKeyPath=PortableStorage.ToRelativePath(publicPath);result.PublicKey=publicKey;result.Algorithm=FriendlyAlgorithm(parts[0]);result.Fingerprint=ComputeFingerprint(parts[1]);return result;
        }
        catch{return result;}
    }

    public static async Task<SshPublicKeyInformation> EnsurePublicInformationAsync(string privateKeyPath,string passphrase,CancellationToken token)
    {
        var existing=ReadPublicInformation(privateKeyPath);if(!string.IsNullOrWhiteSpace(existing.PublicKey))return existing;
        try
        {
            var resolved=PortableStorage.ResolvePath(privateKeyPath);if(string.IsNullOrWhiteSpace(resolved)||!File.Exists(resolved))return existing;
            var putty=ReadPuttyPublicKey(resolved);if(!string.IsNullOrWhiteSpace(putty))return SavePublicInformation(privateKeyPath,putty);
            var executable=FindSshKeygen();if(string.IsNullOrWhiteSpace(executable))return existing;
            var derived=await RunAsync(executable,"-y -P "+Quote(passphrase??"")+" -f "+Quote(resolved),token);
            if(derived.ExitCode==0&&!string.IsNullOrWhiteSpace(derived.Output))return SavePublicInformation(privateKeyPath,derived.Output.Trim());
        }
        catch{}
        return existing;
    }

    private static SshPublicKeyInformation SavePublicInformation(string privateKeyPath,string value)
    {
        var parts=(value??"").Split((char[])null,StringSplitOptions.RemoveEmptyEntries);if(parts.Length<2)return new SshPublicKeyInformation();
        Convert.FromBase64String(parts[1]);
        var normalized=parts[0]+" "+parts[1]+(parts.Length>2?" "+string.Join(" ",parts.Skip(2)):"");
        var result=new SshPublicKeyInformation{PublicKey=normalized,Algorithm=FriendlyAlgorithm(parts[0]),Fingerprint=ComputeFingerprint(parts[1])};
        if(!IsInsideManagedStorage(privateKeyPath))return result;
        try
        {
            var publicPath=PortableStorage.ResolvePath(privateKeyPath)+".pub";File.WriteAllText(publicPath,normalized+Environment.NewLine,Encoding.ASCII);
            result.PublicKeyPath=PortableStorage.ToRelativePath(publicPath);
        }
        catch{}
        return result;
    }

    private static string ReadPuttyPublicKey(string path)
    {
        try
        {
            var lines=File.ReadAllLines(path);if(lines.Length<4||!lines[0].StartsWith("PuTTY-User-Key-File-",StringComparison.OrdinalIgnoreCase))return "";
            var separator=lines[0].IndexOf(':');if(separator<0)return "";var algorithm=lines[0].Substring(separator+1).Trim();
            var publicHeader=Array.FindIndex(lines,line=>line.StartsWith("Public-Lines:",StringComparison.OrdinalIgnoreCase));if(publicHeader<0)return "";
            var countText=lines[publicHeader].Substring(lines[publicHeader].IndexOf(':')+1).Trim();if(!int.TryParse(countText,out var count)||count<1||publicHeader+count>=lines.Length)return "";
            var encoded=string.Concat(lines.Skip(publicHeader+1).Take(count).Select(line=>line.Trim()));Convert.FromBase64String(encoded);
            var commentLine=lines.FirstOrDefault(line=>line.StartsWith("Comment:",StringComparison.OrdinalIgnoreCase));var comment=commentLine==null?"":commentLine.Substring(commentLine.IndexOf(':')+1).Trim();
            return algorithm+" "+encoded+(string.IsNullOrWhiteSpace(comment)?"":" "+comment);
        }
        catch{return "";}
    }

    public static bool IsInsideManagedStorage(string path)
    {
        try
        {
            var full=Path.GetFullPath(PortableStorage.ResolvePath(path));var root=Path.GetFullPath(PortableStorage.KeysDirectory).TrimEnd(Path.DirectorySeparatorChar)+Path.DirectorySeparatorChar;
            return full.StartsWith(root,StringComparison.OrdinalIgnoreCase);
        }
        catch{return false;}
    }

    public static void DeleteManagedFiles(SshKeyRecord key)
    {
        if(IsInsideManagedStorage(key.PrivateKeyPath)){var path=PortableStorage.ResolvePath(key.PrivateKeyPath);try{if(File.Exists(path))File.Delete(path);}catch{}try{if(File.Exists(path+".pub"))File.Delete(path+".pub");}catch{}}
    }

    private static string FindSshKeygen() => SshKeygenLocator.Find();

    private static async Task<ProcessResult> RunAsync(string fileName,string arguments,CancellationToken token)
    {
        using(var process=new Process{StartInfo=new ProcessStartInfo{FileName=fileName,Arguments=arguments,UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true}})
        {
            process.Start();var output=process.StandardOutput.ReadToEndAsync();var error=process.StandardError.ReadToEndAsync();using(token.Register(()=>{try{if(!process.HasExited)process.Kill();}catch{}}))await Task.Run(()=>process.WaitForExit(),token);return new ProcessResult(process.ExitCode,await output,await error);
        }
    }

    private static string FriendlyAlgorithm(string value){if(value.IndexOf("ed25519",StringComparison.OrdinalIgnoreCase)>=0)return "Ed25519";if(value.IndexOf("rsa",StringComparison.OrdinalIgnoreCase)>=0)return "RSA";if(value.IndexOf("ecdsa",StringComparison.OrdinalIgnoreCase)>=0)return "ECDSA";return value;}
    private static string ComputeFingerprint(string base64) => ComputeFingerprint(Convert.FromBase64String(base64));
    internal static string ComputeFingerprint(byte[] publicKey){using(var sha=SHA256.Create())return "SHA256:"+Convert.ToBase64String(sha.ComputeHash(publicKey)).TrimEnd('=');}
    private static string SafeFileName(string value){var invalid=Path.GetInvalidFileNameChars();var safe=new string((value??"key").Select(ch=>invalid.Contains(ch)?'-':ch).ToArray()).Trim();return string.IsNullOrWhiteSpace(safe)?"key":safe;}
    private static string UniquePath(string path){if(!File.Exists(path)&&!File.Exists(path+".pub"))return path;return path+"-"+Guid.NewGuid().ToString("N").Substring(0,6);}
    private static string FirstNotEmpty(params string[] values){return values.FirstOrDefault(value=>!string.IsNullOrWhiteSpace(value))??"неизвестная ошибка";}
    private static string Quote(string value){return "\""+(value??"").Replace("\\","\\\\").Replace("\"","\\\"")+"\"";}
    private sealed class ProcessResult{public ProcessResult(int exitCode,string output,string error){ExitCode=exitCode;Output=output;Error=error;}public int ExitCode{get;}public string Output{get;}public string Error{get;}}
}
