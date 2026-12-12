using System.Runtime.InteropServices;
using System.Text;

namespace Fagomson.RdpOverSsh.Services;

internal sealed class RdpCredentialLease : IDisposable
{
    private const uint GenericCredential = 1;
    private const uint PersistSession = 1;
    private const int NotFound = 1168;
    private readonly IReadOnlyList<SavedTarget> _targets;
    private int _disposed;

    private RdpCredentialLease(IReadOnlyList<SavedTarget> targets)
    {
        _targets=targets;
    }

    public static RdpCredentialLease Create(string host,int port,string userName,string password)
    {
        if(string.IsNullOrWhiteSpace(userName))throw new InvalidOperationException("Для автоматического входа RDP укажите пользователя Windows.");
        var targets=BuildTargets(host,port).Select(target=>new SavedTarget(target,Read(target))).ToArray();
        var written=new List<SavedTarget>();
        try
        {
            foreach(var target in targets)
            {
                Write(target.Name,userName,Encoding.Unicode.GetBytes(password),PersistSession);
                written.Add(target);
            }
            return new RdpCredentialLease(targets);
        }
        catch
        {
            foreach(var target in written.AsEnumerable().Reverse())
            {
                try{Restore(target);}catch{}
            }
            throw;
        }
    }

    public void Dispose()
    {
        if(Interlocked.Exchange(ref _disposed,1)!=0)return;
        foreach(var target in _targets)
        {
            try{Restore(target);}catch{}
        }
    }

    private static IReadOnlyList<string> BuildTargets(string host,int port)
    {
        var value=host.Trim().Trim('[',']');
        return new[]{"TERMSRV/"+value,"TERMSRV/"+value+":"+port}
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private static StoredCredential? Read(string target)
    {
        if(!CredRead(target,GenericCredential,0,out var pointer))
        {
            var error=Marshal.GetLastWin32Error();
            if(error==NotFound)return null;
            throw new System.ComponentModel.Win32Exception(error,"Не удалось прочитать существующие учётные данные RDP.");
        }
        try
        {
            var credential=Marshal.PtrToStructure<NativeCredential>(pointer);
            var blob=new byte[credential.CredentialBlobSize];
            if(blob.Length>0)Marshal.Copy(credential.CredentialBlob,blob,0,blob.Length);
            return new StoredCredential(
                Marshal.PtrToStringUni(credential.UserName)??"",
                blob,
                credential.Persist);
        }
        finally{CredFree(pointer);}
    }

    private static void Restore(SavedTarget target)
    {
        if(target.Previous==null)
        {
            if(!CredDelete(target.Name,GenericCredential,0))
            {
                var error=Marshal.GetLastWin32Error();
                if(error!=NotFound)throw new System.ComponentModel.Win32Exception(error);
            }
            return;
        }
        Write(target.Name,target.Previous.UserName,target.Previous.Blob,target.Previous.Persist);
    }

    private static void Write(string target,string userName,byte[] blob,uint persist)
    {
        var targetPointer=Marshal.StringToCoTaskMemUni(target);
        var userPointer=Marshal.StringToCoTaskMemUni(userName);
        var blobPointer=blob.Length==0?IntPtr.Zero:Marshal.AllocCoTaskMem(blob.Length);
        try
        {
            if(blob.Length>0)Marshal.Copy(blob,0,blobPointer,blob.Length);
            var credential=new NativeCredential
            {
                Type=GenericCredential,
                TargetName=targetPointer,
                CredentialBlobSize=(uint)blob.Length,
                CredentialBlob=blobPointer,
                Persist=persist,
                UserName=userPointer
            };
            if(!CredWrite(ref credential,0))
            {
                var error=Marshal.GetLastWin32Error();
                throw new System.ComponentModel.Win32Exception(error,"Не удалось временно передать учётные данные штатному RDP-клиенту Windows. Код Windows: "+error+".");
            }
        }
        finally
        {
            if(blobPointer!=IntPtr.Zero)
            {
                for(var index=0;index<blob.Length;index++)Marshal.WriteByte(blobPointer,index,0);
                Marshal.FreeCoTaskMem(blobPointer);
            }
            Marshal.FreeCoTaskMem(userPointer);
            Marshal.FreeCoTaskMem(targetPointer);
        }
    }

    private sealed class SavedTarget
    {
        public SavedTarget(string name,StoredCredential? previous){Name=name;Previous=previous;}
        public string Name { get; }
        public StoredCredential? Previous { get; }
    }

    private sealed class StoredCredential
    {
        public StoredCredential(string userName,byte[] blob,uint persist){UserName=userName;Blob=blob;Persist=persist;}
        public string UserName { get; }
        public byte[] Blob { get; }
        public uint Persist { get; }
    }

    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    private struct NativeCredential
    {
        public uint Flags;
        public uint Type;
        public IntPtr TargetName;
        public IntPtr Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public uint CredentialBlobSize;
        public IntPtr CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public IntPtr Attributes;
        public IntPtr TargetAlias;
        public IntPtr UserName;
    }

    [DllImport("advapi32.dll",EntryPoint="CredReadW",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern bool CredRead(string target,uint type,uint reservedFlag,out IntPtr credentialPointer);

    [DllImport("advapi32.dll",EntryPoint="CredWriteW",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern bool CredWrite(ref NativeCredential credential,uint flags);

    [DllImport("advapi32.dll",EntryPoint="CredDeleteW",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern bool CredDelete(string target,uint type,uint flags);

    [DllImport("advapi32.dll")]
    private static extern void CredFree(IntPtr credentialPointer);
}
