using System.Reflection;
using System.Security.Cryptography;
using Microsoft.Win32;

namespace Fagomson.RdpOverSsh.Services;

public sealed class BitviseGlobalKeyNotFoundException : Exception
{
    public BitviseGlobalKeyNotFoundException(int number)
        : base("В хранилище текущего пользователя Windows не найден Bitvise Global " + number + ".") { }
}

public sealed class BitviseRuntimeNotFoundException : Exception
{
    public BitviseRuntimeNotFoundException()
        : base("Не найдены локальные компоненты Bitvise SSH Client.") { }
}

public static class BitviseKeyImporter
{
    private static readonly byte[] DpapiMarker =
    {
        1, 0, 0, 0, 0xD0, 0x8C, 0x9D, 0xDF, 1, 0x15,
        0xD1, 0x11, 0x8C, 0x7A, 0, 0xC0, 0x4F, 0xC2, 0x97, 0xEB
    };

    public static string Import(string sourcePath, string passphrase)
    {
        var clientDirectory = FindClientDirectory();
        if (clientDirectory == null)
            throw new InvalidOperationException("Для прямого импорта .bkp нужен установленный Bitvise SSH Client. Программа обнаружит его автоматически; никаких преобразований вручную не требуется.");

        var assemblyPath = Path.Combine(clientDirectory, Environment.Is64BitProcess ? "FlowSshNet64.dll" : "FlowSshNet32.dll");
        var assembly = Assembly.LoadFrom(assemblyPath);
        var type = assembly.GetType("Bitvise.FlowSshNet.Keypair", true)!;
        var create = type.GetMethod("CreateFromData", BindingFlags.Public | BindingFlags.Static)!;
        object? keypair = null;
        try
        {
            keypair = create.Invoke(null, new object[] { File.ReadAllBytes(sourcePath), passphrase ?? "" });
            var putty = (byte[])type.GetMethod("GetPuttyData", BindingFlags.Public | BindingFlags.Instance)!.Invoke(keypair, null)!;
            Directory.CreateDirectory(PortableStorage.KeysDirectory);
            var destination = Path.Combine(PortableStorage.KeysDirectory, Path.GetFileNameWithoutExtension(sourcePath) + ".ppk");
            File.WriteAllBytes(destination, putty);
            return PortableStorage.ToRelativePath(destination);
        }
        catch (TargetInvocationException ex)
        {
            throw new InvalidOperationException("Bitvise не смог открыть .bkp. Проверьте парольную фразу ключа.", ex.InnerException ?? ex);
        }
        finally
        {
            if (keypair is IDisposable disposable) disposable.Dispose();
        }
    }

    public static void WriteUnencryptedPuttyKey(string sourcePath, string passphrase, string destinationPath)
    {
        var clientDirectory = FindClientDirectory();
        if (clientDirectory == null)
            throw new InvalidOperationException("Для экспорта автономного профиля нужен установленный Bitvise SSH Client. Само подключение FSRDP продолжает работать без него.");

        var assemblyPath = Path.Combine(clientDirectory, Environment.Is64BitProcess ? "FlowSshNet64.dll" : "FlowSshNet32.dll");
        var assembly = Assembly.LoadFrom(assemblyPath);
        var type = assembly.GetType("Bitvise.FlowSshNet.Keypair", true)!;
        object? keypair = null;
        try
        {
            keypair = type.GetMethod("CreateFromData", BindingFlags.Public | BindingFlags.Static)!
                .Invoke(null, new object[] { File.ReadAllBytes(sourcePath), passphrase ?? "" });
            type.GetMethod("SetPassphrase", BindingFlags.Public | BindingFlags.Instance)!
                .Invoke(keypair, new object[] { "" });
            var putty = (byte[])type.GetMethod("GetPuttyData", BindingFlags.Public | BindingFlags.Instance)!
                .Invoke(keypair, null)!;
            File.WriteAllBytes(destinationPath, putty);
        }
        catch (TargetInvocationException ex)
        {
            throw new InvalidOperationException("Bitvise не смог открыть выбранный закрытый ключ. Проверьте парольную фразу ключа.", ex.InnerException ?? ex);
        }
        finally
        {
            if (keypair is IDisposable disposable) disposable.Dispose();
        }
    }

    public static string ImportGlobalKey(int number)
    {
        if (number < 1) throw new ArgumentOutOfRangeException(nameof(number));
        var clientDirectory = FindClientDirectory();
        if (clientDirectory == null) throw new BitviseRuntimeNotFoundException();

        byte[]? wrapper = null;
        byte[]? protectedKey = null;
        byte[]? plainKey = null;
        try
        {
            using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Bitvise\Keypairs", false))
                wrapper = key?.GetValue("Keypair_" + number, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as byte[];
            if (wrapper == null || wrapper.Length == 0) throw new BitviseGlobalKeyNotFoundException(number);

            var markerOffset = FindSequence(wrapper, DpapiMarker);
            if (markerOffset < 0) throw new InvalidDataException("Хранилище Bitvise содержит неизвестный формат Global " + number + ".");
            protectedKey = new byte[wrapper.Length - markerOffset];
            Buffer.BlockCopy(wrapper, markerOffset, protectedKey, 0, protectedKey.Length);
            plainKey = ProtectedData.Unprotect(protectedKey, null, DataProtectionScope.CurrentUser);
            return ImportKeyData(clientDirectory, plainKey, "", "bitvise-global-" + number);
        }
        catch (CryptographicException ex)
        {
            throw new InvalidOperationException("Windows не смогла открыть Bitvise Global " + number + " для текущего пользователя.", ex);
        }
        finally
        {
            Clear(wrapper);
            Clear(protectedKey);
            Clear(plainKey);
        }
    }

    private static string ImportKeyData(string clientDirectory, byte[] data, string passphrase, string fileStem)
    {
        var assemblyPath = Path.Combine(clientDirectory, Environment.Is64BitProcess ? "FlowSshNet64.dll" : "FlowSshNet32.dll");
        var assembly = Assembly.LoadFrom(assemblyPath);
        var type = assembly.GetType("Bitvise.FlowSshNet.Keypair", true)!;
        object? keypair = null;
        byte[]? putty = null;
        try
        {
            keypair = type.GetMethod("CreateFromData", BindingFlags.Public | BindingFlags.Static)!
                .Invoke(null, new object[] { data, passphrase ?? "" });
            type.GetMethod("SetPassphrase", BindingFlags.Public | BindingFlags.Instance)!
                .Invoke(keypair, new object[] { "" });
            putty = (byte[])type.GetMethod("GetPuttyData", BindingFlags.Public | BindingFlags.Instance)!
                .Invoke(keypair, null)!;

            string digest;
            using (var sha = SHA256.Create())
                digest = BitConverter.ToString(sha.ComputeHash(putty)).Replace("-", "").Substring(0, 12).ToLowerInvariant();
            Directory.CreateDirectory(PortableStorage.KeysDirectory);
            var destination = Path.Combine(PortableStorage.KeysDirectory, fileStem + "-" + digest + ".ppk");
            if (!File.Exists(destination)) File.WriteAllBytes(destination, putty);
            return PortableStorage.ToRelativePath(destination);
        }
        catch (TargetInvocationException ex)
        {
            throw new InvalidOperationException("Bitvise не смог преобразовать ключ из локального хранилища.", ex.InnerException ?? ex);
        }
        finally
        {
            if (keypair is IDisposable disposable) disposable.Dispose();
            Clear(putty);
        }
    }

    private static int FindSequence(byte[] source, byte[] sequence)
    {
        for (var i = 0; i <= source.Length - sequence.Length; i++)
        {
            var equal = true;
            for (var j = 0; j < sequence.Length; j++)
                if (source[i + j] != sequence[j]) { equal = false; break; }
            if (equal) return i;
        }
        return -1;
    }

    private static void Clear(byte[]? value)
    {
        if (value != null) Array.Clear(value, 0, value.Length);
    }

    public static string? FindClientDirectory()
    {
        var candidates = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Bitvise SSH Client"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Bitvise SSH Client")
        };
        return candidates.FirstOrDefault(path => File.Exists(Path.Combine(path, Environment.Is64BitProcess ? "FlowSshNet64.dll" : "FlowSshNet32.dll")));
    }
}
