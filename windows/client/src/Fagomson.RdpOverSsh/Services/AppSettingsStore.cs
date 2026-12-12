using System.Text;
using Fagomson.RdpOverSsh.Models;
using Newtonsoft.Json;

namespace Fagomson.RdpOverSsh.Services;

public static class AppSettingsStore
{
    internal static event Action? Changed;
    private const string SettingsFileName = "app-settings.json";
    private static readonly Mutex WriteMutex = new Mutex(false, @"Local\FSRDP.AppSettings");

    public static string SettingsPath => Path.Combine(PortableStorage.DataDirectory, SettingsFileName);

    public static AppSettings Load()
    {
        try { return Read(); }
        catch { return new AppSettings(); }
    }

    public static void Save(AppSettings settings)
    {
        WriteLocked(() => settings);
    }

    internal static AppSettings Update(Action<AppSettings> update)
        => WriteLocked(() =>
        {
            var settings = Read();
            update(settings);
            return settings;
        });

    private static AppSettings Read()
    {
        if (!File.Exists(SettingsPath)) return new AppSettings();
        using var stream = new FileStream(SettingsPath, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        using var reader = new StreamReader(stream, Encoding.UTF8);
        var settings = JsonConvert.DeserializeObject<AppSettings>(reader.ReadToEnd()) ??
            throw new InvalidDataException("The FSRDP settings file is empty.");
        settings.ToolbarBehavior = (settings.ToolbarBehavior ?? new ToolbarBehaviorSettings()).Normalized();
        return settings;
    }

    private static AppSettings WriteLocked(Func<AppSettings> change)
    {
        try
        {
            if (!WriteMutex.WaitOne(TimeSpan.FromSeconds(3)))
                throw new IOException(LocalizationService.IsEnglish ? "FSRDP settings are busy. Try again." : "Настройки FSRDP заняты. Повторите попытку.");
        }
        catch (AbandonedMutexException) { } // Ownership is transferred to this writer.

        AppSettings settings;
        try
        {
            settings = change();
            settings.ToolbarBehavior = (settings.ToolbarBehavior ?? new ToolbarBehaviorSettings()).Normalized();
            settings.FormatVersion = 4;
            Write(settings);
        }
        finally { WriteMutex.ReleaseMutex(); }
        Changed?.Invoke();
        return settings;
    }

    private static void Write(AppSettings settings)
    {
        Directory.CreateDirectory(PortableStorage.DataDirectory);
        var path = SettingsPath;
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(temporary, JsonConvert.SerializeObject(settings, Formatting.Indented), new UTF8Encoding(false));
            if (File.Exists(path)) File.Replace(temporary, path, null);
            else File.Move(temporary, path);
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }
}
