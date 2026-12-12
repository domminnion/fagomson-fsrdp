using Newtonsoft.Json;

namespace Fagomson.RdpOverSsh.Services;

public sealed class UiSettings
{
    public string LastSelectedProfileId { get; set; } = "";
    public int UiScalePercent { get; set; } = 100;
    public bool DesktopShortcutPromptShown { get; set; }
}

public static class UiSettingsStore
{
    private static readonly SemaphoreSlim SaveGate = new SemaphoreSlim(1, 1);

    public static UiSettings Load()
    {
        try
        {
            if (!File.Exists(PortableStorage.UiSettingsPath)) return new UiSettings();
            return JsonConvert.DeserializeObject<UiSettings>(File.ReadAllText(PortableStorage.UiSettingsPath)) ?? new UiSettings();
        }
        catch { return new UiSettings(); }
    }

    public static Task SaveSelectedProfileAsync(string profileId)
    {
        return UpdateAsync(settings=>settings.LastSelectedProfileId=profileId??"");
    }

    public static Task SaveUiScaleAsync(int percent)
    {
        return UpdateAsync(settings=>settings.UiScalePercent=Math.Max(100,Math.Min(150,percent)));
    }

    public static Task MarkDesktopShortcutPromptShownAsync()
    {
        return UpdateAsync(settings=>settings.DesktopShortcutPromptShown=true);
    }

    private static async Task UpdateAsync(Action<UiSettings> update)
    {
        await SaveGate.WaitAsync();
        try
        {
            await Task.Run(() =>
            {
                var settings=Load();update(settings);
                Directory.CreateDirectory(PortableStorage.DataDirectory);
                File.WriteAllText(PortableStorage.UiSettingsPath,JsonConvert.SerializeObject(settings,Formatting.Indented));
            });
        }
        catch { }
        finally { SaveGate.Release(); }
    }
}
