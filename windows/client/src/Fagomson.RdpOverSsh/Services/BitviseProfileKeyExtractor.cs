namespace Fagomson.RdpOverSsh.Services;

public sealed class BitviseProfileKeyExtractionResult
{
    public BitviseProfileKeyExtractionResult(string path, string notice)
    {
        Path = path;
        Notice = notice;
    }

    public string Path { get; }
    public string Notice { get; }
}

/// <summary>
/// Resolves Bitvise client-key references without starting BvSsh.exe.
/// A regular TLP stores only a reference such as Global 1; the actual Global
/// key remains in the current user's Bitvise registry store.
/// </summary>
public static class BitviseProfileKeyExtractor
{
    public static BitviseProfileKeyExtractionResult TryExtract(string profilePath, int usernameEndOffset)
    {
        var selection = ReadSelection(profilePath, usernameEndOffset);
        if (selection.Location == KeyLocation.Global)
        {
            try
            {
                var path = BitviseKeyImporter.ImportGlobalKey(selection.Number);
                return new BitviseProfileKeyExtractionResult(path,
                    "Параметры Bitvise и закрытый ключ Global " + selection.Number +
                    " перенесены в FSRDP напрямую, без запуска Bitvise. Теперь профиль можно экспортировать в переносимый ZIP.");
            }
            catch (BitviseGlobalKeyNotFoundException)
            {
                return new BitviseProfileKeyExtractionResult("",
                    "Параметры TLP загружены. Профиль ссылается на Global " + selection.Number +
                    ", но этого ключа нет в хранилище Bitvise текущего пользователя Windows. Обычный TLP сам закрытый ключ не переносит.");
            }
            catch (BitviseRuntimeNotFoundException)
            {
                return new BitviseProfileKeyExtractionResult("",
                    "Параметры TLP загружены. Найдена ссылка на Global " + selection.Number +
                    ", но локальные компоненты Bitvise для безопасного преобразования ключа не найдены.");
            }
        }

        if (selection.Location == KeyLocation.Profile)
        {
            return new BitviseProfileKeyExtractionResult("",
                "Параметры Bitvise загружены. Профиль использует встроенный Profile " + selection.Number +
                ". Для переноса в FSRDP выберите наш ZIP-профиль либо приложите экспортированный ключ рядом с профилем.");
        }

        if (selection.Location == KeyLocation.Automatic)
        {
            try
            {
                var path = BitviseKeyImporter.ImportGlobalKey(1);
                return new BitviseProfileKeyExtractionResult(path,
                    "Параметры Bitvise загружены. Для режима Client key: Auto перенесён доступный Global 1 без запуска Bitvise.");
            }
            catch (BitviseGlobalKeyNotFoundException) { }
            catch (BitviseRuntimeNotFoundException) { }

            return new BitviseProfileKeyExtractionResult("",
                "Параметры Bitvise загружены. В профиле выбран Client key: Auto, но доступного Global-ключа не найдено.");
        }

        return new BitviseProfileKeyExtractionResult("",
            "Параметры Bitvise загружены. Выбранный Client key не удалось однозначно определить; укажите закрытый ключ вручную один раз.");
    }

    private static KeySelection ReadSelection(string profilePath, int usernameEndOffset)
    {
        var bytes = File.ReadAllBytes(profilePath);
        // Bitvise 8.x/9.x serializes the public-key authentication selection
        // immediately after the SSH username. Location: 0=Auto, 1=Profile,
        // 2=Global; the following UInt32 is the one-based key number.
        if (usernameEndOffset < 0 || usernameEndOffset + 12 > bytes.Length || bytes[usernameEndOffset] != 2)
            return new KeySelection(KeyLocation.Unknown, 0);

        var location = bytes[usernameEndOffset + 7];
        var number = ReadUInt32BigEndian(bytes, usernameEndOffset + 8);
        if (number < 1 || number > 1024) number = 1;
        switch (location)
        {
            case 0: return new KeySelection(KeyLocation.Automatic, number);
            case 1: return new KeySelection(KeyLocation.Profile, number);
            case 2: return new KeySelection(KeyLocation.Global, number);
            default: return new KeySelection(KeyLocation.Unknown, number);
        }
    }

    private static int ReadUInt32BigEndian(byte[] bytes, int offset)
    {
        return checked((int)(((uint)bytes[offset] << 24) | ((uint)bytes[offset + 1] << 16) |
                                 ((uint)bytes[offset + 2] << 8) | bytes[offset + 3]));
    }

    private enum KeyLocation { Unknown, Automatic, Profile, Global }

    private sealed class KeySelection
    {
        public KeySelection(KeyLocation location, int number) { Location = location; Number = number; }
        public KeyLocation Location { get; }
        public int Number { get; }
    }
}
