using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Core;

public sealed record SshPackageVersion(string Name, string InstalledVersion, string AvailableVersion);

public sealed class SshMaintenanceVersions
{
    public string Source { get; init; } = string.Empty;
    public SshPackageVersion[] Packages { get; init; } = [];

    public bool IsCurrent => Packages.Length > 0 &&
        Packages.All(package => package.InstalledVersion == package.AvailableVersion);
    public string Title => IsCurrent ? "Установлена актуальная версия SSH" : "Доступно обновление SSH";
    public string ActionLabel => IsCurrent ? "Переустановить" : "Обновить";

    public string ConfirmationText()
    {
        static string T(string value) => DeployLanguage.Translate(value);
        var lines = new List<string>
        {
            T(IsCurrent
                ? "Установлена актуальная версия. Переустановить для восстановления?"
                : "Доступна новая версия пакетов SSH. Выполнить обновление?"),
            "",
            T("Источник: ") + T(Source)
        };
        foreach (var package in Packages)
        {
            lines.Add("");
            lines.Add(package.Name);
            lines.Add(T("Установлено: ") + (package.InstalledVersion.Length == 0
                ? T("не установлен") : package.InstalledVersion));
            lines.Add(T("Доступно: ") + package.AvailableVersion);
        }
        lines.Add("");
        lines.Add(T("Пользователи, ключи и параметры доступа будут сохранены. SSH и RDP через туннель могут прерваться."));
        lines.Add(T("Отмена оставит SSH без изменений. Могут сохраниться только кэш пакетов и журнал проверки."));
        return string.Join(Environment.NewLine, lines);
    }

    public void RequireSameSelection(SshMaintenanceVersions current)
    {
        if (Source != current.Source || !Packages.SequenceEqual(current.Packages))
            throw new InvalidOperationException("Версии SSH изменились после проверки. Запустите проверку заново.");
    }
}

public sealed class SshMaintenanceConfirmation
{
    public string Id { get; init; } = string.Empty;
    public bool Accepted { get; init; }
}

public sealed class SshMaintenanceCancelledException : OperationCanceledException
{
    public SshMaintenanceCancelledException() : base("Обслуживание SSH отменено. Служба и настройки не изменены.") { }
}
