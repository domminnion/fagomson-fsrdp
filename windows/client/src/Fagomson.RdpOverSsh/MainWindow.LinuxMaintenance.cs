using System.Windows;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private void ConfigureLinuxMaintenanceDialogs(ServerMaintenanceService service)
    {
        service.SelectLinuxDesktop = (identity, choices) =>
        {
            var dialog = new LinuxDesktopDialog(identity, choices) { Owner = ProfileDialogOwner };
            return dialog.ShowDialog() == true ? dialog.SelectedDesktop : null;
        };
    }

    private async Task<ServerMaintenancePlan> PrepareMaintenanceWithRepositoryRepairAsync(
        ServerMaintenanceService service, string operation, CancellationToken token)
    {
        try { return await service.PrepareAsync(operation, token); }
        catch (PackageIndexUpdateException error) when (error.Code is "timeout" or "repository-unavailable" or "refresh-failed" or "missing-release" or "archived-security")
        {
            LinuxRepositoryInventory? inventory = null;
            if (error.Code == "archived-security")
            {
                inventory = await service.InspectRepositoriesAsync(token);
                if (inventory.ArchivedSecuritySources.Count == 0)
                    throw new InvalidOperationException(MaintenanceText(
                        "Не найден подходящий источник bullseye-security для безопасного переноса. Настройки APT не изменены; проверьте смешанные выпуски или адреса вручную.",
                        "No eligible bullseye-security source can be safely migrated. APT settings are unchanged; review mixed releases or URLs manually."));
                var sources = string.Join("\n", inventory.ArchivedSecuritySources.Select(source => source.Uri + "\n" + source.Files));
                var archiveReply = MessageBox.Show(ProfileDialogOwner, error.Message + "\n\n" + MaintenanceText(
                    "Debian 11 завершил LTS 31 августа 2026 года. Официальный архив позволяет получать ранее выпущенные пакеты, но не возвращает поддержку безопасности. Подготовить план переноса только bullseye-security в https://archive.debian.org/debian-security? Выпуск Debian, другие источники, ключи доверия и SSH не меняются.",
                    "Debian 11 LTS ended on 31 August 2026. The official archive provides previously released packages, not renewed security support. Prepare a plan to move only bullseye-security to https://archive.debian.org/debian-security? The Debian release, other sources, trusted keys and SSH are unchanged.") +
                    "\n\n" + inventory.Identity + "\n" + sources,
                    MaintenanceText("Архив Debian 11", "Debian 11 archive"), MessageBoxButton.YesNo, MessageBoxImage.Warning);
                if (archiveReply != MessageBoxResult.Yes) throw new OperationCanceledException();
                var plan = await service.PrepareSecurityArchiveAsync(token);
                var confirmation = new MaintenancePlanDialog(
                    MaintenanceText("Перенести bullseye-security в архив", "Move bullseye-security to its archive"),
                    MaintenanceText("Переносится только источник bullseye-security. Подписи и TLS проверяются. Создаётся резервная копия; ошибка обновления индексов откатывает замену. Пакеты не устанавливаются. Архив не предоставляет новых обновлений безопасности Debian 11.",
                        "Only the bullseye-security source is migrated. Signatures and TLS are verified. A backup is created; index-refresh failure rolls back the change. No packages are installed. The archive does not provide new Debian 11 security updates."),
                    plan.Description, MaintenanceText("Перенести источник", "Migrate source"), false) { Owner = ProfileDialogOwner };
                if (confirmation.ShowDialog() != true) throw new OperationCanceledException();
                await service.ApplyRepositoryMirrorAsync(plan, token);
                AppendLog(MaintenanceText("Источник security перенесён в официальный архив. Пакеты ещё не установлены; заново готовим план операции.",
                    "The security source was moved to its official archive. Packages are not installed yet; preparing a fresh operation plan."));
                return await service.PrepareAsync(operation, token);
            }
            if (error.Code == "missing-release")
            {
                inventory = await service.InspectRepositoriesAsync(token);
                if (inventory.ObsoleteSources.Count > 0)
                {
                    var obsolete = string.Join("\n", inventory.ObsoleteSources.Select(source => source.Uri + " / " + source.Suites + "\n" + source.Files));
                    var answer = MessageBox.Show(ProfileDialogOwner, error.Message + "\n\n" + MaintenanceText(
                        "Обнаружен закрытый репозиторий bullseye-backports. Обычная смена зеркала не восстановит эту ветку. Подготовить отдельный план отключения только этого источника? Сначала проверим индексы без него; действующие файлы пока не меняются.",
                        "The discontinued bullseye-backports repository was found. Changing ordinary mirrors will not restore this suite. Prepare a separate plan to disable only this source? First, indexes are checked without it; live files are not yet changed.") +
                        "\n\n" + inventory.Identity + "\n" + obsolete,
                        MaintenanceText("Устаревший репозиторий APT", "Obsolete APT repository"), MessageBoxButton.YesNo, MessageBoxImage.Warning);
                    if (answer != MessageBoxResult.Yes) throw new OperationCanceledException();
                    var plan = await service.PrepareDisableObsoleteRepositoryAsync(token);
                    var confirmation = new MaintenancePlanDialog(
                        MaintenanceText("Отключить bullseye-backports", "Disable bullseye-backports"),
                        MaintenanceText("Отключается только закрытая ветка bullseye-backports. Резервная копия сохраняется перед заменой; при ошибке обновления индексов выполняется откат. Пакеты, другие источники, выпуск Debian и SSH не меняются.",
                            "Only the discontinued bullseye-backports suite is disabled. A backup is saved before replacement; index-refresh failure restores the sources. Packages, other sources, the Debian release and SSH are unchanged."),
                        plan.Description, MaintenanceText("Отключить источник", "Disable source"), false) { Owner = ProfileDialogOwner };
                    if (confirmation.ShowDialog() != true) throw new OperationCanceledException();
                    await service.ApplyRepositoryMirrorAsync(plan, token);
                    AppendLog(MaintenanceText("Устаревший источник отключён. Повторяем подготовку операции.", "Obsolete source disabled. Retrying operation preparation."));
                    return await service.PrepareAsync(operation, token);
                }
            }
            var reply = MessageBox.Show(ProfileDialogOwner,
                error.Message + "\n\n" + MaintenanceText(
                    "Проверить другое зеркало Ubuntu/Debian? Замена выполняется отдельно, только после проверки и вашего подтверждения. Выпуск системы и сторонние репозитории не меняются.",
                    "Check another Ubuntu/Debian mirror? Replacement is a separate operation performed only after checking and your confirmation. The OS release and third-party sources are unchanged."),
                MaintenanceText("Ошибка обновления индексов пакетов", "Package index update error"),
                MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (reply != MessageBoxResult.Yes) throw new OperationCanceledException();
            inventory ??= await service.InspectRepositoriesAsync(token);
            if (inventory.Sources.Count == 0)
                throw new InvalidOperationException(MaintenanceText(
                    "Нет подходящих официальных источников для безопасной замены. Настройки репозиториев нужно исправить вручную.",
                    "No eligible official sources can be safely replaced. Repair repository configuration manually."));
            var dialog = new LinuxRepositoryMirrorDialog(service, inventory, token) { Owner = ProfileDialogOwner };
            if (dialog.ShowDialog() != true || dialog.ConfirmedPlan == null)
                throw new OperationCanceledException();
            await service.ApplyRepositoryMirrorAsync(dialog.ConfirmedPlan, token);
            AppendLog(MaintenanceText("Зеркало заменено. Повторяем подготовку операции с новым заданием.", "Mirror replaced. Retrying operation preparation with a new job."));
            return await service.PrepareAsync(operation, token);
        }
    }
}
