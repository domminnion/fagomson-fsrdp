using System.Windows;
using Fagomson.RdpOverSsh.Models;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class MainWindow
{
    private async void RemoveLinuxComponents_Click(object sender, RoutedEventArgs e)
    {
        if (_maintenanceBusy || _isBusy) return;
        var profile = ProfilesList.SelectedItem as ConnectionProfile;
        var session = profile == null ? null : _sessionManager.Find(profile.Id);
        if (session?.CanOpenSshTools != true || session.IsRouterOs) return;
        var title = MaintenanceText("Удаление компонентов Linux", "Remove Linux components");
        _maintenanceBusy = true;
        SetBusy(true);
        UpdateServerMaintenanceUi(profile, session);
        var access = new SshAccessManagerService(session, session.Profile, AppendLog);
        var service = new ServerMaintenanceService(session, access, AppendLog);
        LinuxRemovalPlan? plan = null;
        var dispatched = false;
        using var trace = ClientDiagnostics.Begin("maintenance.linux-removal", "profile", session.ProfileId,
            "endpoint", session.ActiveAddress);
        try
        {
            var token = CancellationToken.None;
            await EnsureMaintenanceAdminAsync(access, session, token);
            var inventory = await service.InspectLinuxRemovalAsync(token);
            var choice = new LinuxRemovalDialog(inventory) { Owner = ProfileDialogOwner };
            if (choice.ShowDialog() != true) return;
            plan = await service.PrepareLinuxRemovalAsync(choice.RemoveDesktop, token);
            var description = session.ProfileName + " | " + session.Profile.Username + "@" + session.ActiveAddress + "\n\n" +
                MaintenanceText(
                    "Будут удалены только пакеты из списка ниже. Активные RDP-сеансы могут завершиться. SSH, пользовательские файлы, ключи и ранее установленные рабочие столы сохраняются. Общие зависимости не удаляются. Настройки xrdp сохраняются, перед удалением создаётся резервная копия. Пакеты автоматически не восстанавливаются при ошибке.",
                    "Only the packages listed below will be removed. Active RDP sessions may end. SSH, user files, keys and pre-existing desktops are preserved. Shared dependencies are retained. xrdp configuration is retained and backed up before removal. Packages are not automatically restored on failure.");
            var confirmation = new MaintenancePlanDialog(title, description, plan.Description,
                MaintenanceText("Удалить компоненты", "Remove components"), false) { Owner = ProfileDialogOwner };
            if (confirmation.ShowDialog() != true) return;
            trace.Note("confirmed", "plan", plan.Id, "desktop", choice.RemoveDesktop);
            dispatched = true;
            await service.ApplyLinuxRemovalAsync(plan, token);
            trace.Note("completed", "plan", plan.Id);
            var message = MaintenanceText("Компоненты удалены. Отсутствие выбранных пакетов проверено на сервере. SSH сохранён.\nРезервная копия и журнал: ",
                "Components removed. Absence of the selected packages was verified on the server. SSH is preserved.\nBackup and log: ") + plan.Directory;
            AppendLog(message);
            // A tunnel probe is secondary; its failure does not undo a confirmed package transaction.
            if (session.Profile.RdpEnabled && session.LocalPort > 0)
            {
                try { await CheckRdpAvailabilityAsync(session, token); }
                catch (Exception error)
                {
                    trace.Failure(error);
                    AppendLog(MaintenanceText("Удаление завершено, но состояние RDP в интерфейсе не обновлено: ",
                        "Removal completed, but the RDP UI state could not be refreshed: ") + error.Message);
                }
            }
            MessageBox.Show(ProfileDialogOwner, message, title, MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (OperationCanceledException) { AppendLog(MaintenanceText("Удаление отменено.", "Removal cancelled.")); }
        catch (SudoPermissionDeniedException error)
        {
            trace.Failure(error);
            AppDialog.ShowSudoPermissionDenied(this, session.Profile.Username, session.OperatingSystem?.ShortName);
        }
        catch (Exception error)
        {
            trace.Failure(error);
            var notice = dispatched
                ? service.ApplyMayBeRunning
                    ? MaintenanceText("Результат удаления пока не подтверждён. Независимое задание может продолжать работу. Не повторяйте удаление до проверки журнала.",
                        "Removal has not been confirmed. The independent job may still be running. Do not repeat removal before inspecting the log.")
                    : MaintenanceText("Удаление завершилось ошибкой. Часть пакетов могла быть удалена; автоматического восстановления пакетов нет.",
                        "Removal failed. Some packages may already have been removed; there is no automatic package rollback.")
                : MaintenanceText("Подготовка удаления не завершена. Команды удаления не запускались.",
                    "Removal preparation failed. No package removal commands were started.");
            notice += "\n\n" + error.Message + "\n\n" + MaintenanceText("Этап: ", "Stage: ") + service.Stage;
            if (plan != null) notice += "\n" + plan.Directory + "/log.txt";
            AppendLog(notice);
            MessageBox.Show(ProfileDialogOwner, notice, title, MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally
        {
            access.ClearSudoPassword();
            _maintenanceBusy = false;
            SetBusy(false);
            UpdateProfileContextUi();
        }
    }
}
