using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class PendingProfileCleanupWindow : Window
{
    private readonly StackPanel _items = new() { Margin = new Thickness(22, 12, 22, 12) };
    private readonly TextBlock _status = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(22, 14, 22, 0) };
    private readonly Button _retry, _refresh, _close, _restart;
    private readonly Border _resumeNotice = new()
    {
        Margin = new Thickness(0, 0, 0, 12), Padding = new Thickness(14, 12, 14, 12),
        CornerRadius = new CornerRadius(10), BorderThickness = new Thickness(1),
        Background = new SolidColorBrush(Color.FromRgb(232, 243, 248)),
        BorderBrush = new SolidColorBrush(Color.FromRgb(191, 216, 229))
    };
    private IReadOnlyList<PendingProfileCleanup> _pending = Array.Empty<PendingProfileCleanup>();
    private bool _busy, _restartRequested;
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    public PendingProfileCleanupWindow()
    {
        Title = T("Очистка профилей", "Profile cleanup");
        Width = 820; Height = 660; MinWidth = 540; MinHeight = 440;
        MaxHeight = Math.Max(440, SystemParameters.WorkArea.Height - 24);
        WindowStartupLocation = WindowStartupLocation.CenterOwner; ShowInTaskbar = false;
        FontFamily = new FontFamily("Trebuchet MS");
        Background = new SolidColorBrush(Color.FromRgb(238, 245, 247));
        Foreground = new SolidColorBrush(Color.FromRgb(21, 59, 75));
        var root = new DockPanel();
        var header = new Border { Padding = new Thickness(22, 18, 22, 18),
            Background = new SolidColorBrush(Color.FromRgb(21, 83, 111)),
            Child = new TextBlock { Text = Title, FontSize = 23, FontWeight = FontWeights.Bold, Foreground = Brushes.White } };
        DockPanel.SetDock(header, Dock.Top); root.Children.Add(header);
        _status.Text = T("Только ранее подтверждённое удаление. Принадлежность папки проверяется заново. Новая учётка с тем же именем не наследует прежнее согласие на удаление.",
            "Only previously authorized deletion. Folder ownership is checked again. A new account with the same name does not inherit earlier deletion consent.");
        DockPanel.SetDock(_status, Dock.Top); root.Children.Add(_status);

        var footer = new StackPanel { Margin = new Thickness(20, 12, 20, 16) };
        _resumeNotice.Child = new TextBlock { Text = T(
            "После перезагрузки войдите под той же учётной записью, под которой начали процедуру. Менеджер откроется для завершения очистки.",
            "After restarting, sign in with the same account that started this procedure. The manager will open to finish cleanup."),
            TextWrapping = TextWrapping.Wrap, FontSize = 14 };
        footer.Children.Add(_resumeNotice);
        var buttons = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right };
        _refresh = MakeButton(T("Обновить", "Refresh"));
        _retry = MakeButton(T("Повторить очистку", "Retry cleanup"), true);
        _restart = MakeButton(T("Перезагрузить и продолжить", "Restart and continue"));
        _close = MakeButton(T("Закрыть", "Close")); _close.IsCancel = true;
        _refresh.Click += async (_, _) => await RefreshAsync();
        _retry.Click += Retry_Click;
        _restart.Click += Restart_Click;
        _close.Click += Later_Click;
        buttons.Children.Add(_refresh); buttons.Children.Add(_retry);
        buttons.Children.Add(_restart); buttons.Children.Add(_close);
        footer.Children.Add(buttons);
        DockPanel.SetDock(footer, Dock.Bottom); root.Children.Add(footer);
        root.Children.Add(new ScrollViewer { Content = _items, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled });
        Content = root;
        Loaded += async (_, _) => await RefreshAsync();
        Closing += (_, e) => { if (_busy && !_restartRequested) e.Cancel = true; };
    }

    private Button MakeButton(string text, bool primary = false) => new()
    {
        Content = text, Style = (Style)FindResource(primary ? "PrimaryButton" : "SecondaryButton"),
        Margin = new Thickness(0, 0, 8, 8), Padding = new Thickness(12, 8, 12, 8)
    };

    private void SetBusy(bool busy)
    {
        _busy = busy; _refresh.IsEnabled = _close.IsEnabled = _items.IsEnabled = !busy;
        _retry.IsEnabled = !busy && _pending.Count > 0;
        _retry.Content = T($"Повторить очистку ({_pending.Count})", $"Retry cleanup ({_pending.Count})");
        var mayNeedRestart = _pending.Any(item =>
            item.Category is not ("account-conflict" or "identity-path-conflict" or "access-denied"));
        _restart.IsEnabled = !busy && mayNeedRestart;
        _resumeNotice.Visibility = mayNeedRestart ? Visibility.Visible : Visibility.Collapsed;
        _close.Content = _pending.Count > 0 ? T("Позже", "Later") : T("Закрыть", "Close");
    }

    private void AddNotices()
    {
        foreach (var notice in WindowsProfileCleanupService.TakeNotices())
            _items.Children.Add(new TextBlock { Text = notice, TextWrapping = TextWrapping.Wrap,
                Foreground = Brushes.SeaGreen, Margin = new Thickness(0, 0, 0, 12) });
    }

    private void AddItem(PendingProfileCleanup item, string reason, bool success = false)
    {
        var content = new StackPanel();
        content.Children.Add(new TextBlock { Text = item.UserName, FontSize = 17, FontWeight = FontWeights.Bold });
        content.Children.Add(new TextBlock { Text = item.Path, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 8) });
        content.Children.Add(new TextBlock { Text = reason, TextWrapping = TextWrapping.Wrap,
            Foreground = success ? Brushes.SeaGreen : Brushes.DarkGoldenrod });
        if (!success && _pending.Any(current => current.OperationId == item.OperationId && current.Sid == item.Sid))
        {
            if (item.BlockedPath.Length > 0)
                content.Children.Add(new TextBlock { Text = T("Путь отказа: ", "Failed path: ") + item.BlockedPath,
                    TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0) });
            var diagnose = MakeButton(T("Кто удерживает файлы?", "Who holds the files?"));
            diagnose.HorizontalAlignment = HorizontalAlignment.Left;
            diagnose.Margin = new Thickness(0, 10, 0, 0);
            diagnose.Click += async (_, _) => await InspectAsync(item, content);
            content.Children.Add(diagnose);
        }
        _items.Children.Add(new Border { Child = content, Padding = new Thickness(16), Background = Brushes.White,
            CornerRadius = new CornerRadius(10), Margin = new Thickness(0, 0, 0, 12) });
    }

    private async Task InspectAsync(PendingProfileCleanup item, StackPanel target)
    {
        if (_busy) return;
        SetBusy(true);
        try
        {
            var report = await Task.Run(() => WindowsProfileLockDiagnostics.Inspect(item));
            foreach (var previous in target.Children.OfType<StackPanel>().ToArray()) target.Children.Remove(previous);
            var details = new StackPanel { Margin = new Thickness(0, 10, 0, 0) };
            details.Children.Add(new TextBlock { Text = report.Details, TextWrapping = TextWrapping.Wrap });
            foreach (var holder in report.Holders)
            {
                details.Children.Add(new TextBlock { Text =
                    holder.File + Environment.NewLine + holder.Name + " | PID " + holder.Pid + " | " + holder.Account +
                    (holder.Service.Length == 0 ? "" : T(" | Служба: ", " | Service: ") + holder.Service),
                    TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 12, 0, 4) });
                if (holder.CanClose)
                {
                    var close = MakeButton(T("Попросить приложение закрыться", "Ask application to close"));
                    close.HorizontalAlignment = HorizontalAlignment.Left;
                    close.Click += async (_, _) => await CloseHolderAsync(item, holder);
                    details.Children.Add(close);
                }
                else details.Children.Add(new TextBlock { Text = T(
                    "Автоматическое закрытие недоступно: служба, защищённый/текущий сеанс, чужая учётка или неподтверждённый процесс.",
                    "Automatic closing is unavailable: service, protected/current session, another account or unconfirmed process."),
                    TextWrapping = TextWrapping.Wrap, Foreground = Brushes.DarkGoldenrod });
            }
            target.Children.Add(details);
        }
        catch (Exception error) { ShowError(error); }
        finally { SetBusy(false); }
    }

    private async Task CloseHolderAsync(PendingProfileCleanup item, ProfileFileHolder holder)
    {
        if (_busy || BrandedMessageBox.Show(this,
            T($"Отправить приложению {holder.Name} (PID {holder.Pid}) запрос закрытия? Оно может предложить сохранить работу. Принудительного завершения не будет.",
              $"Send a close request to {holder.Name} (PID {holder.Pid})? It may ask to save work. It will not be forcibly terminated."),
            Title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        SetBusy(true);
        try
        {
            _status.Text = await Task.Run(() => WindowsProfileLockDiagnostics.CloseApplication(item, holder));
            _status.Foreground = Foreground;
        }
        catch (Exception error) { ShowError(error); }
        finally { SetBusy(false); }
    }

    private async Task RefreshAsync()
    {
        if (_busy) return;
        SetBusy(true);
        try
        {
            _pending = await Task.Run(WindowsProfileCleanupService.ReadPending);
            _items.Children.Clear();
            AddNotices();
            foreach (var item in _pending)
                AddItem(item, item.LastError.Length > 0 ? item.LastError : T(
                    "Удаление данных ожидает завершения. Причина не сохранена прежней сборкой.",
                    "Data deletion is pending. The earlier build did not retain a reason."));
            if (_pending.Count == 0)
            {
                _items.Children.Add(new TextBlock { Text = T("Незавершённой очистки нет.", "No cleanup is pending.") });
                await Task.Run(WindowsProfileCleanupResumeService.ClearIfCompleted);
            }
        }
        catch (Exception error) { ShowError(error); }
        finally { SetBusy(false); }
    }

    private async void Retry_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || _pending.Count == 0) return;
        var items = _pending.ToArray();
        if (BrandedMessageBox.Show(this,
            T("Продолжить удаление данных перечисленных профилей? Это необратимо. Перед удалением принадлежность папок будет проверена снова.",
              "Continue deleting the listed profile data? This is irreversible. Folder ownership will be checked again.") +
            Environment.NewLine + string.Join(Environment.NewLine, items.Select(item => item.UserName + ": " + item.Path)),
            Title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        SetBusy(true); _status.Foreground = Foreground;
        try
        {
            var progress = new Progress<string>(message => _status.Text = message);
            var outcome = await Task.Run(() =>
            {
                var results = items.Select(item => (Item: item,
                    Warning: WindowsProfileCleanupService.TryFinish(item, progress))).ToArray();
                return (results, pending: WindowsProfileCleanupService.ReadPending());
            });
            _pending = outcome.pending;
            _items.Children.Clear();
            AddNotices();
            foreach (var result in outcome.results)
            {
                var current = _pending.FirstOrDefault(item => item.OperationId == result.Item.OperationId && item.Sid == result.Item.Sid);
                AddItem(current ?? result.Item, result.Warning ?? T("Профиль и его данные удалены.", "The profile and its data were removed."),
                    result.Warning is null);
            }
            _status.Text = T($"Удалено профилей: {outcome.results.Count(r => r.Warning is null)}. В очереди: {_pending.Count}.",
                $"Profiles removed: {outcome.results.Count(r => r.Warning is null)}. Pending: {_pending.Count}.");
            if (_pending.Count == 0) await Task.Run(WindowsProfileCleanupResumeService.ClearIfCompleted);
        }
        catch (Exception error) { ShowError(error); }
        finally { SetBusy(false); }
    }

    private async void Later_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        SetBusy(true);
        try
        {
            if (_pending.Count > 0) await Task.Run(() => WindowsProfileCleanupResumeService.Arm(false));
            SetBusy(false);
            Close();
        }
        catch (Exception error) { ShowError(error); SetBusy(false); }
    }

    private async void Restart_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || _pending.Count == 0) return;
        SetBusy(true);
        try
        {
            // Returning to cleanup is part of Restart and continue, not a separate opt-in.
            // Registration must succeed before Windows is asked to restart.
            await Task.Run(() => WindowsProfileCleanupResumeService.Arm(true));
            _restartRequested = true;
            WindowsProfileCleanupResumeService.Restart();
            _status.Text = T("Перезагрузка запрошена. Если Windows её отменит, очередь сохранится.",
                "A restart was requested. If Windows cancels it, the queue will remain.");
        }
        catch (Exception error) { _restartRequested = false; ShowError(error); }
        finally { SetBusy(false); }
    }

    private void ShowError(Exception error)
    {
        _status.Text = error.Message; _status.Foreground = Brushes.Firebrick;
    }
}
