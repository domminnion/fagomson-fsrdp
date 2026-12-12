using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Fagomson.SshServer.Deploy.Core.Localization;
using Fagomson.SshServer.Deploy.Windows.Services;

namespace Fagomson.SshServer.Deploy.Windows;

internal sealed class RecordingPlaybackWindow : Window
{
    private readonly StoredRecordingSegment _segment;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly DispatcherTimer _timer = new(DispatcherPriority.Background)
        { Interval = TimeSpan.FromMilliseconds(50) };
    private readonly Stopwatch _clock = new();
    private readonly Image _image = new() { Stretch = Stretch.Uniform };
    private readonly Button _play = new() { IsEnabled = false, Padding = new Thickness(14, 8, 14, 8) };
    private readonly Slider _seek = new() { IsEnabled = false, Minimum = 0, IsMoveToPointEnabled = true };
    private readonly TextBlock _position = new() { VerticalAlignment = VerticalAlignment.Center };
    private readonly TextBlock _status = new() { TextWrapping = TextWrapping.Wrap };
    private readonly ComboBox _speed = new() { Width = 80 };
    private readonly TextBlock _placeholder = new()
        { Foreground = Brushes.White, HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap };
    private readonly Border _canvas = new();
    private readonly ShadowWindowAspectController _windowAspect;
    private readonly DispatcherTimer _fitTimer = new(DispatcherPriority.Loaded)
        { Interval = TimeSpan.FromMilliseconds(60) };
    private int _fitAttempts;
    private System.IO.FileStream? _playbackLease;
    private WindowsRecordingPlayback? _reader;
    private int _currentFrame = -1, _requestedFrame, _anchorFrame;
    private bool _closed, _playing, _reading, _updatingSeek, _failed;
    private double _rate = 1;

    internal StoredRecordingSegment Segment => _segment;
    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);

    internal RecordingPlaybackWindow(StoredRecordingSegment segment)
    {
        _segment = segment;
        Title = T("Просмотр записи: ", "Recording playback: ") + segment.User;
        Width = 1040; Height = 700; MinWidth = 680; MinHeight = 460;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        FontFamily = new FontFamily("Trebuchet MS"); FontSize = 14;
        Background = new SolidColorBrush(Color.FromRgb(237, 244, 248));
        ManagerDialogStyles.Apply(this);
        var root = new Grid { Margin = new Thickness(20) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var heading = new StackPanel { Margin = new Thickness(0, 0, 0, 12) };
        heading.Children.Add(new TextBlock { Text = segment.User + " | ID " + segment.Session,
            FontSize = 23, FontWeight = FontWeights.Bold });
        heading.Children.Add(new TextBlock { Text = segment.StartUtc.ToLocalTime().ToString("g") + " - " +
            segment.EndUtc.ToLocalTime().ToString("g") + " | " + segment.FileText,
            Margin = new Thickness(0, 6, 0, 0), TextWrapping = TextWrapping.Wrap });
        root.Children.Add(heading);
        var picture = new Grid();
        picture.Children.Add(_image); picture.Children.Add(_placeholder);
        _placeholder.Text = T("Открываем завершённый фрагмент...", "Opening completed segment...");
        _canvas.Background = new SolidColorBrush(Color.FromRgb(14, 42, 59));
        _canvas.Child = picture; _canvas.CornerRadius = new CornerRadius(6); _canvas.ClipToBounds = true;
        Grid.SetRow(_canvas, 1); root.Children.Add(_canvas);
        _seek.Margin = new Thickness(0, 12, 0, 8);
        Grid.SetRow(_seek, 2); root.Children.Add(_seek);
        var controls = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
        _play.Content = T("Воспроизвести", "Play");
        _play.Click += async (_, _) => await ToggleAsync();
        controls.Children.Add(_play);
        foreach (var seconds in new[] { -10, 10 })
        {
            var button = new Button
            {
                Content = seconds < 0 ? T("Назад 10 с", "Back 10 s") : T("Вперёд 10 с", "Forward 10 s"),
                Padding = new Thickness(12, 8, 12, 8), Margin = new Thickness(8, 0, 0, 0)
            };
            button.Click += (_, _) =>
            {
                if (_reader is not null && !_failed)
                    _seek.Value = Math.Clamp(_requestedFrame + seconds * _reader.Fps, 0, _reader.FrameCount - 1);
            };
            controls.Children.Add(button);
        }
        _position.Margin = new Thickness(16, 0, 16, 0);
        controls.Children.Add(_position);
        controls.Children.Add(new TextBlock { Text = T("Скорость: ", "Speed: "),
            VerticalAlignment = VerticalAlignment.Center });
        _speed.ItemsSource = new[] { 0.5, 1d, 2d, 4d };
        _speed.SelectedIndex = 1;
        _speed.SelectionChanged += (_, _) =>
        {
            if (_speed.SelectedItem is double value)
            {
                _rate = value;
                if (_playing) { _anchorFrame = Math.Max(0, _currentFrame); _clock.Restart(); }
            }
        };
        controls.Children.Add(_speed);
        Grid.SetRow(controls, 3); root.Children.Add(controls);
        _status.Margin = new Thickness(0, 10, 0, 0);
        _status.Text = T("Просмотр не меняет запись и не останавливает наблюдение. Без звука.",
            "Playback does not change the recording or stop observation. No audio.");
        Grid.SetRow(_status, 4); root.Children.Add(_status);
        Content = root;
        // Reuse the observer-window geometry, not the native Shadow host or capture path.
        _windowAspect = new ShadowWindowAspectController(this, () => { });
        _fitTimer.Tick += (_, _) => FitPlaybackWindow();
        SizeChanged += (_, _) => QueueWindowFit();
        StateChanged += (_, _) => QueueWindowFit();
        _canvas.SizeChanged += (_, _) => QueueWindowFit();
        _seek.ValueChanged += async (_, _) =>
        {
            if (_updatingSeek || _reader is null || _failed || _closed) return;
            var target = (int)Math.Round(_seek.Value);
            if (_playing) { _anchorFrame = target; _clock.Restart(); }
            await ShowFrameAsync(target);
        };
        _timer.Tick += async (_, _) =>
        {
            if (!_playing || _reading || _reader is null || _closed) return;
            var wanted = _anchorFrame + (int)(_clock.Elapsed.TotalSeconds * _reader.Fps * _rate);
            await ShowFrameAsync(Math.Min(wanted, _reader.FrameCount - 1));
            if (_reader is not null && wanted >= _reader.FrameCount - 1) Pause();
        };
        Loaded += async (_, _) => await OpenAsync();
        Closed += (_, _) =>
        {
            _closed = true; _fitTimer.Stop(); _windowAspect.Dispose();
            Pause(); _lifetime.Cancel();
            _playbackLease?.Dispose(); _playbackLease = null;
            var reader = _reader; _reader = null;
            if (reader is not null) _ = Task.Run(reader.Dispose);
        };
    }

    private void QueueWindowFit()
    {
        if (_closed || _image.Source is not System.Windows.Media.Imaging.BitmapSource ||
            WindowState == WindowState.Minimized) return;
        _fitAttempts = 8; _fitTimer.Stop(); _fitTimer.Start();
    }

    private void FitPlaybackWindow()
    {
        _fitTimer.Stop();
        if (_closed || _failed || WindowState == WindowState.Minimized ||
            _image.Source is not System.Windows.Media.Imaging.BitmapSource bitmap) return;
        if (!_windowAspect.TryFit(bitmap.PixelWidth, bitmap.PixelHeight,
                _canvas.ActualWidth, _canvas.ActualHeight,
                detail => WindowsManagerAudit.Write("observation.playback.window-fit", detail,
                    _segment.Job.User, _segment.Job.TargetSid)) && --_fitAttempts > 0)
            _fitTimer.Start();
    }

    private async Task OpenAsync()
    {
        var diagnostic = new RecordingDiagnosticAttempt("playback");
        diagnostic.Target(_segment.Job.User, _segment.Job.TargetSid);
        try
        {
            diagnostic.Mark("playback.open");
            _playbackLease = WindowsRecordingCleanup.OpenPlaybackLease(_segment);
            var reader = await WindowsRecordingPlayback.OpenAsync(_segment, _lifetime.Token);
            if (_closed) { reader.Dispose(); return; }
            _reader = reader;
            _updatingSeek = true;
            try { _seek.Maximum = reader.FrameCount - 1; _seek.Value = 0; }
            finally { _updatingSeek = false; }
            diagnostic.Mark("playback.first-frame", false);
            await ShowFrameAsync(0);
            if (_closed || _failed) return;
            _play.IsEnabled = true; _seek.IsEnabled = true;
        }
        catch (OperationCanceledException) when (_closed) { }
        catch (Exception error) { if (!_closed) ShowFailure(diagnostic.Fail(error)); }
    }

    private async Task ToggleAsync()
    {
        if (_reader is null || _failed || _closed) return;
        if (_playing) { Pause(); return; }
        if (_currentFrame >= _reader.FrameCount - 1) await ShowFrameAsync(0);
        if (_reader is null || _failed || _closed) return;
        _anchorFrame = Math.Max(0, _requestedFrame);
        _clock.Restart(); _playing = true;
        _play.Content = T("Пауза", "Pause"); _timer.Start();
    }

    private void Pause()
    {
        _playing = false; _clock.Stop(); _timer.Stop();
        _play.Content = T("Воспроизвести", "Play");
    }

    private async Task ShowFrameAsync(int frame)
    {
        var reader = _reader;
        if (reader is null || _closed || _failed) return;
        _requestedFrame = Math.Clamp(frame, 0, reader.FrameCount - 1);
        if (_reading) return;
        _reading = true;
        try
        {
            do
            {
                var wanted = _requestedFrame;
                var bitmap = await reader.ReadFrameAsync(wanted, _lifetime.Token);
                if (_closed) return;
                if (wanted != _requestedFrame) continue;
                _image.Source = bitmap;
                if (_currentFrame < 0) QueueWindowFit();
                _placeholder.Visibility = Visibility.Collapsed;
                _currentFrame = wanted;
                _updatingSeek = true;
                try { _seek.Value = wanted; }
                finally { _updatingSeek = false; }
                _position.Text = TimeSpan.FromSeconds((double)wanted / reader.Fps).ToString(@"hh\:mm\:ss") +
                    " / " + _segment.DurationText;
            } while (_requestedFrame != _currentFrame);
        }
        catch (OperationCanceledException) when (_closed) { }
        catch (Exception error)
        {
            if (!_closed)
            {
                var diagnostic = new RecordingDiagnosticAttempt("playback");
                diagnostic.Target(_segment.Job.User, _segment.Job.TargetSid);
                diagnostic.Mark("playback.frame-read", false);
                ShowFailure(diagnostic.Fail(error));
            }
        }
        finally { _reading = false; }
    }

    private void ShowFailure(RecordingDiagnosticException error)
    {
        _failed = true; Pause(); _play.IsEnabled = false; _seek.IsEnabled = false;
        _placeholder.Visibility = Visibility.Visible;
        _placeholder.Text = T("Не удалось открыть или прочитать запись.", "Unable to open or read the recording.");
        _status.Text = T("Просмотр остановлен. Фрагмент должен быть завершён и доступен в защищённом хранилище. Код диагностики: ",
            "Playback stopped. The segment must be completed and accessible in protected storage. Diagnostic ID: ") + error.Info.Id;
    }
}
