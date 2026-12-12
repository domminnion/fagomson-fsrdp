using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;
public partial class PromptWindow : Window
{
    private readonly TaskCompletionSource<string?> _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private string? _acceptedValue;

    internal PromptWindow(string title, string prompt, string value)
    {
        InitializeComponent();
        Title = title;
        PromptText.Text = prompt;
        ValueBox.Text = value;

        var scale = Math.Max(100, Math.Min(150, UiSettingsStore.Load().UiScalePercent)) / 100d;
        DialogLayout.LayoutTransform = new ScaleTransform(scale, scale);
        Width *= scale;
        MinWidth *= scale;
        MinHeight *= scale;

        Loaded += delegate { ValueBox.Focus(); ValueBox.SelectAll(); };
        Closed += delegate { _completion.TrySetResult(_acceptedValue); };
    }

    internal Task<string?> ShowForResultAsync()
    {
        Show();
        return _completion.Task;
    }

    private void Ok_Click(object sender, RoutedEventArgs e)
    {
        _acceptedValue = ValueBox.Text.Trim();
        Close();
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => Close();

    private void Prompt_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Escape) return;
        e.Handled = true;
        Close();
    }
}
