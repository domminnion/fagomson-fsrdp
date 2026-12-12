using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;
using Fagomson.RdpOverSsh.Services;

namespace Fagomson.RdpOverSsh;

public partial class SshPasswordDialog
{
    private string? _passwordAttemptKey;
    private DispatcherTimer? _passwordAttemptTimer;
    private object? _passwordAttemptSaveLabel;
    private object? _passwordAttemptCancelLabel;
    private bool _passwordAttemptWasBlocked;
    private bool _passwordAttemptNeedsInput;
    private bool _passwordAttemptIsSudo;

    internal void UseSudoAttemptLimit(string key) => UsePasswordAttemptLimit(key,true);

    internal void UseSshAttemptLimit(string key) => UsePasswordAttemptLimit(key,false);

    private void UsePasswordAttemptLimit(string key,bool sudo)
    {
        _passwordAttemptIsSudo=sudo;
        _passwordAttemptKey=key;
        _passwordAttemptSaveLabel=SaveButton.Content;
        _passwordAttemptCancelLabel=LaterButton.Content;
        _passwordAttemptTimer=new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval=TimeSpan.FromSeconds(1)
        };
        _passwordAttemptTimer.Tick+=PasswordAttemptTimer_Tick;
        Closed+=PasswordAttempts_Closed;
        RefreshPasswordAttemptState();
        _passwordAttemptTimer.Start();
    }

    private static string AttemptText(string russian,string english) =>
        LocalizationService.IsEnglish?english:russian;

    private void PasswordAttemptTimer_Tick(object? sender,EventArgs e) => RefreshPasswordAttemptState();

    private void RefreshPasswordAttemptState()
    {
        if(_passwordAttemptKey==null)return;
        var status=PasswordAttemptLimiter.GetStatus(_passwordAttemptKey);
        var blocked=status.CooldownSeconds>0;
        PasswordInput.IsEnabled=!blocked;
        SaveButton.IsEnabled=!blocked;
        SaveButton.Content=_passwordAttemptSaveLabel;
        LaterButton.Content=blocked?AttemptText("Закрыть","Close"):_passwordAttemptCancelLabel;
        ValidationText.Visibility=Visibility.Visible;
        if(blocked)
        {
            if(!_passwordAttemptWasBlocked)PasswordInput.Clear();
            _passwordAttemptNeedsInput=false;
            var time=TimeSpan.FromSeconds(status.CooldownSeconds).ToString(@"mm\:ss");
            ValidationText.Foreground=Brushes.DarkGoldenrod;
            ValidationText.Text=AttemptText(
                "Попытки закончились. Повторить можно через ",
                "No attempts remaining. You can try again in ")+time+
                AttemptText(". Закрытие окна не сбрасывает ожидание.",
                    ". Closing the window does not reset the waiting period.");
        }
        else
        {
            if(PasswordInput.Password.Length>0)_passwordAttemptNeedsInput=false;
            ValidationText.Foreground=status.Failures>0?Brushes.Firebrick:Brushes.SlateGray;
            var inputHint=_passwordAttemptIsSudo
                ?AttemptText("Введите пароль sudo. ","Enter the sudo password. ")
                :AttemptText("Введите пароль SSH. ","Enter the SSH password. ");
            var rejectionHint=_passwordAttemptIsSudo
                ?AttemptText("Неверный пароль sudo. ","Incorrect sudo password. ")
                :AttemptText("Сервер отклонил пароль SSH. ","The server rejected the SSH password. ");
            var lead=_passwordAttemptNeedsInput?inputHint:status.Failures>0?rejectionHint:"";
            ValidationText.Text=lead+AttemptText(
                "Проверьте раскладку и Caps Lock. Осталось попыток: ",
                "Check the keyboard layout and Caps Lock. Attempts remaining: ")+status.AttemptsRemaining+".";
            if(_passwordAttemptWasBlocked&&IsVisible)PasswordInput.Focus();
        }
        _passwordAttemptWasBlocked=blocked;
    }

    private bool CanSubmitPasswordAttempt()
    {
        if(_passwordAttemptKey==null)return true;
        RefreshPasswordAttemptState();
        if(PasswordAttemptLimiter.GetStatus(_passwordAttemptKey).CooldownSeconds>0)return false;
        if(PasswordInput.Password.Length==0)
        {
            _passwordAttemptNeedsInput=true;
            RefreshPasswordAttemptState();
            PasswordInput.Focus();
            return false;
        }
        return true;
    }

    private void PasswordAttempts_Closed(object? sender,EventArgs e)
    {
        if(_passwordAttemptTimer!=null)
        {
            _passwordAttemptTimer.Stop();
            _passwordAttemptTimer.Tick-=PasswordAttemptTimer_Tick;
        }
        Closed-=PasswordAttempts_Closed;
    }
}
