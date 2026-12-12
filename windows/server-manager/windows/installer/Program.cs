using Microsoft.Win32;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace Fagomson.WindowsManager.Setup;

internal static class Program
{
    internal static readonly FileVersionInfo BuildInfo = FileVersionInfo.GetVersionInfo(typeof(Program).Assembly.Location);

    internal static bool IsWindows7Legacy
    {
        get
        {
            var version = Environment.OSVersion.Version;
            return version.Major == 6 && version.Minor == 1 && version.Build >= 7601;
        }
    }

    [STAThread]
    private static void Main()
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        using var identity = WindowsIdentity.GetCurrent();
        if (!Environment.Is64BitOperatingSystem || (Environment.OSVersion.Version.Major < 10 && !IsWindows7Legacy))
        {
            MessageBox.Show("Требуется Windows 7 SP1 x64 в режиме Legacy или Windows 10 и новее x64.", SetupWindow.Caption);
            return;
        }
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            MessageBox.Show("Запустите установщик от имени администратора Windows.", SetupWindow.Caption);
            return;
        }
        using var mutex = new Mutex(false, @"Global\Fagomson.WindowsManager.Setup");
        try
        {
            bool held;
            try { held = mutex.WaitOne(0); }
            catch (AbandonedMutexException) { held = true; }
            if (!held)
            {
                MessageBox.Show("Установщик уже запущен.", SetupWindow.Caption);
                return;
            }
            try { Application.Run(new SetupWindow(identity.Name)); }
            finally { mutex.ReleaseMutex(); }
        }
        catch (Exception error) { MessageBox.Show(error.Message, SetupWindow.Caption, MessageBoxButtons.OK, MessageBoxIcon.Error); }
    }
}

internal sealed class SetupFiles : IDisposable
{
    private const string MsiProductCode = "{040755B9-18DA-4238-8B71-B47E040B7C0D}";
    private const int InstalledProductState = 5;

    internal static readonly string InstallRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        "Fagomson", "SSH Server Manager");
    internal static readonly string Manager = Path.Combine(InstallRoot, "Fagomson.SSH.Server.Manager.exe");
    internal static bool IsInstalled => MsiQueryProductState(MsiProductCode) == InstalledProductState;
    private readonly string _stage;
    private string? _packagePath;
    internal string Log => Path.Combine(_stage, "setup-msi.log");
    internal bool KeepLog { get; set; }

    internal SetupFiles()
    {
        var parent = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        _stage = Path.Combine(parent, "Fagomson-Manager-Setup-" + Guid.NewGuid().ToString("N"));
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        foreach (var sid in new[] { "S-1-5-18", "S-1-5-32-544" })
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        Directory.CreateDirectory(_stage, security);
    }

    private void Extract(string resource, string file)
    {
        using var input = Assembly.GetExecutingAssembly().GetManifestResourceStream(resource) ??
            throw new InvalidOperationException("В установщике отсутствует компонент " + file);
        using var target = new FileStream(Path.Combine(_stage, file), FileMode.CreateNew, FileAccess.Write, FileShare.None);
        input.CopyTo(target);
    }

    internal int InstallMsi(string? preserveAt)
    {
        using var gate = RunningManager.EnterOperationGate();
        if (RunningManager.HasRunningComponents()) throw new ManagerIsRunningException();
        var updating = IsInstalled;
        var msi = StagePackage(updating);
        if (Program.IsWindows7Legacy) VerifyLegacyRuntime(msi);
        if (RunningManager.HasRunningComponents()) throw new ManagerIsRunningException();
        var preserved = PrepareInstallDirectory(updating, preserveAt);
        try { return InstallPackage(msi, updating); }
        catch (Exception error) when (preserved is not null)
        {
            var detail = "Прежняя папка сохранена в «" + preserved + "».";
            if (!IsInstalled && !Directory.Exists(InstallRoot) && !File.Exists(InstallRoot))
            {
                try
                {
                    Directory.Move(preserved, InstallRoot);
                    detail = "Прежняя папка возвращена на место.";
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
            throw new InvalidOperationException(error.Message + "\r\n\r\n" + detail, error);
        }
    }

    private string StagePackage(bool updating)
    {
        var packageName = updating ? GetRegisteredPackageName() : "Manager.msi";
        var msi = Path.Combine(_stage, packageName);
        _packagePath = msi;
        if (File.Exists(msi)) File.Delete(msi);
        Extract("Fagomson.Manager.Setup.MSI", packageName);
        return msi;
    }

    private void VerifyLegacyRuntime(string msi)
    {
        var image = Path.Combine(_stage, "LegacyRuntime-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(image);
        KeepLog = true;
        try
        {
            // An administrative image extracts the embedded MSI without registering a product.
            var extract = Hidden(Path.Combine(Environment.SystemDirectory, "msiexec.exe"),
                "/a " + Quote(msi) + " TARGETDIR=" + Quote(image) +
                " /qn /norestart REBOOT=ReallySuppress /l*v " + Quote(Log));
            using (var process = Process.Start(extract) ?? throw new IOException("Не удалось распаковать проверочный образ MSI."))
            {
                process.WaitForExit();
                if (process.ExitCode != 0)
                    throw new IOException("Не удалось распаковать проверочный образ для Windows 7. Код MSI "
                        + process.ExitCode + ". Журнал " + Log);
            }

            var cli = Directory.EnumerateFiles(image, "Fagomson.SSH.Server.Manager.Cli.exe", SearchOption.AllDirectories)
                .SingleOrDefault() ?? throw new IOException("В проверочном образе отсутствует CLI менеджера.");
            var start = Hidden(cli, "--setup-runtime-check");
            start.WorkingDirectory = Path.GetDirectoryName(cli);
            start.RedirectStandardOutput = true;
            start.RedirectStandardError = true;
            start.EnvironmentVariables["DOTNET_DISABLE_GUI_ERRORS"] = "1";
            using var check = StartRuntimeProbe(start);
            var output = check.StandardOutput.ReadToEndAsync();
            var errors = check.StandardError.ReadToEndAsync();
            var finished = check.WaitForExit(20000);
            if (!finished)
            {
                if (!check.HasExited) check.Kill();
                check.WaitForExit(3000);
            }
            var diagnostic = errors.IsCompleted ? errors.GetAwaiter().GetResult().Trim() : "";
            if (!finished || check.ExitCode != 0 || !output.IsCompleted ||
                output.GetAwaiter().GetResult().Trim() != "FSRDP-MANAGER-RUNTIME-READY " + Program.BuildInfo.ProductVersion)
                throw new InvalidOperationException("Проверка Legacy на Windows 7 не подтвердила запуск новой панели. "
                    + "Текущая установка сохранена. Журнал MSI " + Log
                    + (diagnostic.Length == 0 ? "" : Environment.NewLine + diagnostic));
            KeepLog = false;
        }
        finally
        {
            var full = Path.GetFullPath(image);
            if (Directory.Exists(full) &&
                string.Equals(Path.GetDirectoryName(full), Path.GetFullPath(_stage), StringComparison.OrdinalIgnoreCase)
                && (File.GetAttributes(full) & FileAttributes.ReparsePoint) == 0)
            {
                try { Directory.Delete(full, recursive: true); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    private static Process StartRuntimeProbe(ProcessStartInfo start)
    {
        const uint noErrorDialogs = 0x8003;
        var before = SetErrorMode(noErrorDialogs);
        try { return Process.Start(start) ?? throw new IOException("Не удалось запустить проверку среды Windows 7."); }
        finally { SetErrorMode(before); }
    }

    [DllImport("kernel32.dll")]
    private static extern uint SetErrorMode(uint mode);

    private int InstallPackage(string msi, bool updating)
    {
        KeepLog = true;
        // Rebuilds can contain different binaries with identical file versions.
        var repair = updating
            ? " REINSTALL=ALL REINSTALLMODE=vamus"
            : "";
        var start = Hidden(Path.Combine(Environment.SystemDirectory, "msiexec.exe"),
            "/i " + Quote(msi) + " /qn /norestart REBOOT=ReallySuppress MSIRESTARTMANAGERCONTROL=Disable /l*v " + Quote(Log) + repair);
        using var processMsi = Process.Start(start) ?? throw new InvalidOperationException("Не удалось запустить Windows Installer.");
        processMsi.WaitForExit();
        if (processMsi.ExitCode == 3010) return 3010;
        if (processMsi.ExitCode != 0) throw new InvalidOperationException($"Установка панели завершилась с кодом {processMsi.ExitCode}. Журнал: {Log}");
        var installed = File.Exists(Manager) ? FileVersionInfo.GetVersionInfo(Manager) : null;
        if (installed is null || installed.ProductVersion != Program.BuildInfo.ProductVersion ||
            installed.FileVersion != Program.BuildInfo.FileVersion)
            throw new InvalidOperationException("Установленные файлы не соответствуют версии «" +
                Program.BuildInfo.ProductVersion + "». Журнал: " + Log);
        KeepLog = false;
        return 0;
    }

    private static bool HasInstallDirectoryContents()
    {
        for (var path = InstallRoot; !string.IsNullOrEmpty(path); path = Path.GetDirectoryName(path))
            if (Directory.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Каталог установки содержит ссылку: " + path);
        return Directory.Exists(InstallRoot) && Directory.EnumerateFileSystemEntries(InstallRoot).Any();
    }

    internal static string? GetPreviousFolderDestination() => !IsInstalled && HasInstallDirectoryContents()
        ? InstallRoot + ".previous-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N").Substring(0, 8)
        : null;

    private static string? PrepareInstallDirectory(bool updating, string? preserveAt)
    {
        if (!HasInstallDirectoryContents()) return null;
        if (!updating)
        {
            if (preserveAt is null)
                throw new InvalidOperationException("В каталоге установки остались файлы. Откройте установщик заново и выберите «Сохранить папку и установить».");
            Directory.Move(InstallRoot, preserveAt);
            return preserveAt;
        }

        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var marker = machine.OpenSubKey(@"Software\Fagomson\SSHServerManager\Installation");
        if (!string.Equals(marker?.GetValue("Package") as string, "Fagomson.WindowsManager.MSI", StringComparison.Ordinal))
            throw new InvalidOperationException("Каталог установки уже занят другой копией менеджера: " + InstallRoot);
        return null;
    }

    [DllImport("msi.dll", EntryPoint = "MsiQueryProductStateW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int MsiQueryProductState(string productCode);

    [DllImport("msi.dll", EntryPoint = "MsiGetProductInfoW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiGetProductInfo(string productCode, string property, StringBuilder value, ref uint length);

    private static string GetRegisteredPackageName()
    {
        // A small update must use the name registered by the original MSI installation.
        var buffer = new StringBuilder(260);
        var length = (uint)buffer.Capacity;
        var result = MsiGetProductInfo(MsiProductCode, "PackageName", buffer, ref length);
        var name = buffer.ToString();
        if (result != 0 || !name.EndsWith(".msi", StringComparison.OrdinalIgnoreCase) ||
            name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || name.Length <= 4 || name != name.Trim())
            throw new InvalidOperationException("Не удалось определить имя пакета установленной панели. Код Windows Installer " + result + ".");
        return name;
    }

    private static ProcessStartInfo Hidden(string exe, string args) => new(exe, args) { UseShellExecute = false, CreateNoWindow = true };
    private static string Quote(string path) => "\"" + path + "\"";

    public void Dispose()
    {
        foreach (var path in new[] { _packagePath, KeepLog ? null : Log })
        {
            if (path is null) continue;
            try { File.Delete(path); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        try { Directory.Delete(_stage); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}

internal sealed class SetupWindow : Form
{
    internal static string Caption => "Fagomson SSH Server Manager — " + Program.BuildInfo.ProductVersion;
    private static readonly Color Navy = Color.FromArgb(18, 59, 81);
    private static readonly Color Ink = Color.FromArgb(21, 52, 73);
    private static readonly Color Muted = Color.FromArgb(70, 99, 117);
    private static readonly Color Sky = Color.FromArgb(228, 243, 249);
    private static readonly Color Blue = Color.FromArgb(14, 96, 140);
    private static readonly Color Green = Color.FromArgb(15, 116, 78);
    private static readonly Color Amber = Color.FromArgb(130, 80, 15);
    private static readonly Color Red = Color.FromArgb(166, 38, 48);
    private readonly Lazy<SetupFiles> _files = new(() => new SetupFiles());
    private readonly CheckBox _open = new() { Text = "После установки открыть менеджер", AutoSize = true, Checked = true };
    private readonly Label _statusTitle = new() { AutoSize = true, Margin = new Padding(0, 0, 0, 6) };
    private readonly TextBox _status = new() { AccessibleName = "Подробности установки",
        Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BorderStyle = BorderStyle.None,
        Dock = DockStyle.Fill, Margin = Padding.Empty, BackColor = Sky, ForeColor = Ink };
    private readonly ProgressBar _progress = new() { AccessibleName = "Ход установки", Style = ProgressBarStyle.Marquee,
        MarqueeAnimationSpeed = 28, Height = 5, Dock = DockStyle.Top, Margin = Padding.Empty, Visible = false };
    private readonly Button _install = CreateButton("Установить", true);
    private readonly Button _close = CreateButton("Закрыть", false);
    private readonly Button _closeManager = CreateButton("Закрыть панель", false);
    private readonly System.Windows.Forms.Timer _managerPoll = new() { Interval = 750 };
    private readonly bool _updating = SetupFiles.IsInstalled;
    private string? _previousFolderDestination;
    private bool _busy;
    private bool _blockedByManager;

    internal SetupWindow(string actor)
    {
        Text = Caption;
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(237, 245, 248);
        ForeColor = Ink;
        Font = new Font("Segoe UI", 10);
        ClientSize = new Size(704, 482);
        MinimumSize = SizeFromClientSize(new Size(620, 470));
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3,
            Margin = Padding.Empty };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var header = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, BackColor = Navy,
            ColumnCount = 2, RowCount = 2, Padding = new Padding(24, 18, 24, 18), Margin = Padding.Empty };
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 56));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        var logo = new PictureBox { Size = new Size(32, 32), SizeMode = PictureBoxSizeMode.Zoom,
            Anchor = AnchorStyles.Left, Margin = Padding.Empty };
        var appIcon = System.Drawing.Icon.ExtractAssociatedIcon(typeof(SetupWindow).Assembly.Location);
        if (appIcon is not null)
        {
            Icon = appIcon;
            var artwork = appIcon.ToBitmap();
            logo.Image = artwork;
            Disposed += (_, _) => { artwork.Dispose(); appIcon.Dispose(); };
        }
        header.Controls.Add(logo, 0, 0);
        header.SetRowSpan(logo, 2);
        header.Controls.Add(new Label { Text = "Fagomson SSH Server Manager", AutoSize = true,
            Font = new Font(Font.FontFamily, 16, FontStyle.Bold), ForeColor = Color.White, Margin = Padding.Empty }, 1, 0);
        header.Controls.Add(new Label { Text = "Установка Windows-панели · " + Program.BuildInfo.ProductVersion +
            (Program.IsWindows7Legacy ? " · Legacy" : ""), AutoSize = true,
            ForeColor = Sky, Margin = new Padding(0, 2, 0, 0) }, 1, 1);
        layout.Controls.Add(header);

        var body = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3,
            Padding = new Padding(24, 16, 24, 12), Margin = Padding.Empty };
        body.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        body.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        body.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var destination = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = false,
            FlowDirection = FlowDirection.TopDown, BackColor = Color.White, Padding = new Padding(14, 9, 14, 9),
            Margin = new Padding(0, 0, 0, 12) };
        destination.Controls.Add(new Label { Text = "Установка для " + actor, AutoSize = true,
            Font = new Font(Font, FontStyle.Bold), Margin = Padding.Empty });
        destination.Controls.Add(new Label { Text = SetupFiles.InstallRoot, AutoSize = true,
            ForeColor = Muted, Margin = new Padding(0, 3, 0, 0) });
        body.Controls.Add(destination);

        var statusCard = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2, BackColor = Sky,
            Padding = new Padding(14, 10, 14, 9), Margin = new Padding(0, 0, 0, 8) };
        statusCard.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        statusCard.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        _statusTitle.Font = new Font(Font, FontStyle.Bold);
        statusCard.Controls.Add(_statusTitle);
        statusCard.Controls.Add(_status);
        body.Controls.Add(statusCard);
        _open.Margin = new Padding(4, 4, 0, 4);
        body.Controls.Add(_open);
        layout.Controls.Add(body);

        var footer = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, BackColor = Color.White,
            ColumnCount = 1, RowCount = 2, Margin = Padding.Empty };
        footer.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        footer.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        footer.Controls.Add(_progress);
        var buttons = new FlowLayoutPanel { FlowDirection = FlowDirection.RightToLeft, Dock = DockStyle.Fill,
            AutoSize = true, Padding = new Padding(24, 9, 24, 9), Margin = Padding.Empty };
        buttons.Controls.Add(_close);
        _closeManager.Visible = false;
        buttons.Controls.Add(_closeManager);
        buttons.Controls.Add(_install);
        footer.Controls.Add(buttons);
        layout.Controls.Add(footer);
        Controls.Add(layout);
        AcceptButton = _install;
        CancelButton = _close;
        ShowReadyStatus();
        RefreshManagerStatus();
        ActiveControl = _open;
        Shown += (_, _) => _managerPoll.Start();
        _managerPoll.Tick += (_, _) => { if (!_busy) RefreshManagerStatus(); };
        _install.Click += async (_, _) => await InstallAsync();
        _close.Click += (_, _) => Close();
        _closeManager.Click += (_, _) => RequestManagerClose();
        FormClosing += (_, reason) => reason.Cancel = _busy;
        Disposed += (_, _) => _managerPoll.Dispose();
        FormClosed += (_, _) => { if (_files.IsValueCreated) _files.Value.Dispose(); };
    }

    private void ShowReadyStatus()
    {
        _previousFolderDestination = SetupFiles.GetPreviousFolderDestination();
        if (_previousFolderDestination is not null)
        {
            _install.Text = "Сохранить папку и установить";
            ShowStatus("Найдена прежняя папка панели", "Установщик сохранит её содержимое в соседнем каталоге и установит панель заново.\r\n\r\n" +
                _previousFolderDestination, Amber);
        }
        else if (_updating)
        {
            _install.Text = "Обновить";
            ShowStatus("Готово к обновлению", "Установщик обновит файлы менеджера и его ярлыки. Данные панели и OpenSSH будут сохранены.", Blue);
        }
        else
        {
            ShowStatus("Готово к установке", "Установщик разместит менеджер и создаст ярлыки. Установить OpenSSH Server можно из мастера в самом менеджере.", Blue);
        }
    }

    private static Button CreateButton(string label, bool primary)
    {
        var background = primary ? Green : Color.White;
        var border = primary ? Green : Color.FromArgb(185, 206, 218);
        var button = new Button { Text = label, AutoSize = true, MinimumSize = new Size(105, 34),
            FlatStyle = FlatStyle.Flat, UseVisualStyleBackColor = false, BackColor = background,
            ForeColor = primary ? Color.White : Ink, Padding = new Padding(10, 3, 10, 3),
            Margin = new Padding(8, 0, 0, 0) };
        button.FlatAppearance.BorderColor = border;
        button.FlatAppearance.MouseOverBackColor = primary ? Color.FromArgb(12, 101, 68) : Sky;
        button.EnabledChanged += (_, _) =>
        {
            button.BackColor = button.Enabled ? background : SystemColors.Control;
            button.FlatAppearance.BorderColor = button.Enabled ? border : SystemColors.ControlDark;
        };
        return button;
    }

    private bool RefreshManagerStatus()
    {
        var running = RunningManager.IsRunning();
        if (running != _blockedByManager) SetManagerBlock(running);
        return running;
    }

    private void SetManagerBlock(bool blocked)
    {
        _blockedByManager = blocked;
        _closeManager.Visible = blocked;
        _install.Enabled = !blocked;
        if (blocked)
            ShowStatus("Панель ещё работает", "Перед продолжением закройте панель. Если запущены команды CLI " +
                "или наблюдение Shadow, дождитесь их завершения.", Amber);
        else
            ShowReadyStatus();
    }

    private void RequestManagerClose()
    {
        if (!RefreshManagerStatus()) return;
        var requested = RunningManager.RequestClose();
        if (!RefreshManagerStatus()) return;
        ShowStatus("Панель ещё работает", requested
            ? "Запрос на закрытие отправлен. Если панель попросит подтверждение, ответьте в её окне."
            : "Закройте панель в её окне или в другом сеансе Windows. Если остались команды CLI или наблюдение Shadow, " +
              "дождитесь их завершения.", Amber);
    }

    private void ShowStatus(string title, string detail, Color accent)
    {
        _statusTitle.Text = title;
        _statusTitle.ForeColor = accent;
        _status.Text = detail;
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        if (IsDisposed) return;
        _progress.Visible = busy;
        _close.Enabled = !busy;
    }

    private async Task InstallAsync()
    {
        if (_busy || RefreshManagerStatus()) return;
        var openPanel = _open.Checked;
        SetBusy(true);
        _install.Enabled = _open.Enabled = false;
        var panelInstalled = false;
        try
        {
            ShowStatus(_updating ? "Обновляем панель" : "Устанавливаем панель", Program.IsWindows7Legacy
                ? "Сначала проверяем запуск новой панели на Windows 7, затем устанавливаем файлы."
                : "Копируем файлы и настраиваем ярлыки на рабочем столе и в меню «Пуск».", Blue);
            var files = _files.Value;
            int result = await Task.Run(() => files.InstallMsi(_previousFolderDestination));
            _managerPoll.Stop();
            if (result == 3010)
            {
                ShowStatus("Требуется перезагрузка", "После перезагрузки Windows завершит установку панели.\r\n\r\nЖурнал установки\r\n" + files.Log, Amber);
                return;
            }
            panelInstalled = true;
            ShowStatus(_updating ? "Панель обновлена" : "Панель установлена",
                "Менеджер можно открыть с рабочего стола или из меню «Пуск».", Green);
            if (openPanel)
            {
                using var manager = Process.Start(new ProcessStartInfo(SetupFiles.Manager)
                    { Arguments = "--finish-installation", WorkingDirectory = SetupFiles.InstallRoot, UseShellExecute = true });
                if (manager is null) throw new InvalidOperationException("Не удалось открыть установленную панель.");
                _busy = false;
                Close();
            }
        }
        catch (ManagerIsRunningException)
        {
            _open.Enabled = true;
            SetManagerBlock(true);
        }
        catch (Exception error)
        {
            ShowStatus(panelInstalled ? "Панель установлена с замечанием" : "Установка панели не завершилась", error.Message, Red);
            _install.Enabled = !panelInstalled;
            _open.Enabled = !panelInstalled;
        }
        finally { SetBusy(false); }
    }
}
