using Fagomson.SshServer.Deploy.Core;
using System.Diagnostics;
using Fagomson.SshServer.Deploy.Windows.Models;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed record GitHubOpenSshInstallation(
    string SshdPath,
    string SshKeygenPath,
    string Version,
    string PackagePath,
    string Sha256,
    bool RebootRequired = false,
    bool RepairSameVersionInPlace = false);

internal sealed class GitHubOpenSshInstaller
{
    private const string ReleasesApi =
        "https://api.github.com/repos/PowerShell/Win32-OpenSSH/releases?per_page=20";

    private static readonly HttpClient HttpClient = CreateHttpClient();
    private const string QuerySshdServicePowerShell =
        "if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) { " +
        "$service=Get-CimInstance Win32_Service -Filter \"Name='sshd'\" -ErrorAction SilentlyContinue } " +
        "else { $service=Get-WmiObject Win32_Service -Filter \"Name='sshd'\" -ErrorAction SilentlyContinue }; ";
    private readonly IProgress<DeploymentProgress> _progress;


    public GitHubOpenSshInstaller(IProgress<DeploymentProgress> progress)
    {
        _progress = progress;
    }

    public async Task<GitHubOpenSshInstallation> InstallLatestAsync(
        string stateRoot,
        CancellationToken cancellationToken,
        bool reinstall = false,
        Func<Task>? beforeInstall = null,
        Func<SshMaintenanceVersions, Task<bool>>? confirmMaintenance = null,
        string? installedSshdPath = null)
    {
        Report(12, "Проверка GitHub", "Ищем официальный Win64-пакет PowerShell/Win32-OpenSSH.");
        var asset = await ResolveLatestAssetAsync(cancellationToken);
        Report(
            16,
            "Версия OpenSSH",
            asset.IsPreview
                ? $"Найден {asset.TagName} (предварительный выпуск)."
                : $"Найден {asset.TagName}.",
            asset.IsPreview ? DeploymentMessageLevel.Warning : DeploymentMessageLevel.Success);

        var cacheDirectory = Path.Combine(stateRoot, "Cache");
        WindowsProtectedStorage.EnsureDirectory(cacheDirectory);
        var packagePath = Path.Combine(cacheDirectory, Path.GetFileName(asset.Name));
        var expectedHash = ParseExpectedSha256(asset.Digest);
        var actualHash = await DownloadAndVerifyHashAsync(
            asset,
            packagePath,
            expectedHash,
            cancellationToken);

        // Pin the exact file before signature verification and keep it non-writable/non-deletable
        // through approval callbacks, service shutdown and the complete MSI operation.
        await using var packageLease = WindowsProtectedStorage.OpenRead(packagePath);
        var pinnedHash = Convert.ToHexString(await SHA256.HashDataAsync(packageLease, cancellationToken));
        if (!actualHash.Equals(pinnedHash, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The SSH package changed before verification.");

        Report(28, "Проверка подписи", "Проверяем цифровую подпись загруженного MSI.");
        var signer = await VerifyMicrosoftSignatureAsync(packagePath, cancellationToken);
        Report(30, "Проверка подписи", $"Подпись действительна: {signer}.",
            DeploymentMessageLevel.Success);

        var repair = reinstall && await ShouldRepairInstalledPackageAsync(packagePath, cancellationToken);
        if (reinstall)
        {
            var versions = await ReadMaintenanceVersionsAsync(packagePath, installedSshdPath, cancellationToken);
            // Windows Installer keeps the transforms recorded at first installation.
            // Repair the same signed version in place for an already registered product.
            if (repair)
                return new GitHubOpenSshInstallation(installedSshdPath!, "", asset.TagName, packagePath, actualHash,
                    RepairSameVersionInPlace: true);
            if (confirmMaintenance is null || !await confirmMaintenance(versions))
                throw new SshMaintenanceCancelledException();
            cancellationToken.ThrowIfCancellationRequested();
            // The approved package and installed server must still match after the dialog.
            if (!actualHash.Equals(await CalculateSha256Async(packagePath, cancellationToken), StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Проверенный пакет SSH изменился. Повторите проверку.");
            versions.RequireSameSelection(await ReadMaintenanceVersionsAsync(packagePath, installedSshdPath, cancellationToken));
            if (repair != await ShouldRepairInstalledPackageAsync(packagePath, cancellationToken))
                throw new InvalidOperationException("Версии SSH изменились после проверки. Запустите проверку заново.");
        }
        if (reinstall && WindowsInstallerMetadata.IsPackageRegistered(packagePath))
            throw new InvalidOperationException("Этот MSI уже зарегистрирован в Windows. Для запуска сервера с отложенным стартом требуется пакет с новой регистрацией.");

        var logDirectory = Path.Combine(stateRoot, "Logs");
        WindowsProtectedStorage.EnsureDirectory(logDirectory);
        var msiLogPath = Path.Combine(logDirectory, $"openssh-msi-{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid():N}.log");
        // Reserve a protected file before Windows Installer writes by name.
        using (WindowsProtectedStorage.CreateFile(msiLogPath)) { }
        string? transform = null;
        if (reinstall)
        {
            var transformRoot = Path.Combine(cacheDirectory, "maintenance-" + Guid.NewGuid().ToString("N"));
            WindowsProtectedStorage.EnsureDirectory(transformRoot);
            transform = Path.Combine(transformRoot, "defer-service-start.mst");
            if (transform.Contains(';') || transform.Contains('|'))
                throw new InvalidOperationException("Каталог MSI содержит символ-разделитель списка преобразований.");
            WindowsInstallerMetadata.CreateDeferredStartTransform(packagePath, Path.Combine(transformRoot, "working.msi"), transform);
        }
        using var transformLease = transform is null ? null : WindowsProtectedStorage.OpenRead(transform);

        if (beforeInstall is not null)
            await beforeInstall();
        else
            await StopExistingServiceAsync(cancellationToken);

        Report(32, "Установка OpenSSH", "Устанавливаем сервер из официального GitHub MSI.");
        var arguments = new List<string>
        {
            "/i", packagePath, "ADDLOCAL=Server", "/qn", "/norestart", "/L*v", msiLogPath
        };
        if (transform is not null)
        {
            arguments.Add("TRANSFORMS=" + transform);
            arguments.Add("TRANSFORMSSECURE=1");
            arguments.Add(WindowsInstallerMetadata.DeferSshStartProperty + "=1");
        }
        var installerResult = await ProcessRunner.RunAsync(
            Path.Combine(Environment.SystemDirectory, "msiexec.exe"),
            arguments, TimeSpan.FromMinutes(10), cancellationToken);

        if (installerResult.ExitCode is not (0 or 1641 or 3010))
        {
            var details = installerResult.CombinedOutput;
            throw new InvalidOperationException(
                $"MSI OpenSSH завершился с кодом {installerResult.ExitCode}. " +
                $"Журнал: {msiLogPath}" +
                (details.Length == 0 ? string.Empty : Environment.NewLine + details));
        }

        if (installerResult.ExitCode is 1641 or 3010)
        {
            Report(33, "Установка OpenSSH", "MSI запросил перезагрузку Windows; сначала попробуем завершить настройку.",
                DeploymentMessageLevel.Warning);
        }

        var sshdPath = FindGitHubExecutable("sshd.exe");
        var sshKeygenPath = Path.Combine(Path.GetDirectoryName(sshdPath)!, "ssh-keygen.exe");
        if (!File.Exists(sshKeygenPath))
        {
            throw new FileNotFoundException("В GitHub-пакете не найден ssh-keygen.exe.", sshKeygenPath);
        }

        await EnsureServiceUsesGitHubBuildAsync(sshdPath, cancellationToken);
        Report(35, "Установка OpenSSH", $"GitHub OpenSSH {asset.TagName} установлен.",
            DeploymentMessageLevel.Success);

        return new GitHubOpenSshInstallation(
            sshdPath,
            sshKeygenPath,
            asset.TagName,
            packagePath,
            actualHash,
            installerResult.ExitCode is 1641 or 3010);
    }

    private static async Task<SshMaintenanceVersions> ReadMaintenanceVersionsAsync(
        string packagePath, string? installedSshdPath, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(installedSshdPath) || !File.Exists(installedSshdPath))
            throw new InvalidOperationException("Не удалось определить установленную версию SSH. Обслуживание остановлено.");
        var file = FileVersionInfo.GetVersionInfo(installedSshdPath);
        if (file.FileMajorPart <= 0)
            throw new InvalidOperationException("Не удалось определить установленную версию SSH. Обслуживание остановлено.");
        var installed = new Version(file.FileMajorPart, file.FileMinorPart, file.FileBuildPart, file.FilePrivatePart);
        string candidateText;
        try
        {
            candidateText = await Task.Run(
                () => WindowsInstallerMetadata.ReadSshdFileVersion(packagePath), cancellationToken);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            throw new InvalidOperationException(
                "Не удалось проверить версии MSI перед обновлением. " + exception.Message, exception);
        }
        if (!Version.TryParse(candidateText, out var parsed) || parsed.Major <= 0)
            throw new InvalidOperationException("Не удалось определить доступную версию SSH. Обслуживание остановлено.");
        var candidate = new Version(parsed.Major, parsed.Minor, Math.Max(0, parsed.Build), Math.Max(0, parsed.Revision));
        if (installed > candidate)
            throw new InvalidOperationException("Установленная версия SSH новее доступной. Понижение версии запрещено.");
        return new SshMaintenanceVersions
        {
            Source = "Официальный Win32-OpenSSH (GitHub)",
            Packages = [new SshPackageVersion("OpenSSH Server", installed.ToString(), candidate.ToString())]
        };
    }

    private static async Task<bool> ShouldRepairInstalledPackageAsync(string packagePath, CancellationToken cancellationToken)
    {
        try
        {
            return await Task.Run(
                () => WindowsInstallerMetadata.ShouldRepairInstalledPackage(packagePath), cancellationToken);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            throw new InvalidOperationException(
                "Не удалось проверить версии MSI перед обновлением. " + exception.Message, exception);
        }
    }

    internal static async Task<Version> GetLatestPackageVersionAsync(CancellationToken cancellationToken)
    {
        var asset = await ResolveLatestAssetAsync(cancellationToken);
        const string prefix = "OpenSSH-Win64-v";
        const string suffix = ".msi";
        if (!Version.TryParse(asset.Name[prefix.Length..^suffix.Length], out var version))
            throw new InvalidOperationException("Не удалось прочитать версию официального пакета OpenSSH.");
        return version;
    }

    internal async Task<(string Release, string Sha256)> DownloadRecoveryFilesAsync(string stateRoot, string destination,
        CancellationToken cancellationToken, string? expectedRelease = null)
    {
        Report(12, "Проверка GitHub", "Ищем последний официальный выпуск OpenSSH для Windows x64.");
        var asset = await ResolveLatestAssetAsync(cancellationToken, portable: true);
        if (expectedRelease is not null && !asset.TagName.Equals(expectedRelease, StringComparison.Ordinal))
            throw new InvalidOperationException("ZIP и MSI относятся к разным выпускам OpenSSH. Повторите проверку версии.");
        var expectedHash = ParseExpectedSha256(asset.Digest);
        if (expectedHash.Length == 0)
            throw new InvalidOperationException("GitHub не опубликовал SHA-256 пакета OpenSSH. Загрузка остановлена.");
        var cache = Path.Combine(stateRoot, "Cache");
        WindowsProtectedStorage.EnsureDirectory(cache);
        var package = Path.Combine(cache, "OpenSSH-Win64-" + expectedHash + ".zip");
        await DownloadAndVerifyHashAsync(asset, package, expectedHash, cancellationToken);
        using (var input = WindowsProtectedStorage.OpenRead(package))
            WindowsOpenSshRepairPayload.ExtractVerified(input, destination, expectedHash);
        Report(28, "Проверка подписи", "Проверяем подписи файлов OpenSSH из GitHub.");
        var files = Directory.GetFiles(destination).Select(Quote);
        var script = "$ErrorActionPreference='Stop'; foreach($file in @(" + string.Join(",", files) + ")) { " +
            "$signature=Get-AuthenticodeSignature -FilePath $file; " +
            "if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '\\bO=Microsoft Corporation(?:,|$)') " +
            "{ throw ('OpenSSH: invalid publisher or signature: ' + [IO.Path]::GetFileName($file) + ' (' + $signature.Status + ')') } }";
        var checkedFiles = await ProcessRunner.RunPowerShellAsync(script, TimeSpan.FromMinutes(2), cancellationToken);
        ThrowIfFailed(checkedFiles, "Не удалось подтвердить подписи файлов OpenSSH");
        return (asset.TagName, expectedHash);

        static string Quote(string path) => "'" + path.Replace("'", "''", StringComparison.Ordinal) + "'";
    }

    private static async Task<GitHubReleaseAsset> ResolveLatestAssetAsync(CancellationToken cancellationToken, bool portable = false)
    {
        try
        {
            using var response = await HttpClient.GetAsync(ReleasesApi, cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                throw new InvalidOperationException(
                    $"GitHub API вернул {(int)response.StatusCode} {response.ReasonPhrase}.");
            }

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);

            foreach (var release in document.RootElement.EnumerateArray())
            {
                if (release.TryGetProperty("draft", out var draft) && draft.GetBoolean())
                {
                    continue;
                }

                var tagName = release.GetProperty("tag_name").GetString() ?? "неизвестная версия";
                var isPreview = release.TryGetProperty("prerelease", out var prerelease) && prerelease.GetBoolean();
                if (!release.TryGetProperty("assets", out var assets))
                {
                    continue;
                }

                foreach (var asset in assets.EnumerateArray())
                {
                    var name = asset.GetProperty("name").GetString() ?? string.Empty;
                    var matches = portable
                        ? name.Equals("OpenSSH-Win64.zip", StringComparison.OrdinalIgnoreCase)
                        : name.StartsWith("OpenSSH-Win64-v", StringComparison.OrdinalIgnoreCase) &&
                          name.EndsWith(".msi", StringComparison.OrdinalIgnoreCase);
                    if (!matches)
                    {
                        continue;
                    }

                    var url = asset.GetProperty("browser_download_url").GetString();
                    if (string.IsNullOrWhiteSpace(url))
                    {
                        continue;
                    }

                    var digest = asset.TryGetProperty("digest", out var digestProperty) &&
                                 digestProperty.ValueKind == JsonValueKind.String
                        ? digestProperty.GetString() ?? string.Empty
                        : string.Empty;
                    var size = asset.TryGetProperty("size", out var sizeProperty)
                        ? sizeProperty.GetInt64()
                        : 0;

                    return new GitHubReleaseAsset(tagName, isPreview, name, url, digest, size);
                }
            }
        }
        catch (HttpRequestException exception)
        {
            throw new InvalidOperationException(
                "Не удалось подключиться к официальному репозиторию GitHub. Проверьте интернет и повторите.",
                exception);
        }
        catch (TaskCanceledException exception) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("GitHub не ответил за отведённое время.", exception);
        }

        throw new InvalidOperationException(
            "В официальных выпусках PowerShell/Win32-OpenSSH не найден " + (portable ? "Win64 ZIP." : "Win64 MSI."));
    }

    private async Task<string> DownloadAndVerifyHashAsync(
        GitHubReleaseAsset asset,
        string packagePath,
        string expectedHash,
        CancellationToken cancellationToken)
    {
        if (File.Exists(packagePath))
        {
            var cachedHash = await CalculateSha256Async(packagePath, cancellationToken);
            if (expectedHash.Length == 0 || cachedHash.Equals(expectedHash, StringComparison.OrdinalIgnoreCase))
            {
                Report(25, "Загрузка OpenSSH", $"Используем проверенный пакет из кэша. SHA-256: {cachedHash}.",
                    DeploymentMessageLevel.Success);
                return cachedHash;
            }

            File.Delete(packagePath);
        }

        var temporaryPath = packagePath + "." + Guid.NewGuid().ToString("N") + ".download";
        var temporaryCreated = false;
        try
        {
            Report(18, "Загрузка OpenSSH", $"Скачиваем {asset.Name}.");
            using var response = await HttpClient.GetAsync(
                asset.DownloadUrl,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken);
            if (!response.IsSuccessStatusCode)
                throw new InvalidOperationException(
                    $"GitHub не отдал пакет: {(int)response.StatusCode} {response.ReasonPhrase}.");

            var totalBytes = response.Content.Headers.ContentLength ?? asset.Size;
            await using (var source = await response.Content.ReadAsStreamAsync(cancellationToken))
            await using (var destination = WindowsProtectedStorage.CreateFile(
                temporaryPath, FileOptions.Asynchronous | FileOptions.SequentialScan, 81920))
            {
                temporaryCreated = true;
                var buffer = new byte[81920];
                long received = 0;
                long lastReportedHalfMegabyte = -1;
                int read;
                while ((read = await source.ReadAsync(buffer, cancellationToken)) > 0)
                {
                    await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                    received += read;
                    if (totalBytes > 0)
                    {
                        var halfMegabyte = received / (512 * 1024);
                        if (halfMegabyte != lastReportedHalfMegabyte || received == totalBytes)
                        {
                            lastReportedHalfMegabyte = halfMegabyte;
                            var percent = 18 + (int)Math.Min(7, received * 7 / totalBytes);
                            Report(percent, "Загрузка OpenSSH",
                                $"Получено {received / 1024d / 1024d:F1} из {totalBytes / 1024d / 1024d:F1} МБ.");
                        }
                    }
                }
                await destination.FlushAsync(cancellationToken);
            }

            var actualHash = await CalculateSha256Async(temporaryPath, cancellationToken);
            if (expectedHash.Length > 0 && !actualHash.Equals(expectedHash, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException(
                    $"SHA-256 загруженного пакета не совпадает с GitHub. Ожидался {expectedHash}, получен {actualHash}.");

            // A concurrently created destination is a conflict, never an overwrite.
            File.Move(temporaryPath, packagePath, false);
            Report(
                26,
                "Проверка пакета",
                expectedHash.Length > 0
                    ? $"SHA-256 совпал: {actualHash}."
                    : $"SHA-256 рассчитан: {actualHash}. GitHub API не вернул эталон; обязательной остаётся проверка подписи.",
                expectedHash.Length > 0 ? DeploymentMessageLevel.Success : DeploymentMessageLevel.Warning);
            return actualHash;
        }
        finally
        {
            if (temporaryCreated && File.Exists(temporaryPath))
            {
                WindowsProtectedStorage.RequireFile(temporaryPath);
                File.Delete(temporaryPath);
            }
        }
    }

    private static string ParseExpectedSha256(string digest)
    {
        if (string.IsNullOrWhiteSpace(digest))
        {
            return string.Empty;
        }

        const string prefix = "sha256:";
        if (!digest.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return string.Empty;
        }

        var value = digest[prefix.Length..].Trim();
        return value.Length == 64 && value.All(Uri.IsHexDigit)
            ? value.ToUpperInvariant()
            : string.Empty;
    }

    private static async Task<string> CalculateSha256Async(
        string filePath,
        CancellationToken cancellationToken)
    {
        await using var stream = WindowsProtectedStorage.OpenRead(filePath);
        var hash = await SHA256.HashDataAsync(stream, cancellationToken);
        return Convert.ToHexString(hash);
    }

    private static async Task<string> VerifyMicrosoftSignatureAsync(
        string packagePath,
        CancellationToken cancellationToken)
    {
        var escapedPath = packagePath.Replace("'", "''", StringComparison.Ordinal);
        var script =
            $"$signature=Get-AuthenticodeSignature -FilePath '{escapedPath}'; " +
            "if ($signature.Status -ne 'Valid') { throw ('Недействительная цифровая подпись: ' + $signature.Status) }; " +
            "$subject=$signature.SignerCertificate.Subject; " +
            "if ($subject -notmatch 'Microsoft') { throw ('Неожиданный издатель MSI: ' + $subject) }; " +
            "Write-Output $subject";

        var result = await ProcessRunner.RunPowerShellAsync(
            script,
            TimeSpan.FromMinutes(2),
            cancellationToken);
        ThrowIfFailed(result, "Не удалось проверить цифровую подпись MSI");
        return result.StandardOutput.Trim();
    }

    internal async Task StopExistingServiceAsync(
        CancellationToken cancellationToken,
        string action = "перед установкой GitHub MSI.")
    {
        var inspectResult = await ProcessRunner.RunPowerShellAsync(
            QuerySshdServicePowerShell +
            "if ($null -ne $service) { Write-Output ($service.State + '|' + $service.ProcessId + '|' + $service.PathName) }",
            TimeSpan.FromMinutes(1),
            cancellationToken);
        ThrowIfFailed(inspectResult, "Не удалось проверить существующую службу sshd");

        var serviceInfo = inspectResult.StandardOutput.Trim();
        if (serviceInfo.Length == 0 || serviceInfo.StartsWith("Stopped|", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var parts = serviceInfo.Split('|', 3);
        var executablePath = parts.Length == 3 ? parts[2] : string.Empty;
        if (!executablePath.Contains("\\OpenSSH\\sshd.exe", StringComparison.OrdinalIgnoreCase) &&
            !executablePath.Contains("\\OpenSSH-Win64\\sshd.exe", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"Служба sshd указывает на неожиданный файл, поэтому мастер не будет завершать процесс: {executablePath}");
        }

        Report(31, "Остановка старой службы", $"Останавливаем существующий sshd {action}");
        var stopResult = await ProcessRunner.RunPowerShellAsync(
            "$ErrorActionPreference='SilentlyContinue'; " +
            "Set-Service -Name 'sshd' -StartupType Disabled; " +
            "Stop-Service -Name 'sshd' -Force; " +
            "$service=Get-Service -Name 'sshd' -ErrorAction SilentlyContinue; " +
            "if ($null -ne $service) { $service.WaitForStatus('Stopped','00:00:08') }",
            TimeSpan.FromSeconds(15),
            cancellationToken);

        var stateResult = await ProcessRunner.RunPowerShellAsync(
            QuerySshdServicePowerShell +
            "if ($null -ne $service) { Write-Output ($service.State + '|' + $service.ProcessId) }",
            TimeSpan.FromMinutes(1),
            cancellationToken);
        ThrowIfFailed(stateResult, "Не удалось повторно проверить службу sshd");
        var state = stateResult.StandardOutput.Trim();
        if (state.Length == 0 || state.StartsWith("Stopped|", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var stateParts = state.Split('|', 2);
        if (stateParts.Length != 2 || !uint.TryParse(stateParts[1], out var serviceProcessId) || serviceProcessId == 0)
        {
            throw new InvalidOperationException(
                "Служба sshd зависла, но Windows не сообщила PID. Перезагрузите Windows и повторите установку.");
        }

        Report(31, "Остановка старой службы",
            $"Служба не ответила на остановку. Завершаем проверенный процесс sshd PID {serviceProcessId}.",
            DeploymentMessageLevel.Warning);
        var killResult = await ProcessRunner.RunPowerShellAsync(
            "$ErrorActionPreference='Stop'; $deadline=(Get-Date).AddSeconds(12); " +
            "do { " +
            QuerySshdServicePowerShell +
            "if ($null -eq $service -or $service.State -eq 'Stopped') { break }; " +
            "$currentServicePid=[uint32]$service.ProcessId; " +
            "if ($currentServicePid -gt 0) { " +
            "$process=Get-Process -Id $currentServicePid -ErrorAction SilentlyContinue; " +
            "if ($null -ne $process) { Stop-Process -InputObject $process -Force -ErrorAction SilentlyContinue } }; " +
            "Start-Sleep -Milliseconds 500 " +
            "} while ((Get-Date) -lt $deadline); " +
            QuerySshdServicePowerShell +
            "if ($null -ne $service -and $service.State -ne 'Stopped') { " +
            "& sc.exe delete sshd | Out-Null; $deleteCode=$LASTEXITCODE; " +
            "if ($deleteCode -ne 0 -and $deleteCode -ne 1072) { throw ('sc.exe delete sshd: ' + $deleteCode) }; " +
            "throw ('Windows удерживает sshd в состоянии ' + $service.State + '. Служба помечена на удаление. Перезагрузите компьютер и снова запустите этот мастер.') }",
            TimeSpan.FromSeconds(20),
            cancellationToken);
        ThrowIfFailed(killResult, "Не удалось завершить зависший процесс sshd");
    }

    private static async Task EnsureServiceUsesGitHubBuildAsync(
        string sshdPath,
        CancellationToken cancellationToken)
    {
        var servicePath = await ReadServicePathAsync(cancellationToken);
        var expectedDirectory = Path.GetDirectoryName(sshdPath)!;
        if (servicePath.Contains(expectedDirectory, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (servicePath.Length > 0)
        {
            var removeResult = await ProcessRunner.RunPowerShellAsync(
                "$service=Get-Service -Name 'sshd' -ErrorAction SilentlyContinue; " +
                "if ($null -ne $service -and $service.Status -ne 'Stopped') { Stop-Service -Name 'sshd' -Force -ErrorAction Stop }; " +
                "& sc.exe delete sshd | Out-Null; " +
                "if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1060) { throw ('sc.exe delete sshd: ' + $LASTEXITCODE) }",
                TimeSpan.FromMinutes(1),
                cancellationToken);
            ThrowIfFailed(removeResult, "Не удалось удалить старую регистрацию службы sshd");
            await Task.Delay(1500, cancellationToken);
        }

        var installScript = Path.Combine(expectedDirectory, "install-sshd.ps1");
        if (!File.Exists(installScript))
        {
            throw new FileNotFoundException("Не найден официальный install-sshd.ps1.", installScript);
        }

        var installResult = await ProcessRunner.RunAsync(
            "powershell.exe",
            new[]
            {
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                installScript
            },
            TimeSpan.FromMinutes(2),
            cancellationToken);
        ThrowIfFailed(installResult, "Не удалось зарегистрировать службу GitHub OpenSSH");

        servicePath = await ReadServicePathAsync(cancellationToken);
        if (!servicePath.Contains(expectedDirectory, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"Служба sshd зарегистрирована не из GitHub-каталога. Текущий путь: {servicePath}");
        }
    }

    private static async Task<string> ReadServicePathAsync(CancellationToken cancellationToken)
    {
        var result = await ProcessRunner.RunPowerShellAsync(
            QuerySshdServicePowerShell +
            "if ($null -ne $service) { Write-Output $service.PathName }",
            TimeSpan.FromMinutes(1),
            cancellationToken);
        ThrowIfFailed(result, "Не удалось проверить регистрацию службы sshd");
        return result.StandardOutput.Trim();
    }

    private static string FindGitHubExecutable(string fileName)
    {
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var candidates = new[]
        {
            Path.Combine(programFiles, "OpenSSH", fileName),
            Path.Combine(programFiles, "OpenSSH-Win64", fileName)
        };

        return candidates.FirstOrDefault(File.Exists)
            ?? throw new FileNotFoundException(
                $"После MSI-установки не найден {fileName} в каталоге Program Files.");
    }

    private static HttpClient CreateHttpClient()
    {
        var handler = new HttpClientHandler
        {
            AutomaticDecompression = DecompressionMethods.All
        };
        var client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromMinutes(12)
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("Fagomson-SSH-Server-Deploy/0.3");
        client.DefaultRequestHeaders.Accept.Add(
            new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        client.DefaultRequestHeaders.Add("X-GitHub-Api-Version", "2022-11-28");
        return client;
    }

    private static void ThrowIfFailed(ProcessResult result, string message)
    {
        if (result.ExitCode != 0)
        {
            var details = result.CombinedOutput;
            throw new InvalidOperationException(
                details.Length == 0 ? message : $"{message}.{Environment.NewLine}{details}");
        }
    }

    private void Report(
        int percent,
        string step,
        string message,
        DeploymentMessageLevel level = DeploymentMessageLevel.Information)
    {
        _progress.Report(new DeploymentProgress(percent, step, message, level));
    }

    private sealed record GitHubReleaseAsset(
        string TagName,
        bool IsPreview,
        string Name,
        string DownloadUrl,
        string Digest,
        long Size);
}
