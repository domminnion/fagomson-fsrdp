using System.Net;
using System.Net.Sockets;
using Fagomson.RdpOverSsh.Models;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace Fagomson.RdpOverSsh.Services;

public sealed class SshCommandExecutionResult
{
    public SshCommandExecutionResult(string output,string error,int exitStatus)
    {
        Output=output??"";Error=error??"";ExitStatus=exitStatus;
    }

    public string Output { get; }
    public string Error { get; }
    public int ExitStatus { get; }
    public bool Success => ExitStatus==0;
}

public sealed partial class SshTunnelService : IDisposable
{
    private SshClient? _client;
    private OpenSshCapabilities _capabilities = OpenSshCapabilities.Disconnected;
    internal string? AuthenticatedUser => _client?.ConnectionInfo.Username;
    // ConnectAttemptAsync supplies exactly one authentication method for this connection.
    internal string? SessionAuthenticationMethod => _client?.ConnectionInfo.AuthenticationMethods.SingleOrDefault()?.Name;
    internal int? ConnectedSshPort => _client?.ConnectionInfo.Port;
    internal OpenSshCapabilities Capabilities => IsConnected ? _capabilities : OpenSshCapabilities.Disconnected;
    private ForwardedPortLocal? _forwardedPort;
    private ConnectionProfile? _currentProfile;
    private IPAddress? _currentEndpoint;
    private bool _usesCompatibilityEncryption;
    private readonly KnownHostStore _knownHosts = new KnownHostStore();
    private HostKeyCheckResult? _pendingChangedHostKey;
    // A headless caller may require explicit trust. Changed known keys are never bypassed.
    internal Func<HostKeyCheckResult, bool>? HostKeyPolicy { get; set; }
    internal VerifiedSshKey? RejectedKey { get; private set; }
    internal SshImplementation RejectingServer { get; private set; }

    public Task<int> ConnectAsync(ConnectionProfile profile, IPAddress endpoint, Action<string> log, CancellationToken token)
        => ConnectAsync(profile, endpoint, log, token, null);

    internal async Task<int> ConnectAsync(ConnectionProfile profile, IPAddress endpoint, Action<string> log, CancellationToken token, VerifiedSshKey? expected)
    {
        await StopAsync();
        RejectedKey = null;
        Interlocked.Exchange(ref _pendingChangedHostKey,null);
        try
        {
            return await ConnectAttemptAsync(profile, endpoint, log, token, false, expected);
        }
        catch (Exception ex) when (IsMacError(ex))
        {
            log("Повторяем подключение к тому же IP в совместимом режиме AES-GCM…");
            await StopAsync();
            return await ConnectAttemptAsync(profile, endpoint, log, token, true, expected);
        }
    }

    private async Task<int> ConnectAttemptAsync(ConnectionProfile profile, IPAddress endpoint, Action<string> log, CancellationToken token, bool compatibilityEncryption, VerifiedSshKey? expected)
    {
        var auth = CreateAuthenticationMethod(profile);
        var key = auth as TrackedPublicKey;
        if (expected != null && key?.Fingerprint != expected.Fingerprint)
            throw new InvalidDataException(ServerMaintenanceService.Text("Файл выбранного ключа изменился.", "The selected key file has changed."));
        var effectiveTimeout = GetEffectiveSshTimeoutSeconds(profile.SshTimeoutSeconds, Environment.OSVersion.Version, profile.Authentication);
        var connection = new ConnectionInfo(endpoint.ToString(), profile.SshPort, profile.Username, auth) { Timeout = TimeSpan.FromSeconds(effectiveTimeout) };
        if (compatibilityEncryption) ConfigureAesGcmCompatibility(connection);
        var client = new SshClient(connection) { KeepAliveInterval = TimeSpan.FromSeconds(15) };
        var knownHostIdentity=EndpointAddressList.GetPrimary(profile.SshHost);
        HostKeyCheckResult? changedHostKey=null;
        HostKeyCheckResult? addedHostKey=null;
        HostKeyCheckResult? acceptedHost=null;
        client.HostKeyReceived += delegate(object? sender, Renci.SshNet.Common.HostKeyEventArgs e)
        {
            var result = _knownHosts.Check(knownHostIdentity, profile.SshPort, e.HostKeyName, e.HostKey);
            e.CanTrust = result.Decision != HostKeyDecision.Changed && (HostKeyPolicy?.Invoke(result) ?? true);
            if (expected != null)
                e.CanTrust &= result.Decision == HostKeyDecision.Trusted &&
                    expected.SameServer(VerifiedSshKey.From(profile, result, expected.Fingerprint));
            if (e.CanTrust) acceptedHost=result;
            if (result.Decision == HostKeyDecision.Added) addedHostKey=result;
            if (result.Decision == HostKeyDecision.Changed){changedHostKey=result;Interlocked.Exchange(ref _pendingChangedHostKey,result);log("ОПАСНО: ключ SSH-сервера изменился. Подключение отклонено до подтверждения пользователя.");}
        };
        lock(_cleanupGate)_client = client;
        if (effectiveTimeout != profile.SshTimeoutSeconds)
            log(string.Format(System.Globalization.CultureInfo.CurrentCulture,
                LocalizationService.Translate("Для ожидания SSH используется минимум {0} сек. вместо {1} сек.; быстрый ответ обрабатывается сразу."), effectiveTimeout, profile.SshTimeoutSeconds));
        log((compatibilityEncryption ? "Повтор SSH (совместимый режим): " : "Попытка SSH: ") + endpoint + ":" + profile.SshPort);
        try
        {
            await Task.Run(() => client.Connect(), token);
            token.ThrowIfCancellationRequested();
            if (expected != null && key?.Result != AuthenticationResult.Success)
                throw new SshAuthenticationException(ServerMaintenanceService.Text("Вход по выбранному ключу не подтверждён.", "Sign-in with the selected key was not confirmed."));
            if(addedHostKey!=null){_knownHosts.Remember(addedHostKey);log("Сохранён ключ SSH-сервера " + knownHostIdentity + " (" + addedHostKey.PresentedAlgorithm + ").");}
            if (acceptedHost != null && key?.Result == AuthenticationResult.Success)
                VerifiedSshKey.From(profile, acceptedHost, key.Fingerprint).Remember();
            log("Согласованы SSH-алгоритмы" + FormatAlgorithms(connection) + ".");
            _currentProfile = profile; _currentEndpoint = endpoint;
            await IdentifyRouterOsAsync(client, profile, log, token);
            lock (_cleanupGate)
            {
                if (!ReferenceEquals(client, _client)) throw new OperationCanceledException();
                _capabilities = new OpenSshCapabilities(OpenSshCapabilities.Identify(connection.ServerVersion, IsRouterOs));
            }
            var localPort = 0;
            if (profile.RdpEnabled && !IsRouterOs)
            {
                if (string.IsNullOrWhiteSpace(profile.DestinationHost) || profile.DestinationPort <= 0 || profile.DestinationPort > 65535)
                    throw new InvalidOperationException("Параметры RDP-туннеля не заполнены.");
                localPort=await EnsureRdpTunnelAsync(log,token);
            }
            _currentProfile = profile; _currentEndpoint = endpoint; _usesCompatibilityEncryption = compatibilityEncryption;
            return localPort;
        }
        catch (Exception ex)
        {
            if (IsMacError(ex)) log("Ошибка целостности SSH-пакета" + FormatAlgorithms(connection) + ".");
            await StopAsync();
            if(changedHostKey!=null)throw new HostKeyChangedException(changedHostKey,ex);
            if (ex is SshAuthenticationException && acceptedHost?.Decision == HostKeyDecision.Trusted &&
                key?.Result == AuthenticationResult.Failure)
            {
                RejectedKey = VerifiedSshKey.From(profile, acceptedHost, key.Fingerprint);
                RejectingServer = OpenSshCapabilities.Identify(connection.ServerVersion, false);
            }
            throw;
        }
    }

    public void TrustChangedHostKey(HostKeyChangedException exception)
    {
        _knownHosts.TrustChanged(exception.Change);
    }

    public void TrustChangedHostKey(HostKeyCheckResult change)
    {
        _knownHosts.TrustChanged(change);
    }

    public HostKeyCheckResult? TakePendingChangedHostKey()
    {
        return Interlocked.Exchange(ref _pendingChangedHostKey,null);
    }

    public Task StopAsync()
    {
        lock(_cleanupGate)
        {
            var profileId=_currentProfile?.Id;var endpoint=_currentEndpoint;
            _capabilities = OpenSshCapabilities.Disconnected;
            RouterOsInformation = null;
            var forwarded = _forwardedPort; _forwardedPort = null;
            var client = _client; _client = null; _currentProfile = null; _currentEndpoint = null; _usesCompatibilityEncryption = false;
            if(client==null&&forwarded==null)return _stopTask;
            return _stopTask=StopTransportAsync(_stopTask,client,forwarded,profileId,endpoint);
        }
    }

    public bool IsConnected { get { var client=_client;try{return client!=null&&client.IsConnected;}catch(ObjectDisposedException){return false;} } }
    public IPAddress? CurrentEndpoint { get { return _currentEndpoint; } }

    public bool UsesConnectionSettings(ConnectionProfile profile)
    {
        return IsConnected && _currentProfile != null && HaveSameConnectionSettings(_currentProfile, profile);
    }

    internal bool IsConnectedToSshAccount(ConnectionProfile profile)
    {
        return IsConnected && _currentProfile != null && SameSshAccount(_currentProfile, profile);
    }

    private static bool SameSshAccount(ConnectionProfile left, ConnectionProfile right)
    {
        return string.Equals(NormalizeHostList(left.SshHost), NormalizeHostList(right.SshHost), StringComparison.OrdinalIgnoreCase) &&
               left.SshPort == right.SshPort &&
               string.Equals(left.Username, right.Username, StringComparison.Ordinal);
    }

    internal static bool HaveSameConnectionSettings(ConnectionProfile left, ConnectionProfile right)
    {
        return SameSshAccount(left, right) &&
               left.Authentication == right.Authentication &&
               string.Equals(left.PrivateKeyPath, right.PrivateKeyPath, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(left.PrivateKeyPassphrase, right.PrivateKeyPassphrase, StringComparison.Ordinal) &&
               HaveSameSshPassword(left, right) &&
               left.RdpEnabled == right.RdpEnabled &&
               string.Equals(left.DestinationHost, right.DestinationHost, StringComparison.OrdinalIgnoreCase) &&
               left.DestinationPort == right.DestinationPort &&
               left.LocalPort == right.LocalPort;
    }

    private static bool HaveSameSshPassword(ConnectionProfile left, ConnectionProfile right)
    {
        if (!string.Equals(left.SshPassword, right.SshPassword, StringComparison.Ordinal)) return false;
        // Saving the same password again produces different encrypted bytes.
        if (left.Authentication == AuthenticationMode.Password && !string.IsNullOrEmpty(left.SshPassword)) return true;
        return string.Equals(left.ProtectedSshPassword, right.ProtectedSshPassword, StringComparison.Ordinal) &&
               string.Equals(left.PortableProtectedSshPassword, right.PortableProtectedSshPassword, StringComparison.Ordinal);
    }

    private static string NormalizeHostList(string value)
    {
        try{return EndpointAddressList.Normalize(value);}catch{return (value??"").Trim();}
    }

    public ShellStream CreateTerminal()
    {
        if (_client == null || !_client.IsConnected) throw new InvalidOperationException("Сначала подключитесь к серверу.");
        var modes = new Dictionary<TerminalModes, uint>
        {
            { TerminalModes.VINTR, 3 }, { TerminalModes.VERASE, 127 },
            { TerminalModes.ICRNL, 1 }, { TerminalModes.OPOST, 1 }, { TerminalModes.ONLCR, 1 },
            { TerminalModes.ISIG, 1 }, { TerminalModes.ICANON, 1 },
            { TerminalModes.ECHO, 1 }, { TerminalModes.ECHOE, 1 }, { TerminalModes.ECHOK, 1 },
            { TerminalModes.IUTF8, 1 }
        };
        return _client.CreateShellStream("xterm-256color", 100, 30, 900, 600, 16384, modes);
    }

    public Task<SftpClient> CreateSftpClientAsync(Action<string> log, CancellationToken token) =>
        CreateSftpClientAsync(log, token, minimumConnectSeconds: 0);

    internal async Task<SftpClient> CreateSftpClientAsync(Action<string> log, CancellationToken token, int minimumConnectSeconds)
    {
        var profile = _currentProfile; var endpoint = _currentEndpoint;
        if (profile == null || endpoint == null || !IsConnected) throw new InvalidOperationException("Сначала подключитесь к серверу.");
        var effectiveTimeout = GetEffectiveSshTimeoutSeconds(profile.SshTimeoutSeconds, Environment.OSVersion.Version, profile.Authentication);
        var connectTimeout = TimeSpan.FromSeconds(Math.Max(effectiveTimeout, minimumConnectSeconds));
        var info = new ConnectionInfo(endpoint.ToString(), profile.SshPort, profile.Username, CreateAuthenticationMethod(profile)) { Timeout = connectTimeout };
        if (_usesCompatibilityEncryption) ConfigureAesGcmCompatibility(info);
        var sftp = new SftpClient(info);
        if (minimumConnectSeconds > 0) sftp.OperationTimeout = connectTimeout;
        sftp.HostKeyReceived += delegate(object? sender, HostKeyEventArgs e)
        {
            var result = _knownHosts.Check(EndpointAddressList.GetPrimary(profile.SshHost), profile.SshPort, e.HostKeyName, e.HostKey);
            e.CanTrust = result.Decision != HostKeyDecision.Changed && (HostKeyPolicy?.Invoke(result) ?? true);
            if (e.CanTrust && result.Decision == HostKeyDecision.Added) _knownHosts.Remember(result);
        };
        try
        {
            using var cancellation = token.Register(() =>
                Task.Run(() => { try { sftp.Dispose(); } catch { } }));
            await Task.Run(() => sftp.Connect(), token);
            token.ThrowIfCancellationRequested();
            log("SFTP подключён через " + endpoint + "."); return sftp;
        }
        catch
        {
            try { sftp.Dispose(); } catch { }
            throw;
        }
    }

    public async Task<SshCommandExecutionResult> ExecuteCommandAsync(string commandText,TimeSpan timeout,CancellationToken token)
    {
        return await ClientDiagnostics.CommandAsync(commandText,timeout,false,_currentEndpoint?.ToString()??"",GetHashCode(),false,async ()=>
        {
        var client=_client;
        if(client==null||!client.IsConnected)throw new InvalidOperationException("SSH-сессия не подключена.");
        return await ExecuteOwnedCommandAsync(client,commandText,null,timeout,token);
        });
    }

    public async Task<SshCommandExecutionResult> ExecuteCommandAsync(string commandText,string standardInput,TimeSpan timeout,CancellationToken token)
    {
        return await ClientDiagnostics.CommandAsync(commandText,timeout,true,_currentEndpoint?.ToString()??"",GetHashCode(),false,async ()=>
        {
        var client=_client;
        if(client==null||!client.IsConnected)throw new InvalidOperationException("SSH-сессия не подключена.");
        return await ExecuteOwnedCommandAsync(client,commandText,standardInput,timeout,token);
        });
    }

    public Task<SshCommandExecutionResult> ExecuteWithAuthenticationAsync(ConnectionProfile profile,string commandText,TimeSpan timeout,Action<string> log,CancellationToken token,bool requireOpenSsh=false)
        => ExecuteWithAuthenticationAsync(profile, commandText, timeout, log, token, requireOpenSsh, null);

    internal async Task<SshCommandExecutionResult> ExecuteWithAuthenticationAsync(ConnectionProfile profile,
        string commandText, TimeSpan timeout, Action<string> log, CancellationToken token,
        bool requireOpenSsh, TimeSpan? responseTimeout)
    {
        return await ClientDiagnostics.CommandAsync(commandText,timeout,false,_currentEndpoint?.ToString()??"",GetHashCode(),true,async ()=>
        {
        using(var client=CreateStandaloneClient(profile,log))
        {
            await Task.Run(()=>client.Connect(),token);token.ThrowIfCancellationRequested();
            if (requireOpenSsh) new OpenSshCapabilities(OpenSshCapabilities.Identify(client.ConnectionInfo.ServerVersion, false)).Require();
            if (responseTimeout.HasValue) client.ConnectionInfo.Timeout = responseTimeout.Value;
            return await ExecuteOwnedCommandAsync(client,commandText,null,timeout,token);
        }
        });
    }

    // Keep all command blocks on the same independently authenticated connection.
    internal async Task<T> ExecuteBatchWithAuthenticationAsync<T>(ConnectionProfile profile,Func<Func<string,TimeSpan,CancellationToken,Task<SshCommandExecutionResult>>,Task<T>> operation,Action<string> log,CancellationToken token,TimeSpan? responseTimeout=null)
    {
        using(var client=CreateStandaloneClient(profile,log))
        {
            await Task.Run(()=>client.Connect(),token);token.ThrowIfCancellationRequested();
            new OpenSshCapabilities(OpenSshCapabilities.Identify(client.ConnectionInfo.ServerVersion, false)).Require();
            if (responseTimeout.HasValue) client.ConnectionInfo.Timeout = responseTimeout.Value;
            return await operation(async (commandText,timeout,commandToken)=>
            {
                return await ClientDiagnostics.CommandAsync(commandText,timeout,false,_currentEndpoint?.ToString()??"",GetHashCode(),true,async ()=>
                {
                commandToken.ThrowIfCancellationRequested();
                return await ExecuteOwnedCommandAsync(client,commandText,null,timeout,commandToken);
                });
            });
        }
    }

    internal async Task<T> ExecuteAccessCommandsAsync<T>(
        TimeSpan responseTimeout,
        Func<Func<string, string?, TimeSpan, CancellationToken, Task<SshCommandExecutionResult>>, Task<T>> operation,
        Action<string> log, CancellationToken token)
    {
        var client = _client;
        var profile = _currentProfile;
        if (client == null || profile == null || !client.IsConnected)
            throw new InvalidOperationException("SSH-сессия не подключена.");
        if (client.ConnectionInfo.Timeout == responseTimeout)
            return await ExecuteAsync(client);

        // SSH.NET uses ConnectionInfo.Timeout while opening an exec channel and
        // waiting for its acknowledgement, before CommandTimeout takes effect.
        // Use a separate transport so changing it cannot affect RDP or terminal channels.
        using var accessClient = CreateStandaloneClient(profile, log);
        await Task.Run(() => accessClient.Connect(), token);
        token.ThrowIfCancellationRequested();
        if (!string.Equals(client.ConnectionInfo.ServerVersion, accessClient.ConnectionInfo.ServerVersion, StringComparison.Ordinal))
            throw new InvalidOperationException(ServerMaintenanceService.Text(
                "SSH-сервер изменился. Подключите профиль заново.", "The SSH server has changed. Reconnect the profile."));
        accessClient.ConnectionInfo.Timeout = responseTimeout;
        return await ExecuteAsync(accessClient);

        Task<T> ExecuteAsync(SshClient commandClient) => operation((command, input, timeout, commandToken) =>
        {
            if (!ReferenceEquals(client, _client) || !client.IsConnected)
                throw new InvalidOperationException("SSH-сессия не подключена.");
            return ClientDiagnostics.CommandAsync(command, timeout, input != null, _currentEndpoint?.ToString() ?? "",
                GetHashCode(), !ReferenceEquals(client, commandClient),
                () => ExecuteOwnedCommandAsync(commandClient, command, input, timeout, commandToken));
        });
    }

    private static Task<SshCommandExecutionResult> ExecuteOwnedCommandAsync(
        SshClient client,string commandText,string? standardInput,TimeSpan timeout,CancellationToken token)
    {
        // Channel startup and stdin writes can block. Keep them off the UI thread,
        // but never cancel the scheduled observer after a command has started.
        return Task.Run(async () =>
        {
            token.ThrowIfCancellationRequested();
            using(var command=client.CreateCommand(commandText))
            {
                command.CommandTimeout=timeout;
                Task? execution=null;
                try
                {
                    execution=command.ExecuteAsync(token);
                    if(standardInput!=null)
                    {
                        using(var input=command.CreateInputStream())
                        using(var writer=new System.IO.StreamWriter(input,new System.Text.UTF8Encoding(false),1024,false))
                        {
                            writer.Write(standardInput);
                            writer.Flush();
                        }
                    }
                    await execution.ConfigureAwait(false);
                    token.ThrowIfCancellationRequested();
                    return new SshCommandExecutionResult(command.Result,command.Error,command.ExitStatus??-1);
                }
                catch
                {
                    // Startup or stdin can fail before normal awaiting. Complete
                    // this command only; do not disconnect or retry the session.
                    if(execution==null||!execution.IsCompleted)
                    {
                        try { command.CancelAsync(millisecondsTimeout:0); }
                        catch(Exception cleanupError) { ClientDiagnostics.Failure("ssh.command.cancel",cleanupError); }
                    }
                    if(execution!=null)
                    {
                        try { await execution.ConfigureAwait(false); }
                        catch(Exception completionError) { ClientDiagnostics.Failure("ssh.command.completion",completionError); }
                    }
                    throw;
                }
            }
        });
    }

    public async Task VerifyAuthenticationAsync(ConnectionProfile profile,Action<string> log,CancellationToken token)
    {
        HostKeyCheckResult? acceptedHost = null;
        using(var client=CreateStandaloneClient(profile,log,onTrusted:host => acceptedHost = host))
        {
            await Task.Run(()=>client.Connect(),token);token.ThrowIfCancellationRequested();
            if (client.ConnectionInfo.AuthenticationMethods.Single() is TrackedPublicKey key)
            {
                if (key.Result != AuthenticationResult.Success || acceptedHost == null)
                    throw new SshAuthenticationException(ServerMaintenanceService.Text("Вход по ключу не подтверждён.", "Key sign-in was not confirmed."));
                VerifiedSshKey.From(profile, acceptedHost, key.Fingerprint).Remember();
            }
            client.Disconnect();
        }
    }

    // SSH.NET negotiates with "none" before invoking the selected authentication method.
    private sealed class PasswordProbeMethod(string username, string password) : PasswordAuthenticationMethod(username, password)
    {
        internal bool Started { get; private set; }
        internal AuthenticationResult? Result { get; private set; }

        public override AuthenticationResult Authenticate(Session session)
        {
            if (Started) throw new InvalidOperationException(ServerMaintenanceService.Text(
                "Сервер запросил дополнительную аутентификацию после пароля.", "The server requested further authentication after the password."));
            Started = true;
            var result = base.Authenticate(session);
            Result = result;
            return result;
        }
    }

    internal async Task<bool> TryVerifyOfferedPasswordAsync(ConnectionProfile profile, Action<string> log, CancellationToken token)
    {
        using var method = new PasswordProbeMethod(profile.Username, profile.SshPassword);
        using var client = CreateStandaloneClient(profile, log, method);
        try { await Task.Run(() => client.Connect(), token); }
        catch (SshAuthenticationException) when (!method.Started) { return false; }
        catch (SshAuthenticationException error) when (method.Result == AuthenticationResult.Failure)
        {
            throw new SshPasswordRejectedException(error);
        }
        token.ThrowIfCancellationRequested();
        if (method.Result != AuthenticationResult.Success) throw new InvalidOperationException(ServerMaintenanceService.Text(
            "Сервер не подтвердил отдельный вход по паролю.", "The server did not confirm independent password sign-in."));
        return true;
    }

    public async Task<bool> CheckAliveAsync(CancellationToken token)
    {
        if(!IsConnected)return false;
        try
        {
            var result=await ExecuteCommandAsync(IsRouterOs ? ":put \"FSRDP_HEALTH\"" : "echo FSRDP_HEALTH",TimeSpan.FromSeconds(6),token);
            return result.Success&&result.Output.IndexOf("FSRDP_HEALTH",StringComparison.Ordinal)>=0;
        }
        catch{return false;}
    }

    public async Task<bool> ProbeRdpAsync(int localPort,TimeSpan timeout,CancellationToken token)
    {
        if (IsRouterOs) return false;
        using var trace=ClientDiagnostics.Begin("rdp.probe","transport",GetHashCode(),"local_port",localPort,"timeout_ms",timeout.TotalMilliseconds);
        if(!IsRdpTunnelActive(localPort))return false;
        if(timeout<=TimeSpan.Zero)timeout=TimeSpan.FromSeconds(3);
        using(var timeoutCts=CancellationTokenSource.CreateLinkedTokenSource(token))
        using(var client=new TcpClient(AddressFamily.InterNetwork))
        using(var cancellation=timeoutCts.Token.Register(()=>{try{client.Close();}catch{}}))
        {
            timeoutCts.CancelAfter(timeout);
            try
            {
                var connectTask=client.ConnectAsync(IPAddress.Loopback,localPort);
                var completed=await Task.WhenAny(connectTask,Task.Delay(timeout,timeoutCts.Token));
                if(!ReferenceEquals(completed,connectTask)){trace.Note("tcp-timeout");token.ThrowIfCancellationRequested();return false;}
                await connectTask;timeoutCts.Token.ThrowIfCancellationRequested();client.NoDelay=true;
                trace.Note("tcp-connected");
                var request=new byte[]{0x03,0x00,0x00,0x13,0x0e,0xe0,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x08,0x00,0x03,0x00,0x00,0x00};
                using(var stream=client.GetStream())
                {
                    await stream.WriteAsync(request,0,request.Length,timeoutCts.Token);
                    await stream.FlushAsync(timeoutCts.Token);
                    var header=new byte[4];var received=0;
                    while(received<header.Length)
                    {
                        var count=await stream.ReadAsync(header,received,header.Length-received,timeoutCts.Token);
                        if(count==0){trace.Note("eof","header_bytes",received);return false;}
                        received+=count;
                    }
                    var packetLength=(header[2]<<8)|header[3];
                    var valid=header[0]==0x03&&header[1]==0x00&&packetLength>=11;
                    trace.Note("protocol-response","header",BitConverter.ToString(header),"packet_length",packetLength,"valid",valid);
                    return valid&&IsRdpTunnelActive(localPort);
                }
            }
            catch(OperationCanceledException ex){trace.Failure(ex);if(token.IsCancellationRequested)throw;return false;}
            catch(SocketException ex){trace.Failure(ex);token.ThrowIfCancellationRequested();return false;}
            catch(IOException ex){trace.Failure(ex);token.ThrowIfCancellationRequested();return false;}
            catch(ObjectDisposedException ex){trace.Failure(ex);token.ThrowIfCancellationRequested();return false;}
        }
    }

    private SshClient CreateStandaloneClient(ConnectionProfile profile,Action<string> log,AuthenticationMethod? method=null,Action<HostKeyCheckResult>? onTrusted=null)
    {
        var endpoint=_currentEndpoint??throw new InvalidOperationException("Неизвестен IP текущего SSH-сервера.");
        var effectiveTimeout=GetEffectiveSshTimeoutSeconds(profile.SshTimeoutSeconds,Environment.OSVersion.Version,profile.Authentication);
        var info=new ConnectionInfo(endpoint.ToString(),profile.SshPort,profile.Username,method??CreateAuthenticationMethod(profile)){Timeout=TimeSpan.FromSeconds(effectiveTimeout)};
        if(_usesCompatibilityEncryption)ConfigureAesGcmCompatibility(info);
        var client=new SshClient(info){KeepAliveInterval=TimeSpan.FromSeconds(15)};
        client.HostKeyReceived+=delegate(object? sender,HostKeyEventArgs e)
        {
            var result=_knownHosts.Check(EndpointAddressList.GetPrimary(profile.SshHost),profile.SshPort,e.HostKeyName,e.HostKey);
            e.CanTrust=result.Decision!=HostKeyDecision.Changed && (HostKeyPolicy?.Invoke(result) ?? true);
            if(e.CanTrust)onTrusted?.Invoke(result);
            if(e.CanTrust && result.Decision==HostKeyDecision.Added)_knownHosts.Remember(result);
            if(result.Decision==HostKeyDecision.Changed)log("ОПАСНО: ключ SSH-сервера изменился. Проверочное подключение отклонено.");
        };
        return client;
    }

    private static int FindFreeTcpPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port; listener.Stop(); return port;
    }

    internal static int GetEffectiveSshTimeoutSeconds(int configuredSeconds, Version osVersion,
        AuthenticationMode authentication = AuthenticationMode.PrivateKeyFile)
    {
        var value = Math.Max(1, configuredSeconds);
        // Password rejections can be delayed by the server. A two-second wait can
        // expire before a real rejection arrives; this never retries credentials.
        var minimumRequired = authentication == AuthenticationMode.Password ||
            (osVersion.Major == 6 && osVersion.Minor == 1);
        return minimumRequired ? Math.Max(8, value) : value;
    }

    internal static void ConfigureAesGcmCompatibility(ConnectionInfo connection)
    {
        var allowed = new HashSet<string>(new[] { "aes128-gcm@openssh.com", "aes256-gcm@openssh.com" }, StringComparer.Ordinal);
        foreach (var name in connection.Encryptions.Keys.Where(x => !allowed.Contains(x)).ToArray()) connection.Encryptions.Remove(name);
    }

    internal static bool IsMacError(Exception exception)
    {
        for (var current = exception; current != null; current = current.InnerException)
            if (current is SshConnectionException connection && (connection.DisconnectReason == Renci.SshNet.Messages.Transport.DisconnectReason.MacError || connection.Message.IndexOf("MAC error", StringComparison.OrdinalIgnoreCase) >= 0)) return true;
        return false;
    }

    internal static bool IsCredentialFailure(Exception exception)
    {
        for (var current = exception; current != null; current = current.InnerException)
        {
            if (current is SshAuthenticationException || current is FileNotFoundException) return true;
            if (current is InvalidOperationException &&
                (current.Message.IndexOf("парол", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 current.Message.IndexOf("ключ", StringComparison.OrdinalIgnoreCase) >= 0)) return true;
        }
        return false;
    }

    internal static AuthenticationMethod CreateAuthenticationMethod(ConnectionProfile profile)
    {
        if (profile.Authentication == AuthenticationMode.Password)
        {
            var password = profile.SshPassword;
            if (string.IsNullOrEmpty(password)) password = CredentialProtector.UnprotectSshPassword(profile.ProtectedSshPassword);
            if (string.IsNullOrEmpty(password))
                password = CredentialProtector.UnprotectPortableSshPasswordCurrent(
                    profile.PortableProtectedSshPassword, profile.PortableCredentialKeyId);
            if (string.IsNullOrEmpty(password))
                throw new InvalidOperationException("Введите пароль SSH для выбранного профиля.");
            profile.SshPassword = password;
            return new PasswordAuthenticationMethod(profile.Username, password);
        }

        var keyPath = PortableStorage.ResolvePath(profile.PrivateKeyPath);
        if (string.IsNullOrWhiteSpace(keyPath) || !File.Exists(keyPath))
            throw new FileNotFoundException("Файл закрытого SSH-ключа не найден.", keyPath);
        try
        {
            var key = string.IsNullOrEmpty(profile.PrivateKeyPassphrase)
                ? new PrivateKeyFile(keyPath)
                : new PrivateKeyFile(keyPath, profile.PrivateKeyPassphrase);
            return new TrackedPublicKey(profile.Username, key);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException("Не удалось открыть ключ. Проверьте формат и парольную фразу.", ex);
        }
    }

    private sealed class TrackedPublicKey(string username, PrivateKeyFile key) : PrivateKeyAuthenticationMethod(username, key)
    {
        internal string Fingerprint { get; } = SshLocalKeyService.ComputeFingerprint(key.HostKeyAlgorithms.First().Data);
        internal AuthenticationResult? Result { get; private set; }

        public override AuthenticationResult Authenticate(Session session)
        {
            var result = base.Authenticate(session);
            Result = result;
            return result;
        }
    }

    private static string FormatAlgorithms(ConnectionInfo? connection)
    {
        if (connection == null) return string.Empty;
        var encryption = FirstNotEmpty(connection.CurrentServerEncryption, connection.CurrentClientEncryption);
        var mac = FirstNotEmpty(connection.CurrentServerHmacAlgorithm, connection.CurrentClientHmacAlgorithm);
        var parts = new List<string>();
        if (!string.IsNullOrWhiteSpace(connection.CurrentKeyExchangeAlgorithm)) parts.Add((LocalizationService.IsEnglish ? "key exchange " : "обмен ") + connection.CurrentKeyExchangeAlgorithm);
        if (!string.IsNullOrWhiteSpace(connection.CurrentHostKeyAlgorithm)) parts.Add((LocalizationService.IsEnglish ? "host key " : "ключ ") + connection.CurrentHostKeyAlgorithm);
        if (!string.IsNullOrWhiteSpace(encryption)) parts.Add((LocalizationService.IsEnglish ? "cipher " : "шифр ") + encryption);
        if (!string.IsNullOrWhiteSpace(mac)) parts.Add("MAC " + mac);
        return parts.Count == 0 ? string.Empty : ": " + string.Join(", ", parts);
    }

    private static string FirstNotEmpty(string? first, string? second)
    {
        return !string.IsNullOrWhiteSpace(first) ? first! : second ?? string.Empty;
    }

    public void Dispose() { StopAsync().GetAwaiter().GetResult(); }
}
