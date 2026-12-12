using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;

namespace Fagomson.RdpOverSsh.Services;

internal sealed class IsolatedRdpSession
{
    private static readonly ConcurrentDictionary<string,IsolatedRdpSession> Owned=new ConcurrentDictionary<string,IsolatedRdpSession>();
    private readonly string _id=Guid.NewGuid().ToString("N");
    private readonly TaskCompletionSource<bool> _exited=new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource<bool> _started=new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly object _closeGate=new object();
    private readonly SemaphoreSlim _presentationReady=new SemaphoreSlim(0,1);
    private readonly string _profileId;
    private Process? _process;
    private NamedPipeServerStream? _pipe;
    private RdpProcessChannel? _channel;
    private Timer? _watchdog;
    private RdpProcessMessage? _presentation;
    private Task? _closeTask;
    private long _lastPulse=Stopwatch.GetTimestamp();
    private long _closeStarted;
    private int _killRequested;
    private int _expectedClose;
    private int _live;
    private int _ending;
    private int _focusPending;
    private int _childPid;
    private int _ready;
    internal event Action<RdpProcessMessage>? Message;
    internal event Action<bool>? Ended;
    internal bool IsRunning=>Volatile.Read(ref _live)!=0;
    internal int ChildProcessId=>_childPid;
    internal bool IsReady=>Volatile.Read(ref _ready)!=0;
    internal IsolatedRdpSession(string profileId){_profileId=profileId;}

    internal async Task StartAsync(StandaloneRdpRequest request,RdpProcessMessage presentation)
    {
        var pipeName="FSRDP.Rdp."+_id;
        try
        {
            using var identity=WindowsIdentity.GetCurrent();
            var sid=identity.User??throw new InvalidOperationException("No current user SID.");
            var security=new PipeSecurity();
            security.SetAccessRuleProtection(true,false);
            security.SetOwner(sid);
            security.AddAccessRule(new PipeAccessRule(sid,PipeAccessRights.FullControl,AccessControlType.Allow));
            _pipe=new NamedPipeServerStream(pipeName,PipeDirection.InOut,1,PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous,65536,65536,security);
            using var parent=Process.GetCurrentProcess();
            request.ParentProcessId=parent.Id;
            request.ParentStartUtcTicks=parent.StartTime.ToUniversalTime().Ticks;
            request.ExpiresUtc=DateTime.UtcNow.AddMinutes(2);
            var process=new Process{StartInfo=new ProcessStartInfo
            {
                FileName=typeof(IsolatedRdpSession).Assembly.Location,
                Arguments=RdpProcessWorker.LaunchArgument+" "+pipeName+" "+parent.Id+" "+request.ParentStartUtcTicks,
                WorkingDirectory=AppDomain.CurrentDomain.BaseDirectory,UseShellExecute=false,CreateNoWindow=true
            }};
            _process=process;
            process.Exited+=delegate{ProcessEnded();};
            if(!process.Start())throw new InvalidOperationException("RDP worker did not start.");
            _childPid=process.Id;
            Volatile.Write(ref _live,1);
            Owned.TryAdd(_id,this);
            _watchdog=new Timer(Watch,null,1000,1000);
            _started.TrySetResult(true);
            process.EnableRaisingEvents=true;
            if(_exited.Task.IsCompleted)throw new InvalidOperationException("RDP worker exited during startup.");
            ClientDiagnostics.Event("rdp.worker.launch","profile_id",_profileId,"session_id",_id,
                "child_pid",_childPid,"credentials_on_command_line",false,"bootstrap","DPAPI-current-user-pipe");
            var connection=Task.Factory.FromAsync(_pipe.BeginWaitForConnection,_pipe.EndWaitForConnection,null);
            var winner=await Task.WhenAny(connection,_exited.Task,Task.Delay(20000)).ConfigureAwait(false);
            if(winner!=connection)throw new TimeoutException("RDP worker did not establish its local channel.");
            await connection.ConfigureAwait(false);
            if(!RdpProcessNative.GetNamedPipeClientProcessId(_pipe.SafePipeHandle,out var clientPid)||clientPid!=(uint)_childPid)
                throw new UnauthorizedAccessException("Unexpected RDP pipe client.");
            _channel=new RdpProcessChannel(_pipe);
            _=ReadLoopAsync();
            presentation.Kind="bootstrap";
            presentation.Bootstrap=RdpProcessChannel.Protect(request,pipeName);
            await _channel.SendAsync(presentation).ConfigureAwait(false);
            presentation.Bootstrap="";
            if(Volatile.Read(ref _expectedClose)!=0)_=SendCloseAsync();
            _=PresentationLoopAsync();
        }
        catch
        {
            _started.TrySetResult(false);
            Terminate("startup-failed");
            if(_process==null||!IsRunning)ProcessEnded();
            throw;
        }
        finally{request.Password="";}
    }

    internal void Present(RdpProcessMessage message)
    {
        if(!IsRunning)return;
        Interlocked.Exchange(ref _presentation,message);
        try{_presentationReady.Release();}catch(SemaphoreFullException){}
    }

    internal void Focus()
    {
        if(!IsRunning||_channel==null||Interlocked.Exchange(ref _focusPending,1)!=0)return;
        _=FocusCoreAsync();
    }

    internal void SendSystemCommand(RdpSystemCommand command)
    {
        if(!IsRunning||_channel==null||!Enum.IsDefined(typeof(RdpSystemCommand),command))return;
        _=SendSystemCommandAsync(command);
    }
    private async Task SendSystemCommandAsync(RdpSystemCommand command)
    {
        try{if(_channel!=null)await _channel.SendAsync(new RdpProcessMessage{Kind="system-command",State=command.ToString()}).ConfigureAwait(false);}
        catch(Exception error){if(IsRunning)RecordFailure("system-command",error);}
    }

    private async Task FocusCoreAsync()
    {
        try{if(_channel!=null)await _channel.SendAsync(new RdpProcessMessage{Kind="focus"}).ConfigureAwait(false);}
        catch(Exception error){if(IsRunning)RecordFailure("focus",error);}
        finally{Interlocked.Exchange(ref _focusPending,0);}
    }

    private async Task PresentationLoopAsync()
    {
        try
        {
            while(IsRunning)
            {
                await _presentationReady.WaitAsync().ConfigureAwait(false);
                var message=Interlocked.Exchange(ref _presentation,null);
                if(message!=null&&_channel!=null&&IsRunning)await _channel.SendAsync(message).ConfigureAwait(false);
            }
        }
        catch(Exception error){if(IsRunning){RecordFailure("presentation",error);Terminate("channel-write-failed");}}
    }

    private async Task ReadLoopAsync()
    {
        try
        {
            while(IsRunning&&_channel!=null)
            {
                var message=await _channel.ReadAsync().ConfigureAwait(false);
                if(message==null)break;
                Interlocked.Exchange(ref _lastPulse,Stopwatch.GetTimestamp());
                if(message.Kind=="ready")Volatile.Write(ref _ready,1);
                if(message.Kind=="pulse")
                {
                    if(message.UiAgeMilliseconds>=45000&&!message.ModalDialog)
                        Terminate("worker-ui-not-responding");
                    continue;
                }
                if(message.Kind=="state"&&(message.State=="Error"||message.State=="Disconnected"))
                {
                    _=CloseAsync();
                }
                Message?.Invoke(message);
            }
        }
        catch(Exception error){if(IsRunning)RecordFailure("read",error);}
        finally{if(IsRunning)Terminate("channel-ended");}
    }

    internal Task CloseAsync()
    {
        lock(_closeGate)return _closeTask??=CloseCoreAsync();
    }

    private async Task CloseCoreAsync()
    {
        Volatile.Write(ref _expectedClose,1);
        Interlocked.CompareExchange(ref _closeStarted,Stopwatch.GetTimestamp(),0);
        await _started.Task.ConfigureAwait(false);
        if(!IsRunning)return;
        if(_channel!=null)
        {
            // A blocked pipe writer must not delay the independent kill deadline.
            _=SendCloseAsync();
        }
        if(await Task.WhenAny(_exited.Task,Task.Delay(10000)).ConfigureAwait(false)!=_exited.Task)
            Terminate("close-timeout");
        if(await Task.WhenAny(_exited.Task,Task.Delay(5000)).ConfigureAwait(false)!=_exited.Task)
            throw new TimeoutException("RDP worker has not exited; its native container was retained.");
    }

    private async Task SendCloseAsync()
    {
        try{if(_channel!=null)await _channel.SendAsync(new RdpProcessMessage{Kind="close"}).ConfigureAwait(false);}
        catch(Exception error){if(IsRunning)RecordFailure("close-send",error);}
    }

    private void Watch(object? state)
    {
        if(!IsRunning)return;
        var close=Interlocked.Read(ref _closeStarted);
        if(close!=0&&MillisecondsSince(close)>=10000)Terminate("close-watchdog");
        else if(MillisecondsSince(Interlocked.Read(ref _lastPulse))>=20000)Terminate("worker-heartbeat-missing");
    }

    private void Terminate(string reason)
    {
        if(Interlocked.Exchange(ref _killRequested,1)!=0)return;
        try
        {
            var process=_process;
            if(process!=null&&!process.HasExited)
            {
                ClientDiagnostics.Event("rdp.worker.terminate","profile_id",_profileId,"session_id",_id,
                    "child_pid",process.Id,"reason",reason,"other_sessions_affected",false);
                process.Kill(); // Only the Process object launched by this session; never a name/PID search.
            }
        }
        catch(Exception error){RecordFailure("terminate",error);}
    }

    private void ProcessEnded()
    {
        if(Interlocked.Exchange(ref _ending,1)!=0)return;
        Volatile.Write(ref _live,0);
        Owned.TryRemove(_id,out _);
        _watchdog?.Dispose();
        _channel?.Dispose();
        if(_channel==null)_pipe?.Dispose();
        try{_presentationReady.Release();}catch(SemaphoreFullException){}
        var expected=Volatile.Read(ref _expectedClose)!=0;
        _exited.TrySetResult(true);
        _process?.Dispose();
        _process=null;
        ClientDiagnostics.Event("rdp.worker.exited","profile_id",_profileId,"session_id",_id,
            "expected",expected,"forced",Volatile.Read(ref _killRequested)!=0);
        Ended?.Invoke(expected);
    }

    private void RecordFailure(string stage,Exception error)=>ClientDiagnostics.Event("rdp.worker.failure",
        "profile_id",_profileId,"session_id",_id,"stage",stage,"type",error.GetType().FullName,"hresult",error.HResult);

    internal static long MillisecondsSince(long timestamp)=>(Stopwatch.GetTimestamp()-timestamp)*1000/Stopwatch.Frequency;
    internal static void StopOwnedWorkers(){foreach(var session in Owned.Values)session.Terminate("owner-exit");}
}
