using System.Collections.ObjectModel;
using System.ComponentModel;
using Fagomson.RdpOverSsh.Models;

namespace Fagomson.RdpOverSsh.Services;

public sealed class ConnectionSessionManager
{
    private readonly Dictionary<string,LiveConnectionSession> _sessionsByProfileId = new Dictionary<string,LiveConnectionSession>(StringComparer.OrdinalIgnoreCase);

    public ObservableCollection<LiveConnectionSession> Sessions { get; } = new ObservableCollection<LiveConnectionSession>();

    public LiveConnectionSession GetOrCreate(ConnectionProfile profile)
    {
        LiveConnectionSession session;
        if(_sessionsByProfileId.TryGetValue(profile.Id,out session!))
        {
            ClientDiagnostics.Event("session.reuse", "profile_id", profile.Id, "state", session.State);
            session.UpdateProfile(profile);
            return session;
        }
        session=new LiveConnectionSession(profile);
        if ((object)session is INotifyPropertyChanged changes) changes.PropertyChanged += OnSessionPropertyChanged;
        _sessionsByProfileId[profile.Id]=session;
        Sessions.Add(session);
        ClientDiagnostics.Event("session.created", "profile_id", profile.Id, "session_count", Sessions.Count);
        return session;
    }

    public bool IsProfileActive(string profileId)
    {
        LiveConnectionSession session;
        return _sessionsByProfileId.TryGetValue(profileId,out session!)&&session.State!=LiveSessionState.Disconnected;
    }

    public LiveConnectionSession? Find(string profileId)
    {
        LiveConnectionSession session;
        return _sessionsByProfileId.TryGetValue(profileId,out session!)?session:null;
    }

    public void Remove(LiveConnectionSession session)
    {
        LiveConnectionSession current;
        if(!_sessionsByProfileId.TryGetValue(session.ProfileId,out current!)||!ReferenceEquals(current,session))
        {
            ClientDiagnostics.Event("session.remove.skipped", "profile_id", session.ProfileId, "reason", "not current session");
            return;
        }
        if ((object)session is INotifyPropertyChanged changes) changes.PropertyChanged -= OnSessionPropertyChanged;
        _sessionsByProfileId.Remove(session.ProfileId);
        Sessions.Remove(session);
        ClientDiagnostics.Event("session.removed", "profile_id", session.ProfileId, "state", session.State, "session_count", Sessions.Count);
    }

    internal event Action<LiveConnectionSession>? OpenSshAvailabilityChanged;

    private void OnSessionPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (!(sender is LiveConnectionSession session)) return;
        if (e.PropertyName == nameof(LiveConnectionSession.OpenSsh)) OpenSshAvailabilityChanged?.Invoke(session);
        if (!ClientDiagnostics.Enabled) return;
        ClientDiagnostics.Event("session.property-changed", "profile_id", session.ProfileId, "property", e.PropertyName,
            "state", session.State, "rdp_open", session.IsRdpOpen, "direct_rdp", session.IsDirectRdp);
    }
}
