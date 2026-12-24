using System;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Globalization;
using System.Threading.Tasks;
using System.Threading;

namespace FreshRoot;

public sealed partial class GameServer
{
    // Includes authenticated connections at the character-selection screen.
    private readonly ConcurrentDictionary<GameSession,byte> _credentialSessions=new();

    private void BindCredential(GameSession session,string account,string mac,long revision)
    {
        // Production Program always installs AuthPending. Only local in-process
        // servers without it retain their preexisting fixture behavior.
        if (_pending!=null)
        {
            RequireCredential(account,revision);
            session.ConnectionLease?.MarkAuthenticated();
            session.CredentialRevision=revision;
            _credentialSessions.TryAdd(session,0);
        }
        else session.ConnectionLease?.MarkAuthenticated();
        session.Account=account;session.Mac=mac;session.Authed=true;
    }

    private void RequireCredential(string? account,long revision)
    {
        if(account==null || revision<=0)throw new IOException("Credentials no longer valid; login again.");
        try {
            if(!_store.CredentialIsCurrent(account,revision))
                throw new IOException("Credentials no longer valid; login again.");
        }
        catch(Exception ex) when(ex is Npgsql.NpgsqlException or TimeoutException or UnauthorizedAccessException)
        { throw new IOException("Credential storage unavailable.",ex); }
    }

    private void RequireCurrentCredential(GameSession session)
    {
        if (session.ModerationClosing)throw new IOException("Game session is closing.");
        if (_pending!=null && session.Authed) RequireCredential(session.Account,session.CredentialRevision);
    }

    private static string RevisionText(long value)=>value.ToString(CultureInfo.InvariantCulture);
    private static DateTimeOffset? Changed(AccountRow row)=>row.ModerationChangedMs==null?null:DateTimeOffset.FromUnixTimeMilliseconds(row.ModerationChangedMs.Value);
    private int CountAccountSessions(string account)=>_credentialSessions.Keys.Count(s=>s.Account==account);

    internal bool SupportsPasswordChange(CharStore store,AuthPending pending)=>
        ReferenceEquals(_store,store)&&_pending!=null&&ReferenceEquals(_pending,pending)&&_handoff!=null;

    // Call only after a successful durable revision change while the command
    // gate is held. Session transport cleanup is independent of commit success.
    private (int Requested,bool Pending) RevokeAccountCredentials(string accountId,long revision)
    {
        _pending?.RevokeBefore(accountId,revision);
        _handoff?.RevokeBefore(accountId,revision);
        int requested=0;
        foreach(var session in _credentialSessions.Keys.Where(s=>s.Account==accountId&&s.CredentialRevision<revision))
        {
            if(!session.ModerationClosing){session.ModerationClosing=true;requested++;}
            try { session.Stream?.Dispose(); }
            catch(Exception ex) when(ex is IOException or ObjectDisposedException or System.Net.Sockets.SocketException or InvalidOperationException)
            { _log.Write("Credential revocation game socket closure pending."); }
            // Independently close the associated relay even if the game stream
            // failed to dispose. Neither may admit new traffic for this owner.
            try {
                if(_relayClients.TryGetValue((uint)session.Peer,out var relay)&&relay.Owner==session)relay.Client.Dispose();
            }
            catch(Exception ex) when(ex is IOException or ObjectDisposedException or System.Net.Sockets.SocketException or InvalidOperationException)
            { _log.Write("Credential revocation relay closure pending."); }
        }
        return (requested,CountAccountSessions(accountId)>0);
    }

    internal async Task<(int Requested,bool Pending)> ChangePasswordAsync(CharStore.PreparedPasswordChange proof,CancellationToken ct)
    {
        if(_pending==null||_handoff==null)throw new CredentialBusyException();
        if(!await _testCommandGate.WaitAsync(TimeSpan.FromSeconds(2),ct))throw new CredentialBusyException();
        try
        {
            ct.ThrowIfCancellationRequested();
            long revision=_store.CommitPasswordChange(proof);
            return RevokeAccountCredentials(proof.AccountId,revision);
        }
        finally{_testCommandGate.Release();}
    }

    internal async Task<object> ObserveModerationAccountAsync(string accountId)
    {
        await EnterModerationGateAsync();
        try {
            var account=_store.ReadCredential(accountId);
            return new {accountId,exists=account!=null,banned=account?.Banned??false,
                revision=account==null?null:RevisionText(account.CredentialRevision),
                reason=account?.ModerationReason,changedUtc=account==null?null:Changed(account),
                activeSessions=account==null?(int?)null:CountAccountSessions(accountId)};
        }
        finally { _testCommandGate.Release(); }
    }

    internal async Task<object> ChangeModerationAccountAsync(string accountId,long expected,bool banned,string reason)
    {
        await EnterModerationGateAsync();
        try {
            if(_pending==null || _handoff==null)throw new InvalidOperationException("Credential moderation unavailable without the complete authentication pipeline.");
            var account=_store.ChangeCredentialModeration(accountId,expected,banned,reason);
            long revision=account.CredentialRevision;
            var revoke=RevokeAccountCredentials(accountId,revision);
            return new {accountId,banned=account.Banned,revision=RevisionText(revision),changedUtc=Changed(account),
                disconnectRequested=revoke.Requested,disconnectPending=revoke.Pending};
        }
        finally { _testCommandGate.Release(); }
    }

    internal async Task<object> ReadAuthenticatedCharactersAsync(string account,long revision)
    {
        await _testCommandGate.WaitAsync();
        try
        {
            RequireCredential(account,revision);
            return _store.ListCharacters(account).Where(c=>c.AccountId==account).Select(c=>new {c.Id,c.Name,c.Level}).ToArray();
        }
        finally { _testCommandGate.Release(); }
    }
}
