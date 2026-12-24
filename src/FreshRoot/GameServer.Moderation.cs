using System;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace FreshRoot;

public sealed partial class GameServer
{
    // Selection/return/channel-switch commands hold this same gate. Avoid
    // blocking the GM pipe behind a slow client; the admin can observe again.
    private async Task EnterModerationGateAsync()
    {
        if (!await _testCommandGate.WaitAsync(TimeSpan.FromSeconds(2)))
            throw new InvalidDataException("Server busy; observe the session again.");
    }

    private bool TryObserveModerationSession(int characterId,out GameSession session)
    {
        if (_online.TryGetValue(characterId,out session!) &&
            session.Authed && session.Account!=null && session.Selected?.Id==characterId &&
            session.Selected.AccountId==session.Account && session.ModerationRevision!=Guid.Empty &&
            session.Stream!=null)
            return true;
        session=null!;
        return false;
    }

    internal async Task<object> ObserveModerationSessionAsync(int characterId)
    {
        await EnterModerationGateAsync();
        try
        {
            bool online=TryObserveModerationSession(characterId,out var session);
            return new {
                characterId, online,
                accountId=online ? session.Account : null,
                revision=online ? session.ModerationRevision.ToString("N") : null,
                disconnectRequested=online && session.ModerationClosing
            };
        }
        finally { _testCommandGate.Release(); }
    }

    internal async Task<object> RequestModerationDisconnectAsync(int characterId,string accountId,Guid revision,string reason)
    {
        await EnterModerationGateAsync();
        try
        {
            if (!TryObserveModerationSession(characterId,out var session) ||
                !string.Equals(session.Account,accountId,StringComparison.Ordinal) ||
                session.ModerationRevision!=revision)
                throw new InvalidDataException("Session changed or is no longer online; observe it again.");

            // Capture this exact connection; never remove the map entry here.
            // Ordinary disconnect cleanup may race but cannot replace its stream.
            var stream=session.Stream;
            if (stream==null) throw new InvalidDataException("Session is already disconnecting; observe it again.");
            bool alreadyRequested=session.ModerationClosing;
            if (!alreadyRequested)
            {
                // Accepted moderation requests require durable audit before action.
                try { AppendModerationAudit(characterId,accountId,revision,reason); }
                catch (Exception error) when(error is IOException or UnauthorizedAccessException)
                {
                    throw new InvalidDataException("Moderation audit unavailable; no disconnect requested.",error);
                }
                session.ModerationClosing=true;
                stream.Dispose();
            }
            return new { characterId, accountId, revision=revision.ToString("N"),
                disconnectRequested=true, alreadyRequested };
        }
        finally { _testCommandGate.Release(); }
    }

    private void AppendModerationAudit(int characterId,string accountId,Guid revision,string reason)
    {
        string path=Path.Combine(Path.GetDirectoryName(_log.Path)!,"moderation-audit.jsonl");
        var row=new { at=DateTimeOffset.UtcNow, authority="local-owner-management", action="disconnect-requested",
            characterId, accountId, revision=revision.ToString("N"), reason };
        var data=Encoding.UTF8.GetBytes(JsonSerializer.Serialize(row)+"\n");
        using var file=new FileStream(path,FileMode.Append,FileAccess.Write,FileShare.Read,4096,FileOptions.WriteThrough);
        file.Write(data);
        file.Flush(flushToDisk:true);
    }
}
