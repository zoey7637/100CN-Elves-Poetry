using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using Npgsql;

namespace FreshRoot;

public sealed partial class CharStore
{
    private sealed record CredentialAudit(string AccountId,long Revision,bool Banned,string Reason,long ChangedMs);
    private const string PasswordChangeAuditReason="credential-change:self";
    private static readonly Lazy<string> DummyPasswordHash=new(()=>HashPassword(Convert.ToHexString(RandomNumberGenerator.GetBytes(32))));
    // Internal proof is built only after validating the old password; never
    // accepted from an HTTP body, MAC, IP reservation or GM request.
    internal sealed class PreparedPasswordChange
    {
        internal string AccountId { get; }
        internal long ExpectedRevision { get; }
        internal string ExpectedHash { get; }
        internal string NewHash { get; }
        internal PreparedPasswordChange(string accountId,long expectedRevision,string expectedHash,string newHash)
        { AccountId=accountId;ExpectedRevision=expectedRevision;ExpectedHash=expectedHash;NewHash=newHash; }
        // Avoid record-generated ToString exposing credential hashes in logs.
    }
    private NpgsqlConnection OpenCredentialDb()
    {
        if (!_startedOnPostgres || !PostgresUp)
            throw new IOException("Credential storage unavailable.");
        var db=new NpgsqlConnection(_cfg.ConnectionString);
        try { db.Open(); return db; }
        catch { db.Dispose(); throw; }
    }

    private static AccountRow ReadCredentialRow(NpgsqlDataReader r) =>
        new AccountRow(r.GetString(0),r.GetInt64(1),r.IsDBNull(2)?null:r.GetString(2)) {
            CredentialRevision=r.GetInt64(3), Banned=r.GetBoolean(4),
            ModerationReason=r.IsDBNull(5)?null:r.GetString(5),
            ModerationChangedMs=r.IsDBNull(6)?null:r.GetInt64(6)
        };

    // Fail migration inside its own transaction if legacy/conflicting schema
    // is not the shape this server needs. A failed migration leaves old data intact.
    private static void ValidateCredentialSchema(NpgsqlConnection db,NpgsqlTransaction? txn)
    {
        using var cmd=new NpgsqlCommand("SELECT credential_revision,banned,moderation_reason,moderation_changed_ms FROM accounts WHERE FALSE; SELECT account_id,revision,banned,reason,changed_ms FROM account_credential_audit WHERE FALSE",db,txn);
        using var read=cmd.ExecuteReader();
        Type[] account={typeof(long),typeof(bool),typeof(string),typeof(long)};
        Type[] audit={typeof(string),typeof(long),typeof(bool),typeof(string),typeof(long)};
        if(read.FieldCount!=account.Length || account.Where((type,index)=>read.GetFieldType(index)!=type).Any() ||
            !read.NextResult() || read.FieldCount!=audit.Length || audit.Where((type,index)=>read.GetFieldType(index)!=type).Any())
            throw new InvalidDataException("Credential schema types are incompatible.");
    }

    private const string CredentialSelect =
        "SELECT id,created,password_hash,credential_revision,banned,moderation_reason,moderation_changed_ms FROM accounts WHERE id=@id";

    internal AccountRow? ReadCredential(string accountId)
    {
        if (_startedOnPostgres)
        {
            using var db=OpenCredentialDb();
            using var cmd=new NpgsqlCommand(CredentialSelect,db);
            cmd.Parameters.AddWithValue("id",accountId);
            using var row=cmd.ExecuteReader();
            return row.Read()?ReadCredentialRow(row):null;
        }
        lock (_gate) return _file.Accounts.SingleOrDefault(a=>a.Id==accountId);
    }

    internal AccountRow? VerifyCredential(string accountId,string password)
    {
        var row=ReadCredential(accountId);
        if(row==null || row.Banned || row.CredentialRevision<=0) return null;
        try { return CheckPassword(password,row.PasswordHash)?row:null; }
        catch (FormatException) { return null; }
    }

    internal bool CredentialIsCurrent(string accountId,long revision)
    {
        if (revision<=0) return false;
        if (_startedOnPostgres)
        {
            // Packet admission needs only the current revision, never password hashes.
            using var db=OpenCredentialDb();
            using var cmd=new NpgsqlCommand("SELECT 1 FROM accounts WHERE id=@id AND credential_revision=@rev AND NOT banned",db);
            cmd.Parameters.AddWithValue("id",accountId);cmd.Parameters.AddWithValue("rev",revision);
            return cmd.ExecuteScalar()!=null;
        }
        lock (_gate) return _file.Accounts.Any(a=>a.Id==accountId && !a.Banned && a.CredentialRevision==revision);
    }

    internal PreparedPasswordChange? PreparePasswordChange(string account,string oldPassword,string newPassword)
    {
        if(!PasswordChangePolicy.ValidAccount(account) || !PasswordChangePolicy.ValidOld(oldPassword) ||
           !PasswordChangePolicy.ValidNew(account,oldPassword,newPassword))
            throw new ArgumentException("Invalid password-change credentials or policy.");

        var row=ReadCredential(account);
        // Unknown, banned and no-password accounts still cost one PBKDF2
        // verification, and produce the same externally visible rejection.
        string hash=row?.PasswordHash??DummyPasswordHash.Value;
        bool passwordMatches;
        try { passwordMatches=CheckPassword(oldPassword,hash); }
        catch(Exception ex) when(ex is FormatException or ArgumentException){passwordMatches=false;}
        if(row==null||row.Banned||row.CredentialRevision<=0||row.PasswordHash==null||!passwordMatches)return null;
        return new PreparedPasswordChange(account,row.CredentialRevision,row.PasswordHash,HashPassword(newPassword));
    }

    // The expensive hash work happens before acquiring the command gate. The
    // verified old hash + generation and unbanned status must still be equal
    // under the same transaction / file lock when committing.
    internal long CommitPasswordChange(PreparedPasswordChange proof)
    {
        if(proof.ExpectedRevision<=0||string.IsNullOrEmpty(proof.ExpectedHash)||string.IsNullOrEmpty(proof.NewHash)||
           proof.ExpectedHash==proof.NewHash)
            throw new CredentialConflictException();
        long changed=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if(_startedOnPostgres)
        {
            using var db=OpenCredentialDb();
            using var txn=db.BeginTransaction();
            using var update=new NpgsqlCommand(
                "UPDATE accounts SET password_hash=@new,credential_revision=credential_revision+1 WHERE id=@id AND NOT banned AND credential_revision=@rev AND password_hash=@old RETURNING credential_revision",db,txn);
            update.Parameters.AddWithValue("new",proof.NewHash);
            update.Parameters.AddWithValue("old",proof.ExpectedHash);
            update.Parameters.AddWithValue("id",proof.AccountId);
            update.Parameters.AddWithValue("rev",proof.ExpectedRevision);
            object? result=update.ExecuteScalar();
            if(result is not long next)throw new CredentialConflictException();
            using var audit=new NpgsqlCommand("INSERT INTO account_credential_audit(account_id,revision,banned,reason,changed_ms) VALUES(@id,@rev,FALSE,@r,@t)",db,txn);
            audit.Parameters.AddWithValue("id",proof.AccountId);audit.Parameters.AddWithValue("rev",next);
            audit.Parameters.AddWithValue("r",PasswordChangeAuditReason);audit.Parameters.AddWithValue("t",changed);
            if(audit.ExecuteNonQuery()!=1)throw new IOException("Password change audit unavailable.");
            txn.Commit();
            return next;
        }
        lock(_gate)
        {
            int index=_file.Accounts.FindIndex(a=>a.Id==proof.AccountId);
            if(index<0)throw new CredentialConflictException();
            var previous=_file.Accounts[index];
            if(previous.Banned||previous.CredentialRevision!=proof.ExpectedRevision||
               !string.Equals(previous.PasswordHash,proof.ExpectedHash,StringComparison.Ordinal))
                throw new CredentialConflictException();
            var next=previous with {PasswordHash=proof.NewHash,CredentialRevision=checked(proof.ExpectedRevision+1)};
            var audit=new CredentialAudit(proof.AccountId,next.CredentialRevision,false,PasswordChangeAuditReason,changed);
            _file.Accounts[index]=next;_file.CredentialAudits.Add(audit);
            try { SaveFile();return next.CredentialRevision; }
            catch { _file.Accounts[index]=previous;_file.CredentialAudits.Remove(audit);throw; }
        }
    }

    // State and audit are committed together. A stale confirmation cannot update
    // anything or accidentally revive a revoked credential.
    internal AccountRow ChangeCredentialModeration(string accountId,long expected,bool banned,string reason)
    {
        if (expected<=0 || string.IsNullOrWhiteSpace(reason) || reason.Length>120 || reason.Any(char.IsControl) ||
            reason==PasswordChangeAuditReason)
            throw new InvalidDataException("Invalid credential moderation request.");
        long ms=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (_startedOnPostgres)
        {
            using var db=OpenCredentialDb();
            using var txn=db.BeginTransaction();
            using var cmd=new NpgsqlCommand(
                "UPDATE accounts SET credential_revision=credential_revision+1,banned=@b,moderation_reason=@r,moderation_changed_ms=@t WHERE id=@id AND credential_revision=@rev AND banned<>@b RETURNING id,created,password_hash,credential_revision,banned,moderation_reason,moderation_changed_ms",db,txn);
            cmd.Parameters.AddWithValue("id",accountId);
            cmd.Parameters.AddWithValue("rev",expected);
            cmd.Parameters.AddWithValue("b",banned);
            cmd.Parameters.AddWithValue("r",reason);
            cmd.Parameters.AddWithValue("t",ms);
            AccountRow next;
            using (var read=cmd.ExecuteReader())
            {
                if (!read.Read()) throw new InvalidDataException("Account or state changed; observe it again.");
                next=ReadCredentialRow(read);
            }
            using var audit=new NpgsqlCommand("INSERT INTO account_credential_audit(account_id,revision,banned,reason,changed_ms) VALUES(@id,@rev,@b,@r,@t)",db,txn);
            audit.Parameters.AddWithValue("id",accountId);audit.Parameters.AddWithValue("rev",next.CredentialRevision);
            audit.Parameters.AddWithValue("b",banned);audit.Parameters.AddWithValue("r",reason);audit.Parameters.AddWithValue("t",ms);
            if(audit.ExecuteNonQuery()!=1)throw new IOException("Credential audit write failed.");
            txn.Commit();
            return next;
        }
        lock (_gate)
        {
            int index=_file.Accounts.FindIndex(a=>a.Id==accountId);
            if(index<0 || _file.Accounts[index].CredentialRevision!=expected || _file.Accounts[index].Banned==banned)
                throw new InvalidDataException("Account or state changed; observe it again.");
            var previous=_file.Accounts[index];
            var next=previous with {CredentialRevision=checked(expected+1),Banned=banned,ModerationReason=reason,ModerationChangedMs=ms};
            var audit=new CredentialAudit(accountId,next.CredentialRevision,banned,reason,ms);
            _file.Accounts[index]=next;
            _file.CredentialAudits.Add(audit);
            try { SaveFile(); return next; }
            catch { _file.Accounts[index]=previous;_file.CredentialAudits.Remove(audit);throw; }
        }
    }
}
