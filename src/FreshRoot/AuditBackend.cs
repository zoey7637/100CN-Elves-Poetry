using System;
using System.Collections.Generic;
using System.Data;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using AuditV4;
using Npgsql;

namespace FreshRoot;

// Independent owner-side read contract, no writes/failure inference. Do not
// send account or receipt rows over owner IPC; only redacted AuditSample.
public sealed partial class CharStore
{
    private NpgsqlConnection AuditDb(){if(PersistenceFaulted||!_startedOnPostgres||!PostgresUp)throw new IOException();
        var cfg=new NpgsqlConnectionStringBuilder(_cfg.ConnectionString){Timeout=2,CommandTimeout=2};var db=new NpgsqlConnection(cfg.ConnectionString);try{db.Open();return db;}catch{db.Dispose();throw;}}
    private static void AuditBound(NpgsqlConnection db,NpgsqlTransaction tx){using var q=new NpgsqlCommand("SET TRANSACTION READ ONLY; SET LOCAL lock_timeout='600ms'; SET LOCAL statement_timeout='1500ms'",db,tx);q.ExecuteNonQuery();}
    private static string CredentialKind(bool banned,string reason){
        if(string.IsNullOrWhiteSpace(reason)||reason.Length>120||reason.Any(char.IsControl))throw new InvalidDataException();
        if(reason==PasswordChangeAuditReason){if(banned)throw new InvalidDataException();return "self-password-change";}return banned?"account-ban":"account-unban";
    }
    private static AuditEntry ValidateReceiptProjection(Guid key,string fingerprint,long ms,BatchItemReceipt? r){
        if(r==null||r.RequestId!=key||!BatchItemGrantPlan.Matches(fingerprint,r.Fingerprint)||r.CreatedUtc==null||r.CreatedUtc.Value.ToUnixTimeMilliseconds()!=ms||r.Recipients==null||r.Recipients.Length<1||r.Recipients.Length>BatchItemGrantPlan.MaxRecipients)
            throw new InvalidDataException();
        var plan=BatchItemGrantPlan.Create(key,r.Recipients.Select(x=>new BatchItemRecipient(x.CharacterId,x.AccountId)),r.ItemId,r.CountPerRecipient,r.Reason);
        // Existing exact old-format durable receipt validation. Never treat
        // future envelope/legacy mismatch/corruption as confirmed success.
        _=ReplayReceipt(plan,r);return AuditContract.Direct(ms);
    }
    private static BatchItemReceipt ParseAuditReceipt(string raw){
        if(raw.Length>65536)throw new InvalidDataException();using var d=JsonDocument.Parse(raw,new JsonDocumentOptions{MaxDepth=10});var e=d.RootElement;
        if(!AuditContract.Exact(e,"RequestId","Fingerprint","ItemId","CountPerRecipient","TotalCount","Reason","Recipients","CreatedUtc","Committed","Replayed","Delivery","Authority"))throw new InvalidDataException();
        var rows=e.GetProperty("Recipients");if(rows.ValueKind!=JsonValueKind.Array||rows.GetArrayLength()<1||rows.GetArrayLength()>BatchItemGrantPlan.MaxRecipients||rows.EnumerateArray().Any(x=>!AuditContract.Exact(x,"CharacterId","AccountId","ItemId","Count","Slot","Before","After")))throw new InvalidDataException();
        return JsonSerializer.Deserialize<BatchItemReceipt>(raw)??throw new InvalidDataException();
    }
    internal AuditSample ReadAuditLedger(string source){
        if(source is not ("credential" or "inventory"))return AuditContract.Block(source);
        try{
            if(_startedOnPostgres){using var db=AuditDb();using var tx=db.BeginTransaction(IsolationLevel.RepeatableRead);AuditBound(db,tx);var now=DateTimeOffset.UtcNow;
                var rows=new List<AuditEntry>();long currentMs=now.ToUnixTimeMilliseconds();
                if(source=="credential"){
                    // DB determines action category; raw account, reason and
                    // revisions are never SELECT results. Keyset order only.
                    using(var invalid=new NpgsqlCommand("SELECT EXISTS(SELECT 1 FROM account_credential_audit WHERE changed_ms<=0 OR changed_ms>@now OR revision<=1 OR length(reason)<1 OR length(reason)>120 OR btrim(reason)='' OR reason ~ '[[:cntrl:]]' OR (reason='credential-change:self' AND banned))",db,tx)){
                        invalid.Parameters.AddWithValue("now",currentMs);if(invalid.ExecuteScalar() is true)return AuditContract.Block(source);}
                    using var q=new NpgsqlCommand("SELECT changed_ms, CASE WHEN reason='credential-change:self' THEN 'self-password-change' WHEN banned THEN 'account-ban' ELSE 'account-unban' END FROM account_credential_audit ORDER BY changed_ms DESC,account_id COLLATE \"C\",revision DESC LIMIT 201",db,tx);
                    using var rd=q.ExecuteReader();while(rd.Read())rows.Add(AuditContract.Credential(rd.GetInt64(0),rd.GetString(1)));
                }else{
                    using(var invalid=new NpgsqlCommand("SELECT EXISTS(SELECT 1 FROM gm_batch_item_receipts WHERE created_ms<=0 OR created_ms>@now)",db,tx)){invalid.Parameters.AddWithValue("now",currentMs);if(invalid.ExecuteScalar() is true)return AuditContract.Block(source);}
                    // Bounded raw receipt validation stays solely inside owner
                    // server. Never pass a receipt or identity to paging layer.
                    using var q=new NpgsqlCommand("SELECT request_id,fingerprint,created_ms,CASE WHEN octet_length(result_json)<=65536 THEN result_json ELSE NULL END FROM gm_batch_item_receipts ORDER BY created_ms DESC,request_id LIMIT 201",db,tx);
                    using var rd=q.ExecuteReader();while(rd.Read()){if(rd.IsDBNull(3))throw new InvalidDataException();rows.Add(ValidateReceiptProjection(rd.GetGuid(0),rd.GetString(1),rd.GetInt64(2),ParseAuditReceipt(rd.GetString(3))));}
                }
                var output=AuditContract.Finish(source,now,rows);tx.Rollback();return !PersistenceFaulted&&PostgresUp&&AuditContract.Validate(output,source)?output:AuditContract.Block(source);
            }
            if(!Monitor.TryEnter(_gate,TimeSpan.FromMilliseconds(180)))return AuditContract.Block(source);
            try{if(PersistenceFaulted)return AuditContract.Block(source);var now=DateTimeOffset.UtcNow;long currentMs=now.ToUnixTimeMilliseconds();IEnumerable<AuditEntry> rows;
                if(source=="credential"){
                    if(_file.CredentialAudits==null||_file.CredentialAudits.Count>100000||_file.CredentialAudits.Any(x=>x==null||x.Revision<=1||x.ChangedMs<=0||x.ChangedMs>currentMs)||
                        _file.CredentialAudits.Select(x=>(x.AccountId,x.Revision)).Distinct().Count()!=_file.CredentialAudits.Count)return AuditContract.Block(source);
                    rows=_file.CredentialAudits.OrderByDescending(x=>x.ChangedMs).ThenBy(x=>x.AccountId,StringComparer.Ordinal).ThenByDescending(x=>x.Revision).Take(201)
                      .Select(x=>AuditContract.Credential(x.ChangedMs,CredentialKind(x.Banned,x.Reason)));
                }else{
                    if(_file.GmBatchItemReceipts==null||_file.GmBatchItemReceipts.Count>100000||_file.GmBatchItemReceipts.Values.Any(x=>x==null||x.CreatedUtc==null||x.CreatedUtc.Value.ToUnixTimeMilliseconds()<=0||x.CreatedUtc.Value.ToUnixTimeMilliseconds()>currentMs))return AuditContract.Block(source);
                    rows=_file.GmBatchItemReceipts.OrderByDescending(x=>x.Value.CreatedUtc).ThenBy(x=>x.Key.ToString("D"),StringComparer.Ordinal).Take(201)
                      .Select(x=>ValidateReceiptProjection(x.Key,x.Value.Fingerprint,x.Value.CreatedUtc!.Value.ToUnixTimeMilliseconds(),x.Value));
                }
                var output=AuditContract.Finish(source,now,rows);return !PersistenceFaulted&&AuditContract.Validate(output,source)?output:AuditContract.Block(source);
            }finally{Monitor.Exit(_gate);}
        }catch(Exception){return AuditContract.Block(source);}
    }
}
public sealed partial class GameServer
{
    internal AuditSample ReadAuditSample(string source)=>source=="disconnect"?AuditFileGuard.Read(Path.GetDirectoryName(_log.Path)!):_store.ReadAuditLedger(source);
}
