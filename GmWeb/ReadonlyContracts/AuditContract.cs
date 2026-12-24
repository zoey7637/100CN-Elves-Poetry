using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AuditV4;

// Deliberately redacted evidence. There is no account/character, reason,
// request ID, session, revision, item, credential, path or raw exception.
internal sealed record AuditEntry(DateTimeOffset AtUtc,string Kind,string Outcome,string Evidence);
internal sealed record AuditSample(string Schema,string Source,string State,string Code,DateTimeOffset? ObservedUtc,bool? Truncated,AuditEntry[]? Rows);
internal sealed record PageRequest(string? Source,string? Cursor);
internal sealed record AuditPage(string Source,string State,string Code,DateTimeOffset? ObservedUtc,bool? Truncated,int? SampledCount,
    AuditEntry[]? Rows,string? NextCursor,string FailedAttemptHistoryState,string UnknownAttemptHistoryState,string CompleteHistoryState);
internal static class AuditContract
{
    internal const string Schema="freshroot-redacted-audit-sample-v1",Available="AVAILABLE",Unavailable="UNAVAILABLE";
    internal const string FailedUnknown="UNAVAILABLE_NO_DURABLE_ATTEMPT_LEDGER",CompleteUnknown="UNVERIFIED_CURRENT_BOUNDED_LEDGER_ONLY";
    internal const int PageSize=20,MaxSample=200,MaxSnapshots=8,MaxJournalBytes=1024*1024,MaxJournalLineBytes=4096;
    internal static bool Source(string? s)=>s is "credential" or "inventory" or "disconnect";
    internal static bool Hex(string? x)=>x is {Length:64}&&x.All(c=>c is >= '0' and <= '9' or >= 'A' and <= 'F');
    internal static string Digest(string x)=>Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(x)));
    internal static bool SameHex(string? a,string? b)=>Hex(a)&&Hex(b)&&CryptographicOperations.FixedTimeEquals(Convert.FromHexString(a!),Convert.FromHexString(b!));
    internal static bool Exact(JsonElement e,params string[] fields)=>e.ValueKind==JsonValueKind.Object&&e.EnumerateObject().Count()==fields.Length&&
        new HashSet<string>(e.EnumerateObject().Select(x=>x.Name),StringComparer.Ordinal).SetEquals(fields);
    internal static bool Utc(DateTimeOffset t)=>t.Offset==TimeSpan.Zero&&t>DateTimeOffset.UnixEpoch&&t<=DateTimeOffset.UtcNow.AddSeconds(5);
    internal static AuditSample Block(string source,string code="source-unavailable")=>new(Schema,source,Unavailable,code,null,null,null);
    internal static AuditSample Finish(string source,DateTimeOffset observed,IEnumerable<AuditEntry> newest){var rows=newest.Take(MaxSample+1).ToArray();return new(Schema,source,Available,"ok",observed,rows.Length>MaxSample,rows.Take(MaxSample).ToArray());}
    internal static AuditEntry Credential(long ms,string kind)=>new(DateTimeOffset.FromUnixTimeMilliseconds(ms),kind,"COMMITTED_CREDENTIAL_CHANGE","credential-ledger");
    internal static AuditEntry Direct(long ms)=>new(DateTimeOffset.FromUnixTimeMilliseconds(ms),"offline-direct-item","COMMITTED_RECEIPT_RECORD","direct-item-receipt-ledger");
    internal static AuditEntry Disconnect(DateTimeOffset at)=>new(at,"disconnect-requested","REQUEST_RECORDED_COMPLETION_UNVERIFIED","moderation-journal");
    internal static bool Entry(string source,AuditEntry? row,DateTimeOffset now)=>row!=null&&Utc(row.AtUtc)&&row.AtUtc<=now&&(source switch{
        "credential"=>(row.Kind is "account-ban" or "account-unban" or "self-password-change")&&row.Outcome=="COMMITTED_CREDENTIAL_CHANGE"&&row.Evidence=="credential-ledger",
        "inventory"=>row.Kind=="offline-direct-item"&&row.Outcome=="COMMITTED_RECEIPT_RECORD"&&row.Evidence=="direct-item-receipt-ledger",
        "disconnect"=>row.Kind=="disconnect-requested"&&row.Outcome=="REQUEST_RECORDED_COMPLETION_UNVERIFIED"&&row.Evidence=="moderation-journal",_=>false});
    internal static bool Validate(AuditSample? s,string expected){
        if(s==null||s.Schema!=Schema||!Source(expected)||s.Source!=expected)return false;
        if(s.State==Unavailable)return (s.Code is "source-unavailable" or "journal-missing" or "journal-unsafe" or "journal-malformed" or "journal-too-large" or "journal-platform-unverified")&&s.ObservedUtc==null&&s.Rows==null&&s.Truncated==null;
        if(s.State!=Available||s.Code!="ok"||s.ObservedUtc==null||!Utc(s.ObservedUtc.Value)||s.Truncated==null||s.Rows==null||s.Rows.Length>MaxSample||s.Truncated==true&&s.Rows.Length!=MaxSample||s.Rows.Any(x=>!Entry(expected,x,s.ObservedUtc.Value)))return false;
        return s.Rows.Zip(s.Rows.Skip(1),(a,b)=>a.AtUtc>=b.AtUtc).All(x=>x);
    }
    internal static AuditSample? ParseOwner(string raw,string expected){
        try{if(raw.Length>65536||!Source(expected))return null;using var doc=JsonDocument.Parse(raw,new JsonDocumentOptions{MaxDepth=8});var e=doc.RootElement;
            if(!Exact(e,"success","data","error")||e.GetProperty("success").ValueKind!=JsonValueKind.True||e.GetProperty("error").ValueKind!=JsonValueKind.Null)return null;
            var d=e.GetProperty("data");if(!Exact(d,"schema","source","state","code","observedUtc","truncated","rows"))return null;var rows=d.GetProperty("rows");
            if(rows.ValueKind!=JsonValueKind.Null&&(rows.ValueKind!=JsonValueKind.Array||rows.GetArrayLength()>MaxSample||rows.EnumerateArray().Any(x=>!Exact(x,"atUtc","kind","outcome","evidence"))))return null;
            var sample=JsonSerializer.Deserialize<AuditSample>(d,new JsonSerializerOptions(JsonSerializerDefaults.Web){MaxDepth=8});return Validate(sample,expected)?sample:null;
        }catch(Exception ex) when(ex is JsonException or InvalidOperationException or ArgumentException or OverflowException or NullReferenceException){return null;}
    }
    internal static PageRequest? ParseRequest(string raw){try{
        if(raw.Length is <1 or >1024)return null;using var d=JsonDocument.Parse(raw,new JsonDocumentOptions{MaxDepth=3});var e=d.RootElement;
        if(Exact(e,"source")&&e.GetProperty("source").ValueKind==JsonValueKind.String&&Source(e.GetProperty("source").GetString()))return new(e.GetProperty("source").GetString(),null);
        if(Exact(e,"cursor")&&e.GetProperty("cursor").ValueKind==JsonValueKind.String&&Hex(e.GetProperty("cursor").GetString()))return new(null,e.GetProperty("cursor").GetString());return null;
    }catch(JsonException){return null;}}
    internal static AuditPage Missing(string source,string code)=>new(source,Unavailable,code,null,null,null,null,null,FailedUnknown,FailedUnknown,CompleteUnknown);
}
