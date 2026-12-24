using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;

namespace DashboardV4;

// Shared aggregate-only DTO. No player, account, role ID/name, address,
// transport port, session, credential, raw save, or arbitrary backend detail.
internal sealed record DayCount(string UtcDay,long CreatedRecords);
internal sealed record GroupCount(uint Group,long SelectedOnline);
internal sealed record StorageSection(string State,string Backend,string Code,DateTimeOffset? ObservedUtc,long? Accounts,long? Characters,string CreatedHistoryState,DayCount[]? CreatedDays);
internal sealed record LiveSection(string State,string Code,DateTimeOffset? ObservedUtc,long? SelectedOnline,string PartitionState,GroupCount[]? Groups,long? UnmappedOnline);
internal sealed record ActivitySection(string State,string Code,DateTimeOffset? ObservedUtc,string? Revision,bool? MasterEnabled,int? Configured,int? Active,int? Scheduled,int? Ended,int? Disabled,int? MasterSuppressed);
internal sealed record AdminSection(string State,string Code,DateTimeOffset? ObservedUtc,long? CredentialLedgerRecords7UtcDays,long? DirectItemReceiptRecords7UtcDays);
internal sealed record Snapshot(string Schema,StorageSection Storage,LiveSection Live,ActivitySection Activity,AdminSection? Admin,string PlayerActivityHistoryState);
internal static class DashboardContract
{
    internal const string Schema="freshroot-gm-aggregate-dashboard-v1",Available="AVAILABLE",Unavailable="UNAVAILABLE",Busy="BUSY",Partial="PARTIAL";
    internal const string NoTelemetry="UNAVAILABLE_NO_PERSISTENT_SESSION_TELEMETRY";
    internal const long MaxSafe=9007199254740991;
    internal static DateTimeOffset UtcDay(DateTimeOffset t)=>new(t.UtcDateTime.Date,TimeSpan.Zero);
    internal static DateTimeOffset WindowStart(DateTimeOffset t)=>UtcDay(t).AddDays(-6);
    internal static DayCount[] Days(DateTimeOffset now,IReadOnlyList<long> values)=>Enumerable.Range(0,7).Select(i=>new DayCount(WindowStart(now).AddDays(i).ToString("yyyy-MM-dd",CultureInfo.InvariantCulture),values[i])).ToArray();
    internal static bool Count(long? v)=>v.HasValue&&v>=0&&v<=MaxSafe;
    internal static StorageSection StorageMissing(string mode,string code="storage-unavailable")=>new(Unavailable,mode,code,null,null,null,Unavailable,null);
    internal static LiveSection LiveMissing(string state=Unavailable,string code="live-unavailable")=>new(state,code,null,null,Unavailable,null,null);
    internal static ActivitySection ActivityMissing(string code="activity-not-observed")=>new(Unavailable,code,null,null,null,null,null,null,null,null,null);
    internal static AdminSection AdminMissing()=>new(Unavailable,"ledger-unavailable",null,null,null);
    private static bool Utc(DateTimeOffset? t)=>t.HasValue&&t.Value.Offset==TimeSpan.Zero&&t.Value>DateTimeOffset.UnixEpoch&&t.Value<=DateTimeOffset.UtcNow.AddSeconds(10);
    private static bool Exact(JsonElement e,params string[] keys)=>e.ValueKind==JsonValueKind.Object&&e.EnumerateObject().Count()==keys.Length&&
        new HashSet<string>(e.EnumerateObject().Select(x=>x.Name),StringComparer.Ordinal).SetEquals(keys);
    private static bool OneOf(string? s,params string[] xs)=>xs.Contains(s,StringComparer.Ordinal);
    private static bool NonNegative(int? v)=>v is >=0 and <=256;
    internal static string Consistency(Snapshot s)=>s.Storage.State!=Available||s.Live.State!=Available?"NOT_COMPARABLE":s.Live.SelectedOnline>s.Storage.Characters?"SKEW_REOBSERVE":"OBSERVATIONS_WITHIN_BOUNDS";
    internal static string Overall(Snapshot s)=>s.Storage.State!=Available&&s.Live.State!=Available?Unavailable:
        s.Storage.State==Available&&s.Storage.CreatedHistoryState==Available&&s.Live.State==Available&&s.Live.PartitionState==Available&&s.Activity.State==Available&&(s.Admin==null||s.Admin.State==Available)&&Consistency(s)!="SKEW_REOBSERVE"?"READY":Partial;
    internal static Snapshot? Parse(string raw,bool includeAdmin){
        try{
            if(raw.Length>32768)return null;using var doc=JsonDocument.Parse(raw,new JsonDocumentOptions{MaxDepth=12});var e=doc.RootElement;
            if(!Exact(e,"success","data","error")||e.GetProperty("success").ValueKind!=JsonValueKind.True||e.GetProperty("error").ValueKind!=JsonValueKind.Null)return null;
            var d=e.GetProperty("data");if(!Exact(d,"schema","storage","live","activity","admin","playerActivityHistoryState"))return null;
            var st=d.GetProperty("storage");var lv=d.GetProperty("live");var act=d.GetProperty("activity");var ad=d.GetProperty("admin");
            if(!Exact(st,"state","backend","code","observedUtc","accounts","characters","createdHistoryState","createdDays")||
              !Exact(lv,"state","code","observedUtc","selectedOnline","partitionState","groups","unmappedOnline")||
              !Exact(act,"state","code","observedUtc","revision","masterEnabled","configured","active","scheduled","ended","disabled","masterSuppressed")||
              (includeAdmin?!Exact(ad,"state","code","observedUtc","credentialLedgerRecords7UtcDays","directItemReceiptRecords7UtcDays"):ad.ValueKind!=JsonValueKind.Null))return null;
            var days=st.GetProperty("createdDays");if(days.ValueKind!=JsonValueKind.Null&&(days.ValueKind!=JsonValueKind.Array||days.GetArrayLength()!=7||days.EnumerateArray().Any(x=>!Exact(x,"utcDay","createdRecords"))))return null;
            var groups=lv.GetProperty("groups");if(groups.ValueKind!=JsonValueKind.Null&&(groups.ValueKind!=JsonValueKind.Array||groups.GetArrayLength()>128||groups.EnumerateArray().Any(x=>!Exact(x,"group","selectedOnline"))))return null;
            var result=JsonSerializer.Deserialize<Snapshot>(d,new JsonSerializerOptions(JsonSerializerDefaults.Web){MaxDepth=12});return Validate(result,includeAdmin)?result:null;
        }catch(Exception ex) when(ex is JsonException or InvalidOperationException or ArgumentException or OverflowException or NullReferenceException){return null;}
    }
    internal static bool Validate(Snapshot? s,bool includeAdmin){
        if(s==null||s.Schema!=Schema||s.PlayerActivityHistoryState!=NoTelemetry||s.Storage==null||s.Live==null||s.Activity==null||(s.Admin!=null)!=includeAdmin)return false;
        var st=s.Storage;var lv=s.Live;var act=s.Activity;
        if(!OneOf(st.Backend,"file","postgres")||!OneOf(st.State,Available,Unavailable)||!OneOf(st.CreatedHistoryState,Available,Unavailable))return false;
        if(st.State==Available){if(st.Code!="ok"||!Utc(st.ObservedUtc)||!Count(st.Accounts)||!Count(st.Characters))return false;
            if(st.CreatedHistoryState==Available){if(st.CreatedDays==null||st.CreatedDays.Length!=7)return false;
              var expected=Days(st.ObservedUtc!.Value,st.CreatedDays.Select(x=>x.CreatedRecords).ToArray());if(!expected.SequenceEqual(st.CreatedDays)||st.CreatedDays.Any(x=>!Count(x.CreatedRecords))||st.CreatedDays.Sum(x=>x.CreatedRecords)>st.Accounts)return false;}
            else if(st.CreatedDays!=null)return false;
        }else if(st.Code!="storage-unavailable"||st.ObservedUtc!=null||st.Accounts!=null||st.Characters!=null||st.CreatedHistoryState!=Unavailable||st.CreatedDays!=null)return false;
        if(!OneOf(lv.State,Available,Unavailable,Busy)||!OneOf(lv.PartitionState,Available,Unavailable,Partial))return false;
        if(lv.State==Available){if(lv.Code!="ok"||!Utc(lv.ObservedUtc)||!Count(lv.SelectedOnline))return false;
            if(lv.PartitionState==Unavailable){if(lv.Groups!=null||lv.UnmappedOnline!=null)return false;}
            else if(lv.Groups==null||lv.Groups.Length>128||!Count(lv.UnmappedOnline)||lv.Groups.Any(x=>x.Group==0||!Count(x.SelectedOnline))||lv.Groups.Select(x=>x.Group).Distinct().Count()!=lv.Groups.Length||lv.Groups.Sum(x=>x.SelectedOnline)+lv.UnmappedOnline!=lv.SelectedOnline||
                     (lv.PartitionState==Available)!=(lv.UnmappedOnline==0))return false;
        }else if(!OneOf(lv.Code,"live-unavailable","gate-busy")||lv.ObservedUtc!=null||lv.SelectedOnline!=null||lv.PartitionState!=Unavailable||lv.Groups!=null||lv.UnmappedOnline!=null)return false;
        if(act.State==Available){if(act.Code!="ok"||!Utc(act.ObservedUtc)||act.Revision==null||!long.TryParse(act.Revision,NumberStyles.None,CultureInfo.InvariantCulture,out long revision)||revision<0||revision.ToString(CultureInfo.InvariantCulture)!=act.Revision||act.MasterEnabled==null||
           !NonNegative(act.Configured)||!NonNegative(act.Active)||!NonNegative(act.Scheduled)||!NonNegative(act.Ended)||!NonNegative(act.Disabled)||!NonNegative(act.MasterSuppressed)||act.Active+act.Scheduled+act.Ended+act.Disabled+act.MasterSuppressed!=act.Configured)return false;}
        else if(act.State!=Unavailable||!OneOf(act.Code,"activity-not-observed","activity-busy")||act.ObservedUtc!=null||act.Revision!=null||act.MasterEnabled!=null||act.Configured!=null||act.Active!=null||act.Scheduled!=null||act.Ended!=null||act.Disabled!=null||act.MasterSuppressed!=null)return false;
        if(s.Admin is { } a){if(a.State==Available){if(a.Code!="ok"||!Utc(a.ObservedUtc)||!Count(a.CredentialLedgerRecords7UtcDays)||!Count(a.DirectItemReceiptRecords7UtcDays))return false;}
          else if(a.State!=Unavailable||a.Code!="ledger-unavailable"||a.ObservedUtc!=null||a.CredentialLedgerRecords7UtcDays!=null||a.DirectItemReceiptRecords7UtcDays!=null)return false;}
        return true;
    }
}
