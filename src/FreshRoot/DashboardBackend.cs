using System;
using System.Data;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using DashboardV4;
using Npgsql;

namespace FreshRoot;

// Isolated bounded candidate. Aggregate inside authoritative store / owner
// boundary, never call ListAllCharacters or return row identity to Web.
public sealed partial class CharStore
{
    private string DashboardMode=>_startedOnPostgres?"postgres":"file";
    private NpgsqlConnection DashboardDb(){
        if(PersistenceFaulted||!_startedOnPostgres||!PostgresUp)throw new InvalidOperationException("Storage unavailable.");
        var settings=new NpgsqlConnectionStringBuilder(_cfg.ConnectionString){Timeout=2,CommandTimeout=2};var db=new NpgsqlConnection(settings.ConnectionString);
        try{db.Open();return db;}catch{db.Dispose();throw;}
    }
    private static void DashboardBound(NpgsqlConnection db,NpgsqlTransaction tx){using var q=new NpgsqlCommand("SET TRANSACTION READ ONLY; SET LOCAL lock_timeout='600ms'; SET LOCAL statement_timeout='1200ms'",db,tx);q.ExecuteNonQuery();}
    internal const int DashboardMaxFileRows=100000;
    internal static bool DashboardFileCountAllowed(int limit,int count)=>limit>=1&&limit<=DashboardMaxFileRows&&count>=0&&count<=limit;
    internal StorageSection ReadDashboardStorage(int fileLimit=DashboardMaxFileRows){
        try{
            if(_startedOnPostgres){using var db=DashboardDb();using var tx=db.BeginTransaction(IsolationLevel.RepeatableRead);DashboardBound(db,tx);
                var now=DateTimeOffset.UtcNow;long max=now.ToUnixTimeSeconds(),start=DashboardContract.WindowStart(now).ToUnixTimeSeconds();
                string bins=string.Join(",",Enumerable.Range(0,7).Select(i=>$"count(*) FILTER(WHERE created>=@b{i} AND created<@b{i+1} AND created<=@now)"));
                long ac,invalid;var values=new long[7];
                using(var q=new NpgsqlCommand("SELECT count(*),count(*) FILTER(WHERE created<=0 OR created>@now),"+bins+" FROM accounts",db,tx)){
                    q.Parameters.AddWithValue("now",max);for(int i=0;i<=7;i++)q.Parameters.AddWithValue("b"+i,start+86400L*i);
                    using var r=q.ExecuteReader();if(!r.Read())throw new InvalidOperationException();ac=r.GetInt64(0);invalid=r.GetInt64(1);for(int i=0;i<7;i++)values[i]=r.GetInt64(i+2);}
                using var c=new NpgsqlCommand("SELECT count(*) FROM characters",db,tx);long ch=(long)c.ExecuteScalar()!;tx.Rollback();
                if(PersistenceFaulted||!PostgresUp||!DashboardContract.Count(ac)||!DashboardContract.Count(ch))return DashboardContract.StorageMissing(DashboardMode);
                return new(DashboardContract.Available,DashboardMode,"ok",now,ac,ch,invalid==0?DashboardContract.Available:DashboardContract.Unavailable,invalid==0?DashboardContract.Days(now,values):null);
            }
            if(!Monitor.TryEnter(_gate,TimeSpan.FromMilliseconds(180)))return DashboardContract.StorageMissing(DashboardMode);
            try{
                if(PersistenceFaulted||_file.Accounts==null||_file.Characters==null||!DashboardFileCountAllowed(fileLimit,_file.Accounts.Count)||!DashboardFileCountAllowed(fileLimit,_file.Characters.Count)||_file.Accounts.Any(a=>a==null)||_file.Characters.Any(c=>c==null)||
                   _file.Accounts.Select(a=>a.Id).Distinct(StringComparer.Ordinal).Count()!=_file.Accounts.Count||_file.Characters.Select(c=>c.Id).Distinct().Count()!=_file.Characters.Count)
                    return DashboardContract.StorageMissing(DashboardMode);
                var now=DateTimeOffset.UtcNow;long max=now.ToUnixTimeSeconds(),start=DashboardContract.WindowStart(now).ToUnixTimeSeconds();var vals=new long[7];bool invalid=false;
                foreach(var row in _file.Accounts){long ts=row.Created;if(ts<=0||ts>max){invalid=true;continue;}if(ts>=start)vals[(int)((ts-start)/86400)]++;}
                if(PersistenceFaulted)return DashboardContract.StorageMissing(DashboardMode);
                return new(DashboardContract.Available,DashboardMode,"ok",now,_file.Accounts.Count,_file.Characters.Count,invalid?DashboardContract.Unavailable:DashboardContract.Available,invalid?null:DashboardContract.Days(now,vals));
            }finally{Monitor.Exit(_gate);}
        }catch(Exception){return DashboardContract.StorageMissing(DashboardMode);}
    }
    internal AdminSection ReadDashboardAdmin(int fileLimit=DashboardMaxFileRows){
        try{
            if(_startedOnPostgres){using var db=DashboardDb();using var tx=db.BeginTransaction(IsolationLevel.RepeatableRead);DashboardBound(db,tx);var now=DateTimeOffset.UtcNow;
                long lo=DashboardContract.WindowStart(now).ToUnixTimeMilliseconds(),hi=now.ToUnixTimeMilliseconds();
                using var q=new NpgsqlCommand("SELECT (SELECT count(*) FROM account_credential_audit WHERE changed_ms>=@lo AND changed_ms<=@hi),(SELECT count(*) FROM gm_batch_item_receipts WHERE created_ms>=@lo AND created_ms<=@hi),(SELECT count(*) FROM account_credential_audit WHERE changed_ms<=0 OR changed_ms>@hi),(SELECT count(*) FROM gm_batch_item_receipts WHERE created_ms<=0 OR created_ms>@hi)",db,tx);
                q.Parameters.AddWithValue("lo",lo);q.Parameters.AddWithValue("hi",hi);long a,r;
                using(var rd=q.ExecuteReader()){if(!rd.Read()||rd.GetInt64(2)!=0||rd.GetInt64(3)!=0)return DashboardContract.AdminMissing();a=rd.GetInt64(0);r=rd.GetInt64(1);}tx.Rollback();
                return !PersistenceFaulted&&PostgresUp&&DashboardContract.Count(a)&&DashboardContract.Count(r)?new(DashboardContract.Available,"ok",now,a,r):DashboardContract.AdminMissing();}
            if(!Monitor.TryEnter(_gate,TimeSpan.FromMilliseconds(180)))return DashboardContract.AdminMissing();
            try{var now=DateTimeOffset.UtcNow;long lo=DashboardContract.WindowStart(now).ToUnixTimeMilliseconds(),hi=now.ToUnixTimeMilliseconds();
                if(PersistenceFaulted||_file.CredentialAudits==null||_file.GmBatchItemReceipts==null||!DashboardFileCountAllowed(fileLimit,_file.CredentialAudits.Count)||!DashboardFileCountAllowed(fileLimit,_file.GmBatchItemReceipts.Count)||_file.CredentialAudits.Any(x=>x==null||x.ChangedMs<=0||x.ChangedMs>hi)||
                    _file.GmBatchItemReceipts.Values.Any(x=>x==null||!x.Committed||x.Replayed||x.CreatedUtc==null||x.CreatedUtc.Value.ToUnixTimeMilliseconds()<=0||x.CreatedUtc.Value.ToUnixTimeMilliseconds()>hi))return DashboardContract.AdminMissing();
                if(PersistenceFaulted)return DashboardContract.AdminMissing();
                return new(DashboardContract.Available,"ok",now,_file.CredentialAudits.LongCount(x=>x.ChangedMs>=lo),_file.GmBatchItemReceipts.Values.LongCount(x=>x.CreatedUtc!.Value.ToUnixTimeMilliseconds()>=lo));
            }finally{Monitor.Exit(_gate);}
        }catch(Exception){return DashboardContract.AdminMissing();}
    }
}
public sealed partial class GameServer
{
    private async Task<LiveSection> DashboardLiveAsync(){
        if(_pending==null||_handoff==null||_testCommandContext.Value)return DashboardContract.LiveMissing();
        if(!await _testCommandGate.WaitAsync(TimeSpan.FromMilliseconds(180)))return DashboardContract.LiveMissing(DashboardContract.Busy,"gate-busy");
        try{
            // Copy selected live sessions under real gate. Final transport
            // cleanup may race outside gate, so report observed not atomic
            // with storage. Exclude pending/select-screen/closing streams.
            var rows=_online.ToArray().Where(x=>x.Value.Authed&&x.Value.Account!=null&&x.Value.Selected?.Id==x.Key&&x.Value.Selected.AccountId==x.Value.Account&&
                x.Value.Stream!=null&&!x.Value.ModerationClosing&&x.Value.ModerationRevision!=Guid.Empty).Select(x=>x.Value.GamePort).ToArray();
            var now=DateTimeOffset.UtcNow;
            if(_table==null||!_table.DashboardBoundDirectoryReady)return new(DashboardContract.Available,"ok",now,rows.LongLength,DashboardContract.Unavailable,null,null);
            var map=_table.DirectoryEndpoints.ToArray();if(map.Any(x=>x.Def.Group==0)||map.Select(x=>x.Port).Distinct().Count()!=map.Length||map.Select(x=>x.Def.Group).Distinct().Count()>128)
                return new(DashboardContract.Available,"ok",now,rows.LongLength,DashboardContract.Unavailable,null,null);
            var lookup=map.ToDictionary(x=>x.Port,x=>x.Def.Group);var counts=map.Select(x=>x.Def.Group).Distinct().ToDictionary(x=>x,x=>0L);long unknown=0;
            foreach(int port in rows){if(lookup.TryGetValue(port,out uint group))counts[group]++;else unknown++;}
            return new(DashboardContract.Available,"ok",now,rows.LongLength,unknown==0?DashboardContract.Available:DashboardContract.Partial,
                counts.OrderBy(x=>x.Key).Select(x=>new GroupCount(x.Key,x.Value)).ToArray(),unknown);
        }catch(Exception){return DashboardContract.LiveMissing();}finally{_testCommandGate.Release();}
    }
    private ActivitySection DashboardActivity(){
        try{var activity=_activities;if(activity==null)return DashboardContract.ActivityMissing();var state=activity.TryReadDashboard();if(state==null)return DashboardContract.ActivityMissing("activity-busy");
            var now=DateTimeOffset.UtcNow;int active=0,future=0,ended=0,disabled=0,master=0;
            foreach(var e in state.Events){if(!e.Enabled)disabled++;else if(e.EndUtc.HasValue&&e.EndUtc.Value<=now)ended++;else if(e.StartUtc.HasValue&&e.StartUtc.Value>now)future++;else if(!state.MasterEnabled)master++;else active++;}
            return new(DashboardContract.Available,"ok",now,state.Revision.ToString(CultureInfo.InvariantCulture),state.MasterEnabled,state.Events.Length,active,future,ended,disabled,master);
        }catch(Exception){return DashboardContract.ActivityMissing();}
    }
    internal async Task<Snapshot> ReadDashboardAggregateAsync(bool includeAdmin){
        // No DB operation while gameplay gate is held. Each source is a
        // separately timestamped observation; cross-store is not ACID.
        var live=await DashboardLiveAsync();var activity=DashboardActivity();var storage=_store.ReadDashboardStorage();var admin=includeAdmin?(storage.State==DashboardContract.Available?_store.ReadDashboardAdmin():DashboardContract.AdminMissing()):null;
        return new(DashboardContract.Schema,storage,live,activity,admin,DashboardContract.NoTelemetry);
    }
}
