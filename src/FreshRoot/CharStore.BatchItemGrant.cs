using System;
using System.Collections.Generic;
using System.Data;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;

namespace FreshRoot;

public sealed partial class CharStore
{
    private sealed record BatchInventoryChange(string OldState,string NewState,long Revision,BatchItemLine Line);

    private static void ValidateBatchItemSchema(NpgsqlConnection db,NpgsqlTransaction? txn)
    {
        using(var shape=new NpgsqlCommand("SELECT request_id,fingerprint,result_json,created_ms FROM gm_batch_item_receipts WHERE FALSE",db,txn))
        using(var read=shape.ExecuteReader())
        {
            Type[] expected={typeof(Guid),typeof(string),typeof(string),typeof(long)};
            if(read.FieldCount!=expected.Length||expected.Where((type,index)=>read.GetFieldType(index)!=type).Any())
                throw new InvalidDataException("Batch receipt schema incompatible.");
        }
        using var key=new NpgsqlCommand("SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='gm_batch_item_receipts'::regclass AND contype='p' AND pg_get_constraintdef(oid)='PRIMARY KEY (request_id)')",db,txn);
        if(key.ExecuteScalar() is not true)throw new InvalidDataException("Batch receipt idempotency key missing.");
    }

    private NpgsqlConnection OpenBatchDb()
    {
        if(!_startedOnPostgres||!PostgresUp)throw new IOException("Batch storage unavailable.");
        var settings=new NpgsqlConnectionStringBuilder(_cfg.ConnectionString){Timeout=4,CommandTimeout=4};
        var db=new NpgsqlConnection(settings.ConnectionString);
        try{db.Open();return db;}catch{db.Dispose();throw;}
    }

    private static void BoundBatchTransaction(NpgsqlConnection db,NpgsqlTransaction tx)
    {
        // Do not hold the all-gameplay gate indefinitely if an operator or
        // other database transaction is blocking a recipient row.
        using var timeout=new NpgsqlCommand("SET LOCAL lock_timeout='1500ms'; SET LOCAL statement_timeout='4000ms'",db,tx);
        timeout.ExecuteNonQuery();
    }

    private BatchItemReceipt? ReadBatchFile(BatchItemGrantPlan plan)
    {
        if(_file.GmBatchItemReceipts==null)throw new InvalidDataException("Batch receipt ledger unavailable.");
        return _file.GmBatchItemReceipts.TryGetValue(plan.RequestId,out var prior)?ReplayReceipt(plan,prior):null;
    }

    private static bool NormalBagSlot(int slot)=>slot is >=65 and <=120;
    private static bool ExistingConsumableSlot(int slot)=>NormalBagSlot(slot)||slot is >=3 and <=8;

    // Strict parse and pure bounded change. Never use fallback GetInventory /
    // WithInventory because those intentionally drop malformed and extra fields.
    private static BatchInventoryChange PlanBatchInventory(BatchItemRecipient recipient,int item,int count,string state,long revision)
    {
        try
        {
            if(JsonNode.Parse(state) is not JsonObject root || root["inventory"] is not JsonArray inventory)
                throw new InvalidDataException("Recipient inventory unavailable.");
            var used=new HashSet<int>();
            JsonArray? stack=null;int slot=-1;long before=0;
            foreach(var node in inventory)
            {
                if(node is not JsonArray row||row.Count<3||row[0] is not JsonValue sv||!sv.TryGetValue<int>(out int s)||
                    row[1] is not JsonValue iv||!iv.TryGetValue<long>(out long id)||
                    row[2] is not JsonValue cv||!cv.TryGetValue<long>(out long quantity)||s<1||s>65535||id<=0||quantity<=0)
                    throw new InvalidDataException("Recipient inventory invalid.");
                if(ExistingConsumableSlot(s)&&!used.Add(s))throw new InvalidDataException("Ambiguous ordinary inventory slot.");
                if(id!=item)continue;
                if(stack!=null||!ExistingConsumableSlot(s)||row.Count!=3)
                    throw new InvalidDataException("Ambiguous existing item stack.");
                stack=row;slot=s;before=quantity;
            }
            if(stack==null)
            {
                // Direct delivery to main consumable slots only, never allocate
                // a new quickbar or special-container slot.
                slot=FirstFreeSlot(used,65,120);
                if(slot<0)throw new InvalidDataException("Recipient ordinary inventory full.");
            }
            long after=checked(before+count);
            if(count<1||after>BatchItemGrantPlan.StackLimit)
                throw new InvalidDataException("Recipient stack capacity insufficient.");
            if(stack!=null)stack[2]=JsonValue.Create(after);
            else inventory.Add(new JsonArray(JsonValue.Create(slot),JsonValue.Create(item),JsonValue.Create(after)));
            return new(state,root.ToJsonString(),revision,
                new BatchItemLine(recipient.CharacterId,recipient.AccountId,item,count,slot,before,after));
        }
        catch(Exception ex) when(ex is JsonException or FormatException or InvalidOperationException or OverflowException)
        {throw new InvalidDataException("Recipient inventory invalid.");}
    }

    private static BatchItemReceipt BuildReceipt(BatchItemGrantPlan plan,List<BatchInventoryChange> changes,bool committed)=>
        new(plan.RequestId,plan.Fingerprint,plan.ItemId,plan.CountPerRecipient,plan.TotalCount,plan.Reason,
            changes.Select(x=>x.Line).ToArray(),committed?DateTimeOffset.UtcNow:null,committed,false);

    // Stop rather than regrant if persisted idempotency evidence is damaged or
    // bound to different content. This check does not depend on live inventory
    // or current catalog; the committed receipt survives usage/deletion.
    private static BatchItemReceipt ReplayReceipt(BatchItemGrantPlan plan,BatchItemReceipt? stored)
    {
        if(stored==null)throw new InvalidDataException("Stored batch receipt missing; do not retry.");
        if(stored.RequestId!=plan.RequestId||!BatchItemGrantPlan.Matches(stored.Fingerprint,plan.Fingerprint))
            throw new InvalidDataException("Batch request ID already has different content.");
        if(!stored.Committed||stored.Replayed||stored.CreatedUtc==null||stored.Recipients==null||
           stored.Authority!="local-owner-management"||stored.Delivery!="offline-inventory"||
           stored.TotalCount!=plan.TotalCount||stored.ItemId!=plan.ItemId||stored.CountPerRecipient!=plan.CountPerRecipient||
           stored.Reason!=plan.Reason||stored.Recipients.Length!=plan.Recipients.Count)
            throw new InvalidDataException("Stored batch receipt incomplete; do not retry.");
        for(int i=0;i<stored.Recipients.Length;i++)
        {
            var actual=stored.Recipients[i];var expected=plan.Recipients[i];
            if(actual==null||actual.CharacterId!=expected.CharacterId||actual.AccountId!=expected.AccountId||
                actual.ItemId!=plan.ItemId||actual.Count!=plan.CountPerRecipient||!ExistingConsumableSlot(actual.Slot)||
                actual.Before<0||actual.After<1||actual.After>BatchItemGrantPlan.StackLimit||
                actual.After-actual.Before!=actual.Count)
                throw new InvalidDataException("Stored batch receipt invalid; do not retry.");
        }
        return stored with {Replayed=true};
    }

    private static BatchItemReceipt? ReadBatchPg(NpgsqlConnection db,NpgsqlTransaction? tx,BatchItemGrantPlan plan)
    {
        using var cmd=new NpgsqlCommand("SELECT fingerprint,result_json FROM gm_batch_item_receipts WHERE request_id=@id",db,tx);
        cmd.Parameters.AddWithValue("id",plan.RequestId);
        using var read=cmd.ExecuteReader();
        if(!read.Read())return null;
        if(!BatchItemGrantPlan.Matches(read.GetString(0),plan.Fingerprint))
            throw new InvalidDataException("Batch request ID already has different content.");
        BatchItemReceipt receipt;
        try{receipt=JsonSerializer.Deserialize<BatchItemReceipt>(read.GetString(1))??throw new InvalidDataException("Stored batch receipt invalid.");}
        catch(JsonException){throw new InvalidDataException("Stored batch receipt invalid.");}
        return ReplayReceipt(plan,receipt);
    }

    internal BatchItemReceipt? ReadExistingBatchItemReceipt(BatchItemGrantPlan plan)
    {
        if(_startedOnPostgres){using var db=OpenBatchDb();return ReadBatchPg(db,null,plan);}
        lock(_gate)
            return ReadBatchFile(plan);
    }

    private static void RequireBatchCatalog(BatchItemGrantPlan plan)
    {
        if(!BatchItemCatalog.Allows(plan.ItemId))throw new InvalidDataException("Item not in verified ordinary stackable whitelist.");
    }

    private List<BatchInventoryChange> PlanBatchFile(BatchItemGrantPlan plan)
    {
        var result=new List<BatchInventoryChange>(plan.Recipients.Count);
        foreach(var recipient in plan.Recipients)
        {
            var account=_file.Accounts.SingleOrDefault(x=>x.Id==recipient.AccountId);
            if(account==null||account.Banned||string.IsNullOrEmpty(account.PasswordHash))
                throw new InvalidDataException("Recipient account unavailable.");
            var row=_file.Characters.SingleOrDefault(c=>c.Id==recipient.CharacterId);
            if(row==null||row.AccountId!=recipient.AccountId)throw new InvalidDataException("Recipient ownership mismatch.");
            result.Add(PlanBatchInventory(recipient,plan.ItemId,plan.CountPerRecipient,row.StateJson,0));
        }
        return result;
    }

    private static List<BatchInventoryChange> PlanBatchPg(NpgsqlConnection db,NpgsqlTransaction tx,BatchItemGrantPlan plan,bool locks)
    {
        // Lock accounts then character IDs in deterministic order, verifying
        // account is real, can authenticate and is not banned without reading hashes.
        foreach(string account in plan.Recipients.Select(x=>x.AccountId).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
        {
            using var cmd=new NpgsqlCommand("SELECT 1 FROM accounts WHERE id=@a AND NOT banned AND password_hash IS NOT NULL AND length(password_hash)>0"+(locks?" FOR UPDATE":""),db,tx);
            cmd.Parameters.AddWithValue("a",account);
            if(cmd.ExecuteScalar()==null)throw new InvalidDataException("Recipient account unavailable.");
        }
        var result=new List<BatchInventoryChange>(plan.Recipients.Count);
        foreach(var recipient in plan.Recipients)
        {
            using var cmd=new NpgsqlCommand("SELECT state_json,revision FROM characters WHERE id=@id AND account_id=@a"+(locks?" FOR UPDATE":""),db,tx);
            cmd.Parameters.AddWithValue("id",recipient.CharacterId);cmd.Parameters.AddWithValue("a",recipient.AccountId);
            using var read=cmd.ExecuteReader();
            if(!read.Read())throw new InvalidDataException("Recipient ownership mismatch.");
            result.Add(PlanBatchInventory(recipient,plan.ItemId,plan.CountPerRecipient,read.GetString(0),read.GetInt64(1)));
        }
        return result;
    }

    internal BatchItemReceipt PreviewBatchItems(BatchItemGrantPlan plan)
    {
        if(_startedOnPostgres)
        {
            using var db=OpenBatchDb();
            using var tx=db.BeginTransaction(IsolationLevel.RepeatableRead);
            BoundBatchTransaction(db,tx);
            var previous=ReadBatchPg(db,tx,plan);if(previous!=null)return previous;
            RequireBatchCatalog(plan);
            return BuildReceipt(plan,PlanBatchPg(db,tx,plan,locks:false),committed:false);
        }
        lock(_gate)
        {
            var previous=ReadBatchFile(plan);if(previous!=null)return previous;
            RequireBatchCatalog(plan);
            return BuildReceipt(plan,PlanBatchFile(plan),committed:false);
        }
    }

    internal BatchItemReceipt CommitBatchItems(BatchItemGrantPlan plan)
    {
        if(_startedOnPostgres)
        {
            using var db=OpenBatchDb();
            using var tx=db.BeginTransaction();
            BoundBatchTransaction(db,tx);
            // A reservation is invisible to other readers until this transaction
            // commits. Concurrent same-ID writers wait on the actual unique key.
            using var reserve=new NpgsqlCommand(
                "INSERT INTO gm_batch_item_receipts(request_id,fingerprint,result_json,created_ms) VALUES(@id,@fp,'{}',0) ON CONFLICT(request_id) DO NOTHING RETURNING request_id",db,tx);
            reserve.Parameters.AddWithValue("id",plan.RequestId);reserve.Parameters.AddWithValue("fp",plan.Fingerprint);
            if(reserve.ExecuteScalar()==null)
                return ReadBatchPg(db,tx,plan)??throw new InvalidDataException("Batch receipt unavailable; outcome unknown.");
            RequireBatchCatalog(plan);
            // Validate *all* targets, locks, ownership and capacity before first write.
            var changes=PlanBatchPg(db,tx,plan,locks:true);
            foreach(var change in changes)
            {
                using var update=new NpgsqlCommand(
                    "UPDATE characters SET state_json=@next,revision=revision+1 WHERE id=@id AND account_id=@a AND revision=@r AND state_json=@old",db,tx);
                update.Parameters.AddWithValue("next",change.NewState);update.Parameters.AddWithValue("old",change.OldState);
                update.Parameters.AddWithValue("id",change.Line.CharacterId);update.Parameters.AddWithValue("a",change.Line.AccountId);
                update.Parameters.AddWithValue("r",change.Revision);
                if(update.ExecuteNonQuery()!=1)throw new InvalidDataException("Batch target changed; nothing delivered.");
            }
            var receipt=BuildReceipt(plan,changes,committed:true);
            using var finish=new NpgsqlCommand(
                "UPDATE gm_batch_item_receipts SET result_json=@receipt,created_ms=@ms WHERE request_id=@id AND fingerprint=@fp AND result_json='{}'",db,tx);
            finish.Parameters.AddWithValue("receipt",JsonSerializer.Serialize(receipt));
            finish.Parameters.AddWithValue("ms",receipt.CreatedUtc!.Value.ToUnixTimeMilliseconds());
            finish.Parameters.AddWithValue("id",plan.RequestId);finish.Parameters.AddWithValue("fp",plan.Fingerprint);
            if(finish.ExecuteNonQuery()!=1)throw new IOException("Batch audit/receipt write failed.");
            tx.Commit();return receipt;
        }
        lock(_gate)
        {
            var previous=ReadBatchFile(plan);if(previous!=null)return previous;
            RequireBatchCatalog(plan);
            var changes=PlanBatchFile(plan);
            var backups=new List<(int Index,CharRow Row)>(changes.Count);
            foreach(var change in changes)
            {
                int index=_file.Characters.FindIndex(c=>c.Id==change.Line.CharacterId&&c.AccountId==change.Line.AccountId&&c.StateJson==change.OldState);
                if(index<0)throw new InvalidDataException("Batch target changed; nothing delivered.");
                backups.Add((index,_file.Characters[index]));
            }
            var receipt=BuildReceipt(plan,changes,committed:true);
            bool added=false;
            try
            {
                for(int i=0;i<changes.Count;i++)
                    _file.Characters[backups[i].Index]=backups[i].Row with {StateJson=changes[i].NewState};
                _file.GmBatchItemReceipts.Add(plan.RequestId,receipt);added=true;
                // Same file replacement includes every target and durable receipt.
                SaveFile();return receipt;
            }
            catch
            {
                foreach(var backup in backups)_file.Characters[backup.Index]=backup.Row;
                if(added)_file.GmBatchItemReceipts.Remove(plan.RequestId);
                throw;
            }
        }
    }
}
