using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace FreshRoot;

internal sealed record BatchItemRecipient(int CharacterId,string AccountId);

// v1 wire fingerprint deliberately matches GmWeb BatchGrantPlan. Server
// repeats normalization; a fingerprint is only content identity, not authority.
internal sealed class BatchItemGrantPlan
{
    internal const int MaxRecipients=20,MaxCount=1000,MaxTotal=20000,MaxReason=120,StackLimit=1000;
    internal const string Schema="gm-batch-plan-v1";
    private static readonly UTF8Encoding StrictUtf8=new(false,true);
    internal Guid RequestId {get;}
    internal string Fingerprint {get;}
    internal IReadOnlyList<BatchItemRecipient> Recipients {get;}
    internal int ItemId {get;}
    internal int CountPerRecipient {get;}
    internal string Reason {get;}
    internal int TotalCount=>checked(Recipients.Count*CountPerRecipient);
    private BatchItemGrantPlan(Guid requestId,BatchItemRecipient[] recipients,int itemId,int count,string reason)
    {
        RequestId=requestId;Recipients=Array.AsReadOnly(recipients);ItemId=itemId;CountPerRecipient=count;Reason=reason;
        using var bytes=new MemoryStream();
        using(var json=new Utf8JsonWriter(bytes)){
            json.WriteStartObject();json.WriteString("schema",Schema);json.WriteNumber("itemId",ItemId);
            json.WriteNumber("countPerRecipient",CountPerRecipient);json.WriteString("reason",Reason);
            json.WriteStartArray("recipients");
            foreach(var recipient in Recipients){
                json.WriteStartObject();json.WriteNumber("characterId",recipient.CharacterId);
                json.WriteString("accountId",recipient.AccountId);json.WriteEndObject();
            }
            json.WriteEndArray();json.WriteEndObject();
        }
        Fingerprint=Convert.ToHexString(SHA256.HashData(bytes.ToArray()));
    }
    internal static bool ValidText(string? text,int max)
    {
        if(string.IsNullOrWhiteSpace(text)||text.Length>max||text.Any(char.IsControl))return false;
        try{StrictUtf8.GetByteCount(text);return true;}catch(EncoderFallbackException){return false;}
    }
    internal static BatchItemGrantPlan Create(Guid id,IEnumerable<BatchItemRecipient> recipients,int item,int count,string reason)
    {
        if(id==Guid.Empty||item<=0||count<1||count>MaxCount||!ValidText(reason,MaxReason))
            throw new InvalidDataException("Invalid bounded inventory batch.");
        var list=recipients.Take(MaxRecipients+1).ToArray();
        if(list.Length<1||list.Length>MaxRecipients||checked(list.Length*count)>MaxTotal)
            throw new InvalidDataException("Invalid batch recipient or quantity limit.");
        var seen=new HashSet<int>();
        foreach(var row in list)
            if(row==null||row.CharacterId<=0||!ValidText(row.AccountId,128)||row.AccountId.Trim()!=row.AccountId||!seen.Add(row.CharacterId))
                throw new InvalidDataException("Invalid exact or duplicate batch recipient.");
        Array.Sort(list,(a,b)=>a.CharacterId.CompareTo(b.CharacterId));
        return new BatchItemGrantPlan(id,list,item,count,reason.Trim());
    }
    internal static bool Matches(string? supplied,string expected)
    {
        if(supplied is not {Length:64}||supplied.Any(c=>!(c>='0'&&c<='9'||c>='A'&&c<='F')))return false;
        return CryptographicOperations.FixedTimeEquals(Convert.FromHexString(supplied),Convert.FromHexString(expected));
    }
    private static void RequireObject(JsonElement value,params string[] keys)
    {
        if(value.ValueKind!=JsonValueKind.Object)throw new InvalidDataException("Invalid batch object.");
        var actual=value.EnumerateObject().Select(x=>x.Name).ToArray();
        if(actual.Length!=keys.Length||!new HashSet<string>(actual,StringComparer.Ordinal).SetEquals(keys))
            throw new InvalidDataException("Invalid batch fields.");
    }
    internal static BatchItemGrantPlan Parse(JsonElement value)
    {
        try{
            RequireObject(value,"requestId","fingerprint","itemId","countPerRecipient","reason","recipients");
            if(!Guid.TryParseExact(value.GetProperty("requestId").GetString(),"D",out Guid id))
                throw new InvalidDataException("Invalid batch request id.");
            var rows=value.GetProperty("recipients");
            if(rows.ValueKind!=JsonValueKind.Array||rows.GetArrayLength()>MaxRecipients)throw new InvalidDataException("Invalid batch recipients.");
            var recipients=new List<BatchItemRecipient>();
            foreach(var entry in rows.EnumerateArray()){
                RequireObject(entry,"characterId","accountId");
                recipients.Add(new(entry.GetProperty("characterId").GetInt32(),entry.GetProperty("accountId").GetString()??""));
            }
            var plan=Create(id,recipients,value.GetProperty("itemId").GetInt32(),value.GetProperty("countPerRecipient").GetInt32(),
                value.GetProperty("reason").GetString()??"");
            if(!Matches(value.GetProperty("fingerprint").GetString(),plan.Fingerprint))throw new InvalidDataException("Batch fingerprint mismatch.");
            return plan;
        }
        catch(Exception ex) when(ex is InvalidOperationException or FormatException or OverflowException or JsonException)
        {throw new InvalidDataException("Invalid batch fields.");}
    }
}

// Deliberately narrow allowlist: ordinary stackable, unrestricted, freely
// attachable goods present in the embedded 100 NPC shop/cargo catalog. No ID
// range inference and no PVF/client file reads for this allowlist.
internal static class BatchItemCatalog
{
    private static readonly int[] CandidateIds={1106,1107,1108,1112,1113,1114};
    private static readonly Lazy<HashSet<int>> VerifyEmbedded=new(Load);
    private static JsonDocument Embedded(string name)
    {
        using Stream src=typeof(BatchItemCatalog).Assembly.GetManifestResourceStream(name)
            ??throw new InvalidDataException("Embedded batch catalog unavailable.");
        using var gz=new GZipStream(src,CompressionMode.Decompress);
        return JsonDocument.Parse(gz);
    }

    private static HashSet<int> Load()
    {
        using var offers=Embedded("FreshRoot.npc-shops.json.gz");
        using var cargo=Embedded("FreshRoot.account-cargo-policy.json.gz");
        var table=offers.RootElement.GetProperty("Offers");
        var result=new HashSet<int>();
        foreach(int id in CandidateIds)
        {
            if(!table.TryGetProperty($"2:15:{id}",out var offer)||
                !offer.GetProperty("Stackable").GetBoolean()||offer.GetProperty("Price").GetInt64()<=0||
                offer.GetProperty("Materials").GetArrayLength()!=0||offer.GetProperty("Limits").GetArrayLength()!=0||
                offer.GetProperty("MinLevel").GetInt32()!=0||
                !cargo.RootElement.TryGetProperty(id.ToString(System.Globalization.CultureInfo.InvariantCulture),out var rule)||rule.GetString()!="[free]")
                throw new InvalidDataException("Batch catalog whitelist no longer verified.");
            result.Add(id);
        }
        return result;
    }

    internal static bool Allows(int item)=>VerifyEmbedded.Value.Contains(item)&&CharStore.CategoryRange(item)==(65,120)&&
        !CharStore.IsKnownEquipment(item)&&ExpansionCatalog.UsableGrantVariant(item)==item&&
        !MedalDaphne.Dedicated(item);
    internal static int[] Items()=>CandidateIds.Where(Allows).ToArray();
}

internal sealed record BatchItemLine(int CharacterId,string AccountId,int ItemId,int Count,int Slot,long Before,long After);
internal sealed record BatchItemReceipt(Guid RequestId,string Fingerprint,int ItemId,int CountPerRecipient,int TotalCount,string Reason,
    BatchItemLine[] Recipients,DateTimeOffset? CreatedUtc,bool Committed,bool Replayed,string Delivery="offline-inventory",
    string Authority="local-owner-management");
