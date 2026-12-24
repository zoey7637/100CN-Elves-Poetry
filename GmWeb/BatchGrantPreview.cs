using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace Elf.GmWeb.Planning;

// Read-only client of FreshRoot's bounded offline ordinary-inventory contract.
// A preview or durable historic receipt is NOT authority to execute a new grant.
internal static class BatchGrantPreview
{
    internal const string Delivery="offline-inventory",Authority="local-owner-management";
    internal const int StackLimit=1000;
    private static readonly HashSet<int> ReviewedIds=new(){1106,1107,1108,1112,1113,1114};
    internal sealed record Catalog(int[] ItemIds,int MaxRecipients,int MaxCountPerRecipient,int MaxTotalCount,int StackLimit);
    internal sealed record Line(int CharacterId,string AccountId,int ItemId,int Count,int Slot,long Before,long After);
    internal sealed record Observation(Line[] Recipients,bool Historical,DateTimeOffset? CreatedUtc);
    internal sealed record PreviewResult(Observation? Observed,string Code);

    internal static bool TryPlan(string json,out BatchGrantPlan? plan)
    {
        plan=null;
        try{
            using var doc=JsonDocument.Parse(json,new JsonDocumentOptions{MaxDepth=5});
            var root=doc.RootElement;
            if(!Exact(root,"requestId","itemId","countPerRecipient","reason","recipients"))return false;
            var id=root.GetProperty("requestId").GetString();
            if(!Guid.TryParseExact(id,"D",out var requestId)||requestId==Guid.Empty)return false;
            if(!root.GetProperty("itemId").TryGetInt64(out var itemId)||
                !root.GetProperty("countPerRecipient").TryGetInt32(out var count))return false;
            var reason=root.GetProperty("reason").GetString();
            if(reason==null)return false;
            var recipients=root.GetProperty("recipients");
            if(recipients.ValueKind!=JsonValueKind.Array||recipients.GetArrayLength()<1||
                recipients.GetArrayLength()>BatchGrantPlan.MaxRecipients)return false;
            var rows=new List<BatchGrantRecipient>();
            foreach(var r in recipients.EnumerateArray()){
                if(!Exact(r,"characterId","accountId")||!r.GetProperty("characterId").TryGetInt32(out int characterId))return false;
                var account=r.GetProperty("accountId").GetString();
                // Exact visible ASCII; never infer, trim or disclose other owners.
                if(account==null||account.Length<1||account.Length>30||!account.All(c=>c>='!'&&c<='~'))return false;
                rows.Add(new(characterId,account));
            }
            plan=BatchGrantPlan.Prepare(requestId,rows,itemId,count,reason);
            return true;
        }catch(Exception ex) when(IsInvalid(ex)){return false;}
    }

    private static bool Exact(JsonElement element,params string[] expected)
    {
        if(element.ValueKind!=JsonValueKind.Object)return false;
        var names=element.EnumerateObject().Select(p=>p.Name).ToArray();
        return names.Length==expected.Length&&new HashSet<string>(names,StringComparer.Ordinal).SetEquals(expected);
    }

    private static bool IsInvalid(Exception ex)=>ex is InvalidDataException or JsonException or
        ArgumentException or InvalidOperationException or OverflowException or KeyNotFoundException or FormatException;

    private static JsonElement ReadData(JsonElement root)
    {
        if(!Exact(root,"success","data","error")||!root.GetProperty("success").GetBoolean()||
           root.GetProperty("error").ValueKind!=JsonValueKind.Null)throw new InvalidDataException();
        return root.GetProperty("data");
    }

    // Current, reviewed narrow contract. A smaller authoritative subset is safe;
    // unknown new items or different limits require review rather than auto-enable.
    internal static Catalog? ReadCatalog(string json)
    {
        try{
            using var doc=JsonDocument.Parse(json,new JsonDocumentOptions{MaxDepth=5});
            var data=ReadData(doc.RootElement);
            if(!Exact(data,"delivery","itemIds","maxRecipients","maxCountPerRecipient","maxTotalCount","stackLimit")||
                data.GetProperty("delivery").GetString()!=Delivery||
                data.GetProperty("maxRecipients").GetInt32()!=BatchGrantPlan.MaxRecipients||
                data.GetProperty("maxCountPerRecipient").GetInt32()!=BatchGrantPlan.MaxCountPerRecipient||
                data.GetProperty("maxTotalCount").GetInt32()!=BatchGrantPlan.MaxTotalCount||
                data.GetProperty("stackLimit").GetInt32()!=StackLimit)return null;
            var items=data.GetProperty("itemIds");
            if(items.ValueKind!=JsonValueKind.Array||items.GetArrayLength()>ReviewedIds.Count)return null;
            int[] ids=items.EnumerateArray().Select(x=>x.GetInt32()).ToArray();
            if(ids.Any(x=>!ReviewedIds.Contains(x))||ids.Distinct().Count()!=ids.Length)return null;
            Array.Sort(ids);
            return new(ids,BatchGrantPlan.MaxRecipients,BatchGrantPlan.MaxCountPerRecipient,BatchGrantPlan.MaxTotalCount,StackLimit);
        }catch(Exception ex) when(IsInvalid(ex)){return null;}
    }

    // No operation selector or caller-supplied digest is accepted from the Web.
    internal static string Payload(BatchGrantPlan plan)=>JsonSerializer.Serialize(new{
        requestId=plan.RequestId.ToString("D"),fingerprint=plan.Fingerprint,itemId=plan.ItemId,
        countPerRecipient=plan.CountPerRecipient,reason=plan.Reason,
        recipients=plan.Recipients.Select(x=>new{characterId=x.CharacterId,accountId=x.AccountId})
    });

    private static string RejectionCode(string? message)=>message switch{
        "Batch requires all recipient accounts fully offline."=>"accounts-not-fully-offline",
        "Recipient account unavailable."=>"account-unavailable",
        "Recipient ownership mismatch."=>"owner-mismatch",
        "Recipient ordinary inventory full."=>"inventory-full",
        "Recipient stack capacity insufficient."=>"stack-capacity",
        "Recipient inventory unavailable." or "Recipient inventory invalid." or
        "Ambiguous ordinary inventory slot." or "Ambiguous existing item stack."=>"inventory-invalid",
        "Item not in verified ordinary stackable whitelist."=>"item-not-whitelisted",
        "Batch request ID already has different content."=>"request-id-conflict",
        "Server busy; no batch action started."=>"server-busy",
        _=>"backend-unavailable"
    };

    // A successful response must be bound to every canonical field, exact target
    // order, approved slot range and quantity arithmetic. A historic committed
    // receipt can be returned by the READ operation; never call it a fresh preview.
    internal static PreviewResult ReadPreview(BatchGrantPlan plan,Catalog catalog,string json)
    {
        try{
            using var doc=JsonDocument.Parse(json,new JsonDocumentOptions{MaxDepth=6});
            var root=doc.RootElement;
            if(!Exact(root,"success","data","error"))throw new InvalidDataException();
            if(!root.GetProperty("success").GetBoolean()){
                if(root.GetProperty("data").ValueKind!=JsonValueKind.Null||
                   root.GetProperty("error").ValueKind!=JsonValueKind.String)throw new InvalidDataException();
                return new(null,RejectionCode(root.GetProperty("error").GetString()));
            }
            var data=ReadData(root);
            if(!Exact(data,"requestId","fingerprint","itemId","countPerRecipient","totalCount","reason","recipients",
                            "createdUtc","committed","replayed","delivery","authority")||
                !catalog.ItemIds.Contains(plan.ItemId)||
                data.GetProperty("requestId").GetString()!=plan.RequestId.ToString("D")||
                data.GetProperty("fingerprint").GetString()!=plan.Fingerprint||
                data.GetProperty("itemId").GetInt32()!=plan.ItemId||
                data.GetProperty("countPerRecipient").GetInt32()!=plan.CountPerRecipient||
                data.GetProperty("totalCount").GetInt32()!=plan.TotalCount||
                data.GetProperty("reason").GetString()!=plan.Reason||
                data.GetProperty("delivery").GetString()!=Delivery||
                data.GetProperty("authority").GetString()!=Authority)throw new InvalidDataException();
            bool committed=data.GetProperty("committed").GetBoolean(),replayed=data.GetProperty("replayed").GetBoolean();
            var utc=data.GetProperty("createdUtc");
            DateTimeOffset? created=null;
            if(committed&&replayed){
                if(!utc.TryGetDateTimeOffset(out var parsed)||parsed.Offset!=TimeSpan.Zero||
                    parsed<=DateTimeOffset.UnixEpoch)throw new InvalidDataException();
                created=parsed;
            }else if(committed||replayed||utc.ValueKind!=JsonValueKind.Null)throw new InvalidDataException();
            var rows=data.GetProperty("recipients");
            if(rows.ValueKind!=JsonValueKind.Array||rows.GetArrayLength()!=plan.Recipients.Count)throw new InvalidDataException();
            var result=new List<Line>(rows.GetArrayLength());
            int i=0;
            foreach(var row in rows.EnumerateArray()){
                var expected=plan.Recipients[i++];
                if(!Exact(row,"characterId","accountId","itemId","count","slot","before","after")||
                    row.GetProperty("characterId").GetInt32()!=expected.CharacterId||
                    row.GetProperty("accountId").GetString()!=expected.AccountId||
                    row.GetProperty("itemId").GetInt32()!=plan.ItemId||
                    row.GetProperty("count").GetInt32()!=plan.CountPerRecipient)throw new InvalidDataException();
                int slot=row.GetProperty("slot").GetInt32();
                long before=row.GetProperty("before").GetInt64(),after=row.GetProperty("after").GetInt64();
                bool main=slot is >=65 and <=120,existingQuickbar=slot is >=3 and <=8&&before>0;
                if(!(main||existingQuickbar)||before<0||before>=catalog.StackLimit||after<1||
                    after>catalog.StackLimit||after-before!=plan.CountPerRecipient)throw new InvalidDataException();
                result.Add(new(expected.CharacterId,expected.AccountId,plan.ItemId,plan.CountPerRecipient,slot,before,after));
            }
            return new(new(result.ToArray(),committed,created),committed?"historical-receipt":"verified-preview");
        }catch(Exception ex) when(IsInvalid(ex)){return new(null,"invalid-authority-response");}
    }

    internal static string Message(string code)=>code switch{
        "accounts-not-fully-offline"=>"接收账号必须完全离线（包括已认证但未选角连接）。",
        "account-unavailable"=>"至少一个接收账号不存在、被封禁或不可认证。",
        "owner-mismatch"=>"至少一个精确角色与所填账号不匹配。",
        "inventory-full"=>"至少一个角色普通物品栏空间不足。",
        "stack-capacity"=>"至少一个角色同物品堆叠容量不足。",
        "inventory-invalid"=>"至少一个角色库存结构不可安全判定。",
        "item-not-whitelisted"=>"物品不在本次服务端核验的普通物品白名单。",
        "request-id-conflict"=>"该请求ID已绑定不同内容；不得当作同一请求重试。",
        "server-busy"=>"服务端繁忙；未得到资格结论。",
        "invalid-authority-response"=>"服务端预检回包与请求或受审查契约不一致。",
        "catalog-unavailable"=>"服务端权威白名单不可验证。",
        _=>"服务端未提供可核验的预检结果。"
    };
}
