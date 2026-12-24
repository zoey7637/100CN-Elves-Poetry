using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AuditV4;

internal sealed class PageBook
{
    private readonly object guard=new();private readonly TimeProvider clock;private readonly Dictionary<Guid,Item> samples=new();private readonly Dictionary<string,(Guid Sample,int Position)> cursorIndex=new(StringComparer.Ordinal);
    private sealed record Item(string Binding,AuditSample Sample,long Timestamp,DateTimeOffset Expires,string[] Tokens);
    private static readonly TimeSpan Life=TimeSpan.FromMinutes(2);
    internal PageBook(TimeProvider clock){this.clock=clock;}
    private void Sweep(){var now=clock.GetUtcNow();var tick=clock.GetTimestamp();foreach(var row in samples.Where(k=>now>=k.Value.Expires||now<k.Value.Expires-Life||clock.GetElapsedTime(k.Value.Timestamp,tick)>=Life||clock.GetElapsedTime(k.Value.Timestamp,tick)<TimeSpan.Zero).ToArray()){
        foreach(string token in row.Value.Tokens)cursorIndex.Remove(AuditContract.Digest(token));samples.Remove(row.Key);}}
    private static AuditPage Render(AuditSample s,int position,string[] tokens)=>new(s.Source,s.State,s.Code,s.ObservedUtc,s.Truncated,s.Rows!.Length,
        s.Rows.Skip(position*AuditContract.PageSize).Take(AuditContract.PageSize).ToArray(),position<tokens.Length?tokens[position]:null,AuditContract.FailedUnknown,AuditContract.FailedUnknown,AuditContract.CompleteUnknown);
    internal AuditPage? Start(bool superadmin,string binding,AuditSample s){if(!superadmin||!AuditContract.Hex(binding)||!AuditContract.Validate(s,s.Source))return null;
        if(s.State!=AuditContract.Available)return AuditContract.Missing(s.Source,s.Code);
        lock(guard){Sweep();int count=(s.Rows!.Length+AuditContract.PageSize-1)/AuditContract.PageSize-1;if(count<=0)return Render(s,0,Array.Empty<string>());
            if(samples.Count>=AuditContract.MaxSnapshots)return null;
            var copy=s with{Rows=s.Rows.ToArray()};var id=Guid.NewGuid();var tokens=new string[count];var allocated=new HashSet<string>();
            for(int i=0;i<count;i++){string key;do{tokens[i]=Convert.ToHexString(RandomNumberGenerator.GetBytes(32));key=AuditContract.Digest(tokens[i]);}while(cursorIndex.ContainsKey(key)||!allocated.Add(key));cursorIndex.Add(key,(id,i+1));}
            samples.Add(id,new(binding,copy,clock.GetTimestamp(),clock.GetUtcNow().Add(Life),tokens));return Render(copy,0,tokens);}
    }
    internal AuditPage? Continue(bool superadmin,string binding,string token){if(!superadmin||!AuditContract.Hex(binding)||!AuditContract.Hex(token))return null;
        lock(guard){Sweep();if(!cursorIndex.TryGetValue(AuditContract.Digest(token),out var key)||!samples.TryGetValue(key.Sample,out var e)||!AuditContract.SameHex(e.Binding,binding))return null;return Render(e.Sample,key.Position,e.Tokens);}}
}
