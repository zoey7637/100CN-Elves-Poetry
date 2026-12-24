using System;
using System.Collections.Generic;
using System.Linq;

namespace FreshRoot;

// Legacy MAC/IP remains a one-use lookup; the durable credential revision is
// carried with each reservation and revalidated by GameServer at redemption.
public sealed class ChannelHandoff
{
    private readonly object _gate=new();
    private sealed record Ticket(string Account,string RemoteIp,DateTimeOffset Expires,long Revision);
    private readonly Dictionary<string,List<Ticket>> _tickets=new(StringComparer.Ordinal);
    private readonly FileLog? _log;
    private readonly TimeProvider _clock;
    public ChannelHandoff(FileLog? log=null):this(log,TimeProvider.System){}
    internal ChannelHandoff(FileLog? log,TimeProvider clock){_log=log;_clock=clock;}
    public void Grant(string account,string mac,string remoteIp)=>GrantRevision(account,mac,remoteIp,0);
    internal void GrantRevision(string account,string mac,string remoteIp,long revision)
    {
        lock(_gate){
            mac=AuthPending.NormalizeMac(mac);string ip=AuthPending.NormalizeIp(remoteIp);
            if(mac.Length==0||string.IsNullOrWhiteSpace(account)||ip.Length==0)return;
            var now=_clock.GetUtcNow();Prune(now);
            if(!_tickets.TryGetValue(mac,out var queue))_tickets[mac]=queue=new();
            queue.RemoveAll(p=>p.Account==account);queue.Add(new Ticket(account,ip,now.AddSeconds(30),revision));
        }
    }
    public bool TryTake(string mac,string remoteIp,out string account)=>TryTakeRevision(mac,remoteIp,out account,out _);
    internal bool TryTakeRevision(string mac,string remoteIp,out string account,out long revision)
    {
        account="";revision=0;
        lock(_gate){
            mac=AuthPending.NormalizeMac(mac);var ip=AuthPending.NormalizeIp(remoteIp);
            if(mac.Length==0||ip.Length==0)return false;
            Prune(_clock.GetUtcNow());
            if(!_tickets.TryGetValue(mac,out var queue)||queue.Count(p=>p.RemoteIp==ip)!=1)return false;
            int i=queue.FindIndex(p=>p.RemoteIp==ip);
            account=queue[i].Account;revision=queue[i].Revision;
            queue.RemoveAt(i);if(queue.Count==0)_tickets.Remove(mac);return true;
        }
    }
    public bool TryTakeByRemoteIp(string remoteIp,out string account,out string mac)=>
        TryTakeByRemoteIpRevision(remoteIp,out account,out mac,out _);
    internal bool TryTakeByRemoteIpRevision(string remoteIp,out string account,out string mac,out long revision)
    {
        account=mac="";revision=0;
        lock(_gate){
            string ip=AuthPending.NormalizeIp(remoteIp);if(ip.Length==0)return false;
            Prune(_clock.GetUtcNow());
            string? key=null;int index=-1;
            foreach(var entry in _tickets)
                for(int i=0;i<entry.Value.Count;i++){
                    if(entry.Value[i].RemoteIp!=ip)continue;
                    if(key!=null)return false;
                    key=entry.Key;index=i;
                }
            if(key==null)return false;
            var queue=_tickets[key];var item=queue[index];
            account=item.Account;mac=key;revision=item.Revision;
            queue.RemoveAt(index);if(queue.Count==0)_tickets.Remove(key);return true;
        }
    }
    internal void RevokeBefore(string account,long revision)
    {
        lock(_gate){
            foreach(string mac in _tickets.Keys.ToArray()){
                _tickets[mac].RemoveAll(p=>p.Account==account && p.Revision<revision);
                if(_tickets[mac].Count==0)_tickets.Remove(mac);
            }
        }
    }
    private void Prune(DateTimeOffset now)
    {
        foreach(string mac in _tickets.Keys.ToArray()){
            _tickets[mac].RemoveAll(p=>p.Expires<=now);
            if(_tickets[mac].Count==0)_tickets.Remove(mac);
        }
    }
}
