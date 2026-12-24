using System;
using System.Collections.Generic;
using System.Linq;

namespace FreshRoot;

public sealed class AuthPending
{
    private static readonly TimeSpan LoginLifetime=TimeSpan.FromMinutes(5);
    private readonly TimeProvider _clock;
    private readonly object _gate=new();
    private sealed record Ticket(string Account,DateTimeOffset Expires,string RemoteIp,long Revision);
    private readonly Dictionary<string,List<Ticket>> _pending=new(StringComparer.Ordinal);
    private readonly Dictionary<string,(LocalLaunch.ProcessInfo Bridge,DateTimeOffset Verified,string Account,long Revision)> _launches=new();
    public AuthPending():this(TimeProvider.System){}
    internal AuthPending(TimeProvider clock)=>_clock=clock;

    public static string NormalizeIp(string? remote)
    {
        if(string.IsNullOrWhiteSpace(remote))return "";
        var text=remote.Trim();
        if(!System.Net.IPAddress.TryParse(text,out var ip)){
            if(!System.Net.IPEndPoint.TryParse(text,out var endpoint))return "";
            ip=endpoint.Address;
        }
        if(ip.IsIPv4MappedToIPv6)ip=ip.MapToIPv4();
        return ip.ToString();
    }
    public static string NormalizeMac(string? mac)
    {
        if(string.IsNullOrEmpty(mac))return "";
        string text=mac.Trim().ToLowerInvariant().Replace(":","").Replace("-","").Replace(".","");
        return text.Length==12 && text.All(c=>char.IsAsciiHexDigit(c))?text:"";
    }
    // Compatibility methods are for in-process legacy regression fixtures.
    // Runtime credentials always use the explicit positive revision variants.
    internal void SetVerified(string account,string mac,LocalLaunch.ProcessInfo bridge,string? remoteIp=null) =>
        SetVerifiedRevision(account,mac,bridge,0,remoteIp);
    internal void SetVerifiedRevision(string account,string mac,LocalLaunch.ProcessInfo? bridge,long revision,string? remoteIp=null)
    {
        lock(_gate){
            SetInternal(account,mac,remoteIp,revision);
            mac=NormalizeMac(mac);
            if(mac.Length!=0 && bridge!=null && bridge.Name.Equals("DnfBridge.exe",StringComparison.OrdinalIgnoreCase))
                _launches[mac]=(bridge,_clock.GetUtcNow(),account,revision);
        }
    }
    public void Set(string account,string mac) {lock(_gate)SetInternal(account,mac,null,0);}
    private void Prune(DateTimeOffset now){
        foreach(string mac in _launches.Where(p=>p.Value.Verified.Add(LoginLifetime)<=now).Select(p=>p.Key).ToArray())_launches.Remove(mac);
        foreach(string mac in _pending.Keys.ToArray()){
            _pending[mac].RemoveAll(p=>p.Expires<=now);
            if(_pending[mac].Count==0)_pending.Remove(mac);
        }
    }
    private void SetInternal(string account,string mac,string? remote,long revision)
    {
        mac=NormalizeMac(mac);if(mac.Length==0)return;
        _launches.Remove(mac);
        var now=_clock.GetUtcNow();Prune(now);
        if(!_pending.TryGetValue(mac,out var queue))_pending[mac]=queue=new();
        queue.RemoveAll(p=>p.Account==account);
        queue.Add(new Ticket(account,now.Add(LoginLifetime),NormalizeIp(remote),revision));
    }
    internal void RevokeBefore(string account,long revision)
    {
        lock(_gate){
            foreach(var mac in _launches.Where(p=>p.Value.Account==account && p.Value.Revision<revision).Select(p=>p.Key).ToArray())_launches.Remove(mac);
            foreach(string mac in _pending.Keys.ToArray()){
                _pending[mac].RemoveAll(p=>p.Account==account && p.Revision<revision);
                if(_pending[mac].Count==0)_pending.Remove(mac);
            }
        }
    }
    internal bool TryTakeLaunch(LocalLaunch.ProcessInfo game,out string account,out string mac) =>
        TryTakeLaunchRevision(game,out account,out mac,out _);
    internal bool TryTakeLaunchRevision(LocalLaunch.ProcessInfo? game,out string account,out string mac,out long revision)
    {
        account=mac="";revision=0;
        if(game==null || !game.Name.Equals("DNF.exe",StringComparison.OrdinalIgnoreCase))return false;
        lock(_gate){
            var now=_clock.GetUtcNow();
            var matches=_launches.Where(pair=>pair.Value.Bridge.Id==game.Parent &&
                game.Started>=pair.Value.Verified && game.Started<=pair.Value.Verified.AddSeconds(5) &&
                now < pair.Value.Verified.Add(LoginLifetime)).ToArray();
            if(matches.Length!=1)return false;
            var candidate=matches[0];
            if(!_pending.TryGetValue(candidate.Key,out var queue)||queue.Count!=1||
                queue[0].Account!=candidate.Value.Account||queue[0].Revision!=candidate.Value.Revision||queue[0].Expires<=now)return false;
            mac=candidate.Key;
            return TryTakeRevision(mac,out account,out revision);
        }
    }
    public bool TryTake(string mac,out string account,string? remote=null) =>
        TryTakeRevision(mac,out account,out _,remote);
    internal bool TryTakeRevision(string mac,out string account,out long revision,string? remote=null)
    {
        account="";revision=0;
        lock(_gate){
            mac=NormalizeMac(mac);if(mac.Length==0)return false;
            Prune(_clock.GetUtcNow());
            if(!_pending.TryGetValue(mac,out var queue)||queue.Count!=1||
                (remote!=null && (NormalizeIp(remote).Length==0||queue[0].RemoteIp!=NormalizeIp(remote))))return false;
            _launches.Remove(mac);
            account=queue[0].Account;revision=queue[0].Revision;
            _pending.Remove(mac);return true;
        }
    }
    public bool TryTakeByRemoteIp(string remoteIp,out string account,out string mac) =>
        TryTakeByRemoteIpRevision(remoteIp,out account,out mac,out _);
    internal bool TryTakeByRemoteIpRevision(string remoteIp,out string account,out string mac,out long revision)
    {
        account=mac="";revision=0;
        lock(_gate){
            string ip=NormalizeIp(remoteIp);if(ip.Length==0)return false;
            Prune(_clock.GetUtcNow());
            string? key=null;int index=-1;
            foreach(var entry in _pending)
                for(int i=0;i<entry.Value.Count;i++){
                    if(entry.Value[i].RemoteIp!=ip)continue;
                    if(key!=null)return false;
                    key=entry.Key;index=i;
                }
            if(key==null)return false;
            var queue=_pending[key];var ticket=queue[index];
            queue.RemoveAt(index);if(queue.Count==0)_pending.Remove(key);
            _launches.Remove(key);
            account=ticket.Account;mac=key;revision=ticket.Revision;return true;
        }
    }
}
