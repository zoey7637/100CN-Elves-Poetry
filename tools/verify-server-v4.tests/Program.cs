using System.Buffers.Binary;
using System.IO.Pipes;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.Json;
using FreshRoot;

internal sealed class ManualClock : TimeProvider {
    public DateTimeOffset Now = new(2026,12,25,0,0,0,TimeSpan.Zero);
    public override DateTimeOffset GetUtcNow() => Now;
}
internal static class Regression {
    const BindingFlags Hidden = BindingFlags.NonPublic|BindingFlags.Instance;
    static int assertions;
    static void Check(bool ok,string name) { if(!ok) throw new Exception(name); ++assertions; }
    static object? Invoke(object target,string name,params object?[] args) =>
        target.GetType().GetMethod(name,Hidden)!.Invoke(target,args);
    static async Task<(int Status,JsonElement Body)> Request(AuthHttpHost host,string method,string path) {
        // Exercise the production HTTP handler on a disposable dynamic loopback port.
        using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(12));
        using var listener=new TcpListener(IPAddress.Loopback,0); listener.Start();
        var port=((IPEndPoint)listener.LocalEndpoint).Port;
        var work=Task.Run(async()=> {
            using var peer=await listener.AcceptTcpClientAsync(limit.Token);
            await (Task)Invoke(host,"HandleAsync",peer,limit.Token)!;
        });
        using var client=new HttpClient(new HttpClientHandler{UseProxy=false});
        using var request=new HttpRequestMessage(new HttpMethod(method),$"http://127.0.0.1:{port}{path}");
        if(method=="POST") request.Content=new StringContent("{}", Encoding.UTF8,"application/json");
        using var result=await client.SendAsync(request,limit.Token);
        var json=await result.Content.ReadFromJsonAsync<JsonElement>(cancellationToken:limit.Token);
        await work; return ((int)result.StatusCode,json);
    }
    static async Task<JsonElement> GmCall(string root,string operation,object payload) {
        using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(8));
        string store=Path.Combine(root,"state","store.json");
        Stream connection;
        if(OperatingSystem.IsWindows()){
            var pipe=new NamedPipeClientStream(".",GmPipeHost.PipeName(store),PipeDirection.InOut,
              PipeOptions.Asynchronous|PipeOptions.CurrentUserOnly);
            try { await pipe.ConnectAsync(limit.Token); connection=pipe; }
            catch { pipe.Dispose(); throw; }
        } else {
            var sock=new Socket(AddressFamily.Unix,SocketType.Stream,ProtocolType.Unspecified);
            try { await sock.ConnectAsync(new UnixDomainSocketEndPoint(GmPipeHost.SocketPath(store)),limit.Token);
                connection=new NetworkStream(sock,ownsSocket:true); }
            catch { sock.Dispose(); throw; }
        }
        using(connection){
            byte[] body=JsonSerializer.SerializeToUtf8Bytes(new {operation,payload});
            byte[] header=new byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(header,body.Length);
            await connection.WriteAsync(header,limit.Token);
            await connection.WriteAsync(body,limit.Token);
            await connection.FlushAsync(limit.Token);
            await connection.ReadExactlyAsync(header,limit.Token);
            int size=BinaryPrimitives.ReadInt32LittleEndian(header);
            if(size<=0||size>65536) throw new IOException("Invalid test response length");
            var result=new byte[size];
            await connection.ReadExactlyAsync(result,limit.Token);
            using var json=JsonDocument.Parse(result);
            return json.RootElement.Clone();
        }
    }
    static bool Ok(JsonElement reply)=>reply.GetProperty("success").GetBoolean();
    static async Task<(TcpClient Client,TcpClient Peer)> SocketPair() {
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();
        var client=new TcpClient();
        try {
            await client.ConnectAsync(IPAddress.Loopback,((IPEndPoint)listener.LocalEndpoint).Port,timeout.Token);
            return (client,await listener.AcceptTcpClientAsync(timeout.Token));
        } catch { client.Dispose(); throw; }
    }
    static async Task<bool> OpenPair(TcpClient peer,TcpClient client) {
        using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(4));
        await peer.GetStream().WriteAsync(new byte[]{0x37},limit.Token);
        var b=new byte[1]; await client.GetStream().ReadExactlyAsync(b,limit.Token);
        return b[0]==0x37;
    }
    static async Task<bool> ClosedPair(TcpClient client) {
        using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try { return (await client.GetStream().ReadAsync(new byte[1],limit.Token))==0; }
        catch(IOException) {return true;}
        catch(SocketException) {return true;}
    }
    static async Task VerifyModeration(string root,FileLog log,AppConfig cfg) {
        var game=new GameServer(cfg,null!,log);
        var ipc=new GmPipeHost(root,new GmApplication(null!,game,log),log);
        ipc.Start();
        try{
            const int cid=77;
            const string authAccount="test-moderation-user";
            var offline=await GmCall(root,"moderation-session",new {characterId=cid});
            Check(Ok(offline)&&!offline.GetProperty("data").GetProperty("online").GetBoolean(),"moderation offline session lookup");
            var pair=await SocketPair();
            using var client=pair.Client; using var peer=pair.Peer;
            var session=new GameSession{Authed=true,Account=authAccount,
                Selected=new CharRow(cid,authAccount,0,"isolated-test",1,0,"{}"),Stream=peer.GetStream()};
            Invoke(game,"RegisterOnline",session);
            var observed=await GmCall(root,"moderation-session",new {characterId=cid});
            Check(Ok(observed)&&observed.GetProperty("data").GetProperty("online").GetBoolean(),"actual owner-only IPC returns observation");
            string revision=observed.GetProperty("data").GetProperty("revision").GetString()!;
            Check(Guid.TryParseExact(revision,"N",out _),"nonempty session revision");
            Check(observed.GetProperty("data").GetProperty("accountId").GetString()==authAccount,"observed exact account");
            async Task<JsonElement> Kick(string account,string rev,string reason)=>await GmCall(root,"moderation-kick",
                new {characterId=cid,accountId=account,revision=rev,reason});
            Check(!Ok(await Kick("wrong-test-owner",revision,"test wrong owner")),"wrong account rejected");
            Check(!Ok(await Kick(authAccount,Guid.NewGuid().ToString("N"),"test stale revision")),"wrong revision rejected");
            Check(!Ok(await Kick(authAccount,revision,"")),"empty moderation reason rejected");
            Check(!Ok(await Kick(authAccount,revision,"a\nb")),"control-character reason rejected");
            Check(!Ok(await Kick(authAccount,revision,new string('x',121))),"oversize moderation reason rejected");
            Check(await OpenPair(peer,client),"rejected attempts leave exact session connected");
            string audit=Path.Combine(Path.GetDirectoryName(log.Path)!,"moderation-audit.jsonl");
            Directory.CreateDirectory(audit); // force audit file open failure, in this unique test root only
            Check(!Ok(await Kick(authAccount,revision,"audit unavailable")),"required audit blocks disconnect");
            Directory.Delete(audit);
            Check(await OpenPair(peer,client),"audit failure leaves stream connected");
            var accepted=await Kick(authAccount,revision,"isolated connection test");
            Check(Ok(accepted)&&accepted.GetProperty("data").GetProperty("disconnectRequested").GetBoolean(),"exact accepted request reports pending disconnect");
            Check(!accepted.GetProperty("data").GetProperty("alreadyRequested").GetBoolean(),"first request not already accepted");
            Check(await ClosedPair(client),"accepted request closes real loopback TCP connection");
            Check(game.IsOnline(cid),"request never removes roster ahead of normal cleanup");
            var repeated=await Kick(authAccount,revision,"repeat request");
            Check(Ok(repeated)&&repeated.GetProperty("data").GetProperty("alreadyRequested").GetBoolean(),"exact retry while cleaning is idempotent");
            var rows=File.ReadAllLines(audit);
            using(var auditRow=JsonDocument.Parse(rows.Single())){
                var row=auditRow.RootElement;
                Check(row.GetProperty("revision").GetString()==revision&&row.GetProperty("accountId").GetString()==authAccount&&
                  row.GetProperty("reason").GetString()=="isolated connection test"&&row.GetProperty("action").GetString()=="disconnect-requested",
                  "one durable audit record identifies exact accepted request");
            }
            Invoke(game,"UnregisterOnline",session);
            Check(!game.IsOnline(cid),"normal cleanup removes exact old session");
            var replacementPair=await SocketPair();
            using var client2=replacementPair.Client;using var peer2=replacementPair.Peer;
            var replacement=new GameSession{Authed=true,Account=authAccount,
                Selected=new CharRow(cid,authAccount,0,"isolated-test-reconnect",1,0,"{}"),Stream=peer2.GetStream()};
            Invoke(game,"RegisterOnline",replacement);
            var reconnect=await GmCall(root,"moderation-session",new{characterId=cid});
            string next=reconnect.GetProperty("data").GetProperty("revision").GetString()!;
            Check(next!=revision,"reconnect has a fresh revision");
            Check(!Ok(await Kick(authAccount,revision,"obsolete request")),"old request cannot disconnect new connection");
            Check(await OpenPair(peer2,client2),"new connection stays open");
            Invoke(game,"UnregisterOnline",session);
            Check(game.IsOnline(cid),"old cleanup cannot remove new registration");
            Invoke(game,"UnregisterOnline",replacement);
            Invoke(game,"RegisterOnline",replacement);
            string selection=(await GmCall(root,"moderation-session",new{characterId=cid}))
                .GetProperty("data").GetProperty("revision").GetString()!;
            Check(selection!=next,"new selected-character registration on same stream rotates revision");
            Check(!Ok(await Kick(authAccount,next,"stale selection"))&&await OpenPair(peer2,client2),"stale selection cannot close same stream after reselect");
            Invoke(game,"UnregisterOnline",replacement);
        }
        finally {await ipc.StopAsync();}
    }
    public static async Task Main() {
        var clock=new ManualClock();
        var handoff=(ChannelHandoff)Activator.CreateInstance(typeof(ChannelHandoff),Hidden,null,new object?[]{null,clock},null)!;
        const string a="020000000001",b="020000000002";
        var id1="user1"; var id2="user2";
        handoff.Grant(id1,a,"127.0.0.1:12400"); handoff.Grant(id2,b,"127.0.0.1:12401");
        Check(!handoff.TryTakeByRemoteIp("127.0.0.1:12402",out _,out _),"ambiguous address does not select an owner");
        Check(handoff.TryTake(b,"[::ffff:127.0.0.1]:12777",out var taken)&&taken==id2,"second reconnect first");
        Check(handoff.TryTake(a,"127.0.0.1:12500",out taken)&&taken==id1,"independent first reconnect");
        Check(!handoff.TryTake(a,"127.0.0.1",out _),"single use");
        handoff.Grant(id1,a,"[2001:db8::1]:2345"); Check(handoff.TryTake(a,"2001:db8::1",out taken)&&taken==id1,"bare and bracketed IPv6 agree");
        handoff.Grant(id1,a,"[2001:db8::1]:2345"); clock.Now=clock.Now.AddSeconds(30);
        Check(!handoff.TryTake(a,"2001:db8::1",out _),"expiration at the boundary");
        handoff.Grant(id2,b,"127.0.0.1:2345");
        int successes=0;
        Parallel.For(0,64,i=>{if(handoff.TryTake(b,"127.0.0.1",out var found)&&found==id2)Interlocked.Increment(ref successes);});
        Check(successes==1,"concurrent retries consume exactly once");
        handoff.Grant(id1,a,""); Check(!handoff.TryTakeByRemoteIp("127.0.0.1",out _,out _),"empty endpoint is never a grant");
        var pending=(AuthPending)Activator.CreateInstance(typeof(AuthPending),Hidden,null,new object?[]{clock},null)!;
        var proc=typeof(AuthPending).Assembly.GetType("FreshRoot.LocalLaunch+ProcessInfo",true)!;
        object Process(int id,int parent,string name,DateTimeOffset time) =>
            Activator.CreateInstance(proc,new object[]{id,parent,name,time})!;
        var bridge=Process(100,1,"DnfBridge.exe",clock.Now.AddSeconds(-2));
        var child=Process(101,100,"DNF.exe",clock.Now.AddSeconds(1));
        Invoke(pending,"SetVerified",id1,a,bridge,"127.0.0.1");
        Check(!pending.TryTake(a,out _,"127.0.0.2"),"unmatched endpoint leaves binding intact");
        object?[] claim={child,"",""};
        Check((bool)Invoke(pending,"TryTakeLaunch",claim)! && (string?)claim[1]==id1,"valid local launch retains ownership after retry");
        Check(!(bool)Invoke(pending,"TryTakeLaunch",claim)!,"local launch proof is single use");
        Invoke(pending,"SetVerified",id1,a,bridge,"127.0.0.1"); clock.Now=clock.Now.AddMinutes(5);
        Check(!(bool)Invoke(pending,"TryTakeLaunch",claim)!,"expired launch cannot be resumed");

        var party=new PartyHub(); var key=party.Join(0,id1,1).PartyId;
        party.SetCapacity(key,1); var order=new Dictionary<int,int>{{1,0},{2,1},{3,2}};
        Check(!(bool)Invoke(party,"RestoreSeat",key,id2,2u,order)!,"respect configured raid capacity");
        party.SetCapacity(key,2); Check((bool)Invoke(party,"RestoreSeat",key,id2,2u,order)!,"restore real free slot");
        Check(!(bool)Invoke(party,"RestoreSeat",key,id2,2u,order)!,"repeated restore does not duplicate membership");
        Check(party.Members(key).SequenceEqual(new[]{(id1,1u),(id2,2u)}),"reconnect seating order preserved");

        var groups=new PartyHub();
        int completed=0; const int rounds=300;
        Parallel.For(0,16,i=>{
            var owner=$"leader{i}"; var peer=$"member{i}";
            uint leader=(uint)(2*i+1),member=leader+1;
            var id=groups.Join(0,owner,leader).PartyId; groups.SetCapacity(id,2);
            var order2=new Dictionary<int,int>{{(int)leader,0},{(int)member,1}};
            for(int j=0;j<rounds;j++){
                if(!(bool)Invoke(groups,"RestoreSeat",id,peer,member,order2)! ||
                  !groups.Members(id).SequenceEqual(new[]{(owner,leader),(peer,member)}) ||
                  (!groups.TryLeave(id,peer,member,out var remaining)||remaining.Count!=1)) throw new InvalidOperationException("parallel party transition");
                Interlocked.Increment(ref completed);
            }
            groups.TryLeave(id,owner,leader,out _);
        });
        Check(completed==16*rounds,"4,800 concurrent independent party leave/restore transitions");
        var root=Path.Combine(Path.GetTempPath(),"freshroot-v4-check-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try {
            var log=new FileLog(root); var cfg=new AppConfig{LauncherNotice=new string('x',510)+"😀😀"};
            var game=new GameServer(cfg,null!,log); var host=new AuthHttpHost(null!,log,new AuthPending(),game,cfg);
            var health=await Request(host,"GET","/health");
            Check(health.Status==200&&health.Body.GetProperty("ok").GetBoolean(),"existing health ok");
            Check(!health.Body.GetProperty("maintenance").GetBoolean(),"normal maintenance default");
            Check(health.Body.GetProperty("notice").GetString()!.Length==512,"bounded announcement");
            Check(health.Body.GetProperty("onlinePlayers").GetInt32()==0,"no characters online initially");
            var s=new GameSession{Account=id1,Authed=true,Selected=new CharRow(1,id1,0,"local1",1,0,"{}")};
            Invoke(game,"RegisterOnline",s);
            Check((await Request(host,"GET","/health")).Body.GetProperty("onlinePlayers").GetInt32()==1,"game character join counts once");
            Invoke(game,"UnregisterOnline",s);
            Check((await Request(host,"GET","/health")).Body.GetProperty("onlinePlayers").GetInt32()==0,"game character disconnect removes count");
            var closed=new AuthHttpHost(null!,log,new AuthPending(),game,new AppConfig{LauncherMaintenance=true,LauncherNotice="Maintenance test"});
            typeof(AuthHttpHost).GetField("openRegistration",Hidden)!.SetValue(closed,true);
            var health2=(await Request(closed,"GET","/health")).Body;
            Check(health2.GetProperty("maintenance").GetBoolean()&&!health2.GetProperty("registration").GetBoolean(),"maintenance inhibits registration flag");
            Check(health2.GetProperty("notice").GetString()=="Maintenance test","public notice reported");
            Check((await Request(closed,"POST","/auth/login")).Status==503,"new logins refused during maintenance");
            Check((await Request(closed,"POST","/auth/register")).Status==503,"new registrations refused during maintenance");
            await VerifyModeration(root,log,cfg);
            var unknown=new AuthHttpHost(null!,log,new AuthPending());
            Check((await Request(unknown,"GET","/health")).Body.GetProperty("onlinePlayers").ValueKind==JsonValueKind.Null,"missing game is unknown, not zero");
        } finally { if(Directory.Exists(root)) Directory.Delete(root,true); }
        Console.WriteLine($"PASS {assertions} checks: channel handoff, reconnect capacity, launcher health, maintenance, owner-only local moderation and audited exact disconnect. No public network or player data.");
    }
}
