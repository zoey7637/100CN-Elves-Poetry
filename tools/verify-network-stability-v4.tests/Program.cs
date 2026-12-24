using System.Buffers.Binary;
using System.Collections;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.Json;
using FreshRoot;
using Npgsql;

static class NetworkStabilityProbe
{
    static int checks, defects;
    static readonly BindingFlags Hidden=BindingFlags.NonPublic|BindingFlags.Instance;
    const string Password="isolated-network-fixture-2026",A="net-a-fixture",B="net-b-fixture",C="net-c-fixture";
    static readonly IPAddress IpA=IPAddress.Parse("127.0.0.1"),IpB=IPAddress.Parse("127.0.0.2"),IpC=IPAddress.Parse("127.0.0.3");
    static int macId;
    static string Mac()=> "02"+Interlocked.Increment(ref macId).ToString("x10");
    static void Check(bool ok,string label){if(!ok)throw new Exception("FAIL "+label);checks++;Console.WriteLine("PASS "+label);}
    static void Finding(bool safe,string label){if(safe){checks++;Console.WriteLine("PASS "+label);}else{defects++;Console.WriteLine("CONFIRMED_DEFECT "+label);}}
    static T Field<T>(object obj,string name)=>(T)obj.GetType().GetField(name,Hidden)!.GetValue(obj)!;
    static object? Invoke(object obj,string name,params object?[] args)=>obj.GetType().GetMethod(name,Hidden)!.Invoke(obj,args);
    static ConcurrentDictionary<int,GameSession> Online(GameServer game)=>Field<ConcurrentDictionary<int,GameSession>>(game,"_online");
    static ConcurrentDictionary<GameSession,byte> Sessions(GameServer game)=>Field<ConcurrentDictionary<GameSession,byte>>(game,"_credentialSessions");
    static PartyHub Parties(GameServer game)=>Field<PartyHub>(game,"_parties");
    static int RelayCount(GameServer game)=>(int)Field<object>(game,"_relayClients").GetType().GetProperty("Count")!.GetValue(Field<object>(game,"_relayClients"))!;
    static int RelayCapacity(GameServer game)=>Field<SemaphoreSlim>(game,"_relayCapacity").CurrentCount;
    static int InviteCount(GameServer game)=>Field<IDictionary>(game,"_invitations").Count;
    static int TownCount(GameServer game)=>Field<IDictionary>(game,"_townViews").Count;
    static IDictionary PartyMap(PartyHub hub)=>Field<IDictionary>(hub,"_parties");
    static async Task Wait(Func<bool> ready,string label,int ms=12000)
    {
        var until=System.Diagnostics.Stopwatch.StartNew();
        while(until.ElapsedMilliseconds<ms){if(ready()){Check(true,label);return;}await Task.Delay(25);}
        throw new Exception("FAIL timeout "+label);
    }
    static TcpListener LocalListener(){var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();return listener;}
    static async Task<int> Login(AuthHttpHost host,string account,string mac,IPAddress source)
    {
        using var budget=new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var listener=LocalListener();
        var work=Task.Run(async()=>{using var peer=await listener.AcceptTcpClientAsync(budget.Token);await (Task)Invoke(host,"HandleAsync",peer,budget.Token)!;});
        using var handler=new SocketsHttpHandler{UseProxy=false,ConnectCallback=async (_,ct)=>{
            var socket=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);
            try{socket.Bind(new IPEndPoint(source,0));await socket.ConnectAsync(listener.LocalEndpoint,ct);return new NetworkStream(socket,ownsSocket:true);}
            catch{socket.Dispose();throw;}
        }};
        using var http=new HttpClient(handler);
        using var response=await http.PostAsync($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/auth/login",new StringContent(JsonSerializer.Serialize(new{account,password=Password,mac}),Encoding.UTF8,"application/json"),budget.Token);
        await work;if((int)response.StatusCode!=200)Console.WriteLine("fixture HTTP status="+(int)response.StatusCode+" "+await response.Content.ReadAsStringAsync());return (int)response.StatusCode;
    }
    static byte[] Op(ushort op,byte[] body)
    {
        var frame=new byte[13+body.Length];frame[0]=1;
        BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(1),op);
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(3),frame.Length);body.CopyTo(frame,13);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(7),Wire.Checksum(frame.AsSpan(11)));return frame;
    }
    static byte[] LoginMac(string mac){var bytes=new byte[20];Encoding.ASCII.GetBytes(mac).CopyTo(bytes,8);return bytes;}
    static byte[] Body(int id,int n){byte[] bytes=new byte[n];BinaryPrimitives.WriteUInt16LittleEndian(bytes,(ushort)id);return bytes;}
    sealed class GamePeer : IAsyncDisposable
    {
        readonly TcpClient client;readonly CancellationTokenSource stop=new(TimeSpan.FromMinutes(2)); readonly Task drain;
        private GamePeer(TcpClient client){this.client=client;drain=Drain();}
        private async Task Drain(){try{while(!stop.IsCancellationRequested)await Wire.ReadServerFrameAsync(client.GetStream(),stop.Token);}
            catch(Exception ex) when(ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException){}}
        internal static async Task<GamePeer> Connect(TcpListener listener,IPAddress source)
        {
            var client=new TcpClient(new IPEndPoint(source,0));
            try{using var budget=new CancellationTokenSource(TimeSpan.FromSeconds(8));await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint,budget.Token);return new GamePeer(client);}
            catch{client.Dispose();throw;}
        }
        internal Task Send(ushort op,byte[] body)=>client.GetStream().WriteAsync(Op(op,body),stop.Token).AsTask();
        internal async Task Closed(){await drain.WaitAsync(TimeSpan.FromSeconds(10));}
        public async ValueTask DisposeAsync(){client.Dispose();stop.Cancel();await drain.WaitAsync(TimeSpan.FromSeconds(5));stop.Dispose();}
    }
    sealed class RelayPeer:IAsyncDisposable
    {
        readonly TcpClient client;internal uint Peer {get;} private RelayPeer(TcpClient c,uint id){client=c;Peer=id;}
        static byte[] Frame(ushort kind,uint source,uint target,byte? marker=null)
        {
            byte[] bytes=new byte[marker.HasValue?14:13];BinaryPrimitives.WriteUInt16LittleEndian(bytes,kind);
            BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(2),(ushort)bytes.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4),source);
            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(8),target);
            if(marker.HasValue)bytes[13]=marker.Value;return bytes;
        }
        internal static async Task<RelayPeer> Open(TcpListener listener,IPAddress source,uint peer)
        {
            var client=new TcpClient(new IPEndPoint(source,0));
            try{using var now=new CancellationTokenSource(TimeSpan.FromSeconds(8));await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint,now.Token);
                await client.GetStream().WriteAsync(Frame(0,peer,peer),now.Token);return new RelayPeer(client,peer);}
            catch{client.Dispose();throw;}
        }
        internal async Task Send(uint target,byte mark)
        {using var ct=new CancellationTokenSource(TimeSpan.FromSeconds(5));await client.GetStream().WriteAsync(Frame(1,Peer,target,mark),ct.Token);}
        internal async Task<byte[]?> Receive(int ms)
        {
            using var ct=new CancellationTokenSource(TimeSpan.FromMilliseconds(ms));
            try{
                byte[] head=new byte[13];await client.GetStream().ReadExactlyAsync(head,ct.Token);int len=BinaryPrimitives.ReadUInt16LittleEndian(head.AsSpan(2));
                byte[] whole=new byte[len];head.CopyTo(whole,0);if(len>13)await client.GetStream().ReadExactlyAsync(whole.AsMemory(13),ct.Token);return whole;
            }catch(OperationCanceledException){return null;}
        }
        internal async Task<bool> Closed(int ms)
        {
            using var ct=new CancellationTokenSource(TimeSpan.FromMilliseconds(ms));
            try{return await client.GetStream().ReadAsync(new byte[1],ct.Token)==0;}
            catch(Exception ex) when(ex is IOException or SocketException){return true;}
            catch(OperationCanceledException){return false;}
        }
        public ValueTask DisposeAsync(){client.Dispose();return ValueTask.CompletedTask;}
    }
    static async Task<(GamePeer Conn,GameSession Session,string Mac)> Enter(AuthHttpHost host,GameServer game,TcpListener listener,
        string account,int charId,int rosterIndex,IPAddress source)
    {
        string mac=Mac();
        Check(await Login(host,account,mac,source)==200,"real HTTP login "+account);
        var peer=await GamePeer.Connect(listener,source);
        try{
            await peer.Send(585,LoginMac(mac));
            await Wait(()=>Sessions(game).Keys.Any(s=>s.Mac==mac&&s.Account==account&&s.Authed),"real C585 exact session "+account);
            await peer.Send(8,new byte[3]);
            await Wait(()=>Sessions(game).Keys.Any(s=>s.Mac==mac&&s.Roster.Count>rosterIndex),"real C8 roster "+account);
            await peer.Send(4,Body(rosterIndex,2));
            await Wait(()=>Online(game).TryGetValue(charId,out var s)&&s.Mac==mac&&s.Phase=="Town","real C4 town role "+charId);
            var session=Online(game)[charId];
            Check(session.RemoteAddress==source.ToString()&&session.Selected!.AccountId==account,"source address and exact role identity "+charId);
            byte[] area=new byte[10];BinaryPrimitives.WriteUInt32LittleEndian(area,38);area[4]=0;BinaryPrimitives.WriteUInt16LittleEndian(area.AsSpan(5),1677);BinaryPrimitives.WriteUInt16LittleEndian(area.AsSpan(7),222);area[9]=5; await peer.Send(36,area); await Wait(()=>session.Town==38&&session.Area==0&&session.Phase=="Town","real C36 leaves private room into shared town "+charId); return (peer,session,mac);
        }catch{await peer.DisposeAsync();throw;}
    }
    static async Task Invite(GameServer game,(GamePeer Conn,GameSession Session,string Mac) leader,
        (GamePeer Conn,GameSession Session,string Mac) applicant)
    {
        await leader.Conn.Send(10,Body(applicant.Session.Selected!.Id,13));
        await Wait(()=>InviteCount(game)==1,"real C10 invite observed");
        await applicant.Conn.Send(11,Body(leader.Session.Selected!.Id,7));
        await Wait(()=>InviteCount(game)==0,"real C11 response processed");
        // Drain another queued command cycle before observing membership.
        await Task.Delay(200);
    }
    static async Task Probe(string root,AppConfig cfg,FileLog log)
    {
        var store=new CharStore(cfg,log,root);
        var pending=new AuthPending();var handoff=new ChannelHandoff(log);
        var game=new GameServer(cfg,store,log,pending,null,handoff);var host=new AuthHttpHost(store,log,pending,game);
        using var chan=LocalListener();using var chan2=LocalListener();using var relay=LocalListener();using var quit=new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var serving=new[]{game.RunAsync(chan,quit.Token),game.RunAsync(chan2,quit.Token),game.RunRelayAsync(relay,quit.Token)};
        var peers=new List<GamePeer>();var relays=new List<RelayPeer>();var hub=Parties(game);
        try{
            var a=await Enter(host,game,chan,A,101,0,IpA);peers.Add(a.Conn);
            var b=await Enter(host,game,chan,B,102,0,IpB);peers.Add(b.Conn);
            var c=await Enter(host,game,chan,C,104,0,IpC);peers.Add(c.Conn);
            var sibling=await Enter(host,game,chan,B,103,1,IpB);peers.Add(sibling.Conn);
            Check(Online(game).Count==4&&Sessions(game).Count==4,"four actual selected sessions, three source loopback IPs");
            await Invite(game,a,b);
            uint party=a.Session.PartyId;
            Check(party!=0&&b.Session.PartyId==party&&hub.Members(party).SequenceEqual(new[]{(A,101u),(B,102u)}),
                "actual cross-source same-channel party membership");
            var ra=await RelayPeer.Open(relay,IpA,(uint)a.Session.Peer);relays.Add(ra);
            var rb=await RelayPeer.Open(relay,IpB,(uint)b.Session.Peer);relays.Add(rb);
            var rc=await RelayPeer.Open(relay,IpC,(uint)c.Session.Peer);relays.Add(rc);
            await Wait(()=>RelayCount(game)==3&&RelayCapacity(game)==61,"three real TCP relay leases");
            await ra.Send(rb.Peer,0x41);
            var delivered=await rb.Receive(3000);
            Check(delivered is {Length:14}&&delivered[13]==0x41&&BinaryPrimitives.ReadUInt32LittleEndian(delivered.AsSpan(4))==ra.Peer,
                "real relay forwards exact harmless fixture payload across source IPs");
            await ra.Send(rc.Peer,0x42);
            Check(await rc.Receive(450)==null,"real relay blocks unrelated player's destination");
            await rc.Send(ra.Peer,0x43);
            Check(await ra.Receive(450)==null,"real relay blocks unrelated player's sender");

            await Invite(game,a,sibling);
            bool noGhost=sibling.Session.PartyId==0&&hub.Members(party).SequenceEqual(new[]{(A,101u),(B,102u)});
            Finding(noGhost,"same-account sibling must never acquire phantom party id (role 103 vs member 102)");
            // Disconnect the extra role, not the actual recipient.
            await sibling.Conn.DisposeAsync();peers.Remove(sibling.Conn);
            await Wait(()=>!game.IsOnline(103)&&Sessions(game).Keys.All(x=>x.Selected?.Id!=103),"sibling TCP disconnect completes");
            Finding(hub.Members(party).Contains((B,102u))&&b.Session.PartyId==party,"sibling disconnect must not remove legitimate role 102's party seat");

            uint originalRelay=rb.Peer;var oldGeneration=Field<Guid>(b.Session,"ModerationRevision");
            var before=RelayCapacity(game);
            await b.Conn.DisposeAsync();peers.Remove(b.Conn);
            await Wait(()=>!game.IsOnline(102)&&Sessions(game).Keys.All(x=>x.Selected?.Id!=102),"normal game disconnect releases exact role");
            bool freed=await rb.Closed(1400);
            if(freed)await Task.Delay(100);
            Finding(freed&&RelayCapacity(game)==before+1,"normal game disconnect promptly closes idle exact-owner relay and releases capacity");
            // Even with an idle orphan, a new legitimate session gets a new
            // identity; never treat old transport as the new owner.
            var b2=await Enter(host,game,chan,B,102,0,IpB);peers.Add(b2.Conn);
            Check((uint)b2.Session.Peer!=originalRelay&&Field<Guid>(b2.Session,"ModerationRevision")!=oldGeneration,
                "normal re-login gets fresh peer and moderation revision");
            var rb2=await RelayPeer.Open(relay,IpB,(uint)b2.Session.Peer);relays.Add(rb2);
            await Wait(()=>RelayCount(game)>=(freed?3:4),"fresh relay registers under fresh peer");
            // Prove old lease can at least release when client closes transport.
            await rb.DisposeAsync();relays.Remove(rb);
            await Wait(()=>RelayCount(game)==3&&RelayCapacity(game)==61,"old transport disposal frees its exact lease");
            await Invite(game,a,b2);
            Check(hub.Members(party).Contains((B,102u))&&b2.Session.PartyId==party,"fresh exact role can rejoin after old game transport");
            await ra.Send(rb2.Peer,0x44);
            var newlyDelivered=await rb2.Receive(3000);
            Check(newlyDelivered is {Length:14}&&newlyDelivered[13]==0x44,"new relay unaffected by old transport cleanup");

            // Normal C3 reason 1 issues current-revision handoff; real second
            // game listener is an independently allocated dynamic channel.
            await b2.Conn.Send(3,new byte[]{1});await b2.Conn.Closed();
            await Wait(()=>!game.IsOnline(102)&&Sessions(game).Keys.All(x=>x.Selected?.Id!=102),"channel exit clears old role");
            Check(await rb2.Closed(1400)&&!hub.Members(party).Contains((B,102u)),"channel departure releases exact old relay and party seat");
            await b2.Conn.DisposeAsync();peers.Remove(b2.Conn);
            var moved=await GamePeer.Connect(chan2,IpB);peers.Add(moved);
            await moved.Send(585,LoginMac(b2.Mac));
            await Wait(()=>Sessions(game).Keys.Any(s=>s.Account==B&&s.Mac==b2.Mac&&s.Roster.Count==2),"one-use channel handoff inherits real roster");
            await moved.Send(4,new byte[2]);
            await Wait(()=>Online(game).TryGetValue(102,out var s)&&s.GamePort==((IPEndPoint)chan2.LocalEndpoint).Port&&s.Phase=="Town","role selected on second dynamic channel");
            var movedSession=Online(game)[102];
            Check(movedSession.Peer!=b2.Session.Peer&&Field<Guid>(movedSession,"ModerationRevision")!=Field<Guid>(b2.Session,"ModerationRevision"),"channel handoff fresh peer/revision");
            await using(var replay=await GamePeer.Connect(chan2,IpB)){
                await replay.Send(585,LoginMac(b2.Mac));await Task.Delay(350);
                Check(Sessions(game).Keys.Count(s=>s.Account==B)==1&&ReferenceEquals(Online(game)[102],movedSession),"consumed handoff cannot create another session");
            }
            await moved.DisposeAsync();peers.Remove(moved);
            await rb2.DisposeAsync();relays.Remove(rb2);
            await Wait(()=>!game.IsOnline(102),"moved game disconnect cleaned");

            foreach(var p in peers.ToArray()){await p.DisposeAsync();peers.Remove(p);}
            foreach(var link in relays.ToArray()){await link.DisposeAsync();relays.Remove(link);}
            await Wait(()=>Online(game).Count==0&&Sessions(game).Count==0&&RelayCount(game)==0&&RelayCapacity(game)==64&&InviteCount(game)==0&&TownCount(game)==0&&PartyMap(hub).Count==0,
                "all real sessions, relay leases, invite, town and party maps released");
            // Bounded legitimate short-lived concurrent pairs, each using same
            // account only after prior cleanup. Not an internet/DoS benchmark.
            for(int round=0;round<4;round++){
                var pair=await Task.WhenAll(Enter(host,game,chan,A,101,0,IpA),Enter(host,game,chan,B,102,0,IpB));
                peers.AddRange(pair.Select(x=>x.Conn));
                var links=await Task.WhenAll(RelayPeer.Open(relay,IpA,(uint)pair[0].Session.Peer),RelayPeer.Open(relay,IpB,(uint)pair[1].Session.Peer));
                relays.AddRange(links);await Wait(()=>RelayCount(game)==2&&RelayCapacity(game)==62,"short churn round "+round+" real relay leases");
                foreach(var link in links){await link.DisposeAsync();relays.Remove(link);}
                await Task.WhenAll(pair.Select(x=>x.Conn.DisposeAsync().AsTask()));peers.Clear();
                await Wait(()=>Online(game).Count==0&&Sessions(game).Count==0&&RelayCount(game)==0&&RelayCapacity(game)==64&&TownCount(game)==0,
                    "short churn round "+round+" complete cleanup");
            }
            Check(store.FindCharacter(101)!.AccountId==A&&store.FindCharacter(102)!.AccountId==B&&store.FindCharacter(103)!.AccountId==B&&store.FindCharacter(104)!.AccountId==C,
                "all original fixture role ownership remains unchanged");
        }
        finally{
            foreach(var link in relays)await link.DisposeAsync();
            foreach(var p in peers)await p.DisposeAsync();
            quit.Cancel();await Task.WhenAll(serving).WaitAsync(TimeSpan.FromSeconds(5));
        }
    }
    static (AccountRow[] Accounts,CharRow[] Characters) Fixture()
    {
        string hash=CharStore.HashPassword(Password);
        return(new[]{A,B,C}.Select(x=>new AccountRow(x,101,hash)).ToArray(),new[]{
            new CharRow(101,A,0,"netalpha",100,0,CharStore.NewState(0,100)),
            new CharRow(102,B,0,"netbeta",100,0,CharStore.NewState(0,100)),
            new CharRow(103,B,1,"netbros",100,0,CharStore.NewState(0,100)),
            new CharRow(104,C,0,"netcharlie",100,0,CharStore.NewState(0,100))});
    }
    static void SeedFile(string root){var f=Fixture();Directory.CreateDirectory(Path.Combine(root,"state"));File.WriteAllText(Path.Combine(root,"state","store.json"),
        JsonSerializer.Serialize(new{Accounts=f.Accounts,Characters=f.Characters,NextCharId=300}));}
    static void HubChecks()
    {
        var hub=new PartyHub();var first=hub.Join(0,"fixture-leader",1).PartyId;hub.SetCapacity(first,3);
        int accepted=0;
        Parallel.For(0,64,i=>{if(hub.TryJoin(first,"fixture-member-"+i,(uint)(i+2),out _,out _))Interlocked.Increment(ref accepted);});
        Check(accepted==2&&hub.Members(first).Count==3,"concurrent exact joins enforce capacity atomically");
        var incumbent=hub.Members(first)[1];
        Check(!hub.TryJoin(first,incumbent.Item1,65000,out uint ghost,out _)&&ghost==0&&
            !hub.TryLeave(first,incumbent.Item1,65000,out var unchanged)&&unchanged.SequenceEqual(hub.Members(first)),
            "same-account wrong role cannot join/remove exact occupied seat");
        Check(!hub.TryJoin(999999,"fixture-stale",65001,out uint stale,out _)&&stale==0,"missing party id never silently creates a party");
        var next=hub.Join(0,"fixture-dest",65002).PartyId;hub.SetCapacity(next,1);
        object?[] move={first,next,true,incumbent.Item1,incumbent.Item2,0u};
        Check(!(bool)Invoke(hub,"TryMoveSeat",move)!&&hub.Members(first).Contains(incumbent)&&hub.Members(next).Count==1,
            "full destination rejects exact transfer without removing old seat");
        hub.SetCapacity(next,2);
        Check((bool)Invoke(hub,"TryMoveSeat",move)!&&(uint)move[5]==next&&!hub.Members(first).Contains(incumbent)&&hub.Members(next).Contains(incumbent),
            "valid exact transfer updates both squads atomically");
    }
    static string Required(string k)=>Environment.GetEnvironmentVariable(k) is {Length:>0} v?v:throw new InvalidOperationException("Explicit fresh PG fixture required: "+k);
    static void Sql(string cs,string sql){using var db=new NpgsqlConnection(cs);db.Open();using var cmd=new NpgsqlCommand(sql,db);cmd.ExecuteNonQuery();}
    static async Task Pg(string root)
    {
        int port=int.Parse(Required("FRESHROOT_CREDENTIAL_TEST_PG_PORT"));
        if(port<=1024||port is 5051 or 5052 or 5432 or 7001 or 10019 or 10068 or 20181||port>=20000&&port<=20017)
            throw new InvalidOperationException("require separate dynamically allocated loopback PG");
        string user=Required("FRESHROOT_CREDENTIAL_TEST_PG_USER"),pw=Required("FRESHROOT_CREDENTIAL_TEST_PG_PASSWORD");
        var cs=new NpgsqlConnectionStringBuilder{Host="127.0.0.1",Port=port,Username=user,Password=pw,Database="postgres",Timeout=4};
        string admin=cs.ConnectionString, name="netcheck_"+Guid.NewGuid().ToString("N")[..12];
        Sql(admin,"CREATE DATABASE "+name);cs.Database=name;
        try{
            Directory.CreateDirectory(root);Environment.SetEnvironmentVariable("ELF_STORE","postgres");
            var cfg=new AppConfig{NewAccountCera=0};cfg.Database.Host="127.0.0.1";cfg.Database.Port=port;
            cfg.Database.Username=user;cfg.Database.Password=pw;cfg.Database.Database=name;
            var log=new FileLog(root);var store=new CharStore(cfg,log,root);
            Check(store.InitializeDb().Ok&&store.ValidateDb().Ok,"actual isolated PostgreSQL schema");
            Sql(cs.ConnectionString,"ALTER TABLE accounts ADD COLUMN IF NOT EXISTS cera BIGINT NOT NULL DEFAULT 0");
            var f=Fixture();
            using(var db=new NpgsqlConnection(cs.ConnectionString)){
                db.Open();using var tx=db.BeginTransaction();
                foreach(var a in f.Accounts){
                    using var cmd=new NpgsqlCommand("INSERT INTO accounts(id,created,password_hash) VALUES(@id,@c,@p)",db,tx);
                    cmd.Parameters.AddWithValue("id",a.Id);cmd.Parameters.AddWithValue("c",a.Created);cmd.Parameters.AddWithValue("p",a.PasswordHash!);cmd.ExecuteNonQuery();
                }
                foreach(var c in f.Characters){
                    using var cmd=new NpgsqlCommand("INSERT INTO characters(id,account_id,slot,name,state_json) VALUES(@id,@a,@s,@n,@j)",db,tx);
                    cmd.Parameters.AddWithValue("id",c.Id);cmd.Parameters.AddWithValue("a",c.AccountId);cmd.Parameters.AddWithValue("s",c.Slot);
                    cmd.Parameters.AddWithValue("n",c.Name);cmd.Parameters.AddWithValue("j",c.StateJson);cmd.ExecuteNonQuery();
                }
                tx.Commit();
            }
            await Probe(root,cfg,log);
            Check(!File.Exists(Path.Combine(root,"state","store.json")),"real PG game sessions never fall back to file store");
        }finally{NpgsqlConnection.ClearAllPools();Sql(admin,"DROP DATABASE "+name+" WITH (FORCE)");}
    }
    public static async Task<int> Main(string[] args)
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);Environment.SetEnvironmentVariable("PVF_PATH",null);
        HubChecks();
        string root=Path.Combine(Path.GetTempPath(),"network-stability-fixture-"+Guid.NewGuid().ToString("N"));
        string file=Path.Combine(root,"file");
        Environment.SetEnvironmentVariable("ELF_STORE","file");SeedFile(file);
        await Probe(file,new AppConfig{NewAccountCera=0},new FileLog(file));
        if(args.Contains("--pg")){
            await Pg(Path.Combine(root,"postgres"));
            Console.WriteLine($"NETWORK_STABILITY_PROBE file + actual isolated PostgreSQL PASS={checks} CONFIRMED_DEFECT={defects}");
        }else Console.WriteLine($"NETWORK_STABILITY_PROBE file-only PASS={checks} CONFIRMED_DEFECT={defects}");
        return defects==0?0:2;
    }
}
