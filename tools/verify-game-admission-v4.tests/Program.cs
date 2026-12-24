using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.Json;
using FreshRoot;
using Npgsql;

static class GameAdmissionRegression
{
    const string Password="admission-fixture-only-2026";
    static readonly string[] Accounts={"admit-a-fixture","admit-b-fixture","admit-c-fixture","admit-d-fixture"};
    static readonly IPAddress Loop=IPAddress.Loopback;
    const BindingFlags Hidden=BindingFlags.Instance|BindingFlags.NonPublic;
    static int checks,macId;
    static void Check(bool ok,string label){if(!ok)throw new Exception("FAIL "+label);checks++;Console.WriteLine("PASS "+label);}
    static object? Invoke(object obj,string name,params object?[] args)=>obj.GetType().GetMethod(name,Hidden)!.Invoke(obj,args);
    static T Field<T>(object obj,string name)=>(T)obj.GetType().GetField(name,Hidden)!.GetValue(obj)!;
    static ConcurrentDictionary<GameSession,byte> Sessions(GameServer g)=>Field<ConcurrentDictionary<GameSession,byte>>(g,"_credentialSessions");
    static ConcurrentDictionary<int,GameSession> Online(GameServer g)=>Field<ConcurrentDictionary<int,GameSession>>(g,"_online");
    static TcpListener Listener(){var l=new TcpListener(Loop,0);l.Start();return l;}
    static async Task Wait(Func<bool> f,string label,int ms=6000)
    {var watch=Stopwatch.StartNew();while(watch.ElapsedMilliseconds<ms){if(f()){Check(true,label);return;}await Task.Delay(20);}throw new Exception("FAIL timeout "+label);}
    static string Mac()=>"02"+Interlocked.Increment(ref macId).ToString("x10");
    static async Task<string> Authenticate(AuthHttpHost host,string account)
    {
        string mac=Mac();using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(10));using var listener=Listener();
        var handle=Task.Run(async()=>{using var peer=await listener.AcceptTcpClientAsync(deadline.Token);await (Task)Invoke(host,"HandleAsync",peer,deadline.Token)!;});
        using var http=new HttpClient(new HttpClientHandler{UseProxy=false});
        using var response=await http.PostAsync($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/auth/login",
            new StringContent(JsonSerializer.Serialize(new{account,password=Password,mac}),Encoding.UTF8,"application/json"),deadline.Token);
        await handle;Check((int)response.StatusCode==200,"actual HTTP credential fixture "+account);return mac;
    }
    static byte[] Frame(ushort opcode,byte[] body)
    {
        byte[] f=new byte[13+body.Length];f[0]=1;BinaryPrimitives.WriteUInt16LittleEndian(f.AsSpan(1),opcode);
        BinaryPrimitives.WriteInt32LittleEndian(f.AsSpan(3),f.Length);body.CopyTo(f,13);BinaryPrimitives.WriteUInt32LittleEndian(f.AsSpan(7),Wire.Checksum(f.AsSpan(11)));return f;
    }
    static byte[] MacBody(string mac){var body=new byte[20];Encoding.ASCII.GetBytes(mac).CopyTo(body,8);return body;}
    sealed class Peer:IAsyncDisposable
    {
        readonly TcpClient client;readonly CancellationTokenSource stop=new(TimeSpan.FromMinutes(2));readonly Task drain;
        int frames;
        Peer(TcpClient c){client=c;drain=Drain();}
        async Task Drain()
        {
            try{while(!stop.IsCancellationRequested){await Wire.ReadServerFrameAsync(client.GetStream(),stop.Token);Interlocked.Increment(ref frames);}}
            catch(Exception ex)when(ex is IOException or SocketException or ObjectDisposedException or OperationCanceledException or InvalidOperationException){}
        }
        internal int Frames=>Volatile.Read(ref frames);
        internal bool Closed=>drain.IsCompleted;
        internal static async Task<Peer> Connect(TcpListener listener)
        {
            using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(5));var c=new TcpClient();
            try{await c.ConnectAsync((IPEndPoint)listener.LocalEndpoint,timeout.Token);return new Peer(c);}catch{c.Dispose();throw;}
        }
        internal async Task Send(ushort op,byte[] body)=>await client.GetStream().WriteAsync(Frame(op,body),stop.Token);
        internal async Task Partial(byte[] bytes)=>await client.GetStream().WriteAsync(bytes,stop.Token);
        public async ValueTask DisposeAsync(){if(!stop.IsCancellationRequested)stop.Cancel();client.Dispose();await drain.WaitAsync(TimeSpan.FromSeconds(5));stop.Dispose();}
    }
    static async Task<(Peer Peer,string Mac)> Enter(AuthHttpHost host,GameServer game,TcpListener listener,int n,bool select=true)
    {
        string mac=await Authenticate(host,Accounts[n]);var peer=await Peer.Connect(listener);
        try{
            await Wait(()=>peer.Frames>0,"actual game greeting role "+(101+n));
            await peer.Send(585,MacBody(mac));
            await Wait(()=>Sessions(game).Keys.Any(s=>s.Account==Accounts[n]&&s.Mac==mac&&s.Authed),"actual C585 authorized "+Accounts[n]);
            if(select){
                await peer.Send(8,new byte[3]);await Wait(()=>Sessions(game).Keys.Any(s=>s.Mac==mac&&s.Roster.Count==1),"actual C8 roster "+(101+n));
                await peer.Send(4,new byte[2]);await Wait(()=>Online(game).TryGetValue(101+n,out var s)&&s.Mac==mac&&s.Phase=="Town","actual C4 selected "+(101+n));
            }
            return(peer,mac);
        }catch{await peer.DisposeAsync();throw;}
    }
    static void Seed(string root)
    {
        Directory.CreateDirectory(Path.Combine(root,"state"));string hash=CharStore.HashPassword(Password);
        var accounts=Accounts.Select(x=>new AccountRow(x,123,hash)).ToArray();
        var roles=Accounts.Select((x,i)=>new CharRow(101+i,x,0,"admit"+i,100,0,CharStore.NewState(0,100))).ToArray();
        File.WriteAllText(Path.Combine(root,"state","store.json"),JsonSerializer.Serialize(new{Accounts=accounts,Characters=roles,NextCharId=200}));
    }
    static async Task<int> Baseline(string root)
    {
        var log=new FileLog(root);var cfg=new AppConfig{NewAccountCera=0};var store=new CharStore(cfg,log,root);
        var pending=new AuthPending();var game=new GameServer(cfg,store,log,pending,null,new ChannelHandoff(log));var host=new AuthHttpHost(store,log,pending,game);
        using var channel1=Listener();using var channel2=Listener();using var stop=new CancellationTokenSource(TimeSpan.FromSeconds(35));
        Task[] loops={game.RunAsync(channel1,stop.Token),game.RunAsync(channel2,stop.Token)};
        var all=new List<Peer>();
        try{
            var idle=await Peer.Connect(channel1);all.Add(idle);var half=await Peer.Connect(channel2);all.Add(half);var other=await Peer.Connect(channel1);all.Add(other);
            await Wait(()=>all.All(x=>x.Frames==1),"three real dynamic-channel sockets received greeting without authorization");
            byte[] incomplete=Frame(585,MacBody(Mac()))[..7];await half.Partial(incomplete);
            await Task.Delay(3200);
            Check(!idle.Closed&&!half.Closed&&!other.Closed&&Sessions(game).Count==0&&Online(game).Count==0,
                "observed idle and partial-frame sockets retained after 3.2 seconds with no credentials");
            var normal=await Enter(host,game,channel2,0);all.Add(normal.Peer);
            Check(!normal.Peer.Closed&&Online(game).Count==1,"one real legitimate authenticated role still enters with idle sockets present");
            Console.WriteLine("OBSERVED_BASELINE unauthenticated connection lifetimes are not bounded by an independent deadline in current accept/read path; short observation only");
            return 2;
        }
        finally{foreach(var p in all)await p.DisposeAsync();await Wait(()=>Online(game).Count==0&&Sessions(game).Count==0,"baseline synthetic sessions cleanup after explicit socket close");
            stop.Cancel();await Task.WhenAll(loops).WaitAsync(TimeSpan.FromSeconds(5));}
    }
    static object Budget(GameServer game)=>Field<object>(game,"_gameConnections");
    static (int Total,int Pending) Counts(GameServer game)=>
        (ValueTuple<int,int>)Budget(game).GetType().GetProperty("Snapshot",Hidden)!.GetValue(Budget(game))!;
    static int RelayCount(GameServer game)=>(int)Field<object>(game,"_relayClients").GetType().GetProperty("Count")!.GetValue(Field<object>(game,"_relayClients"))!;
    static int RelayCapacity(GameServer game)=>Field<SemaphoreSlim>(game,"_relayCapacity").CurrentCount;
    static GameServer SmallGame(AppConfig cfg,CharStore store,FileLog log,AuthPending pending,ChannelHandoff handoff)
    {
        var bt=typeof(GameServer).Assembly.GetType("FreshRoot.GameConnectionBudget",true)!;
        var budget=Activator.CreateInstance(bt,BindingFlags.Instance|BindingFlags.NonPublic,null,
            new object[]{4,2,TimeSpan.FromSeconds(3)},null)!;
        return (GameServer)Activator.CreateInstance(typeof(GameServer),Hidden,null,new object?[]{cfg,store,log,pending,null,handoff,budget},null)!;
    }
    static async Task<TcpClient> Relay(GameServer g,TcpListener listener,int role)
    {
        uint peer=(uint)Online(g)[role].Peer;var client=new TcpClient();
        try{
            using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(4));
            await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint,timeout.Token);
            byte[] f=new byte[13];BinaryPrimitives.WriteUInt16LittleEndian(f.AsSpan(2),13);
            BinaryPrimitives.WriteUInt32LittleEndian(f.AsSpan(4),peer);BinaryPrimitives.WriteUInt32LittleEndian(f.AsSpan(8),peer);
            await client.GetStream().WriteAsync(f,timeout.Token);return client;
        }catch{client.Dispose();throw;}
    }
    static async Task<bool> RelayClosed(TcpClient c)
    {
        using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(2));
        try{return await c.GetStream().ReadAsync(new byte[1],deadline.Token)==0;}
        catch(Exception ex)when(ex is IOException or SocketException){return true;}
        catch(OperationCanceledException){return false;}
    }
    static async Task Select(GameServer game,Peer peer,string mac,int n)
    {
        await peer.Send(8,new byte[3]);
        await Wait(()=>Sessions(game).Keys.Any(s=>s.Mac==mac&&s.Roster.Count==1),"actual delayed C8 roster "+(101+n));
        await peer.Send(4,new byte[2]);
        await Wait(()=>Online(game).TryGetValue(101+n,out var s)&&s.Mac==mac&&s.Phase=="Town","actual delayed C4 selected "+(101+n));
    }
    static async Task Exercise(string root,AppConfig cfg,FileLog log)
    {
        var store=new CharStore(cfg,log,root);var pending=new AuthPending();var game=SmallGame(cfg,store,log,pending,new ChannelHandoff(log));
        var host=new AuthHttpHost(store,log,pending,game);
        using var chan=Listener();using var chan2=Listener();using var relay=Listener();using var quit=new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var loops=new[]{game.RunAsync(chan,quit.Token),game.RunAsync(chan2,quit.Token),game.RunRelayAsync(relay,quit.Token)};
        var peers=new List<Peer>();var links=new List<TcpClient>();
        try{
            Check(Counts(game)==(0,0),"shared game admission initializes empty");
            var a=await Enter(host,game,chan,0);peers.Add(a.Peer);
            await Wait(()=>Counts(game)==(1,0),"verified login promotes pending lease, retains total");
            var aRelay=await Relay(game,relay,101);links.Add(aRelay);
            await Wait(()=>RelayCount(game)==1&&RelayCapacity(game)==63,"legitimate already-authenticated player's independent relay lease");
            var started=Stopwatch.StartNew();
            var idle=await Peer.Connect(chan);peers.Add(idle);
            var partial=await Peer.Connect(chan2);peers.Add(partial);
            await Wait(()=>idle.Frames==1&&partial.Frames==1&&Counts(game)==(3,2),"same global pending budget across both listeners");
            byte[] packet=Frame(585,MacBody(Mac()));await partial.Partial(packet[..7]);
            var denied=await Peer.Connect(chan2);peers.Add(denied);
            await Wait(()=>denied.Closed,"pending max rejects fresh connection without displacing admitted ones",1500);
            Check(denied.Frames==0&&Counts(game)==(3,2)&&!a.Peer.Closed&&Online(game).Count==1,
                "pending rejection has no greeting or extra lease and existing player intact");
            await denied.DisposeAsync();peers.Remove(denied);
            // Additional bytes arrive near the original deadline. A sliding
            // inactivity timer would extend the session; the absolute one must not.
            int delay=Math.Max(0,2000-(int)started.ElapsedMilliseconds);await Task.Delay(delay);
            await partial.Partial(packet[7..8]);
            await Wait(()=>idle.Closed&&partial.Closed&&Counts(game)==(1,0),"idle and partial frame both expire and release exact pending/total leases",4000);
            Check(started.Elapsed<TimeSpan.FromMilliseconds(4500)&&!a.Peer.Closed&&Online(game).Count==1&&RelayCount(game)==1,
                "partial bytes do not extend absolute deadline; authenticated game and relay unaffected");
            await idle.DisposeAsync();peers.Remove(idle);await partial.DisposeAsync();peers.Remove(partial);

            var b=await Enter(host,game,chan2,1,select:false);peers.Add(b.Peer);
            await Wait(()=>Counts(game)==(2,0),"authenticated character-list peer no longer consumes pending budget");
            await Task.Delay(3300);
            Check(!b.Peer.Closed&&!a.Peer.Closed&&Counts(game)==(2,0)&&Sessions(game).Count==2,
                "authenticated but unselected character-list and existing game outlive handshake deadline");
            await Select(game,b.Peer,b.Mac,1);
            var c=await Enter(host,game,chan,2);peers.Add(c.Peer);
            var d=await Enter(host,game,chan2,3);peers.Add(d.Peer);
            await Wait(()=>Counts(game)==(4,0)&&Online(game).Count==4,"total budget reached by four genuine players across channels");
            var extra=await Peer.Connect(chan);peers.Add(extra);
            await Wait(()=>extra.Closed,"total max rejects new attempt",1500);
            Check(extra.Frames==0&&Counts(game)==(4,0)&&Online(game).Count==4&&peers.Take(4).All(p=>!p.Closed),
                "total rejection does not evict any existing game session");
            await extra.DisposeAsync();peers.Remove(extra);

            await c.Peer.DisposeAsync();peers.Remove(c.Peer);
            await Wait(()=>Counts(game)==(3,0)&&!game.IsOnline(103),"normal close frees one total lease for a fresh client");
            // Simulate an ordinary busy command gate, not a network flood:
            // a real valid login frame queued before expiry cannot bind after expiry.
            string waitingMac=await Authenticate(host,Accounts[2]);
            var waiting=await Peer.Connect(chan2);peers.Add(waiting);
            await Wait(()=>waiting.Frames==1&&Counts(game)==(4,1),"queued authentication has exact pending lease");
            var gate=Field<SemaphoreSlim>(game,"_testCommandGate");
            using(var gateBudget=new CancellationTokenSource(TimeSpan.FromSeconds(5))){
                await gate.WaitAsync(gateBudget.Token);
                try{
                    await waiting.Send(585,MacBody(waitingMac));
                    await Wait(()=>waiting.Closed&&Counts(game)==(3,0),"handshake deadline cancels legitimate frame queued behind gameplay gate",5000);
                    Check(Sessions(game).Keys.All(s=>s.Mac!=waitingMac)&&Online(game).Count==3,
                        "expired transport never promotes credential despite legitimate ticket");
                }finally{gate.Release();}
            }
            await waiting.DisposeAsync();peers.Remove(waiting);
            var malformed=await Peer.Connect(chan2);peers.Add(malformed);
            await Wait(()=>malformed.Frames==1&&Counts(game)==(4,1),"one released slot reused by a pending socket");
            // Benign invalid length header; exercise read exception cleanup.
            byte[] bad=new byte[13];BinaryPrimitives.WriteInt32LittleEndian(bad.AsSpan(3),12);
            await malformed.Partial(bad);
            await Wait(()=>malformed.Closed&&Counts(game)==(3,0),"invalid frame exception frees both leases exactly");
            await malformed.DisposeAsync();peers.Remove(malformed);
            var c2=await Enter(host,game,chan2,2);peers.Add(c2.Peer);
            Check(Counts(game)==(4,0)&&Online(game).Count==4&&game.IsOnline(103),"fresh normal login reuses released admission");

            await a.Peer.Send(3,new byte[]{1});
            await Wait(()=>a.Peer.Closed&&Counts(game)==(3,0)&&!game.IsOnline(101),"normal channel exit frees old total lease");
            Check(await RelayClosed(aRelay),"channel handoff closes exact old independent relay");
            await a.Peer.DisposeAsync();peers.Remove(a.Peer);aRelay.Dispose();links.Remove(aRelay);
            var moved=await Peer.Connect(chan2);peers.Add(moved);
            await Wait(()=>moved.Frames==1&&Counts(game)==(4,1),"new channel owns one pending lease");
            await moved.Send(585,MacBody(a.Mac));
            await Wait(()=>Sessions(game).Keys.Any(s=>s.Account==Accounts[0]&&s.Mac==a.Mac&&s.Authed&&s.Roster.Count==1)&&Counts(game)==(4,0),
                "one-use legitimate channel handoff promotes only its pending lease");
            await moved.Send(4,new byte[2]);
            await Wait(()=>Online(game).TryGetValue(101,out var s)&&s.GamePort==((IPEndPoint)chan2.LocalEndpoint).Port,"actual selected role on second channel");
            var newRelay=await Relay(game,relay,101);links.Add(newRelay);
            await Wait(()=>RelayCount(game)==1&&RelayCapacity(game)==63,"new authenticated relay unaffected by old lease cleanup");

            await d.Peer.DisposeAsync();peers.Remove(d.Peer);
            await Wait(()=>Counts(game)==(3,0)&&!game.IsOnline(104),"released total slot available for stale-ticket test");
            var stale=await Peer.Connect(chan);peers.Add(stale);
            await Wait(()=>stale.Frames==1&&Counts(game)==(4,1),"stale-ticket peer consumes only pending lease");
            await stale.Send(585,MacBody(a.Mac));
            await Wait(()=>stale.Frames>=2,"stale handoff preserves existing protocol error response");
            Check(Counts(game)==(4,1)&&Sessions(game).Keys.Count(s=>s.Account==Accounts[0])==1&&game.IsOnline(101),
                "stale handoff cannot promote or displace current player");
            await Wait(()=>stale.Closed&&Counts(game)==(3,0),"invalid/stale credentials have same deadline and lease release",5000);
            await stale.DisposeAsync();peers.Remove(stale);
            var cancel=await Peer.Connect(chan2);peers.Add(cancel);
            await Wait(()=>cancel.Frames==1&&Counts(game)==(4,1),"shutdown fixture includes both pending and authenticated connections");
            quit.Cancel();
            await Wait(()=>Counts(game)==(0,0)&&Online(game).Count==0&&Sessions(game).Count==0&&RelayCount(game)==0&&RelayCapacity(game)==64,
                "cancellation releases all game leases, credential/online entries and relay leases");
            await Wait(()=>peers.All(x=>x.Closed),"shutdown closes all real game peers");
        }
        finally{
            quit.Cancel();
            foreach(var link in links)link.Dispose();
            foreach(var p in peers)await p.DisposeAsync();
            await Task.WhenAll(loops).WaitAsync(TimeSpan.FromSeconds(5));
            await Wait(()=>Counts(game)==(0,0),"final exact game admission counters restored");
        }
    }
    static string Required(string key)=>Environment.GetEnvironmentVariable(key) is {Length:>0} v?v:throw new InvalidOperationException("Explicit fresh PG fixture required: "+key);
    static void Sql(string cs,string statement){using var db=new NpgsqlConnection(cs);db.Open();using var cmd=new NpgsqlCommand(statement,db);cmd.ExecuteNonQuery();}
    static async Task Pg(string root)
    {
        int port=int.Parse(Required("FRESHROOT_CREDENTIAL_TEST_PG_PORT"));
        if(port<=1024||port is 5051 or 5052 or 5432 or 7001 or 10019 or 10068 or 20181||port>=20000&&port<=20017)
            throw new InvalidOperationException("Separate dynamic PostgreSQL fixture required.");
        string user=Required("FRESHROOT_CREDENTIAL_TEST_PG_USER"),pw=Required("FRESHROOT_CREDENTIAL_TEST_PG_PASSWORD");
        var cs=new NpgsqlConnectionStringBuilder{Host="127.0.0.1",Port=port,Username=user,Password=pw,Database="postgres",Timeout=4};
        string admin=cs.ConnectionString,name="admission_"+Guid.NewGuid().ToString("N")[..12];
        Sql(admin,"CREATE DATABASE "+name);cs.Database=name;
        try{
            Directory.CreateDirectory(root);Environment.SetEnvironmentVariable("ELF_STORE","postgres");
            var cfg=new AppConfig{NewAccountCera=0};cfg.Database.Host="127.0.0.1";cfg.Database.Port=port;cfg.Database.Username=user;cfg.Database.Password=pw;cfg.Database.Database=name;
            var log=new FileLog(root);var store=new CharStore(cfg,log,root);
            Check(store.InitializeDb().Ok&&store.ValidateDb().Ok,"actual fresh isolated PostgreSQL schema");
            Sql(cs.ConnectionString,"ALTER TABLE accounts ADD COLUMN IF NOT EXISTS cera BIGINT NOT NULL DEFAULT 0");
            using(var db=new NpgsqlConnection(cs.ConnectionString)){
                db.Open();using var tx=db.BeginTransaction();string hash=CharStore.HashPassword(Password);
                for(int n=0;n<Accounts.Length;n++){
                    using(var cmd=new NpgsqlCommand("INSERT INTO accounts(id,created,password_hash) VALUES(@id,123,@p)",db,tx)){
                        cmd.Parameters.AddWithValue("id",Accounts[n]);cmd.Parameters.AddWithValue("p",hash);cmd.ExecuteNonQuery();
                    }
                    using(var cmd=new NpgsqlCommand("INSERT INTO characters(id,account_id,slot,name,state_json) VALUES(@i,@a,0,@n,@j)",db,tx)){
                        cmd.Parameters.AddWithValue("i",101+n);cmd.Parameters.AddWithValue("a",Accounts[n]);cmd.Parameters.AddWithValue("n","admit"+n);
                        cmd.Parameters.AddWithValue("j",CharStore.NewState(0,100));cmd.ExecuteNonQuery();
                    }
                }
                tx.Commit();
            }
            await Exercise(root,cfg,log);
            Check(!File.Exists(Path.Combine(root,"state","store.json")),"actual PG player admission uses no file shadow");
        }finally{NpgsqlConnection.ClearAllPools();Sql(admin,"DROP DATABASE "+name+" WITH (FORCE)");}
    }
    static void DefaultLimits()
    {
        var t=typeof(GameServer).Assembly.GetType("FreshRoot.GameConnectionBudget",true)!;
        Check((int)t.GetField("DefaultTotal",BindingFlags.NonPublic|BindingFlags.Static)!.GetRawConstantValue()! ==256&&
            (int)t.GetField("DefaultPending",BindingFlags.NonPublic|BindingFlags.Static)!.GetRawConstantValue()! ==32&&
            (TimeSpan)t.GetField("DefaultHandshake",BindingFlags.NonPublic|BindingFlags.Static)!.GetValue(null)! ==TimeSpan.FromSeconds(30),
            "production centralized defaults 256 total, 32 pending, absolute 30 seconds");
    }
    public static async Task<int> Main(string[] args)
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);Environment.SetEnvironmentVariable("PVF_PATH",null);Environment.SetEnvironmentVariable("ELF_STORE","file");
        string root=Path.Combine(Path.GetTempPath(),"game-admission-fixture-"+Guid.NewGuid().ToString("N")),file=Path.Combine(root,"file");Seed(file);
        if(args.Contains("--baseline")){if(typeof(GameServer).Assembly.GetType("FreshRoot.GameConnectionBudget")!=null)throw new InvalidOperationException("Baseline mode is for the pre-admission-fix server only.");return await Baseline(file);}
        DefaultLimits();await Exercise(file,new AppConfig{NewAccountCera=0},new FileLog(file));
        if(args.Contains("--pg")){
            await Pg(Path.Combine(root,"postgres"));
            Console.WriteLine($"PASS game admission file + actual isolated PostgreSQL: {checks} checks");
        }else Console.WriteLine($"PASS game admission file only: {checks} checks (PostgreSQL not run)");
        return 0;
    }
}
