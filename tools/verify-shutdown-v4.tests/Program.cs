using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.Json;
using FreshRoot;
using Npgsql;

internal static class Probe
{
    const string A="shutdown-test-a",B="shutdown-test-b",Password="isolated-shutdown-fixture-2026";
    const int IdA=101,IdB=102;
    static readonly BindingFlags Hidden=BindingFlags.NonPublic|BindingFlags.Instance;
    static int checks,serial;
    static void Check(bool ok,string label){if(!ok)throw new Exception("FAIL "+label);checks++;Console.WriteLine("PASS "+label);}
    static T Field<T>(object o,string k)=>(T)o.GetType().GetField(k,Hidden)!.GetValue(o)!;
    static Task Handle(GameServer game,TcpClient client,CancellationToken ct)=>(Task)typeof(GameServer).GetMethod("HandleAsync",Hidden)!.Invoke(game,new object[]{client,ct})!;
    static ConcurrentDictionary<GameSession,byte> Credentials(GameServer g)=>Field<ConcurrentDictionary<GameSession,byte>>(g,"_credentialSessions");
    static ConcurrentDictionary<int,GameSession> Online(GameServer g)=>Field<ConcurrentDictionary<int,GameSession>>(g,"_online");
    static SemaphoreSlim TownGate(GameServer g)=>Field<SemaphoreSlim>(g,"_townGate");
    static async Task Until(Func<bool> pred,string label,int timeout=8000){
        var watch=System.Diagnostics.Stopwatch.StartNew();
        while(watch.ElapsedMilliseconds<timeout){if(pred())return;await Task.Delay(20);}
        throw new TimeoutException(label);
    }
    static TcpListener Local(){var l=new TcpListener(IPAddress.Loopback,0);l.Start();return l;}
    static bool Listening(int port)=>IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(e=>e.Port==port&&IPAddress.IsLoopback(e.Address));
    static (AccountRow[] Accounts,CharRow[] Characters) Seed() {
        string hash=CharStore.HashPassword(Password);
        return(new[]{new AccountRow(A,101,hash),new AccountRow(B,101,hash)},
            new[]{new CharRow(IdA,A,0,"shutdownA",100,0,CharStore.NewState(0,100)),new CharRow(IdB,B,0,"shutdownB",100,0,CharStore.NewState(0,100))});
    }
    static void SeedFile(string root) {
        Directory.CreateDirectory(Path.Combine(root,"state"));var f=Seed();
        File.WriteAllText(Path.Combine(root,"state","store.json"),JsonSerializer.Serialize(new{Accounts=f.Accounts,Characters=f.Characters,NextCharId=300}));
    }
    static int Gold(CharStore s,int id)=>(int)CharStore.GetGold(s.FindCharacter(id)??throw new Exception("fixture row missing"));
    static int Gold(CharRow? r)=>(int)CharStore.GetGold(r??throw new Exception("fixture returned null"));
    static string StorePath(string root)=>Path.Combine(root,"state","store.json");
    static async Task<int> Login(TcpListener listener,string account,string mac) {
        using var t=new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var http=new HttpClient(new SocketsHttpHandler{UseProxy=false});
        using var result=await http.PostAsync($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/auth/login",
            new StringContent(JsonSerializer.Serialize(new{account,password=Password,mac}),Encoding.UTF8,"application/json"),t.Token);
        return (int)result.StatusCode;
    }
    static byte[] Frame(ushort op,byte[] body) {
        var frame=new byte[13+body.Length];frame[0]=1;
        BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(1),op);BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(3),frame.Length);
        body.CopyTo(frame,13);BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(7),Wire.Checksum(frame.AsSpan(11)));return frame;
    }
    sealed class Peer:IAsyncDisposable {
        readonly TcpClient c;readonly CancellationTokenSource cancel=new(TimeSpan.FromMinutes(1));readonly Task drain;
        private Peer(TcpClient client){c=client;drain=Read();}
        internal bool ReaderCompleted=>drain.IsCompleted;
        async Task Read(){try{while(!cancel.IsCancellationRequested)await Wire.ReadServerFrameAsync(c.GetStream(),cancel.Token);}
            catch(Exception e)when(e is IOException or SocketException or OperationCanceledException or ObjectDisposedException){}}
        internal static async Task<Peer> Open(TcpListener l) {
            var c=new TcpClient();try{using var ct=new CancellationTokenSource(TimeSpan.FromSeconds(6));
                await c.ConnectAsync((IPEndPoint)l.LocalEndpoint,ct.Token);return new Peer(c);}
            catch{c.Dispose();throw;}
        }
        internal Task Send(ushort op,byte[] body)=>c.GetStream().WriteAsync(Frame(op,body),cancel.Token).AsTask();
        public async ValueTask DisposeAsync(){c.Dispose();cancel.Cancel();await drain.WaitAsync(TimeSpan.FromSeconds(4));cancel.Dispose();}
    }
    static async Task<Peer> Enter(TcpListener auth,GameServer game,TcpListener l,string account,int? selected) {
        string mac="02"+Interlocked.Increment(ref serial).ToString("x10");
        Check(await Login(auth,account,mac)==200,"real isolated HTTP verifies fixture account");
        var p=await Peer.Open(l);
        try{
            var body=new byte[20];Encoding.ASCII.GetBytes(mac).CopyTo(body,8);
            await p.Send(585,body);await Until(()=>Credentials(game).Keys.Any(s=>s.Account==account&&s.Authed),"real credential bind");
            if(selected.HasValue){
                await p.Send(8,new byte[3]);await Until(()=>Credentials(game).Keys.Any(s=>s.Account==account&&s.Roster.Count==1),"real roster");
                await p.Send(4,new byte[2]);await Until(()=>Online(game).TryGetValue(selected.Value,out var session)&&session.Phase=="Town","real selected game role");
            }
            return p;
        }catch{await p.DisposeAsync();throw;}
    }
    static T Property<T>(object obj,string name)=>(T)obj.GetType().GetProperty(name,Hidden)!.GetValue(obj)!;
    static bool Fault(CharStore store)=>Property<bool>(store,"PersistenceFaulted");
    static (int Total,int Pending) Admission(GameServer g)=>Property<(int Total,int Pending)>(Field<object>(g,"_gameConnections"),"Snapshot");
    static Task<int> Finish(FileLog log,CharStore store,GameServer game,ChannelServer ch,AuthHttpHost auth,GmPipeHost gm,
        CancellationTokenSource cts,Task[] running,TcpListener[] listeners) =>
        (Task<int>)typeof(FreshRoot.Program).GetMethod("FinishRuntimeAsync",BindingFlags.Static|BindingFlags.NonPublic)!.Invoke(null,
            new object[]{log,store,game,ch,auth,gm,cts,running,listeners,false})!;
    static int Port(TcpListener l)=>((IPEndPoint)l.LocalEndpoint).Port;
    sealed class Runtime:IAsyncDisposable {
        internal FileLog Log{get;}
        internal CharStore Store{get;}
        internal GameServer Game{get;}
        internal AuthHttpHost Auth{get;}
        internal ChannelServer Channel{get;}
        readonly GmPipeHost gm;
        readonly CancellationTokenSource cts=new();
        readonly Task[] accept;
        readonly TcpListener[] listeners;
        Task<int>? stopping;
        internal TcpListener GameListener{get;}=Local();
        internal TcpListener RelayListener{get;}=Local();
        internal TcpListener ChannelListener{get;}=Local();
        internal TcpListener AuthListener{get;}=Local();
        internal Runtime(string root,AppConfig cfg){
            Log=new FileLog(root);Store=new CharStore(cfg,Log,root);var pending=new AuthPending();
            Game=new GameServer(cfg,Store,Log,pending,null,new ChannelHandoff(Log));
            Auth=new AuthHttpHost(Store,Log,pending,Game);
            // The normal auth Bind uses a fixed port; this isolated fixture injects
            // a real dynamically-bound loopback listener, and exercises its actual RunAsync.
            typeof(AuthHttpHost).GetField("_listener",Hidden)!.SetValue(Auth,AuthListener);
            Channel=new ChannelServer(cfg,new ChannelTable(ChannelTable.DefaultScript()),Log,_=>0);
            gm=new GmPipeHost(root,new GmApplication(Store,Game,Log),Log);gm.Start();
            listeners=new[]{GameListener,RelayListener,ChannelListener,AuthListener};
            accept=new[]{Game.RunAsync(GameListener,cts.Token),Game.RunRelayAsync(RelayListener,cts.Token),
                Channel.RunAsync(ChannelListener,cts.Token),Auth.RunAsync(cts.Token)};
        }
        internal int Active=>Property<int>(Game,"ActiveConnectionWorkers");
        internal int ActiveCh=>Property<int>(Channel,"ActiveWorkers");
        internal int ActiveAuth=>Property<int>(Auth,"ActiveWorkers");
        internal bool AllListenersReleased(int[] ports)=>ports.All(p=>!Listening(p));
        internal Task<int> Stop()=>stopping??=Finish(Log,Store,Game,Channel,Auth,gm,cts,accept,listeners);
        public async ValueTask DisposeAsync(){await Stop().WaitAsync(TimeSpan.FromSeconds(12));cts.Dispose();}
    }
    static async Task<TcpClient> Raw(TcpListener l) {var c=new TcpClient();await c.ConnectAsync((IPEndPoint)l.LocalEndpoint);return c;}
    static async Task<TcpClient> RealRelay(Runtime svc,GameSession owner){
        var c=await Raw(svc.RelayListener);
        var b=new byte[13];BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(2),13);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(4),(uint)owner.Peer);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(8),(uint)owner.Peer);
        await c.GetStream().WriteAsync(b);
        await Until(()=>Property<int>(svc.Game,"ActiveConnectionWorkers")>=3 && (int)Field<object>(svc.Game,"_relayClients").GetType().GetProperty("Count")!.GetValue(Field<object>(svc.Game,"_relayClients"))! ==1,"real authenticated relay registered and tracked");
        return c;
    }
    static async Task<bool> Closed(TcpClient c){
        using var ct=new CancellationTokenSource(TimeSpan.FromSeconds(3));
        try{return await c.GetStream().ReadAsync(new byte[1],ct.Token)==0;}
        catch(Exception e)when(e is IOException or SocketException or ObjectDisposedException){return true;}
        catch(OperationCanceledException){return false;}
    }
    static async Task SuccessDrain(string root,AppConfig cfg,string mode){
        await using var svc=new Runtime(root,cfg);var game=svc.Game;var store=svc.Store;
        int[] ports={Port(svc.GameListener),Port(svc.RelayListener),Port(svc.AuthListener),Port(svc.ChannelListener)};
        await using var a=await Enter(svc.AuthListener,game,svc.GameListener,A,IdA);
        await using var b=await Enter(svc.AuthListener,game,svc.GameListener,B,null);
        using var relay=await RealRelay(svc,Online(game)[IdA]);
        // One legitimately connected but not-yet-authenticated game TCP peer:
        // combined admission cancellation and lifecycle drain are both active.
        await using var pending=await Peer.Open(svc.GameListener);
        using var partialAuth=await Raw(svc.AuthListener);
        using var idleChannel=await Raw(svc.ChannelListener);
        // Real incomplete HTTP request and idle channel must also drain, not only gameplay.
        await partialAuth.GetStream().WriteAsync(Encoding.ASCII.GetBytes("POST /auth/login HTTP/1.1\r\n"));
        await Until(()=>svc.Active==4&&svc.ActiveAuth==1&&svc.ActiveCh==1&&Admission(game)==(3,1),
            "real game/relay/auth/channel workers including a pending admission lease");
        Check(Admission(game)==(3,1),mode+" integrated admission budget counts exact authenticated and pending real sockets");
        Check(Online(game).Count==1&&Credentials(game).Count==2,mode+" actual selected and authenticated-unselected sessions active, relay and HTTP/channel counted");
        Check(Gold(store.SetGold(A,IdA,4321))==4321&&Gold(new CharStore(cfg,new FileLog(root),root),IdA)==4321,mode+" real pre-stop mutation durable");
        var town=TownGate(game);var commands=Field<SemaphoreSlim>(game,"_testCommandGate");
        await commands.WaitAsync();try{await town.WaitAsync();}finally{commands.Release();}
        Task<int> shutdown;
        try{
            shutdown=svc.Stop();
            await Task.Delay(5500);
            Check(!shutdown.IsCompleted&&svc.Active>0&&Credentials(game).Count>0&&!a.ReaderCompleted,mode+" actual Program drain pending on held cleanup, no force close");
            Check(File.ReadAllText(svc.Log.Path).Contains("shutdown pending phase=connections"),mode+" actual shutdown pending evidence logged");
            Check(svc.AllListenersReleased(ports),mode+" normal accept listeners released while session cleanup pending");
            Check(Gold(new CharStore(cfg,new FileLog(root),root),IdA)==4321,mode+" durable state unchanged during pending");
        }finally{town.Release();}
        Check(await shutdown.WaitAsync(TimeSpan.FromSeconds(8))==0&&svc.Active==0&&svc.ActiveCh==0&&svc.ActiveAuth==0,
            mode+" actual Program drain confirms all tracked tasks ended");
        await Until(()=>a.ReaderCompleted&&b.ReaderCompleted&&pending.ReaderCompleted,"authenticated and pending game TCP EOF");
        Check(Admission(game)==(0,0)&&Field<SemaphoreSlim>(game,"_relayCapacity").CurrentCount==64,
            mode+" integrated shutdown releases all admission leases and restores relay capacity");
        Check(Credentials(game).Count==0&&Online(game).Count==0&&await Closed(relay)&&await Closed(partialAuth)&&await Closed(idleChannel),
            mode+" actual game relay HTTP and channel sockets/identity closed");
        Check(svc.AllListenersReleased(ports)&&Gold(new CharStore(cfg,new FileLog(root),root),IdA)==4321,
            mode+" fresh store recovery matches prior commit and all dynamic listeners released");
    }
    static void FileRollbackMatrix(string root,AppConfig cfg){
        var store=new CharStore(cfg,new FileLog(root),root);var prior=store.FindCharacter(IdA)!;
        store.SetAdventureGroup(A,"prior-group");store.SetAccountFlag(A,1);
        string oldGroup=store.GetAdventureGroup(A)!;
        byte[] oldFlags=store.GetAccountTutorialFlags(A);
        string[] oldChars=store.ListCharacters(A).Select(x=>JsonSerializer.Serialize(x)).ToArray();
        byte[] initial=File.ReadAllBytes(StorePath(root));
        Action[] writes={
            ()=>store.SetGold(A,IdA,5432),
            ()=>store.SetSkillsAndSpSpent(A,IdA,new Dictionary<int,(int Level,int Slot)>{{55,(2,1)}},99),
            ()=>store.SetAcceptedQuests(A,IdA,new uint[]{123}),
            ()=>store.SetTutorialFinished(A,IdA),
            ()=>store.AddExp(A,IdA,987),
            ()=>store.ChargeFatigue(A,IdA,3),
            ()=>store.SetAdventureGroup(A,"failed-group"),
            ()=>store.SetAccountFlag(A,2),
            ()=>store.SetAccountFlag(B,3),
            ()=>store.CreateCharacter(A,"failed-role",0,1),
            ()=>store.DeleteCharacter(A,IdA),
            ()=>store.DeleteCharacterByName(A,"shutdownA")
        };
        string[] labels={"ordinary state","skills","accepted quests","tutorial","experience","fatigue","adventure group","existing tutorial flags","new tutorial flags","create character","delete character id","delete character name"};
        for(int i=0;i<writes.Length;i++){
            bool failed=false;
            using(var hold=new FileStream(StorePath(root),FileMode.Open,FileAccess.Read,FileShare.Read)){
                try{writes[i]();}catch(Exception e)when(e is IOException or UnauthorizedAccessException){failed=true;}
            }
            Check(failed&&Fault(store)&&File.ReadAllBytes(StorePath(root)).SequenceEqual(initial)
                &&store.ListCharacters(A).Select(x=>JsonSerializer.Serialize(x)).SequenceEqual(oldChars)
                &&store.GetAdventureGroup(A)==oldGroup&&store.GetAccountTutorialFlags(A).SequenceEqual(oldFlags)&&store.GetAccountTutorialFlags(B).Length==0,
                "real atomic file replacement failure rollback: "+labels[i]);
        }
        Check(Gold(store.SetGold(B,IdB,3333))==3333,"unrelated successful save after all errors");
        var restarted=new CharStore(cfg,new FileLog(root),root);
        Check(restarted.FindCharacter(IdA)!.StateJson==prior.StateJson&&restarted.ListCharacters(A).Count==1
            &&restarted.GetAdventureGroup(A)==oldGroup&&restarted.GetAccountTutorialFlags(A).SequenceEqual(oldFlags)&&Gold(restarted,IdB)==3333,
            "reopen contains no failed write from any checked legacy ordinary path");
        var created=store.CreateCharacter(A,"valid-role",0,1);
        Check(created?.Id==300,"failed create restored character id allocator");
        Check(!Fault(restarted),"new store instance not poisoned by previous resolved fault");
    }
    static async Task FailureFile(string root,AppConfig cfg){
        await using var svc=new Runtime(root,cfg);var store=svc.Store;var game=svc.Game;
        Check(Gold(store.SetGold(A,IdA,1111))==1111,"file fixture committed prior");
        await using var a=await Enter(svc.AuthListener,game,svc.GameListener,A,IdA);
        bool failed=false;
        using(var hold=new FileStream(StorePath(root),FileMode.Open,FileAccess.Read,FileShare.Read)){
            try{store.SetGold(A,IdA,2222);}catch(Exception e)when(e is IOException or UnauthorizedAccessException){failed=true;}
        }
        Check(failed&&Fault(store)&&Gold(store,IdA)==1111&&Gold(new CharStore(cfg,new FileLog(root),root),IdA)==1111,
            "actual production ordinary mutation rollback after save failure");
        Check(await svc.Stop().WaitAsync(TimeSpan.FromSeconds(8))==2&&svc.Active==0&&Credentials(game).Count==0&&Online(game).Count==0,
            "actual production shutdown drains real session but returns nonzero after file persistence error");
        Check(Gold(store.SetGold(B,IdB,3333))==3333,"file unrelated later commit");
        var restarted=new CharStore(cfg,new FileLog(root),root);
        Check(Gold(restarted,IdA)==1111&&Gold(restarted,IdB)==3333,"file restart confirms no failed change persisted");
    }

    static string Required(string n)=>Environment.GetEnvironmentVariable(n)??throw new InvalidOperationException("Missing isolated fixture variable "+n);
    static void Sql(string cs,string sql){using var con=new NpgsqlConnection(cs);con.Open();using var cmd=new NpgsqlCommand(sql,con);cmd.ExecuteNonQuery();}
    static async Task FailurePg(string root,AppConfig cfg,string cs){
        await using var svc=new Runtime(root,cfg);var store=svc.Store;var game=svc.Game;
        Check(Gold(store.SetGold(A,IdA,1111))==1111,"PG fixture prior commit");
        await using var a=await Enter(svc.AuthListener,game,svc.GameListener,A,IdA);
        bool failed=false;
        Sql(cs,"CREATE FUNCTION fixture_no_update() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.id=101 THEN RAISE EXCEPTION 'fixture write failure'; END IF; RETURN NEW; END; $$; CREATE TRIGGER fixture_fail BEFORE UPDATE ON characters FOR EACH ROW EXECUTE FUNCTION fixture_no_update();");
        try {
            try{store.SetGold(A,IdA,2222);}catch(Exception e)when(e is IOException or UnauthorizedAccessException){failed=true;}
            Check(failed&&Fault(store)&&store.Backend=="postgres-unavailable"&&!File.Exists(StorePath(root)),"real PG fault recorded with no fallback");
            Check(await svc.Stop().WaitAsync(TimeSpan.FromSeconds(8))==2&&svc.Active==0&&Credentials(game).Count==0&&Online(game).Count==0,
                "actual Program shutdown nonzero after PG persistence fault, all sessions drained");
        }finally{Sql(cs,"DROP TRIGGER fixture_fail ON characters; DROP FUNCTION fixture_no_update();");}
        var restarted=new CharStore(cfg,new FileLog(root),root);
        Check(Gold(restarted,IdA)==1111&&restarted.PostgresUp,"fresh PG store after fault removed observes prior durable state");
        Check(Gold(restarted.SetGold(B,IdB,3333))==3333,"PG unrelated recovered mutation commits");
        var again=new CharStore(cfg,new FileLog(root),root);
        Check(Gold(again,IdA)==1111&&Gold(again,IdB)==3333&&!File.Exists(StorePath(root)),"PG recovered state consistent, no file fallback");
    }
    static async Task Pg(string root){
        int port=int.Parse(Required("SHUTDOWN_FIXTURE_PG_PORT"));
        if(port<=1024||port is 5051 or 5052 or 5054 or 5432 or 7001 or 10019 or 10068 or 20181||port>=20000&&port<=20025)throw new Exception("reserved PG port");
        string user=Required("SHUTDOWN_FIXTURE_PG_USER"),pw=Required("SHUTDOWN_FIXTURE_PG_PASSWORD");
        var cb=new NpgsqlConnectionStringBuilder{Host="127.0.0.1",Port=port,Username=user,Password=pw,Database="postgres",Timeout=4};
        string admin=cb.ConnectionString,name="shutdowncheck_"+Guid.NewGuid().ToString("N")[..12];
        Sql(admin,"CREATE DATABASE "+name);cb.Database=name;string cs=cb.ConnectionString;
        try{
            Directory.CreateDirectory(root);Environment.SetEnvironmentVariable("ELF_STORE","postgres");
            var cfg=new AppConfig{NewAccountCera=0};cfg.Database.Host="127.0.0.1";cfg.Database.Port=port;cfg.Database.Username=user;cfg.Database.Password=pw;cfg.Database.Database=name;
            var log=new FileLog(root);var store=new CharStore(cfg,log,root);
            Check(store.InitializeDb().Ok&&store.ValidateDb().Ok,"new isolated PG initialized real schema");
            Sql(cs,"ALTER TABLE accounts ADD COLUMN IF NOT EXISTS cera BIGINT NOT NULL DEFAULT 0");
            var f=Seed();using(var db=new NpgsqlConnection(cs)){db.Open();using var tx=db.BeginTransaction();
                foreach(var a in f.Accounts){using var cmd=new NpgsqlCommand("INSERT INTO accounts(id,created,password_hash) VALUES(@id,@c,@p)",db,tx);
                    cmd.Parameters.AddWithValue("id",a.Id);cmd.Parameters.AddWithValue("c",a.Created);cmd.Parameters.AddWithValue("p",a.PasswordHash!);cmd.ExecuteNonQuery();}
                foreach(var c in f.Characters){using var cmd=new NpgsqlCommand("INSERT INTO characters(id,account_id,slot,name,state_json) VALUES(@id,@a,@s,@n,@j)",db,tx);
                    cmd.Parameters.AddWithValue("id",c.Id);cmd.Parameters.AddWithValue("a",c.AccountId);cmd.Parameters.AddWithValue("s",c.Slot);cmd.Parameters.AddWithValue("n",c.Name);cmd.Parameters.AddWithValue("j",c.StateJson);cmd.ExecuteNonQuery();}
                tx.Commit();}
            await SuccessDrain(root,cfg,"PG");
            await FailurePg(root,cfg,cs);
        }finally{NpgsqlConnection.ClearAllPools();Sql(admin,"DROP DATABASE "+name+" WITH (FORCE)");}
    }
    public static async Task<int> Main(string[] args){
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        Environment.SetEnvironmentVariable("PVF_PATH",null);Environment.SetEnvironmentVariable("ELF_STORE","file");
        string run=Path.Combine(Path.GetTempPath(),"shutdown-fixture-"+Guid.NewGuid().ToString("N"));
        string bad=Path.Combine(run,"rollback-matrix"),successful=Path.Combine(run,"success"),failure=Path.Combine(run,"failure");
        foreach(string root in new[]{bad,successful,failure})SeedFile(root);
        var cfg=new AppConfig{NewAccountCera=0};
        FileRollbackMatrix(bad,cfg);await SuccessDrain(successful,cfg,"FILE");await FailureFile(failure,cfg);
        if(args.Contains("--pg"))await Pg(Path.Combine(run,"pg"));
        Console.WriteLine($"SHUTDOWN_PRODUCTION_V4 {(args.Contains("--pg")?"file+actual-PG":"file-only")} PASS={checks}");return 0;
    }
}