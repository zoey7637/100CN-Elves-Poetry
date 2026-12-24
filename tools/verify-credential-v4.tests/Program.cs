using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.Json;
using FreshRoot;
using Npgsql;

static class CredentialRegression
{
    static int checks;
    const BindingFlags Hidden=BindingFlags.NonPublic|BindingFlags.Instance;
    const string Account="credential-fixture",Password="local-password-fixture-2026";
    const string Mac="020000000011",Mac2="020000000012",Mac3="020000000013";
    static void Check(bool ok,string label){if(!ok)throw new Exception("FAIL "+label);++checks;Console.WriteLine("PASS "+label);}
    static object? Invoke(object obj,string name,params object?[] args)=>obj.GetType().GetMethod(name,Hidden)!.Invoke(obj,args);
    static async Task<(int Status,JsonElement Body)> Http(AuthHttpHost host,string path,object payload)
    {
        using var budget=new CancellationTokenSource(TimeSpan.FromSeconds(12));
        using var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();
        var work=Task.Run(async()=>{
            using var peer=await listener.AcceptTcpClientAsync(budget.Token);
            await (Task)Invoke(host,"HandleAsync",peer,budget.Token)!;
        });
        using var http=new HttpClient(new HttpClientHandler {UseProxy=false});
        using var response=await http.PostAsync($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}{path}",new StringContent(JsonSerializer.Serialize(payload),Encoding.UTF8,"application/json"),budget.Token);
        var json=await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken:budget.Token);
        await work;return ((int)response.StatusCode,json);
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

    static object Credentials(string mac,string password=Password)=>new {account=Account,password,mac};
    static byte[] Op(ushort opcode,byte[] body)
    {
        var frame=new byte[13+body.Length];frame[0]=1;
        BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(1),opcode);
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(3),frame.Length);
        body.CopyTo(frame,13);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(7),Wire.Checksum(frame.AsSpan(11)));
        return frame;
    }
    static byte[] LoginMac(string mac){var body=new byte[20];Encoding.ASCII.GetBytes(mac).CopyTo(body,8);return body;}
    static byte[] HandoffC2(string mac){var body=new byte[31];BinaryPrimitives.WriteInt32LittleEndian(body.AsSpan(15),12);Encoding.ASCII.GetBytes(mac).CopyTo(body,19);return body;}
    sealed class Peer: IAsyncDisposable
    {
        readonly TcpClient client;
        readonly Task handler;
        readonly CancellationTokenSource limit;
        Peer(TcpClient client,Task handler,CancellationTokenSource limit){this.client=client;this.handler=handler;this.limit=limit;}
        public static async Task<Peer> Open(GameServer game)
        {
            var limit=new CancellationTokenSource(TimeSpan.FromSeconds(45));
            using var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();
            var client=new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback,((IPEndPoint)listener.LocalEndpoint).Port,limit.Token);
            var accepted=await listener.AcceptTcpClientAsync(limit.Token);
            var task=(Task)Invoke(game,"HandleAsync",accepted,limit.Token)!;
            var peer=new Peer(client,task,limit);
            await Wire.ReadServerFrameAsync(client.GetStream(),limit.Token);
            return peer;
        }
        public async Task Send(ushort op,byte[] body)=>await client.GetStream().WriteAsync(Op(op,body),limit.Token);
        public async Task<bool> Closed()
        {
            using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(8));
            // Drain any earlier roster frames, then confirm the real server
            // socket was closed and its handler finished normal cleanup.
            try { var b=new byte[65536];while(await client.GetStream().ReadAsync(b,timeout.Token)>0){} }
            catch(IOException){}catch(SocketException){}
            await handler.WaitAsync(timeout.Token);
            return true;
        }
        public async ValueTask DisposeAsync()
        {
            client.Dispose();limit.Cancel();
            try{await handler.WaitAsync(TimeSpan.FromSeconds(5));}catch(OperationCanceledException){}
            finally{limit.Dispose();}
        }
    }
    sealed class RelayPeer:IAsyncDisposable
    {
        readonly TcpListener listener;
        readonly CancellationTokenSource stop;
        readonly Task loop;
        readonly TcpClient client;
        RelayPeer(TcpListener listener,CancellationTokenSource stop,Task loop,TcpClient client)
        {this.listener=listener;this.stop=stop;this.loop=loop;this.client=client;}
        public static async Task<RelayPeer> Open(GameServer game,int owner)
        {
            var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();
            var stop=new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var loop=game.RunRelayAsync(listener,stop.Token);
            var client=new TcpClient();
            try {
                await client.ConnectAsync(IPAddress.Loopback,((IPEndPoint)listener.LocalEndpoint).Port,stop.Token);
                byte[] frame=new byte[13];
                BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(2),13);
                BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(4),(uint)owner);
                BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(8),(uint)owner);
                await client.GetStream().WriteAsync(frame,stop.Token);
                return new RelayPeer(listener,stop,loop,client);
            }
            catch {client.Dispose();stop.Cancel();listener.Stop();stop.Dispose();throw;}
        }
        public async Task<bool> Closed()
        {
            using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(8));
            try{return await client.GetStream().ReadAsync(new byte[1],timeout.Token)==0;}
            catch(IOException){return true;}catch(SocketException){return true;}
        }
        public async ValueTask DisposeAsync()
        {
            client.Dispose();stop.Cancel();
            try {await loop.WaitAsync(TimeSpan.FromSeconds(5));}
            catch(OperationCanceledException){}
            finally{listener.Stop();stop.Dispose();}
        }
    }
    static int RelayCount(GameServer game)
    {
        object map=typeof(GameServer).GetField("_relayClients",Hidden)!.GetValue(game)!;
        return (int)map.GetType().GetProperty("Count")!.GetValue(map)!;
    }
    static bool StaleLocalProcessRejected(GameServer game,AuthPending pending)
    {
        var t=typeof(AuthPending).Assembly.GetType("FreshRoot.LocalLaunch+ProcessInfo",true)!;
        var now=DateTimeOffset.UtcNow;
        var bridge=Activator.CreateInstance(t,new object[]{100,1,"DnfBridge.exe",now.AddSeconds(-2)})!;
        var child=Activator.CreateInstance(t,new object[]{101,100,"DNF.exe",now.AddSeconds(1)})!;
        Invoke(pending,"SetVerifiedRevision",Account,Mac3,bridge,1L,"127.0.0.1");
        // The ProcessInfo fixture preserves the actual local launch matching and
        // original credential stamp; no real client executable is launched.
        object?[] args={child,"","",0L};
        if(!(bool)Invoke(pending,"TryTakeLaunchRevision",args)! || (long)args[3]!=1L || (string)args[1]!=Account)return false;
        var session=new GameSession();
        try{Invoke(game,"BindCredential",session,args[1],args[2],args[3]);return false;}
        catch(TargetInvocationException error) when(error.InnerException is IOException){return !session.Authed;}
    }
    static async Task Wait(Func<bool> ready,string label)
    {
        for(int i=0;i<150;i++){if(ready()){Check(true,label);return;}await Task.Delay(50);}
        throw new Exception("FAIL timeout "+label);
    }
    static ConcurrentDictionary<GameSession,byte> Sessions(GameServer game)=>
        (ConcurrentDictionary<GameSession,byte>)typeof(GameServer).GetField("_credentialSessions",Hidden)!.GetValue(game)!;
    static long Revision(CharStore store){var row=(AccountRow)Invoke(store,"ReadCredential",Account)!;return row.CredentialRevision;}
    static async Task<CharStore> Suite(string root,AppConfig cfg,FileLog log,bool pg)
    {
        var store=new CharStore(cfg,log,root);
        var pending=new AuthPending();var handoff=new ChannelHandoff(log);
        var game=new GameServer(cfg,store,log,pending,null,handoff);
        var host=new AuthHttpHost(store,log,pending,game);
        typeof(AuthHttpHost).GetField("openRegistration",Hidden)!.SetValue(host,true);
        var ipc=new GmPipeHost(root,new GmApplication(store,game,log),log);ipc.Start();
        string Mode=pg?"postgres ":"file ";
        async Task<JsonElement> Observe()=>await GmCall(root,"moderation-account",new{accountId=Account});
        async Task<JsonElement> Mutate(bool ban,long rev,string reason)=>await GmCall(root,ban?"moderation-ban":"moderation-unban",
            new{accountId=Account,revision=rev.ToString(System.Globalization.CultureInfo.InvariantCulture),reason});
        try{
            var status=await Observe();
            Check(Ok(status)&&status.GetProperty("data").GetProperty("revision").GetString()=="1",Mode+"legacy account migrated without password reset");
            Check((await Http(host,"/auth/register",Credentials(Mac,"different-password-2026"))).Status==409,Mode+"conflict registration cannot overwrite legacy password");
            Check((await Http(host,"/auth/login",Credentials(Mac,"different-password-2026"))).Status==401,Mode+"old password verified rather than overwritten");
            // Force the state/audit transaction to fail before any socket actions.
            string path=Path.Combine(root,"state","store.json"),saved=path+".test-saved";
            if(pg){
                using var db=new NpgsqlConnection(cfg.ConnectionString);db.Open();
                using var bad=new NpgsqlCommand("INSERT INTO account_credential_audit VALUES(@a,2,true,'fixture collision',1)",db);
                bad.Parameters.AddWithValue("a",Account);bad.ExecuteNonQuery();
            }else {File.Move(path,saved);Directory.CreateDirectory(path);}
            try{
                Check(!Ok(await Mutate(true,1,"atomic failure fixture")),Mode+"failed audit/storage blocks mutation");
                var still=await Observe();
                Check(Ok(still)&&!still.GetProperty("data").GetProperty("banned").GetBoolean()&&
                    still.GetProperty("data").GetProperty("revision").GetString()=="1",Mode+"state rolled back on persistence failure");
            }
            finally{
                if(pg){
                    using var db=new NpgsqlConnection(cfg.ConnectionString);db.Open();
                    using var clean=new NpgsqlCommand("DELETE FROM account_credential_audit WHERE account_id=@a AND revision=2",db);
                    clean.Parameters.AddWithValue("a",Account);clean.ExecuteNonQuery();
                }else {Directory.Delete(path);File.Move(saved,path);}
            }
            Check((await Http(host,"/auth/login",Credentials(Mac))).Status==200,Mode+"real HTTP verifies original password");
            await using var before=await Peer.Open(game);
            await before.Send(585,LoginMac(Mac));
            await Wait(()=>Sessions(game).Keys.Count(s=>s.Account==Account&&s.Authed)==1,Mode+"real TCP C585 admission before selection");
            Check((await Observe()).GetProperty("data").GetProperty("activeSessions").GetInt32()==1,Mode+"unselected connection visible to moderation");
            // Second authenticated connection will select a synthetic character
            // via the real production roster and selection packet handlers.
            var character=store.CreateCharacter(Account,"credentialFixture",0,0)!;
            Check(character!=null,Mode+"isolated character created");
            Check((await Http(host,"/auth/login",Credentials(Mac2))).Status==200,Mode+"second legitimate ticket signed");
            await using var selected=await Peer.Open(game);
            await selected.Send(585,LoginMac(Mac2));
            await Wait(()=>Sessions(game).Keys.Count(s=>s.Account==Account&&s.Authed)==2,Mode+"second actual authenticated connection");
            await selected.Send(8,new byte[3]);
            await Wait(()=>Sessions(game).Keys.Any(s=>s.Mac==Mac2&&s.Roster.Count==1),Mode+"real protocol roster loaded");
            await selected.Send(4,new byte[2]);
            await Wait(()=>game.IsOnline(character.Id),Mode+"actual character selection registered");
            int rolePeer=Sessions(game).Keys.Single(s=>s.Mac==Mac2&&s.Selected?.Id==character.Id).Peer;
            await using var relay=await RelayPeer.Open(game,rolePeer);
            await Wait(()=>RelayCount(game)==1,Mode+"actual isolated relay associated with selected connection");
            Check((await Http(host,"/auth/login",Credentials(Mac3))).Status==200,Mode+"unredeemed third ticket signed");
            // Create a reservation just like channel exit does, with old revision.
            Invoke(handoff,"GrantRevision",Account,Mac3,"127.0.0.1",1L);
            var ban=await Mutate(true,1,"test-only account ban");
            Check(Ok(ban)&&ban.GetProperty("data").GetProperty("banned").GetBoolean()&&
                ban.GetProperty("data").GetProperty("revision").GetString()=="2"&&
                ban.GetProperty("data").GetProperty("disconnectRequested").GetInt32()==2,Mode+"durable ban requests both exact stream closures");
            Check(await before.Closed()&&await selected.Closed(),Mode+"both real TCP handlers closed and finally completed");
            Check(await relay.Closed(),Mode+"revoked account relay socket closed");
            await Wait(()=>RelayCount(game)==0,Mode+"relay exact registration cleared");
            Check(!game.IsOnline(character.Id)&&Sessions(game).Count==0,Mode+"selected and unselected cleanup completed");
            Check(!Ok(await Mutate(false,1,"stale confirmation")),Mode+"stale CAS cannot unban");
            Check((await Http(host,"/auth/login",Credentials(Mac))).Status==401,Mode+"banned credentials rejected by actual HTTP");
            Check((await Http(host,"/workshop",new{account=Account,password=Password,module="characters"})).Status==401,Mode+"banned workshop authentication rejected");
            Check(!pending.TryTake(Mac3,out _,"127.0.0.1")&&!handoff.TryTake(Mac3,"127.0.0.1",out _),Mode+"unredeemed login and channel tickets revoked");
            var reopened=new CharStore(cfg,log,root);
            Check(!reopened.CheckLogin(Account,Password)&&Revision(reopened)==2,Mode+"ban and revision persist across store reopen");
            var unban=await Mutate(false,2,"test-only account unban");
            Check(Ok(unban)&&!unban.GetProperty("data").GetProperty("banned").GetBoolean()&&
                unban.GetProperty("data").GetProperty("revision").GetString()=="3",Mode+"durable unban rotates credential revision");
            Check(!pending.TryTake(Mac3,out _,"127.0.0.1")&&!handoff.TryTake(Mac3,"127.0.0.1",out _),Mode+"unban never restores revoked tickets");
            Check(StaleLocalProcessRejected(game,pending),Mode+"stale verified process launch C1 credential path rejected");
            // Model a login/exit request that was verified before the ban but
            // arrived late after the purge; admission must still reject its stamp.
            Invoke(pending,"SetVerifiedRevision",Account,Mac3,null,1L,"127.0.0.1");
            await using(var stale=await Peer.Open(game)){
                await stale.Send(585,LoginMac(Mac3));
                Check(await stale.Closed()&&Sessions(game).Count==0,Mode+"stale in-flight login C585 rejected after unban");
            }
            foreach(ushort op in new ushort[]{2,4,585}){
                Invoke(handoff,"GrantRevision",Account,Mac3,"127.0.0.1",1L);
                await using var stale=await Peer.Open(game);
                await stale.Send(op,op==2?HandoffC2(Mac3):op==4?new byte[2]:LoginMac(Mac3));
                Check(await stale.Closed()&&Sessions(game).Count==0,Mode+"stale channel handoff rejected C"+op);
            }
            Invoke(pending,"SetVerifiedRevision",Account,Mac3,null,1L,"127.0.0.1");
            await using(var stale=await Peer.Open(game)){
                await stale.Send(8,new byte[3]);
                Check(await stale.Closed()&&Sessions(game).Count==0,Mode+"stale local-IP C8 redemption rejected");
            }
            Check((await Http(host,"/auth/login",Credentials(Mac))).Status==200,Mode+"fresh credentials can log in after unban");
            await using(var fresh=await Peer.Open(game)){
                await fresh.Send(585,LoginMac(Mac));
                await Wait(()=>Sessions(game).Count==1,Mode+"new valid revision admitted again");
            }
            await Wait(()=>Sessions(game).Count==0,Mode+"fresh peer normal disconnect cleaned");
            const string newAccount="parallel-register-fixture";
            const string p1="registration-one-2026",p2="registration-two-2026";
            var r1=Http(host,"/auth/register",new{account=newAccount,password=p1,mac=Mac});
            var r2=Http(host,"/auth/register",new{account=newAccount,password=p2,mac=Mac2});
            var results=await Task.WhenAll(r1,r2);
            Check(results.Select(r=>r.Status).Order().SequenceEqual(new[]{200,409}),Mode+"concurrent creation only one winner");
            Check(store.CheckLogin(newAccount,results[0].Status==200?p1:p2)&&
                !store.CheckLogin(newAccount,results[0].Status==200?p2:p1),Mode+"losing registration never replaces password");
            return store;
        }
        finally {await ipc.StopAsync();}
    }

    static void SeedLegacyFile(string root)
    {
        Directory.CreateDirectory(Path.Combine(root,"state"));
        File.WriteAllText(Path.Combine(root,"state","store.json"),
            JsonSerializer.Serialize(new{Accounts=new[]{new{Id=Account,Created=100L,PasswordHash=CharStore.HashPassword(Password)}},
                Characters=Array.Empty<object>(),NextCharId=1}));
    }
    static void VerifyFileAudit(string root,AppConfig cfg,FileLog log)
    {
        using var json=JsonDocument.Parse(File.ReadAllText(Path.Combine(root,"state","store.json")));
        var audit=json.RootElement.GetProperty("CredentialAudits").EnumerateArray().ToArray();
        Check(audit.Length==2 && audit[0].GetProperty("Revision").GetInt64()==2 &&
            audit[1].GetProperty("Revision").GetInt64()==3,"file exactly two durable audit records, failure not appended");
        var store=new CharStore(cfg,log,root);
        Check(Revision(store)==3&&store.CheckLogin(Account,Password),"file reopened unban preserves password and generation");
    }
    static string Required(string key)=>Environment.GetEnvironmentVariable(key) is {Length:>0} value?value:
        throw new InvalidOperationException("Explicit fresh PG fixture required: "+key);
    static void Sql(string cs,string text)
    {using var db=new NpgsqlConnection(cs);db.Open();using var cmd=new NpgsqlCommand(text,db);cmd.ExecuteNonQuery();}
    static long Count(string cs,string text)
    {using var db=new NpgsqlConnection(cs);db.Open();using var cmd=new NpgsqlCommand(text,db);return Convert.ToInt64(cmd.ExecuteScalar());}
    static async Task RunPg(string root)
    {
        int port=int.Parse(Required("FRESHROOT_CREDENTIAL_TEST_PG_PORT"));
        if(port<=1024||port is 5432 or 5051 or 5052 or 7001 or 10019 or 10068 or 20181||port>=20000&&port<=20017)
            throw new InvalidOperationException("Require a separate dynamically allocated fixture PostgreSQL port.");
        string user=Required("FRESHROOT_CREDENTIAL_TEST_PG_USER"),password=Required("FRESHROOT_CREDENTIAL_TEST_PG_PASSWORD");
        var builder=new NpgsqlConnectionStringBuilder{Host="127.0.0.1",Port=port,Username=user,Password=password,Database="postgres",Timeout=4};
        string name="credentialcheck_"+Guid.NewGuid().ToString("N")[..12],admin=builder.ConnectionString;
        Sql(admin,$"CREATE DATABASE \"{name}\"");
        builder.Database=name;
        var cfg=new AppConfig();cfg.Database.Host="127.0.0.1";cfg.Database.Port=port;cfg.Database.Username=user;
        cfg.Database.Password=password;cfg.Database.Database=name;cfg.NewAccountCera=0;
        string shadowPath=Path.Combine(root,"state","store.json");
        try{
            // Seed a legitimate legacy schema + legacy account and a separate
            // file shadow. The PG host must never silently switch to the shadow.
            SeedLegacyFile(root);
            byte[] shadow=File.ReadAllBytes(shadowPath);
            var log=new FileLog(root);
            Environment.SetEnvironmentVariable("ELF_STORE","postgres");
            string newSchema=CharStore.SchemaSql;
            int marker=newSchema.IndexOf("ALTER TABLE accounts ADD COLUMN IF NOT EXISTS credential_revision",StringComparison.Ordinal);
            if(marker<0)throw new InvalidDataException("Legacy schema marker missing.");
            Sql(builder.ConnectionString,newSchema[..marker]);
            using(var db=new NpgsqlConnection(builder.ConnectionString)){
                db.Open();using var cmd=new NpgsqlCommand("INSERT INTO accounts(id,created,password_hash) VALUES(@a,100,@p);",db);
                cmd.Parameters.AddWithValue("a",Account);cmd.Parameters.AddWithValue("p",CharStore.HashPassword(Password));cmd.ExecuteNonQuery();
            }
            var store=new CharStore(cfg,log,root);
            Check(!store.ValidateDb().Ok,"postgres legacy schema explicitly not ready before migration");
            Sql(builder.ConnectionString,"CREATE TABLE account_credential_audit(dummy integer)");
            Check(!store.InitializeDb().Ok,"postgres malformed legacy migration rejected");
            Check(Count(builder.ConnectionString,"SELECT count(*) FROM information_schema.columns WHERE table_name='accounts' AND column_name='credential_revision'")==0,
                "postgres failed migration rolled back added credential column");
            Check(Count(builder.ConnectionString,"SELECT count(*) FROM accounts WHERE id='credential-fixture'")==1,
                "postgres failed migration preserves legacy account");
            Sql(builder.ConnectionString,"DROP TABLE account_credential_audit");
            Check(store.InitializeDb().Ok&&store.ValidateDb().Ok,"postgres legacy migration and validation succeed");
            Check(store.InitializeDb().Ok,"postgres idempotent migration");
            Sql(builder.ConnectionString,"ALTER TABLE accounts ADD COLUMN IF NOT EXISTS cera BIGINT NOT NULL DEFAULT 0");
            store=await Suite(root,cfg,log,true);
            Check(Count(builder.ConnectionString,"SELECT count(*) FROM account_credential_audit WHERE account_id='credential-fixture' AND revision IN (2,3)")==2,
                "postgres state and exactly two audit rows durable");
            var reopened=new CharStore(cfg,log,root);
            Check(Revision(reopened)==3&&reopened.CheckLogin(Account,Password),"postgres reopened unban preserves original password and generation");
            // Real SQL failure: temporarily rename only the accounts table in
            // this unique disposable DB. A matching file password still exists
            // in the shadow, but auth must return 503 and never fall back.
            Sql(builder.ConnectionString,"ALTER TABLE accounts RENAME TO fixture_accounts_unavailable");
            try {
                var host=new AuthHttpHost(store,log,new AuthPending());
                Check((await Http(host,"/auth/login",Credentials(Mac))).Status==503,"postgres actual credential query error fails HTTP closed");
                typeof(AuthHttpHost).GetField("openRegistration",Hidden)!.SetValue(host,true);
                Check((await Http(host,"/auth/register",new{account="never-fallback",password=Password,mac=Mac})).Status==503,
                    "postgres registration query error no fallback");
            } finally {Sql(builder.ConnectionString,"ALTER TABLE fixture_accounts_unavailable RENAME TO accounts");}
            Check(shadow.AsSpan().SequenceEqual(File.ReadAllBytes(shadowPath)),"postgres failure never changes matching file shadow");
        }
        finally{
            NpgsqlConnection.ClearAllPools();
            Sql(admin,$"DROP DATABASE \"{name}\" WITH (FORCE)");
        }
    }
    public static async Task Main(string[] args)
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        string root=Path.Combine(Path.GetTempPath(),"credential-v4-fixture-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        Environment.SetEnvironmentVariable("PVF_PATH",null);
        string fileRoot=Path.Combine(root,"file");Directory.CreateDirectory(fileRoot);
        Environment.SetEnvironmentVariable("ELF_STORE","file");
        SeedLegacyFile(fileRoot);
        var cfg=new AppConfig{NewAccountCera=0};
        var log=new FileLog(fileRoot);
        await Suite(fileRoot,cfg,log,false);
        VerifyFileAudit(fileRoot,cfg,log);
        if(args.Contains("--pg")){
            string pgRoot=Path.Combine(root,"postgres");Directory.CreateDirectory(pgRoot);
            await RunPg(pgRoot);
            Console.WriteLine($"PASS credential moderation file + actual isolated PostgreSQL: {checks} checks");
        }else Console.WriteLine($"PASS credential moderation file only: {checks} checks (PostgreSQL not run)");
    }
}
