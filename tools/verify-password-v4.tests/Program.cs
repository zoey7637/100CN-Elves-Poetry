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

static class PasswordRegression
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

    const string NewPassword="new isolated fixture password 2026";
    const string OtherPassword="other isolated password 2026";
    const string ChangePath="/auth/change-password";
    static object Change(string oldPassword=Password,string newPassword=NewPassword,string account=Account)=>
        new {account,oldPassword,newPassword};
    static async Task<(int Status,JsonElement Body)> HttpRaw(AuthHttpHost host,string method,string path,string? json=null)
    {
        using var budget=new CancellationTokenSource(TimeSpan.FromSeconds(12));
        using var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();
        var work=Task.Run(async()=>{
            using var peer=await listener.AcceptTcpClientAsync(budget.Token);
            await (Task)Invoke(host,"HandleAsync",peer,budget.Token)!;
        });
        using var http=new HttpClient(new HttpClientHandler{UseProxy=false});
        using var request=new HttpRequestMessage(new HttpMethod(method),$"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}{path}");
        if(json!=null)request.Content=new StringContent(json,Encoding.UTF8,"application/json");
        using var response=await http.SendAsync(request,budget.Token);
        var responseJson=await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken:budget.Token);
        await work;return ((int)response.StatusCode,responseJson);
    }
    static string? Code((int Status,JsonElement Body) response)=>response.Body.TryGetProperty("code",out var code)?code.GetString():null;
    static AuthHttpHost Host(CharStore store,FileLog log,AuthPending pending,GameServer? game,AppConfig? config=null)
    {
        var host=new AuthHttpHost(store,log,pending,game,config);
        typeof(AuthHttpHost).GetField("openRegistration",Hidden)!.SetValue(host,true);
        return host;
    }
    sealed class FakeClock:TimeProvider {public long Tick;public override long TimestampFrequency=>1000;public override long GetTimestamp()=>Tick;}
    static void Limits()
    {
        Type t=typeof(CharStore).Assembly.GetType("FreshRoot.PasswordChangeLimiter",true)!;
        var clock=new FakeClock();
        object limiter=Activator.CreateInstance(t,Hidden,null,new object[]{clock},null)!;
        bool Allow(object l,string account)=>(bool)Invoke(l,"Allow",account)!;
        for(int i=0;i<5;i++)Check(Allow(limiter,"acct"),"limiter exact allowed attempt "+i);
        Check(!Allow(limiter,"acct"),"limiter sixth attempt refused");
        clock.Tick=59999;Check(!Allow(limiter,"acct"),"limiter cannot reset before 60 seconds");
        clock.Tick=60000;Check(Allow(limiter,"acct"),"limiter normal expiry");
        object bounded=Activator.CreateInstance(t,Hidden,null,new object[]{clock},null)!;
        bool all=true;for(int i=0;i<4096;i++)all &= Allow(bounded,"user"+i);
        Check(all&&!Allow(bounded,"overflow-user"),"limiter bounded account table fails closed");
        clock.Tick+=60000;Check(Allow(bounded,"overflow-user"),"limiter prunes expired bounded table");
        var policy=typeof(CharStore).Assembly.GetType("FreshRoot.PasswordChangePolicy",true)!;
        var valid=policy.GetMethod("ValidNew",BindingFlags.Static|BindingFlags.NonPublic)!;
        bool Good(string value)=>(bool)valid.Invoke(null,new object[]{Account,Password,value})!;
        Check(Good("a long phrase 1")&&Good(new string('a',63)+"z")&&!Good("")&&!Good(new string('a',64)+"z"),
            "policy 15 and 64 boundaries, passphrase spaces and empty rejection");
        Check(Good("strong phrase ★")&&!Good("strong format​ password")&&!Good("strong invalid "+(char)0xD800),
            "policy Unicode scalar handling rejects invisible format and unpaired surrogate");
    }

    static async Task<CharStore> Suite(string root,AppConfig cfg,FileLog log,bool pg)
    {
        var store=new CharStore(cfg,log,root);
        var pending=new AuthPending();var handoff=new ChannelHandoff(log);
        var game=new GameServer(cfg,store,log,pending,null,handoff);
        AuthHttpHost newHost()=>Host(store,log,pending,game);
        string mode=pg?"postgres ":"file ";
        var ipc=new GmPipeHost(root,new GmApplication(store,game,log),log);ipc.Start();
        try
        {
            var host=newHost();
            var live=await HttpRaw(host,"GET","/health");
            Check(live.Status==200&&live.Body.GetProperty("passwordChange").GetBoolean(),mode+"health advertises implemented capability");
            var disconnected=Host(store,log,new AuthPending(),game);
            Check(!(await HttpRaw(disconnected,"GET","/health")).Body.GetProperty("passwordChange").GetBoolean(),mode+"health denies mismatched credential pipeline");
            Check((await Http(disconnected,ChangePath,Change())).Status==404,mode+"incomplete pipeline cannot change password");
            var empty=Host(store,log,pending,null);
            Check(!(await HttpRaw(empty,"GET","/health")).Body.GetProperty("passwordChange").GetBoolean(),mode+"health without game has no change capability");
            Check((await HttpRaw(host,"GET",ChangePath)).Status==404,mode+"non-POST change rejected");
            var maintain=Host(store,log,pending,game,new AppConfig{LauncherMaintenance=true});
            var off=await Http(maintain,ChangePath,Change());
            Check(off.Status==503&&Code(off)=="maintenance",mode+"maintenance blocks credential mutation");

            foreach(var malformed in new[]{
                "{\"account\":\"credential-fixture\",\"oldPassword\":\"x\",\"oldPassword\":\"y\",\"newPassword\":\"fixture-strong-long-password\"}",
                "{\"account\":\"credential-fixture\",\"oldPassword\":\"x\",\"newPassword\":\"fixture-strong-long-password\",\"extra\":true}",
                "{\"account\":7,\"oldPassword\":\"x\",\"newPassword\":\"fixture-strong-long-password\"}",
                "{\"account\":\" credential-fixture\",\"oldPassword\":\"x\",\"newPassword\":\"fixture-strong-long-password\"}",
                "{\"account\":\"credential-fixture\",\"oldPassword\":null,\"newPassword\":\"fixture-strong-long-password\"}"})
            {
                var bad=await HttpRaw(newHost(),"POST",ChangePath,malformed);
                Check(bad.Status==400&&Code(bad)=="bad_input",mode+"reject ambiguous/malformed credential object");
            }
            var emptyOld=await Http(newHost(),ChangePath,Change(""));
            Check(emptyOld.Status==400&&Code(emptyOld)=="bad_input",mode+"empty old password rejected");
            foreach(string weak in new[]{"weak",Password,Account,new string('a',16),new string(' ',16),"strong but control\npassword",new string('x',65)})
            {
                var bad=await Http(newHost(),ChangePath,Change(Password,weak));
                Check(bad.Status==400&&Code(bad)=="password_policy",mode+"weak/same/control password rejected");
            }
            var wrong=await Http(newHost(),ChangePath,Change("wrong-password-2026"));
            var unknown=await Http(newHost(),ChangePath,Change(Password,NewPassword,"unknown-fixture-account"));
            Check(wrong.Status==401&&unknown.Status==401&&Code(wrong)=="invalid_credentials"&&
                wrong.Body.GetRawText()==unknown.Body.GetRawText(),mode+"wrong and unknown credential errors identical");
            host=newHost();
            for(int i=0;i<5;i++)Check((await Http(host,ChangePath,Change("wrong-password-2026"))).Status==401,mode+"HTTP limited attempts "+i);
            var throttled=await Http(host,ChangePath,Change());
            Check(throttled.Status==429&&Code(throttled)=="rate_limited",mode+"HTTP account sixth attempt refused");
            Check((await Http(host,ChangePath,Change(Password,NewPassword,"other-rate-fixture"))).Status==401,mode+"account limiter is not global account lockout");
            // Global IP limit is shared with existing auth. Use distinct account
            // keys so the per-account limiter cannot mask this assertion.
            bool ipLimited=false;
            for(int round=0;round<2&&!ipLimited;round++)
            {
                host=newHost();
                long minute=Environment.TickCount64/60000;
                bool allWrong=true;
                for(int i=0;i<15;i++)
                {
                    var r=await Http(host,ChangePath,Change(Password,NewPassword,"ip-fixture-"+i));
                    allWrong &=r.Status==401;
                }
                var rejected=await Http(host,ChangePath,Change(Password,NewPassword,"ip-fixture-16"));
                if(Environment.TickCount64/60000==minute)
                    ipLimited=allWrong&&rejected.Status==429&&Code(rejected)=="rate_limited";
            }
            Check(ipLimited,mode+"shared IP budget 15 then 429 across separate accounts");
            Check(Revision(store)==1&&store.CheckLogin(Account,Password),mode+"rejections unchanged legacy credential");

            // Fault injection confined to this test's local file or unique PG database.
            string path=System.IO.Path.Combine(root,"state","store.json"),saved=path+".fixture-backup";
            if(pg){
                using var db=new NpgsqlConnection(cfg.ConnectionString);db.Open();
                using var bad=new NpgsqlCommand("INSERT INTO account_credential_audit(account_id,revision,banned,reason,changed_ms) VALUES(@a,2,FALSE,'fixture collision',1)",db);
                bad.Parameters.AddWithValue("a",Account);bad.ExecuteNonQuery();
            } else {File.Move(path,saved);Directory.CreateDirectory(path);}
            try {
                var fail=await Http(newHost(),ChangePath,Change());
                Check(fail.Status==503&&Code(fail)=="outcome_unknown"&&fail.Body.GetProperty("outcomeUnknown").GetBoolean(),mode+"write/audit fault reports outcome unknown");
                Check(Revision(store)==1&&store.CheckLogin(Account,Password)&&!store.CheckLogin(Account,NewPassword),mode+"failed atomic update rolled back old hash/revision");
            }
            finally {
                if(pg){
                    using var db=new NpgsqlConnection(cfg.ConnectionString);db.Open();
                    using var clean=new NpgsqlCommand("DELETE FROM account_credential_audit WHERE account_id=@a AND revision=2",db);
                    clean.Parameters.AddWithValue("a",Account);clean.ExecuteNonQuery();
                }else{Directory.Delete(path);File.Move(saved,path);}
            }

            var beforeRow=(AccountRow)Invoke(store,"ReadCredential",Account)!;
            var charRow=store.CreateCharacter(Account,"passwordFixture",0,0)!;
            Check(charRow!=null,mode+"isolated character create");
            object proof=Invoke(store,"PreparePasswordChange",Account,Password,OtherPassword)!;
            host=newHost();
            Check((await Http(host,"/auth/login",Credentials(Mac))).Status==200,mode+"existing old password authenticates via actual HTTP");
            await using var before=await Peer.Open(game);
            await before.Send(585,LoginMac(Mac));
            await Wait(()=>Sessions(game).Keys.Count(s=>s.Account==Account&&s.Authed)==1,mode+"unselected authenticated TCP");
            Check((await Http(host,"/auth/login",Credentials(Mac2))).Status==200,mode+"second old credential login");
            await using var selected=await Peer.Open(game);
            await selected.Send(585,LoginMac(Mac2));
            await Wait(()=>Sessions(game).Keys.Count(s=>s.Account==Account&&s.Authed)==2,mode+"second actual TCP admission");
            await selected.Send(8,new byte[3]);
            await Wait(()=>Sessions(game).Keys.Any(s=>s.Mac==Mac2&&s.Roster.Count==1),mode+"actual roster available");
            await selected.Send(4,new byte[2]);
            await Wait(()=>game.IsOnline(charRow.Id),mode+"actual character selected");
            int peer=Sessions(game).Keys.Single(s=>s.Mac==Mac2&&s.Selected?.Id==charRow.Id).Peer;
            await using var relay=await RelayPeer.Open(game,peer);
            await Wait(()=>RelayCount(game)==1,mode+"actual relay registered");
            Check((await Http(host,"/auth/login",Credentials(Mac3))).Status==200,mode+"old unredeemed ticket issued");
            Invoke(handoff,"GrantRevision",Account,Mac3,"127.0.0.1",1L);
            var changed=await Http(host,ChangePath,Change());
            Check(changed.Status==200&&changed.Body.GetProperty("ok").GetBoolean()&&
                changed.Body.GetProperty("passwordChanged").GetBoolean()&&changed.Body.GetProperty("reloginRequired").GetBoolean()&&
                changed.Body.GetProperty("account").GetString()==Account&&changed.Body.GetProperty("disconnectRequested").GetInt32()==2&&
                !changed.Body.GetRawText().Contains(Password,StringComparison.Ordinal)&&!changed.Body.GetRawText().Contains(NewPassword,StringComparison.Ordinal),
                mode+"change returns committed result without credential material");
            Check(await before.Closed()&&await selected.Closed()&&await relay.Closed(),mode+"old selected/unselected/relay transports actually closed");
            await Wait(()=>Sessions(game).Count==0&&!game.IsOnline(charRow.Id)&&RelayCount(game)==0,mode+"normal finally clears old sessions and relay");
            Check(!pending.TryTake(Mac3,out _,"127.0.0.1")&&!handoff.TryTake(Mac3,"127.0.0.1",out _),mode+"all earlier tickets revoked");
            Check(Revision(store)==2&&!store.CheckLogin(Account,Password)&&store.CheckLogin(Account,NewPassword),mode+"credential hash and revision atomically changed");
            var afterRow=(AccountRow)Invoke(store,"ReadCredential",Account)!;
            Check(afterRow.Id==beforeRow.Id&&afterRow.Created==beforeRow.Created&&afterRow.PasswordHash!=beforeRow.PasswordHash&&
                afterRow.Banned==beforeRow.Banned&&afterRow.ModerationReason==beforeRow.ModerationReason&&
                afterRow.ModerationChangedMs==beforeRow.ModerationChangedMs&&store.FindCharacter(charRow.Id)!=null,
                mode+"identity original character and moderation state preserved");
            bool conflict=false;
            try {Invoke(store,"CommitPasswordChange",proof);}
            catch(TargetInvocationException ex) when(ex.InnerException?.GetType().Name=="CredentialConflictException"){conflict=true;}
            Check(conflict&&Revision(store)==2&&!store.CheckLogin(Account,OtherPassword),mode+"stale prepared proof CAS fails without a second update");
            Check((await Http(host,"/auth/login",Credentials(Mac,Password))).Status==401,mode+"old password rejected by real HTTP");
            Check((await Http(host,"/workshop",new{account=Account,password=Password,module="characters"})).Status==401,mode+"old password rejected by workshop");

            Invoke(pending,"SetVerifiedRevision",Account,Mac3,null,1L,"127.0.0.1");
            await using(var stale=await Peer.Open(game)){await stale.Send(585,LoginMac(Mac3));Check(await stale.Closed()&&Sessions(game).Count==0,mode+"late old login ticket rejected");}
            foreach(ushort op in new ushort[]{2,4,585}){
                Invoke(handoff,"GrantRevision",Account,Mac3,"127.0.0.1",1L);
                await using var stale=await Peer.Open(game);
                await stale.Send(op,op==2?HandoffC2(Mac3):op==4?new byte[2]:LoginMac(Mac3));
                Check(await stale.Closed()&&Sessions(game).Count==0,mode+"late old handoff rejected C"+op);
            }
            Invoke(pending,"SetVerifiedRevision",Account,Mac3,null,1L,"127.0.0.1");
            await using(var stale=await Peer.Open(game)){await stale.Send(8,new byte[3]);Check(await stale.Closed()&&Sessions(game).Count==0,mode+"late old local-IP credential rejected");}
            Check(StaleLocalProcessRejected(game,pending),mode+"simulated verified local-process old credential rejected");
            Check((await Http(host,"/auth/login",Credentials(Mac,NewPassword))).Status==200,mode+"new password actual HTTP login");
            await using(var fresh=await Peer.Open(game)){await fresh.Send(585,LoginMac(Mac));await Wait(()=>Sessions(game).Count==1,mode+"new revision real admission");}
            await Wait(()=>Sessions(game).Count==0,mode+"fresh connection clean disconnect");

            const string Race="password-race-fixture";
            Check(store.CreateAccount(Race,Password),mode+"race account fixture created");
            var raceHost=newHost();
            var tasks=await Task.WhenAll(Http(raceHost,ChangePath,Change(Password,NewPassword,Race)),
                Http(raceHost,ChangePath,Change(Password,OtherPassword,Race)));
            Check(tasks.Count(x=>x.Status==200)==1&&tasks.Count(x=>x.Status is 401 or 409)==1,mode+"concurrent old-password changes only one succeeds");
            bool first=tasks[0].Status==200;
            Check(store.CheckLogin(Race,first?NewPassword:OtherPassword)&&!store.CheckLogin(Race,first?OtherPassword:NewPassword)&&
                ((AccountRow)Invoke(store,"ReadCredential",Race)!).CredentialRevision==2,mode+"one winner hash and one revision increment");

            const string Ban="password-ban-race-fixture";
            Check(store.CreateAccount(Ban,Password),mode+"ban race fixture created");
            var banProof=Invoke(store,"PreparePasswordChange",Ban,Password,NewPassword)!;
            var ban=await GmCall(root,"moderation-ban",new{accountId=Ban,revision="1",reason="isolated test ban"});
            Check(Ok(ban)&&ban.GetProperty("data").GetProperty("banned").GetBoolean(),mode+"moderation wins against prepared password proof");
            conflict=false;try{Invoke(store,"CommitPasswordChange",banProof);}
            catch(TargetInvocationException ex) when(ex.InnerException?.GetType().Name=="CredentialConflictException"){conflict=true;}
            var blocked=await Http(newHost(),ChangePath,Change(Password,NewPassword,Ban));
            Check(conflict&&blocked.Status==401&&blocked.Body.GetRawText()==wrong.Body.GetRawText()&&
                ((AccountRow)Invoke(store,"ReadCredential",Ban)!).Banned,mode+"password change cannot clear ban or overwrite credentials");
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
        var audit=json.RootElement.GetProperty("CredentialAudits").EnumerateArray().Where(a=>a.GetProperty("AccountId").GetString()==Account).ToArray();
        Check(audit.Length==1&&audit[0].GetProperty("Revision").GetInt64()==2&&
            audit[0].GetProperty("Reason").GetString()=="credential-change:self"&&
            !audit[0].GetProperty("Banned").GetBoolean()&&
            !audit[0].GetRawText().Contains(Password,StringComparison.Ordinal)&&!audit[0].GetRawText().Contains(NewPassword,StringComparison.Ordinal),
            "file one committed audit without passwords");
        var store=new CharStore(cfg,log,root);
        Check(Revision(store)==2&&store.CheckLogin(Account,NewPassword)&&!store.CheckLogin(Account,Password),
            "file reopened credential generation and new password durable");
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
        string name="passwordcheck_"+Guid.NewGuid().ToString("N")[..12],admin=builder.ConnectionString;
        Sql(admin,$"CREATE DATABASE \"{name}\"");
        builder.Database=name;
        var cfg=new AppConfig();cfg.Database.Host="127.0.0.1";cfg.Database.Port=port;cfg.Database.Username=user;
        cfg.Database.Password=password;cfg.Database.Database=name;cfg.NewAccountCera=0;
        string shadowPath=Path.Combine(root,"state","store.json");
        try{
            SeedLegacyFile(root);byte[] shadow=File.ReadAllBytes(shadowPath);
            var log=new FileLog(root);
            Environment.SetEnvironmentVariable("ELF_STORE","postgres");
            var store=new CharStore(cfg,log,root);
            Check(store.InitializeDb().Ok&&store.ValidateDb().Ok,"postgres existing schema initialized and validated");
            Sql(builder.ConnectionString,"ALTER TABLE accounts ADD COLUMN IF NOT EXISTS cera BIGINT NOT NULL DEFAULT 0");
            using(var db=new NpgsqlConnection(builder.ConnectionString)){
                db.Open();using var cmd=new NpgsqlCommand("INSERT INTO accounts(id,created,password_hash) VALUES(@a,100,@p)",db);
                cmd.Parameters.AddWithValue("a",Account);cmd.Parameters.AddWithValue("p",CharStore.HashPassword(Password));cmd.ExecuteNonQuery();
            }
            store=await Suite(root,cfg,log,true);
            Check(Count(builder.ConnectionString,"SELECT count(*) FROM account_credential_audit WHERE account_id='credential-fixture' AND revision=2 AND reason='credential-change:self' AND NOT banned")==1&&
                Count(builder.ConnectionString,"SELECT count(*) FROM account_credential_audit WHERE account_id='credential-fixture'")==1,
                "postgres exactly one durable password-change audit without plaintext");
            var reopened=new CharStore(cfg,log,root);
            Check(Revision(reopened)==2&&reopened.CheckLogin(Account,NewPassword)&&!reopened.CheckLogin(Account,Password),
                "postgres reopened generation and new password durable");
            Sql(builder.ConnectionString,"ALTER TABLE accounts RENAME TO fixture_accounts_unavailable");
            try {
                var pending=new AuthPending();var game=new GameServer(cfg,store,log,pending,null,new ChannelHandoff(log));
                var host=Host(store,log,pending,game);
                // The file shadow contains the old password; PostgreSQL error
                // must not switch to it or update either backend silently.
                var denied=await Http(host,ChangePath,Change(Password,OtherPassword));
                Check(denied.Status==503&&Code(denied)=="service_unavailable","postgres actual credential query failure refuses shadow password");
            } finally {Sql(builder.ConnectionString,"ALTER TABLE fixture_accounts_unavailable RENAME TO accounts");}
            Check(shadow.AsSpan().SequenceEqual(File.ReadAllBytes(shadowPath)),"postgres failure never changes matching file shadow");
            Check(!File.ReadAllText(log.Path).Contains(Password,StringComparison.Ordinal)&&!File.ReadAllText(log.Path).Contains(NewPassword,StringComparison.Ordinal),
                "postgres server log contains no plaintext credential");
        }
        finally{
            NpgsqlConnection.ClearAllPools();
            Sql(admin,$"DROP DATABASE \"{name}\" WITH (FORCE)");
        }
    }
    public static async Task Main(string[] args)
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        string root=Path.Combine(Path.GetTempPath(),"password-v4-fixture-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        Environment.SetEnvironmentVariable("PVF_PATH",null);
        Limits();
        string fileRoot=Path.Combine(root,"file");Directory.CreateDirectory(fileRoot);
        Environment.SetEnvironmentVariable("ELF_STORE","file");
        SeedLegacyFile(fileRoot);
        var cfg=new AppConfig{NewAccountCera=0};
        var log=new FileLog(fileRoot);
        await Suite(fileRoot,cfg,log,false);
        VerifyFileAudit(fileRoot,cfg,log);
        Check(!File.ReadAllText(log.Path).Contains(Password,StringComparison.Ordinal)&&!File.ReadAllText(log.Path).Contains(NewPassword,StringComparison.Ordinal),
            "file server log contains no plaintext credential");
        if(args.Contains("--pg")){
            string pgRoot=Path.Combine(root,"postgres");Directory.CreateDirectory(pgRoot);
            await RunPg(pgRoot);
            Console.WriteLine($"PASS password change file + actual isolated PostgreSQL: {checks} checks");
        }else Console.WriteLine($"PASS password change file only: {checks} checks (PostgreSQL not run)");
    }
}
