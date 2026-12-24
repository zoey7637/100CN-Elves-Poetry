using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Elf.GmWeb.Planning;
using FreshRoot;
using Npgsql;

static class RealReadOnlyBatchFixture
{
    static int checks;
    static readonly JsonSerializerOptions Web=new(JsonSerializerDefaults.Web);
    const BindingFlags Hidden=BindingFlags.Instance|BindingFlags.NonPublic;
    const string A="web-e2e-fixture-a", B="web-e2e-fixture-b", Full="web-e2e-fixture-full",
        Over="web-e2e-fixture-over", Ban="web-e2e-fixture-ban", NoCred="web-e2e-fixture-nocred";
    const string Mac="020000000017";
    const int Item=1106;
    static readonly BatchGrantRecipient RA=new(101,A),RB=new(102,B),RF=new(103,Full),
        RO=new(104,Over),RS=new(105,A),RBan=new(106,Ban),RN=new(107,NoCred);

    static void Check(bool ok,string label){if(!ok)throw new InvalidOperationException("CHECK_FAIL "+label);checks++;Console.WriteLine("PASS "+label);}
    static string Env(string key)=>Environment.GetEnvironmentVariable(key) is {Length:>0} v?v:throw new InvalidOperationException("Required isolated fixture environment missing.");
    static string Hash(string path)=>Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
    static bool DynamicPort(int p)=>p>1024&&p!=5432&&p!=5051&&p!=5052&&p!=7001&&p!=10019&&p!=10068&&p!=20181&&p!=18081&&!(p>=20000&&p<=20100);
    static object? Invoke(object obj,string method,params object?[] a)=>obj.GetType().GetMethod(method,Hidden)!.Invoke(obj,a);
    static ConcurrentDictionary<GameSession,byte> Sessions(GameServer game)=>
        (ConcurrentDictionary<GameSession,byte>)typeof(GameServer).GetField("_credentialSessions",Hidden)!.GetValue(game)!;
    static async Task Wait(Func<bool> ready,string label)
    {
        for(int i=0;i<150;i++){if(ready()){Check(true,label);return;}await Task.Delay(50);}
        throw new InvalidOperationException("CHECK_FAIL "+label);
    }
    static object? Scalar(string cs,string sql)
    {
        using var db=new NpgsqlConnection(cs);db.Open();using var cmd=new NpgsqlCommand(sql,db);return cmd.ExecuteScalar();
    }
    static long Ledger(string cs)=>Convert.ToInt64(Scalar(cs,"SELECT count(*) FROM gm_batch_item_receipts"));
    static string Snapshot(string cs)=>(string)Scalar(cs,
        "SELECT json_build_object('roles',(SELECT json_agg(c ORDER BY id) FROM characters c),"
        +"'receipts',(SELECT json_agg(r ORDER BY request_id) FROM gm_batch_item_receipts r))::text")!;
    static long Qty(CharStore store,int cid)=>CharStore.GetInventory(store.FindCharacter(cid)!).Where(x=>x.ItemId==Item).Sum(x=>x.Count);

    static void Seed(string cs,string password)
    {
        using var db=new NpgsqlConnection(cs);db.Open();using var tx=db.BeginTransaction();
        string hash=CharStore.HashPassword(password);
        var roles=new[]{RA,RB,RF,RO,RS,RBan,RN};
        foreach(string account in roles.Select(r=>r.AccountId).Distinct()){
            using var cmd=new NpgsqlCommand("INSERT INTO accounts(id,created,password_hash,banned) VALUES(@id,101,@pw,@ban)",db,tx);
            cmd.Parameters.AddWithValue("id",account);cmd.Parameters.AddWithValue("pw",NpgsqlTypes.NpgsqlDbType.Text,account==NoCred?DBNull.Value:(object)hash);
            cmd.Parameters.AddWithValue("ban",account==Ban);cmd.ExecuteNonQuery();
        }
        foreach(var role in roles){
            var state=JsonNode.Parse(CharStore.NewState(0,1,0))!.AsObject();
            JsonArray bag=new();
            if(role==RA)bag.Add(new JsonArray(65,Item,50));
            else if(role==RB)bag.Add(new JsonArray(65,1107,3));
            else if(role==RF)foreach(int slot in Enumerable.Range(65,56))bag.Add(new JsonArray(slot,1107,1));
            else if(role==RO)bag.Add(new JsonArray(65,Item,1000));
            state["inventory"]=bag;state["fixture_marker"]="synthetic";
            using var cmd=new NpgsqlCommand("INSERT INTO characters(id,account_id,slot,name,state_json) VALUES(@id,@a,@slot,@n,@json)",db,tx);
            cmd.Parameters.AddWithValue("id",role.CharacterId);cmd.Parameters.AddWithValue("a",role.AccountId);
            cmd.Parameters.AddWithValue("slot",role==RS?1:0);cmd.Parameters.AddWithValue("n","fixture"+role.CharacterId);
            cmd.Parameters.AddWithValue("json",state.ToJsonString());cmd.ExecuteNonQuery();
        }
        tx.Commit();
    }

    static BatchGrantPlan Plan(IEnumerable<BatchGrantRecipient> targets,int count=3,int item=Item,Guid? id=null)=>
        BatchGrantPlan.Prepare(id??Guid.NewGuid(),targets,item,count," 合成离线预检 ");
    static object Body(BatchGrantPlan p)=>new{requestId=p.RequestId.ToString("D"),itemId=p.ItemId,countPerRecipient=p.CountPerRecipient,
        reason=p.Reason,recipients=p.Recipients.Reverse().Select(r=>new{characterId=r.CharacterId,accountId=r.AccountId})};
    static object WireBody(BatchGrantPlan p)=>new{requestId=p.RequestId.ToString("D"),fingerprint=p.Fingerprint,itemId=p.ItemId,
        countPerRecipient=p.CountPerRecipient,reason=p.Reason,recipients=p.Recipients.Select(r=>new{characterId=r.CharacterId,accountId=r.AccountId})};
    static async Task<(int Status,JsonElement Body)> Req(HttpClient http,string path,string? key,object? payload=null)
    {
        using var message=new HttpRequestMessage(payload==null?HttpMethod.Get:HttpMethod.Post,path);
        if(key!=null)message.Headers.Add("X-GM-Key",key);
        if(payload!=null)message.Content=new StringContent(JsonSerializer.Serialize(payload,Web),Encoding.UTF8,"application/json");
        using var result=await http.SendAsync(message);
        string raw=await result.Content.ReadAsStringAsync();
        JsonElement b=default;try{using var doc=JsonDocument.Parse(raw);b=doc.RootElement.Clone();}catch(JsonException){}
        return ((int)result.StatusCode,b);
    }
    static JsonElement Data((int Status,JsonElement Body) r,BatchGrantPlan? plan,string state,int status)
    {
        if(r.Status!=status||r.Body.ValueKind!=JsonValueKind.Object){
            string code=r.Body.ValueKind==JsonValueKind.Object&&r.Body.TryGetProperty("data",out var d)&&d.ValueKind==JsonValueKind.Object&&
                d.TryGetProperty("reasonCode",out var reason)&&reason.ValueKind==JsonValueKind.String?reason.GetString()??"none":"none";
            throw new InvalidOperationException($"CHECK_FAIL unexpected Web HTTP {r.Status}, expected {status}, reason {code}");
        }
        JsonElement data=r.Body.GetProperty("data");
        if(data.GetProperty("state").GetString()!=state||data.GetProperty("sent").GetBoolean()||
           data.GetProperty("sendAvailable").GetBoolean()||!data.GetProperty("previewOnly").GetBoolean()||
           data.GetProperty("delivery").GetString()!="offline-inventory")
            throw new InvalidOperationException("CHECK_FAIL unexpected read-only state");
        if(plan!=null&&(data.GetProperty("requestId").GetString()!=plan.RequestId.ToString("D")||
            data.GetProperty("fingerprint").GetString()!=plan.Fingerprint||data.GetProperty("itemId").GetInt32()!=plan.ItemId||
            data.GetProperty("countPerRecipient").GetInt32()!=plan.CountPerRecipient||data.GetProperty("totalCount").GetInt32()!=plan.TotalCount||
            data.GetProperty("reason").GetString()!=plan.Reason))throw new InvalidOperationException("CHECK_FAIL Web canonical mismatch");
        return data;
    }
    static async Task<JsonElement> Fresh(HttpClient http,string key,BatchGrantPlan plan,string label)
    {
        var r=await Req(http,"/api/v4/batch-preview",key,Body(plan));
        var data=Data(r,plan,"PREVIEW_VERIFIED",200);
        Check(r.Body.GetProperty("success").GetBoolean()&&
              new[]{"receiveEligibilityVerified","recipientOwnershipVerified","accountEligibilityVerified","offlineVerified","capacityVerified"}
                  .All(k=>data.GetProperty(k).GetBoolean())&&
              !data.GetProperty("historicalCommitted").GetBoolean()&&data.GetProperty("createdUtc").ValueKind==JsonValueKind.Null,label);
        return data;
    }
    static async Task Block(HttpClient http,string key,BatchGrantPlan plan,string code,string label)
    {
        var r=await Req(http,"/api/v4/batch-preview",key,Body(plan));
        var data=Data(r,plan,"BLOCKED",409);
        Check(!r.Body.GetProperty("success").GetBoolean()&&data.GetProperty("reasonCode").GetString()==code&&
              new[]{"receiveEligibilityVerified","recipientOwnershipVerified","accountEligibilityVerified","offlineVerified","capacityVerified","historicalCommitted"}
                  .All(k=>!data.GetProperty(k).GetBoolean())&&
              data.GetProperty("recipients").EnumerateArray().All(row=>!row.TryGetProperty("slot",out _)),label);
    }
    static async Task History(HttpClient http,string key,BatchGrantPlan plan,JsonElement receipt,string label)
    {
        var r=await Req(http,"/api/v4/batch-preview",key,Body(plan));
        var data=Data(r,plan,"HISTORICAL_RECEIPT",200);
        Check(r.Body.GetProperty("success").GetBoolean()&&data.GetProperty("historicalCommitted").GetBoolean()&&
              new[]{"receiveEligibilityVerified","recipientOwnershipVerified","accountEligibilityVerified","offlineVerified","capacityVerified"}
                  .All(k=>!data.GetProperty(k).GetBoolean())&&
              data.GetProperty("createdUtc").GetDateTimeOffset()==receipt.GetProperty("createdUtc").GetDateTimeOffset()&&
              JsonElement.DeepEquals(data.GetProperty("recipients"),receipt.GetProperty("recipients")),label);
    }
    // Exactly one deliberately authorized owner-only synthetic write. There is
    // no caller-chosen operation or target list outside this test's own two roles.
    static async Task<JsonElement> CreateFixtureReceipt(string root,BatchGrantPlan p)
    {
        if(p.Recipients.Count!=2||p.Recipients[0]!=RA||p.Recipients[1]!=RB||
           p.ItemId!=Item||p.CountPerRecipient!=3)throw new InvalidOperationException("Unexpected synthetic target.");
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(12));
        using var pipe=new NamedPipeClientStream(".",GmPipeHost.PipeName(Path.Combine(root,"state","store.json")),
            PipeDirection.InOut,PipeOptions.Asynchronous|PipeOptions.CurrentUserOnly);
        await pipe.ConnectAsync(timeout.Token);
        byte[] body=JsonSerializer.SerializeToUtf8Bytes(new{operation="batch-item-grant",payload=WireBody(p)}),h=new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(h,body.Length);await pipe.WriteAsync(h,timeout.Token);
        await pipe.WriteAsync(body,timeout.Token);await pipe.FlushAsync(timeout.Token);
        await pipe.ReadExactlyAsync(h,timeout.Token);int n=BinaryPrimitives.ReadInt32LittleEndian(h);
        if(n<=0||n>32768)throw new IOException("Invalid fixture reply length.");
        var response=new byte[n];await pipe.ReadExactlyAsync(response,timeout.Token);
        using var doc=JsonDocument.Parse(response);
        var data=doc.RootElement.GetProperty("data");
        Check(doc.RootElement.GetProperty("success").GetBoolean()&&data.GetProperty("committed").GetBoolean()&&
             !data.GetProperty("replayed").GetBoolean()&&data.GetProperty("fingerprint").GetString()==p.Fingerprint&&
             data.GetProperty("requestId").GetString()==p.RequestId.ToString("D"),"one explicit owner-only synthetic receipt committed (NOT Web)");
        return data.Clone();
    }
    static byte[] Op(ushort opcode,byte[] body)
    {
        var f=new byte[13+body.Length];f[0]=1;
        BinaryPrimitives.WriteUInt16LittleEndian(f.AsSpan(1),opcode);
        BinaryPrimitives.WriteInt32LittleEndian(f.AsSpan(3),f.Length);body.CopyTo(f,13);
        BinaryPrimitives.WriteUInt32LittleEndian(f.AsSpan(7),Wire.Checksum(f.AsSpan(11)));return f;
    }
    // Exactly the same dynamic real protocol peer harness as the server's 134
    // checks, no fixed listener and no public game endpoint.
    static async Task Login(AuthHttpHost auth,string password)
    {
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(12));
        using var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();
        int port=((IPEndPoint)listener.LocalEndpoint).Port;
        if(!DynamicPort(port))throw new InvalidOperationException("Unexpected reserved dynamic port.");
        var task=Task.Run(async()=>{using var peer=await listener.AcceptTcpClientAsync(timeout.Token);
            await (Task)Invoke(auth,"HandleAsync",peer,timeout.Token)!;});
        using var http=new HttpClient(new HttpClientHandler{UseProxy=false});
        using var r=await http.PostAsync($"http://127.0.0.1:{port}/auth/login",new StringContent(JsonSerializer.Serialize(new{account=A,password,mac=Mac}),Encoding.UTF8,"application/json"),timeout.Token);
        Check(r.StatusCode==HttpStatusCode.OK,"real authentication issued ticket to synthetic account on dynamic loopback");
        await task;
    }
    sealed class Peer: IAsyncDisposable
    {
        readonly TcpClient client;readonly Task handler;readonly CancellationTokenSource limit;
        Peer(TcpClient client,Task handler,CancellationTokenSource limit){this.client=client;this.handler=handler;this.limit=limit;}
        internal static async Task<Peer> Open(GameServer game)
        {
            var limit=new CancellationTokenSource(TimeSpan.FromSeconds(45));
            using var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();
            int port=((IPEndPoint)listener.LocalEndpoint).Port;
            if(!DynamicPort(port))throw new InvalidOperationException("Unexpected reserved dynamic port.");
            var client=new TcpClient();await client.ConnectAsync(IPAddress.Loopback,port,limit.Token);
            var accepted=await listener.AcceptTcpClientAsync(limit.Token);
            var handler=(Task)Invoke(game,"HandleAsync",accepted,limit.Token)!;
            var peer=new Peer(client,handler,limit);
            await Wire.ReadServerFrameAsync(client.GetStream(),limit.Token);return peer;
        }
        internal async Task Send(ushort op,byte[] body)=>await client.GetStream().WriteAsync(Op(op,body),limit.Token);
        public async ValueTask DisposeAsync()
        {
            client.Dispose();limit.Cancel();
            try{await handler.WaitAsync(TimeSpan.FromSeconds(8));}catch(OperationCanceledException){}
            finally{limit.Dispose();}
        }
    }
    static async Task Run()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        Environment.SetEnvironmentVariable("PVF_PATH",null);
        Environment.SetEnvironmentVariable("ELF_STORE","postgres");
        string root=Path.GetFullPath(Env("GM_E2E_GAME_ROOT"));
        string admin=File.ReadAllText(Env("GM_E2E_ADMIN_FILE")).Trim(),operatorKey=File.ReadAllText(Env("GM_E2E_OPERATOR_FILE")).Trim();
        int pp=int.Parse(Env("GM_E2E_PG_PORT")),gp=int.Parse(Env("GM_E2E_WEB_PORT"));
        if(!DynamicPort(pp)||!DynamicPort(gp)||pp==gp||!Directory.Exists(root)||Directory.EnumerateFileSystemEntries(root).Any())
            throw new InvalidOperationException("Require unique empty fixture and distinct dynamic ports.");
        Check(Hash(typeof(CharStore).Assembly.Location)==Env("GM_E2E_BACKEND_SHA"),"loaded production FreshRoot assembly matches confirmed artifact SHA");
        var cfg=new AppConfig{NewAccountCera=0,PublicAddress="127.0.0.1"};cfg.Database.Host="127.0.0.1";cfg.Database.Port=pp;
        cfg.Database.Database="postgres";cfg.Database.Username=Env("GM_E2E_PG_USER");cfg.Database.Password=Env("GM_E2E_PG_PASSWORD");
        string cs=cfg.ConnectionString;
        Check((string?)Scalar(cs,"SHOW cluster_name")==Env("GM_E2E_PG_TAG")&&
              Convert.ToInt64(Scalar(cs,"SELECT count(*) FROM information_schema.tables WHERE table_schema='public'"))==0,
              "verified random cluster identity and entirely empty fixture DB before initialization");
        var log=new FileLog(root);
        var store=new CharStore(cfg,log,root);
        Check(store.InitializeDb().Ok&&store.ValidateDb().Ok,"actual new V4 PostgreSQL schema and receipt key");
        string password=Guid.NewGuid().ToString("N")+Guid.NewGuid().ToString("N");Seed(cs,password);
        Check(Ledger(cs)==0&&Qty(store,101)==50&&Qty(store,102)==0,"only own seeded synthetic roles, zero receipts");
        var pending=new AuthPending();
        var game=new GameServer(cfg,store,log,pending,null,new ChannelHandoff(log));
        var auth=new AuthHttpHost(store,log,pending,game);
        using var http=new HttpClient(new HttpClientHandler{UseProxy=false}){BaseAddress=new Uri($"http://127.0.0.1:{gp}"),Timeout=TimeSpan.FromSeconds(15)};
        var ipc=new GmPipeHost(root,new GmApplication(store,game,log),log);ipc.Start();
        JsonElement receipt;var normal=Plan(new[]{RB,RA});
        try{
            Check((await Req(http,"/api/unlock",admin)).Body.GetProperty("role").GetString()=="superadmin"&&
                  (await Req(http,"/api/unlock",operatorKey)).Body.GetProperty("role").GetString()=="operator","actual Web distinct roles / exact private endpoint");
            Check((await Req(http,"/api/v4/batch-catalog",null)).Status==401&&
                  (await Req(http,"/api/v4/batch-catalog",operatorKey)).Status==403&&
                  (await Req(http,"/api/v4/batch-preview",null,Body(normal))).Status==401&&
                  (await Req(http,"/api/v4/batch-preview",operatorKey,Body(normal))).Status==403,"true Web read endpoints protect superadmin boundary");
            string initial=Snapshot(cs);
            var catalog=Data(await Req(http,"/api/v4/batch-catalog",admin),null,"CATALOG_VERIFIED",200);
            Check(catalog.GetProperty("itemIds").EnumerateArray().Select(x=>x.GetInt32()).SequenceEqual(new[]{1106,1107,1108,1112,1113,1114})&&
                  catalog.GetProperty("stackLimit").GetInt32()==1000,"real embedded catalog via Web→owner IPC");
            var fresh=await Fresh(http,admin,normal,"real offline exact recipients via Web→owner IPC→PG");
            var rows=fresh.GetProperty("recipients");
            Check(rows[0].GetProperty("characterId").GetInt32()==101&&rows[0].GetProperty("accountId").GetString()==A&&
                  rows[0].GetProperty("slot").GetInt32()==65&&rows[0].GetProperty("before").GetInt64()==50&&rows[0].GetProperty("after").GetInt64()==53&&
                  rows[1].GetProperty("characterId").GetInt32()==102&&rows[1].GetProperty("accountId").GetString()==B&&
                  rows[1].GetProperty("slot").GetInt32()==66&&rows[1].GetProperty("before").GetInt64()==0&&rows[1].GetProperty("after").GetInt64()==3,
                  "real existing stack and new ordinary bag slot predictions exactly match own PG data");
            await Block(http,admin,Plan(new[]{RA},item:999),"item-not-whitelisted","real live catalog excludes unreviewed item");
            await Block(http,admin,Plan(new[]{new BatchGrantRecipient(101,B)}),"owner-mismatch","real PG rejects wrong exact ownership");
            await Block(http,admin,Plan(new[]{RA,RF}),"inventory-full","real PG rejects full ordinary bag, whole batch");
            await Block(http,admin,Plan(new[]{RO}),"stack-capacity","real PG rejects 1000-stack overflow");
            await Block(http,admin,Plan(new[]{RBan}),"account-unavailable","real PG rejects banned account");
            await Block(http,admin,Plan(new[]{RN}),"account-unavailable","real PG rejects account without credential");
            foreach(string op in new[]{"batch-item-grant","batch-item-preview","batch-item-catalog","BATCH-ITEM-GRANT","batch_item_grant"}){
                var r=await Req(http,"/api/call",admin,new{operation=op,payload=WireBody(normal)});
                Check(r.Status==403,"actual generic batch namespace blocked");
            }
            Check((await Req(http,"/api/v4/batch-grant",admin,Body(normal))).Status==404&&
                  (await Req(http,"/api/v4/batch-preview/commit",admin,Body(normal))).Status==404,"actual Web has no send or commit route");
            Check(Snapshot(cs)==initial&&Ledger(cs)==0,"all Web catalog, previews, denials left every fixture character/revision and ledger byte-identical (zero writes)");

            receipt=await CreateFixtureReceipt(root,normal);
            Check(Ledger(cs)==1&&Qty(store,101)==53&&Qty(store,102)==3,"only direct owner fixture write produced one receipt and exact item deltas");
            string afterOwner=Snapshot(cs);
            await History(http,admin,normal,receipt,"real Web reads exact committed historical receipt without sending");
            await Block(http,admin,Plan(new[]{RA,RB},count:4,id:normal.RequestId),"request-id-conflict","real durable same-ID different plan refused");
            Check(Snapshot(cs)==afterOwner,"historical and conflicted Web read leave persisted inventory and receipt unchanged");

            await Login(auth,password);
            await using(var peer=await Peer.Open(game)){
                byte[] mac=new byte[20];Encoding.ASCII.GetBytes(Mac).CopyTo(mac,8);await peer.Send(585,mac);
                await Wait(()=>Sessions(game).Keys.Any(s=>s.Account==A&&s.Authed),"real authenticated not-selected connection");
                string onlineBefore=Snapshot(cs);
                await Block(http,admin,Plan(new[]{RS,RB}),"accounts-not-fully-offline","real Web rejects pre-selection account and sibling batch");
                await History(http,admin,normal,receipt,"real history still readable with recipient authenticated before selection");
                Check(Snapshot(cs)==onlineBefore&&Ledger(cs)==1,"pre-selection Web requests made zero storage writes");
                await peer.Send(8,new byte[3]);
                await Wait(()=>Sessions(game).Keys.Any(s=>s.Account==A&&s.Roster.Count==2),"actual synthetic roster");
                await peer.Send(4,new byte[2]);await Wait(()=>game.IsOnline(101),"actual selected synthetic character online");
                onlineBefore=Snapshot(cs);
                await Block(http,admin,Plan(new[]{RS,RB}),"accounts-not-fully-offline","real Web rejects selected account including offline sibling");
                await History(http,admin,normal,receipt,"history remains exact while selected character online, no current eligibility");
                Check(Snapshot(cs)==onlineBefore&&Ledger(cs)==1,"selected-session Web requests made zero storage writes");
            }
            await Wait(()=>Sessions(game).Count==0&&!game.IsOnline(101),"actual dynamic peers disconnected and cleaned");
            string afterLogout=Snapshot(cs);
            await Fresh(http,admin,Plan(new[]{RA,RB}),"fresh read eligible only after complete logout");
            Check(Snapshot(cs)==afterLogout&&Ledger(cs)==1&&Qty(store,101)==53&&Qty(store,102)==3,"post-logout Web read made zero changes; only owner fixture grant persists");
        }finally{await ipc.StopAsync();}
        NpgsqlConnection.ClearAllPools();
        var reopened=new CharStore(cfg,log,root);
        var newGame=new GameServer(cfg,reopened,log,new AuthPending(),null,new ChannelHandoff(log));
        var again=new GmPipeHost(root,new GmApplication(reopened,newGame,log),log);again.Start();
        try{
            string before=Snapshot(cs);
            await History(http,admin,normal,receipt,"fresh real CharStore/owner IPC reopened same PG and returned immutable receipt");
            Check(Snapshot(cs)==before&&Ledger(cs)==1&&Qty(reopened,101)==53&&Qty(reopened,102)==3,"one durable receipt, no duplicate grant after reopen");
        }finally{await again.StopAsync();}
        string audit=File.ReadAllText(log.Path);
        Check(audit.Split('\n').Count(s=>s.Contains("GM bounded offline inventory grant committed.",StringComparison.Ordinal))==1&&
              audit.Split('\n').Count(s=>s.Contains("gm batch-item-grant ok",StringComparison.Ordinal))==1,
              "production audit contains exactly one authorized synthetic owner grant, never a Web grant");
        NpgsqlConnection.ClearAllPools();
        Console.WriteLine($"PASS real GM Web read-only owner IPC + isolated PostgreSQL: {checks} checks; owner fixture grants=1; Web grants=0.");
    }
    public static async Task<int> Main()
    {
        Console.OutputEncoding=Encoding.UTF8;
        try{await Run();return 0;}
        catch(Exception ex){
            // Never print exception payload/connection strings or raw fixture rows.
            Console.Error.WriteLine(ex.Message.StartsWith("CHECK_FAIL ",StringComparison.Ordinal)?ex.Message:"Fixture failed: "+ex.GetType().Name);
            return 1;
        }
    }
}
