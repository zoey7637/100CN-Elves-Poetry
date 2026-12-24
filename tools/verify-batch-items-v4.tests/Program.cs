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
using System.Text.Json.Nodes;
using Elf.GmWeb.Planning;

static class BatchRegression
{
    static int checks;
    const BindingFlags Hidden=BindingFlags.NonPublic|BindingFlags.Instance;
    const string Password="local-password-fixture-2026";
    const string Mac="020000000011";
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
    static async Task Wait(Func<bool> ready,string label)
    {
        for(int i=0;i<150;i++){if(ready()){Check(true,label);return;}await Task.Delay(50);}
        throw new Exception("FAIL timeout "+label);
    }
    static ConcurrentDictionary<GameSession,byte> Sessions(GameServer game)=>
        (ConcurrentDictionary<GameSession,byte>)typeof(GameServer).GetField("_credentialSessions",Hidden)!.GetValue(game)!;

    const int Item=1106;
    static readonly JsonSerializerOptions Web=new(JsonSerializerDefaults.Web);
    static readonly string A="batch-a-fixture",B="batch-b-fixture",Full="batch-full-fixture",Overflow="batch-overflow-fixture",
        Malformed="batch-malformed-fixture",Ban="batch-ban-fixture",NoCredential="batch-nocred-fixture";
    static readonly BatchGrantRecipient RA=new(101,A),RB=new(102,B),RF=new(103,Full),RO=new(104,Overflow),RM=new(106,Malformed),
        RBan=new(107,Ban),RN=new(108,NoCredential),Sibling=new(105,A);
    static BatchGrantRecipient[] Bound=>Enumerable.Range(0,20).Select(i=>new BatchGrantRecipient(200+i,"batch-bound-"+i)).ToArray();
    static (AccountRow[] Accounts,CharRow[] Characters) Fixture()
    {
        string hash=CharStore.HashPassword(Password);
        var recipients=new[]{RA,RB,RF,RO,RM,RBan,RN,Sibling}.Concat(Bound).ToArray();
        var accounts=recipients.Select(x=>x.AccountId).Distinct().Select(a=>
            new AccountRow(a,101,a==NoCredential?null:hash){Banned=a==Ban}).ToArray();
        var chars=new List<CharRow>();
        foreach(var target in recipients){
            var node=JsonNode.Parse(CharStore.NewState(0,1,0))!.AsObject();
            node["proof_marker"]="preserve untouched state";
            JsonArray bag=new();
            if(target==RA){bag.Add(new JsonArray(65,Item,50));bag.Add(new JsonArray(121,3175,7,"opaque")); }
            else if(target==RB)bag.Add(new JsonArray(65,1107,3));
            else if(target==RF)foreach(int slot in Enumerable.Range(65,56))bag.Add(new JsonArray(slot,1107,1));
            else if(target==RO)bag.Add(new JsonArray(65,Item,1000));
            else if(target==RM){bag.Add(new JsonArray(65,1107,1));bag.Add(new JsonArray(65,1108,1));}
            node["inventory"]=bag;
            chars.Add(new CharRow(target.CharacterId,target.AccountId,target==Sibling?1:0,"batch"+target.CharacterId,1,0,node.ToJsonString()));
        }
        return (accounts,chars.ToArray());
    }
    static void SeedFile(string root)
    {
        var f=Fixture();Directory.CreateDirectory(Path.Combine(root,"state"));
        File.WriteAllText(Path.Combine(root,"state","store.json"),JsonSerializer.Serialize(new{Accounts=f.Accounts,Characters=f.Characters,NextCharId=400}));
    }
    static string State(CharStore store,int id)=>store.FindCharacter(id)!.StateJson;
    static long Qty(CharStore store,int id,int item=Item)=>CharStore.GetInventory(store.FindCharacter(id)!).Where(x=>x.ItemId==item).Sum(x=>x.Count);
    static (object Payload,Guid Id,string Fingerprint) Plan(IEnumerable<BatchGrantRecipient> recipients,int count=3,int item=Item,Guid? request=null,string reason="fixture only grant")
    {
        var rows=recipients.ToArray();var plan=BatchGrantPlan.Prepare(request??Guid.NewGuid(),rows,item,count,reason);
        // Intentionally send original order and whitespace; server recomputes canonical.
        return (new{requestId=plan.RequestId,fingerprint=plan.Fingerprint,itemId=item,countPerRecipient=count,
                reason,recipients=rows.Select(x=>new{characterId=x.CharacterId,accountId=x.AccountId}).ToArray()},plan.RequestId,plan.Fingerprint);
    }
    static object ServerPlan(object payload)
    {
        var t=typeof(CharStore).Assembly.GetType("FreshRoot.BatchItemGrantPlan",true)!;
        return t.GetMethod("Parse",BindingFlags.NonPublic|BindingFlags.Static)!.Invoke(null,new object[]{JsonSerializer.SerializeToElement(payload,Web)})!;
    }
    static async Task<(bool Ok,JsonElement Data)> Grant(GameServer game,object payload,bool preview=false)
    {
        try
        {
            object plan=ServerPlan(payload);
            var task=(Task)Invoke(game,"BatchItemGrantAsync",plan,preview)!;
            await task;
            return (true,JsonSerializer.SerializeToElement(task.GetType().GetProperty("Result")!.GetValue(task),Web));
        }
        catch(TargetInvocationException ex) when(ex.InnerException is InvalidDataException or IOException or NpgsqlException or UnauthorizedAccessException)
        {return (false,default);}
        catch(Exception ex) when(ex is InvalidDataException or IOException or NpgsqlException or UnauthorizedAccessException)
        {return (false,default);}
    }
    static (bool Ok,JsonElement Data) CommitStore(CharStore store,object payload)
    {
        try{return (true,JsonSerializer.SerializeToElement(Invoke(store,"CommitBatchItems",ServerPlan(payload)),Web));}
        catch(TargetInvocationException ex) when(ex.InnerException is InvalidDataException or IOException or NpgsqlException or UnauthorizedAccessException)
        {return (false,default);}
    }
    static string Required(string key)=>Environment.GetEnvironmentVariable(key) is {Length:>0} value?value:throw new InvalidOperationException("Explicit fresh PG fixture required: "+key);
    static void Sql(string cs,string text)
    {using var db=new NpgsqlConnection(cs);db.Open();using var cmd=new NpgsqlCommand(text,db);cmd.ExecuteNonQuery();}
    static long Count(string cs,string text)
    {using var db=new NpgsqlConnection(cs);db.Open();using var cmd=new NpgsqlCommand(text,db);return Convert.ToInt64(cmd.ExecuteScalar());}
    static int ReceiptCount(string root,AppConfig cfg,bool pg)
    {
        if(pg)return checked((int)Count(cfg.ConnectionString,"SELECT count(*) FROM gm_batch_item_receipts"));
        using var doc=JsonDocument.Parse(File.ReadAllText(Path.Combine(root,"state","store.json")));
        return doc.RootElement.TryGetProperty("GmBatchItemReceipts",out var ledger)?ledger.EnumerateObject().Count():0;
    }
    static void SeedPg(string cs)
    {
        using var db=new NpgsqlConnection(cs);db.Open();using var tx=db.BeginTransaction();
        var f=Fixture();
        foreach(var a in f.Accounts){
            using var cmd=new NpgsqlCommand("INSERT INTO accounts(id,created,password_hash,banned) VALUES(@id,@c,@p,@b)",db,tx);
            cmd.Parameters.AddWithValue("id",a.Id);cmd.Parameters.AddWithValue("c",a.Created);
            cmd.Parameters.AddWithValue("p",NpgsqlTypes.NpgsqlDbType.Text,(object?)a.PasswordHash??DBNull.Value);cmd.Parameters.AddWithValue("b",a.Banned);cmd.ExecuteNonQuery();
        }
        foreach(var c in f.Characters){
            using var cmd=new NpgsqlCommand("INSERT INTO characters(id,account_id,slot,name,state_json) VALUES(@id,@a,@s,@n,@j)",db,tx);
            cmd.Parameters.AddWithValue("id",c.Id);cmd.Parameters.AddWithValue("a",c.AccountId);cmd.Parameters.AddWithValue("s",c.Slot);
            cmd.Parameters.AddWithValue("n",c.Name);cmd.Parameters.AddWithValue("j",c.StateJson);cmd.ExecuteNonQuery();
        }
        tx.Commit();
    }

    static async Task Suite(string root,AppConfig cfg,FileLog log,bool pg)
    {
        string mode=pg?"postgres ":"file ";
        var store=new CharStore(cfg,log,root);
        var pending=new AuthPending();var handoff=new ChannelHandoff(log);
        var game=new GameServer(cfg,store,log,pending,null,handoff);
        var catalog=JsonSerializer.SerializeToElement(Invoke(game,"BatchItemGrantCatalog"),Web);
        var items=catalog.GetProperty("itemIds").EnumerateArray().Select(x=>x.GetInt32()).ToArray();
        Check(items.SequenceEqual(new[]{1106,1107,1108,1112,1113,1114}),mode+"six verified embedded ordinary stackables");
        var normal=Plan(new[]{RB,RA});
        string oldA=State(store,101),oldB=State(store,102);
        var preview=await Grant(game,normal.Payload,preview:true);
        Check(preview.Ok&&!preview.Data.GetProperty("committed").GetBoolean()&&
            preview.Data.GetProperty("fingerprint").GetString()==normal.Fingerprint&&
            preview.Data.GetProperty("recipients")[0].GetProperty("slot").GetInt32()==65&&
            preview.Data.GetProperty("recipients")[1].GetProperty("slot").GetInt32()==66,
            mode+"real v1 frontend digest and deterministic read-only capacity preview");
        Check(State(store,101)==oldA&&State(store,102)==oldB&&ReceiptCount(root,cfg,pg)==0,mode+"preview leaves both stocks and receipt ledger unchanged");

        var tampered=JsonNode.Parse(JsonSerializer.Serialize(normal.Payload,Web))!.AsObject();tampered["fingerprint"]=new string('0',64);
        Check(!(await Grant(game,tampered)).Ok,mode+"tampered fingerprint rejected");
        var duplicate=JsonNode.Parse(JsonSerializer.Serialize(normal.Payload,Web))!.AsObject();
        duplicate["recipients"]!.AsArray().Add(duplicate["recipients"]![0]!.DeepClone());
        Check(!(await Grant(game,duplicate)).Ok,mode+"duplicate character in payload rejected");
        var empty=JsonNode.Parse(JsonSerializer.Serialize(normal.Payload,Web))!.AsObject();empty["requestId"]=Guid.Empty.ToString();
        Check(!(await Grant(game,empty)).Ok,mode+"empty request id rejected");
        foreach(int badItem in new[]{1,42,3037,100060745,99999999})
            Check(!(await Grant(game,Plan(new[]{RA},item:badItem).Payload)).Ok,mode+"non-whitelist item rejected "+badItem);
        foreach(var bad in new[]{new BatchGrantRecipient(102,A),new BatchGrantRecipient(9999,A),RF,RO,RM,RBan,RN})
        {
            Check(!(await Grant(game,Plan(new[]{RA,bad},1).Payload)).Ok,mode+"invalid target/capacity/ownership rejects total plan "+bad.CharacterId);
            Check(State(store,101)==oldA&&ReceiptCount(root,cfg,pg)==0,mode+"invalid plan leaves earlier valid target untouched");
        }
        var over=JsonNode.Parse(JsonSerializer.Serialize(Plan(Bound,1000).Payload,Web))!.AsObject();
        over["recipients"]!.AsArray().Add(JsonSerializer.SerializeToNode(new{characterId=9999,accountId=A},Web));
        Check(!(await Grant(game,over)).Ok,mode+"21 recipient request rejected");
        var tooMany=JsonNode.Parse(JsonSerializer.Serialize(normal.Payload,Web))!.AsObject();tooMany["countPerRecipient"]=1001;
        Check(!(await Grant(game,tooMany)).Ok,mode+"1001 count rejected");

        var first=await Grant(game,normal.Payload);
        Check(first.Ok&&first.Data.GetProperty("committed").GetBoolean()&&!first.Data.GetProperty("replayed").GetBoolean()&&
            first.Data.GetProperty("delivery").GetString()=="offline-inventory"&&first.Data.GetProperty("fingerprint").GetString()==normal.Fingerprint,
            mode+"atomic direct grant stored commit receipt");
        Check(Qty(store,101)==53&&Qty(store,102)==3&&ReceiptCount(root,cfg,pg)==1,mode+"both exact inventory deltas and one receipt");
        var actual=JsonNode.Parse(State(store,101))!.AsObject();var old=JsonNode.Parse(oldA)!.AsObject();
        Check(actual["proof_marker"]!.ToString()==old["proof_marker"]!.ToString()&&
            actual["inventory"]!.AsArray().Single(x=>x![0]!.GetValue<int>()==121)!.ToJsonString()==
            old["inventory"]!.AsArray().Single(x=>x![0]!.GetValue<int>()==121)!.ToJsonString(),
            mode+"unrelated state and opaque extra inventory data preserved");
        Check(!File.Exists(Path.Combine(root,"state","mails.json"))&&!File.Exists(Path.Combine(root,"state","auction.json")),
            mode+"ordinary inventory batch never writes mail or auction files");

        var replay=await Grant(game,Plan(new[]{RA,RB},request:normal.Id).Payload);
        Check(replay.Ok&&replay.Data.GetProperty("replayed").GetBoolean()&&Qty(store,101)==53&&Qty(store,102)==3&&ReceiptCount(root,cfg,pg)==1,
            mode+"same ID reordered recipients same fingerprint exactly-once");
        var altered=Plan(new[]{RA,RB},4,request:normal.Id);
        Check(!(await Grant(game,altered.Payload)).Ok&&Qty(store,101)==53&&ReceiptCount(root,cfg,pg)==1,
            mode+"same request ID with different legitimate fingerprint rejected");

        // Consumption and reopen must not cause a previously committed grant to
        // be recalculated or disappear from permanent receipt history.
        var used=store.RemoveInventoryItem(A,101,Item,2);
        Check(used.Ok&&Qty(store,101)==51,mode+"synthetic recipient consumes two previously granted items");
        var reopened=new CharStore(cfg,log,root);
        var newGame=new GameServer(cfg,reopened,log,new AuthPending(),null,new ChannelHandoff(log));
        var historical=await Grant(newGame,normal.Payload);
        Check(historical.Ok&&historical.Data.GetProperty("replayed").GetBoolean()&&Qty(reopened,101)==51&&
            historical.Data.GetProperty("recipients")[0].GetProperty("after").GetInt64()==53&&ReceiptCount(root,cfg,pg)==1,
            mode+"reopen and item consumption preserve immutable original receipt, no regrant");

        // Fault injection after plan validation before atomic completion.
        string path=Path.Combine(root,"state","store.json"),saved=path+".fixture-saved";
        var fault=Plan(new[]{RA,RB},2);
        string prevA=State(store,101),prevB=State(store,102);int receiptBefore=ReceiptCount(root,cfg,pg);
        if(pg){
            Sql(cfg.ConnectionString,"CREATE FUNCTION fixture_batch_fail_second() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.id=102 THEN RAISE EXCEPTION 'fixture second target update failure'; END IF; RETURN NEW; END;$$; CREATE TRIGGER fixture_batch_second BEFORE UPDATE ON characters FOR EACH ROW EXECUTE FUNCTION fixture_batch_fail_second()");
        }else{File.Move(path,saved);Directory.CreateDirectory(path);}
        try{
            Check(!(await Grant(game,fault.Payload)).Ok,mode+"injected target/file save failure rejected");
            Check(State(store,101)==prevA&&State(store,102)==prevB,mode+"failure rolls back all targets");
        }finally{
            if(pg)Sql(cfg.ConnectionString,"DROP TRIGGER fixture_batch_second ON characters; DROP FUNCTION fixture_batch_fail_second()");
            else{Directory.Delete(path);File.Move(saved,path);}
        }
        Check(ReceiptCount(root,cfg,pg)==receiptBefore,mode+"failed batch has no committed receipt");
        if(pg){
            Sql(cfg.ConnectionString,"CREATE FUNCTION fixture_batch_fail_receipt() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fixture final receipt failure'; RETURN NEW; END;$$; CREATE TRIGGER fixture_batch_receipt BEFORE UPDATE ON gm_batch_item_receipts FOR EACH ROW EXECUTE FUNCTION fixture_batch_fail_receipt()");
            try{
                Check(!(await Grant(game,fault.Payload)).Ok,mode+"injected final audit/receipt write failure rejected");
                Check(State(store,101)==prevA&&State(store,102)==prevB&&ReceiptCount(root,cfg,pg)==receiptBefore,
                    mode+"PG receipt failure rolls back all changed characters and reservation");
            }
            finally{Sql(cfg.ConnectionString,"DROP TRIGGER fixture_batch_receipt ON gm_batch_item_receipts; DROP FUNCTION fixture_batch_fail_receipt()");}
        }
        var retry=await Grant(game,fault.Payload);
        Check(retry.Ok&&!retry.Data.GetProperty("replayed").GetBoolean()&&Qty(store,101)==53&&Qty(store,102)==5&&ReceiptCount(root,cfg,pg)==receiptBefore+1,
            mode+"known rolled-back request can later commit exactly once");

        var concurrency=Plan(new[]{RA,RB},2);
        int ledger=ReceiptCount(root,cfg,pg);
        var other=pg?new CharStore(cfg,log,root):store;
        var raced=await Task.WhenAll(Task.Run(()=>CommitStore(store,concurrency.Payload)),Task.Run(()=>CommitStore(other,concurrency.Payload)));
        Check(raced.All(x=>x.Ok)&&raced.Count(x=>x.Data.GetProperty("replayed").GetBoolean())==1,
            mode+"concurrent same ID commits once and replays once");
        Check(Qty(store,101)==55&&Qty(store,102)==7&&ReceiptCount(root,cfg,pg)==ledger+1,
            mode+"concurrent replay exact delta and single durable receipt");
        var conflict=Plan(new[]{RA,RB},1);
        var competing=Plan(new[]{RA,RB},2,request:conflict.Id);
        var contenders=await Task.WhenAll(Task.Run(()=>CommitStore(store,conflict.Payload)),Task.Run(()=>CommitStore(other,competing.Payload)));
        int delta=contenders[0].Ok?1:2;
        Check(contenders.Count(x=>x.Ok)==1&&Qty(store,101)==55+delta&&Qty(store,102)==7+delta&&ReceiptCount(root,cfg,pg)==ledger+2,
            mode+"simultaneous same ID different digest one wins atomically");

        var bounded=Plan(Bound,1000);
        var maximum=await Grant(game,bounded.Payload);
        Check(maximum.Ok&&maximum.Data.GetProperty("totalCount").GetInt32()==20000&&maximum.Data.GetProperty("recipients").GetArrayLength()==20&&
            Bound.All(x=>Qty(store,x.CharacterId)==1000)&&ReceiptCount(root,cfg,pg)==ledger+3,mode+"hard maximum 20 x 1000 committed exactly");
        Check((await Grant(game,bounded.Payload)).Data.GetProperty("replayed").GetBoolean()&&Bound.All(x=>Qty(store,x.CharacterId)==1000),
            mode+"maximum batch cannot double-grant on retry");

        var host=new AuthHttpHost(store,log,pending,game);string beforeActive=State(store,105);
        var block=Plan(new[]{Sibling,RB},1);
        var login=await Http(host,"/auth/login",new{account=A,password=Password,mac=Mac});
        Check(login.Status==200,mode+"actual loopback credential login");
        await using(var peer=await Peer.Open(game)){
            await peer.Send(585,LoginMac(Mac));
            await Wait(()=>Sessions(game).Keys.Any(s=>s.Account==A&&s.Authed),mode+"actual authenticated unselected account");
            Check(!(await Grant(game,block.Payload,preview:true)).Ok&&!(await Grant(game,block.Payload)).Ok&&
                State(store,105)==beforeActive&&ReceiptCount(root,cfg,pg)==ledger+3,
                mode+"unselected session blocks entire batch, preview and write");
            Check((await Grant(game,normal.Payload)).Data.GetProperty("replayed").GetBoolean(),
                mode+"online recipient permits only historical exact replay");
            await peer.Send(8,new byte[3]);
            await Wait(()=>Sessions(game).Keys.Any(s=>s.Account==A&&s.Roster.Count==2),mode+"actual character roster");
            await peer.Send(4,new byte[2]);
            await Wait(()=>game.IsOnline(101),mode+"actual selected character online");
            Check(!(await Grant(game,block.Payload,preview:true)).Ok&&!(await Grant(game,block.Payload)).Ok&&
                State(store,105)==beforeActive&&ReceiptCount(root,cfg,pg)==ledger+3,
                mode+"selected account blocks its offline sibling and all other targets");
        }
        await Wait(()=>Sessions(game).Count==0&&!game.IsOnline(101),mode+"normal TCP disconnect relinquishes credential and online slots");
        var afterLogout=await Grant(game,block.Payload);
        Check(afterLogout.Ok&&Qty(store,105)==1&&ReceiptCount(root,cfg,pg)==ledger+4,
            mode+"only fully disconnected accounts eligible");

        // The production IPC route is available only after direct transaction
        // coverage above passed; verify actual local management transport.
        var ipc=new GmPipeHost(root,new GmApplication(store,game,log),log);
        ipc.Start();
        try{
            var reply=await GmCall(root,"batch-item-catalog",new{});
            Check(Ok(reply)&&reply.GetProperty("data").GetProperty("itemIds").EnumerateArray().Select(x=>x.GetInt32()).SequenceEqual(items),
                mode+"real owner IPC catalog returns exact whitelist");
            Check(!Ok(await GmCall(root,"batch-item-catalog",new{extra=true})),mode+"real IPC catalog rejects unknown fields");
            var via=Plan(new[]{RA,RB},1);long previous=Qty(store,101);int rows=ReceiptCount(root,cfg,pg);
            reply=await GmCall(root,"batch-item-preview",via.Payload);
            Check(Ok(reply)&&!reply.GetProperty("data").GetProperty("committed").GetBoolean()&&
                Qty(store,101)==previous&&ReceiptCount(root,cfg,pg)==rows,mode+"real IPC preview is read-only");
            reply=await GmCall(root,"batch-item-grant",via.Payload);
            Check(Ok(reply)&&reply.GetProperty("data").GetProperty("committed").GetBoolean()&&Qty(store,101)==previous+1&&
                ReceiptCount(root,cfg,pg)==rows+1,mode+"real owner IPC grant commits exactly once");
            reply=await GmCall(root,"batch-item-preview",via.Payload);
            Check(Ok(reply)&&reply.GetProperty("data").GetProperty("replayed").GetBoolean()&&
                Qty(store,101)==previous+1&&ReceiptCount(root,cfg,pg)==rows+1,mode+"real IPC readback retrieves durable commit receipt");
            Check(!Ok(await GmCall(root,"batch-item-grant",Plan(new[]{RA,RB},2,request:via.Id).Payload))&&Qty(store,101)==previous+1&&
                ReceiptCount(root,cfg,pg)==rows+1,mode+"real IPC changed digest cannot repeat request");
        }finally{await ipc.StopAsync();}

        // A deleted character must not erase the permanent request receipt.
        var removed=Bound[0];int beforeDelete=ReceiptCount(root,cfg,pg);
        Check(store.DeleteCharacter(removed.AccountId,removed.CharacterId),mode+"isolated synthetic character deletion");
        var durableStore=new CharStore(cfg,log,root);
        var durableGame=new GameServer(cfg,durableStore,log,new AuthPending(),null,new ChannelHandoff(log));
        var deletedReplay=await Grant(durableGame,bounded.Payload);
        Check(deletedReplay.Ok&&deletedReplay.Data.GetProperty("replayed").GetBoolean()&&
            durableStore.FindCharacter(removed.CharacterId)==null&&ReceiptCount(root,cfg,pg)==beforeDelete,
            mode+"character deletion and reopen preserve receipt without recreating role");
        if(pg){
            using var hold=new NpgsqlConnection(cfg.ConnectionString);hold.Open();using var holdTx=hold.BeginTransaction();
            using var holdRow=new NpgsqlCommand("SELECT id FROM accounts WHERE id=@id FOR UPDATE",hold,holdTx);
            holdRow.Parameters.AddWithValue("id",A);holdRow.ExecuteScalar();
            var locked=Plan(new[]{RA,RB},1);string left=State(store,101),right=State(store,102);
            var began=System.Diagnostics.Stopwatch.StartNew();
            Check(!(await Grant(game,locked.Payload)).Ok&&began.Elapsed<TimeSpan.FromSeconds(6),
                mode+"blocked real account row yields bounded fail-closed operation");
            holdTx.Rollback();
            Check(State(store,101)==left&&State(store,102)==right&&ReceiptCount(root,cfg,pg)==beforeDelete,
                mode+"lock timeout leaves both targets and receipt unchanged");
        }else{
            // Restore/reopen the file with an intentionally damaged existing
            // record. The original request may not be executed again.
            var disk=JsonNode.Parse(File.ReadAllText(path))!.AsObject();
            disk["GmBatchItemReceipts"]![normal.Id.ToString("D")] = new JsonObject();
            File.WriteAllText(path,disk.ToJsonString());
            var damagedStore=new CharStore(cfg,log,root);
            var damagedGame=new GameServer(cfg,damagedStore,log,new AuthPending(),null,new ChannelHandoff(log));
            string left=State(damagedStore,101),right=State(damagedStore,102);
            Check(!(await Grant(damagedGame,normal.Payload)).Ok&&State(damagedStore,101)==left&&State(damagedStore,102)==right&&
                ReceiptCount(root,cfg,pg)==beforeDelete,mode+"damaged existing file receipt cannot cause a duplicate grant");
        }
    }

    static async Task RunPg(string root)
    {
        int port=int.Parse(Required("FRESHROOT_CREDENTIAL_TEST_PG_PORT"));
        if(port<=1024||port is 5432 or 5051 or 5052 or 7001 or 10019 or 10068 or 20181||port>=20000&&port<=20017)
            throw new InvalidOperationException("Require independently allocated fixture PostgreSQL port.");
        string user=Required("FRESHROOT_CREDENTIAL_TEST_PG_USER"),password=Required("FRESHROOT_CREDENTIAL_TEST_PG_PASSWORD");
        var builder=new NpgsqlConnectionStringBuilder{Host="127.0.0.1",Port=port,Username=user,Password=password,Database="postgres",Timeout=4};
        string name="batchcheck_"+Guid.NewGuid().ToString("N")[..12],admin=builder.ConnectionString;
        Sql(admin,$"CREATE DATABASE \"{name}\"");
        builder.Database=name;
        var cfg=new AppConfig{NewAccountCera=0};cfg.Database.Host="127.0.0.1";cfg.Database.Port=port;
        cfg.Database.Username=user;cfg.Database.Password=password;cfg.Database.Database=name;
        string shadowPath=Path.Combine(root,"state","store.json");
        try{
            SeedFile(root);
            byte[] shadow=File.ReadAllBytes(shadowPath);
            var log=new FileLog(root);
            Environment.SetEnvironmentVariable("ELF_STORE","postgres");
            int marker=CharStore.SchemaSql.IndexOf("CREATE TABLE IF NOT EXISTS gm_batch_item_receipts",StringComparison.Ordinal);
            if(marker<0)throw new InvalidDataException("Batch migration marker missing.");
            Sql(builder.ConnectionString,CharStore.SchemaSql[..marker]);SeedPg(builder.ConnectionString);
            var store=new CharStore(cfg,log,root);
            Check(!store.ValidateDb().Ok,"postgres previous schema not silently batch-capable");
            Sql(builder.ConnectionString,"CREATE TABLE gm_batch_item_receipts(dummy integer)");
            Check(!store.InitializeDb().Ok&&Count(builder.ConnectionString,"SELECT count(*) FROM characters")==Fixture().Characters.Length,
                "postgres malformed receipt migration fails closed preserving legacy characters");
            Sql(builder.ConnectionString,"DROP TABLE gm_batch_item_receipts");
            Check(store.InitializeDb().Ok&&store.ValidateDb().Ok&&store.InitializeDb().Ok,
                "postgres compatible receipt migration is validated and idempotent");
            Sql(builder.ConnectionString,"ALTER TABLE accounts ADD COLUMN IF NOT EXISTS cera BIGINT NOT NULL DEFAULT 0");
            await Suite(root,cfg,log,true);
            store=new CharStore(cfg,log,root);
            var game=new GameServer(cfg,store,log,new AuthPending(),null,new ChannelHandoff(log));
            int count=ReceiptCount(root,cfg,true);
            var unavailable=Plan(new[]{RA,RB},1);
            Sql(builder.ConnectionString,"ALTER TABLE characters RENAME TO fixture_characters_unavailable");
            try{Check(!(await Grant(game,unavailable.Payload)).Ok,"postgres unavailable real character table fails closed");}
            finally{Sql(builder.ConnectionString,"ALTER TABLE fixture_characters_unavailable RENAME TO characters");}
            Check(ReceiptCount(root,cfg,true)==count&&shadow.AsSpan().SequenceEqual(File.ReadAllBytes(shadowPath)),
                "postgres failed request and all prior PG writes never fall back to file shadow");
            var corrupted=Plan(new[]{RA,RB},1);
            var receipt=await Grant(game,corrupted.Payload);Check(receipt.Ok,"postgres synthetic receipt for corruption check");
            long before=Qty(store,101);
            Sql(builder.ConnectionString,$"UPDATE gm_batch_item_receipts SET result_json='{{}}' WHERE request_id='{corrupted.Id:D}'");
            Check(!(await Grant(game,corrupted.Payload)).Ok&&Qty(store,101)==before&&ReceiptCount(root,cfg,true)==count+1,
                "postgres damaged persisted receipt cannot cause a duplicate grant");
        }
        finally{
            NpgsqlConnection.ClearAllPools();
            Sql(admin,$"DROP DATABASE \"{name}\" WITH (FORCE)");
        }
    }
    public static async Task Main(string[] args)
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        Environment.SetEnvironmentVariable("PVF_PATH",null);
        string root=Path.Combine(Path.GetTempPath(),"batch-items-fixture-"+Guid.NewGuid().ToString("N"));
        string fileRoot=Path.Combine(root,"file");Directory.CreateDirectory(fileRoot);
        Environment.SetEnvironmentVariable("ELF_STORE","file");
        SeedFile(fileRoot);
        await Suite(fileRoot,new AppConfig{NewAccountCera=0},new FileLog(fileRoot),false);
        if(args.Contains("--pg")){
            string pgRoot=Path.Combine(root,"postgres");Directory.CreateDirectory(pgRoot);
            await RunPg(pgRoot);
            Console.WriteLine($"PASS bounded offline inventory batch file + actual isolated PostgreSQL: {checks} checks");
        }else Console.WriteLine($"PASS bounded offline inventory batch file only: {checks} checks (PostgreSQL not run)");
    }
}