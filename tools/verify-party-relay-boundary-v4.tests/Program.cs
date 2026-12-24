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

static class PartyRelayBoundaryProbe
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
    static void Next(PartyHub hub,uint id)=>typeof(PartyHub).GetField("_nextId",Hidden)!.SetValue(hub,id);
    static bool Legal(uint id)=>id is >0 and <ushort.MaxValue && id!=9999;
    static void WireIds(AppConfig cfg,CharStore store,FileLog log)
    {
        // Move just the allocator cursor to its boundary. No mass party creation.
        var game=new GameServer(cfg,store,log);var hub=Parties(game);
        uint first=hub.Join(0,A,101).PartyId;
        Next(hub,65535);
        uint p2=hub.Join(0,B,102).PartyId,p3=hub.Join(0,C,104).PartyId,p4=hub.Join(0,B,103).PartyId;
        var roles=new[]{(first,101),(p2,102),(p3,104),(p4,103)};
        var wire=roles.Select(x=>{
            var row=store.FindCharacter(x.Item2)!;
            var session=new GameSession{Authed=true,Account=row.AccountId,Selected=row,Phase="Town",Town=38,PartyId=x.Item1,GamePort=10019};
            byte[] data=(byte[])Invoke(game,"NativePartyInfo",session,false,false)!;
            return (Allocated:x.Item1,Projected:BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(4)));
        }).ToArray();
        Console.WriteLine("WIRE_PROJECTION "+string.Join(" ",wire.Select(x=>$"{x.Allocated}->{x.Projected}")));
        Finding(wire.All(w=>Legal(w.Allocated)&&w.Allocated==w.Projected)&&wire.Select(w=>w.Projected).Distinct().Count()==4,
            "U16 party rollover never projects active party ID to 0/65535 or an existing live party");
        Next(hub,9999);uint reserved=hub.Join(0,"sentinel-fixture",301).PartyId;
        Console.WriteLine("SENTINEL_ALLOCATION "+reserved);
        Finding(Legal(reserved),"reserved party-removal sentinel 9999 is never allocated");
        foreach(var id in roles){var row=store.FindCharacter(id.Item2)!;hub.TryLeave(id.Item1,row.AccountId,(uint)id.Item2,out _);}
        hub.TryLeave(reserved,"sentinel-fixture",301,out _);
        Check(PartyMap(hub).Count==0,"component boundary fixtures released");
        var tiny=(PartyHub)Activator.CreateInstance(typeof(PartyHub),Hidden,null,new object[]{3u},null)!;
        var a=tiny.Join(0,"range-a",1).PartyId;var b=tiny.Join(0,"range-b",2).PartyId;var c=tiny.Join(0,"range-c",3).PartyId;
        Check(new[]{a,b,c}.Distinct().Count()==3&&PartyMap(tiny).Count==3,"tiny injected allocator fills exactly three legal IDs");
        Check(!tiny.TryJoin(0,"range-denied",4,out var excess,out _)&&excess==0&&PartyMap(tiny).Count==3,
            "exhausted allocator refuses another solo party without overwriting live seats");
        object?[] moving={a,0u,true,"range-a",1u,0u};
        Check(!(bool)Invoke(tiny,"TryMoveSeat",moving)!&&tiny.Members(a).Contains(("range-a",1u)),
            "exhausted destination allocation does not remove old exact squad seat");
        Guid old=(Guid)Invoke(tiny,"Incarnation",b)!;
        Check(tiny.TryLeave(b,"range-b",2,out _)&&tiny.TryJoin(0,"range-new",4,out var reuse,out _)&&reuse==b&&
            (Guid)Invoke(tiny,"Incarnation",reuse)!=old,
            "freed slot may be reused only with fresh private incarnation");
    }
    static object? RelayLink(GameServer game,uint id)
    {
        object map=Field<object>(game,"_relayClients");object?[] args={id,null};
        return (bool)map.GetType().GetMethod("TryGetValue")!.Invoke(map,args)!?args[1]:null;
    }
    static SemaphoreSlim Writer(object link)=>(SemaphoreSlim)link.GetType().GetProperty("WriteGate")!.GetValue(link)!;
    static int Received(FileLog log,uint source,uint target)
    {
        string needle=$"DIAG relay-received peer={source} kind=1 source={source} target={target} bytes=14";
        try{using var fs=new FileStream(log.Path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);using var reader=new StreamReader(fs);return reader.ReadToEnd().Split((char)10).Count(x=>x.Contains(needle,StringComparison.Ordinal));}catch(IOException){return -1;}
    }
    static async Task SendQueued(FileLog log,RelayPeer source,uint target,byte payload)
    {
        int before=Received(log,source.Peer,target);await source.Send(target,payload);
        await Wait(()=>Received(log,source.Peer,target)>before,"actual relay frame read before held destination writer",1600);
    }
    static bool Marker(byte[]? frame,byte value)=>frame is {Length:14}&&frame[13]==value;
    static async Task Leave((GamePeer Conn,GameSession Session,string Mac) p)
    { await p.Conn.Send(13,new byte[4]);await Wait(()=>p.Session.PartyId==0,"actual exact role leaves party "+p.Session.Selected!.Id); }
    static async Task Create((GamePeer Conn,GameSession Session,string Mac) p)
    {byte[] body=new byte[15];body[1]=1;body[2]=4;await p.Conn.Send(12,body);await Wait(()=>p.Session.PartyId>0,"actual solo party creation");}
    static async Task Probe(string root,AppConfig cfg,FileLog log)
    {
        var store=new CharStore(cfg,log,root);WireIds(cfg,store,log);
        var pending=new AuthPending();var game=new GameServer(cfg,store,log,pending,null,new ChannelHandoff(log));var host=new AuthHttpHost(store,log,pending,game);
        using var chan=LocalListener();using var relay=LocalListener();using var quit=new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var loops=new[]{game.RunAsync(chan,quit.Token),game.RunRelayAsync(relay,quit.Token)};
        var peers=new List<GamePeer>();var relays=new List<RelayPeer>();var hub=Parties(game);
        try{
            var a=await Enter(host,game,chan,A,101,0,IpA);peers.Add(a.Conn);
            var b=await Enter(host,game,chan,B,102,0,IpB);peers.Add(b.Conn);
            var c=await Enter(host,game,chan,C,104,0,IpC);peers.Add(c.Conn);
            await Invite(game,a,b);uint party=a.Session.PartyId;
            Check(hub.Members(party).SequenceEqual(new[]{(A,101u),(B,102u)}),"actual two-role party before reuse");
            await a.Conn.Send(10,Body(c.Session.Selected!.Id,13));
            await Wait(()=>InviteCount(game)==1,"actual pending old-party invitation");
            await Leave(b);await Leave(a);Check(hub.Members(party).Count==0,"old party dissolved");
            Next(hub,party);await Create(a);
            Check(a.Session.PartyId==party,"allocator cursor forces formerly dissolved numerical ID reuse");
            await c.Conn.Send(11,Body(a.Session.Selected!.Id,7));
            await Wait(()=>InviteCount(game)==0,"old invitation received by real handler");
            await Task.Delay(150);
            Finding(c.Session.PartyId==0&&hub.Members(party).SequenceEqual(new[]{(A,101u)}),
                "old C10 invitation cannot join replacement party epoch through reused numeric ID");
            if(c.Session.PartyId!=0)await Leave(c);
            await Invite(game,a,b);await Invite(game,a,c);
            Check(hub.Members(party).SequenceEqual(new[]{(A,101u),(B,102u),(C,104u)}),"fresh genuine invitations create three-role party");
            async Task<RelayPeer> Open(GameSession s,IPAddress ip)
            {
                var link=await RelayPeer.Open(relay,ip,(uint)s.Peer);relays.Add(link);
                await Wait(()=>RelayLink(game,link.Peer)!=null,"actual exact relay registration "+s.Selected!.Id);
                return link;
            }
            async Task<RelayPeer> Renew(RelayPeer old,GameSession s,IPAddress ip)
            {
                await old.DisposeAsync();relays.Remove(old);await Wait(()=>RelayLink(game,old.Peer)==null,"old relay map entry released");
                return await Open(s,ip);
            }
            var ra=await Open(a.Session,IpA);var rb=await Open(b.Session,IpB);var rc=await Open(c.Session,IpC);
            Check(RelayCount(game)==3&&RelayCapacity(game)==61,"only three actual relay resources in boundary fixture");
            // Hold the precise old writer gate to model a queued legitimate frame.
            // A few harmless marker bytes on loopback; no receiver flooding.
            var oldDest=RelayLink(game,rb.Peer)!;var source=RelayLink(game,ra.Peer)!;
            var oldGate=Writer(oldDest);await oldGate.WaitAsync();
            try{
                await SendQueued(log,ra,rb.Peer,0x51);
                rb=await Renew(rb,b.Session,IpB);
                Check(!ReferenceEquals(oldDest,RelayLink(game,rb.Peer)),"same selected peer gets a different actual replacement relay");
            }finally{oldGate.Release();}
            bool fresh=false;
            try{await ra.Send(rb.Peer,0x52);fresh=Marker(await rb.Receive(2200),0x52);}
            catch(Exception e) when(e is IOException or SocketException or ObjectDisposedException or InvalidOperationException){}
            Finding(fresh&&ReferenceEquals(source,RelayLink(game,ra.Peer)),
                "replaced stale destination writer must not evict healthy source or poison replacement relay");
            ra=await Renew(ra,a.Session,IpA);
            Check(RelayCapacity(game)==61,"stale source/destination resource replacement recovers exact lease count");

            // Model rapid membership turnover using the real locked PartyHub;
            // the held relay frame is a real socket frame received before it.
            // The forced cursor avoids tens of thousands of unrelated parties.
            var sameGate=Writer(RelayLink(game,rb.Peer)!);await sameGate.WaitAsync();
            try{
                await SendQueued(log,ra,rb.Peer,0x60);
                foreach(var x in new[]{a.Session,b.Session,c.Session}){
                    Check(hub.TryLeave(party,x.Account,(uint)x.Selected!.Id,out _),"synthetic exact seat removed");
                    x.PartyId=0;
                }
                Next(hub,party);
                foreach(var x in new[]{a.Session,b.Session,c.Session}){
                    uint target=x==a.Session?0:party;
                    Check(hub.TryJoin(target,x.Account,(uint)x.Selected!.Id,out var joined,out _)&&joined==party,"synthetic exact seat recreated at same numeric ID");
                    x.PartyId=joined;
                }
            }finally{sameGate.Release();}
            byte[]? crossed=null;
            try{crossed=await rb.Receive(800);}catch(IOException){}
            Finding(crossed==null,"queued old-party frame cannot cross into a different party incarnation reusing the same number");
            await ra.Send(rb.Peer,0x61);
            Check(Marker(await rb.Receive(2000),0x61),"fresh frame legitimately transits newly recreated exact party");

            ra=await Renew(ra,a.Session,IpA);
            var slowGate=Writer(RelayLink(game,rb.Peer)!);await slowGate.WaitAsync();
            bool healthy=false;
            try{
                await SendQueued(log,ra,rb.Peer,0x71);
                await ra.Send(rc.Peer,0x72);
                healthy=Marker(await rc.Receive(3600),0x72);
                Finding(healthy&&RelayLink(game,ra.Peer)!=null,"bounded slow destination writer cannot indefinitely delay unrelated healthy teammate or kill source");
            }finally{slowGate.Release();}
            if(!healthy)Check(Marker(await rc.Receive(2000),0x72),"baseline held-gate release resumes unrelated healthy destination");
            // Restore legitimate link if the implementation retires a timed-out
            // exact slow destination; never shut down its game session.
            if(healthy){
                await Wait(()=>RelayLink(game,rb.Peer)==null&&RelayCapacity(game)==62,"only exact slow destination relay retired; third and sender remain");
                rb=await Renew(rb,b.Session,IpB);
                await ra.Send(rb.Peer,0x74);
                Check(Marker(await rb.Receive(2000),0x74),"fresh replacement of slow target receives only fresh marker");
            }else if(RelayLink(game,rb.Peer)==null)rb=await Renew(rb,b.Session,IpB);
            else{
                // Baseline delivered the marker only after the synthetic slow gate was released.
                if(!healthy)try{await rb.Receive(500);}catch(IOException){}
            }
            Check(Online(game).Count==3&&game.IsOnline(101)&&game.IsOnline(102)&&game.IsOnline(104),"all three game sessions remain selected despite relay boundary probes");
            await ra.Send(rc.Peer,0x73);
            Check(Marker(await rc.Receive(2000),0x73),"healthy teammate relay still transmits after boundary conditions");

            // Model only the existing server-owned duel-room membership, not
            // the actual duel channel/UI. All transport/relay operations below
            // still run through real loopback sockets on the same dynamic port.
            await Leave(c);await Leave(b);await Leave(a);
            var roomType=typeof(GameServer).GetNestedType("DuelRoom",BindingFlags.NonPublic)!;
            object room=Activator.CreateInstance(roomType,BindingFlags.Instance|BindingFlags.Public|BindingFlags.NonPublic,null,
                new object?[]{(ushort)1,(byte)0,Array.Empty<byte>(),(short)1,null,(byte)0},null)!;
            var seats=(Array)roomType.GetProperty("Seats")!.GetValue(room)!;
            var duelMap=Field<IDictionary>(game,"_duelMembership");
            foreach(var (session,index) in new[]{(a.Session,0),(b.Session,1),(c.Session,2)})
                Invoke(game,"AddDuelMember",room,seats.GetValue(index),session);
            try{
                await rc.DisposeAsync();relays.Remove(rc);await Wait(()=>RelayLink(game,rc.Peer)==null,"duel fixture target relay absent before bootstrap");
                await ra.Send(rc.Peer,0x75);
                var pendingQueue=Field<object>(game,"_pendingDuelRelayFrames");
                int PendingDuel()=>(int)pendingQueue.GetType().GetProperty("Count")!.GetValue(pendingQueue)!;
                await Wait(()=>PendingDuel()==1,"real initial duel frame queued for missing teammate relay");
                rc=await Open(c.Session,IpC);
                Check(Marker(await rc.Receive(2000),0x75),"legitimate current duel source bootstrap replays once on exact target registration");
                await Wait(()=>PendingDuel()==0,"legitimate duel queue removed after drain");
                await rc.DisposeAsync();relays.Remove(rc);await Wait(()=>RelayLink(game,rc.Peer)==null,"duel fixture target re-enters missing state");
                await ra.Send(rc.Peer,0x76);await Wait(()=>PendingDuel()==1,"duel queued frame from original source transport");
                ra=await Renew(ra,a.Session,IpA);rc=await Open(c.Session,IpC);
                await Wait(()=>PendingDuel()==0,"stale original duel transport queue evaluated on target registration");
                Check(await rc.Receive(500)==null,"old duel-source transport bootstrap cannot cross fresh relay instance");
                await ra.Send(rc.Peer,0x77);Check(Marker(await rc.Receive(2000),0x77),"new current duel transport forwards fresh marker normally");
            }finally{
                foreach(var session in new[]{a.Session,b.Session,c.Session}){duelMap.Remove(session);session.Phase="Town";}
            }
        }
        finally{
            foreach(var link in relays)await link.DisposeAsync();
            foreach(var p in peers)await p.DisposeAsync();
            await Wait(()=>Online(game).Count==0&&Sessions(game).Count==0&&RelayCount(game)==0&&RelayCapacity(game)==64&&InviteCount(game)==0&&TownCount(game)==0&&PartyMap(hub).Count==0,
                "all three fixture roles, relay leases, invitations and party/town maps released");
            quit.Cancel();await Task.WhenAll(loops).WaitAsync(TimeSpan.FromSeconds(5));
        }
    }    static (AccountRow[] Accounts,CharRow[] Characters) Fixture()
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
    static string Required(string k)=>Environment.GetEnvironmentVariable(k) is {Length:>0} v?v:throw new InvalidOperationException("Explicit fresh PG fixture required: "+k);
    static void Sql(string cs,string sql){using var db=new NpgsqlConnection(cs);db.Open();using var cmd=new NpgsqlCommand(sql,db);cmd.ExecuteNonQuery();}
    static async Task Pg(string root)
    {
        int port=int.Parse(Required("FRESHROOT_CREDENTIAL_TEST_PG_PORT"));
        if(port<=1024||port is 5051 or 5052 or 5432 or 7001 or 10019 or 10068 or 20181||port>=20000&&port<=20017)
            throw new InvalidOperationException("require separate dynamically allocated loopback PG");
        string user=Required("FRESHROOT_CREDENTIAL_TEST_PG_USER"),pw=Required("FRESHROOT_CREDENTIAL_TEST_PG_PASSWORD");
        var cs=new NpgsqlConnectionStringBuilder{Host="127.0.0.1",Port=port,Username=user,Password=pw,Database="postgres",Timeout=4};
        string admin=cs.ConnectionString, name="partyrelay_"+Guid.NewGuid().ToString("N")[..12];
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

        string root=Path.Combine(Path.GetTempPath(),"party-relay-boundary-fixture-"+Guid.NewGuid().ToString("N"));
        string file=Path.Combine(root,"file");
        Environment.SetEnvironmentVariable("ELF_STORE","file");SeedFile(file);
        await Probe(file,new AppConfig{NewAccountCera=0},new FileLog(file));
        if(args.Contains("--pg")){
            await Pg(Path.Combine(root,"postgres"));
            Console.WriteLine($"PARTY_RELAY_BOUNDARY_PROBE file + actual isolated PostgreSQL PASS={checks} CONFIRMED_DEFECT={defects}");
        }else Console.WriteLine($"PARTY_RELAY_BOUNDARY_PROBE file-only PASS={checks} CONFIRMED_DEFECT={defects}");
        return defects==0?0:2;
    }
}
