using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;

namespace Elf;

// One synthetic dynamic 127.0.0.1 HTTP connection. Never a real service,
// account, remote DNS lookup or fixed production port.
internal sealed class LocalRealmReply : IAsyncDisposable
{
    static int active,created;
    internal static int Active=>Volatile.Read(ref active);
    internal static int Created=>Volatile.Read(ref created);
    readonly TcpListener listener;
    readonly CancellationTokenSource stop=new();
    readonly Task server;
    readonly TaskCompletionSource<string> seen=new(TaskCreationOptions.RunContinuationsAsynchronously);
    readonly TaskCompletionSource<bool> release=new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal Uri Origin {get;}
    internal Task<string> Seen=>seen.Task;
    internal void Release()=>release.TrySetResult(true);
    internal LocalRealmReply(string json,int code=200,bool delayed=false,int? declaredLength=null,bool chunked=false,string? extraHeader=null)
    {
        listener=new(IPAddress.Loopback,0);listener.Start();
        Interlocked.Increment(ref active);Interlocked.Increment(ref created);
        Origin=new Uri("http://127.0.0.1:"+((IPEndPoint)listener.LocalEndpoint).Port+"/");
        server=Serve(Encoding.UTF8.GetBytes(json),code,delayed,declaredLength,chunked,extraHeader);
    }
    async Task Serve(byte[] body,int code,bool delayed,int? declaredLength,bool chunked,string? extraHeader)
    {
        try{
            using TcpClient peer=await listener.AcceptTcpClientAsync(stop.Token).ConfigureAwait(false);
            using var stream=peer.GetStream();
            var bytes=new List<byte>();byte[] one=new byte[1];
            while(bytes.Count<8192){
                if(await stream.ReadAsync(one.AsMemory(),stop.Token).ConfigureAwait(false)!=1)break;
                bytes.Add(one[0]);
                int n=bytes.Count;
                if(n>=4&&bytes[n-4]==13&&bytes[n-3]==10&&bytes[n-2]==13&&bytes[n-1]==10)break;
            }
            seen.TrySetResult(Encoding.ASCII.GetString(bytes.ToArray()));
            if(delayed)await release.Task.WaitAsync(stop.Token).ConfigureAwait(false);
            string reason=code==200?"OK":code==302?"Found":"Unavailable";
            string headers="HTTP/1.1 "+code+" "+reason+"\r\nContent-Type: application/json; charset=utf-8\r\nConnection: close\r\n"+
                (chunked?"Transfer-Encoding: chunked\r\n":"Content-Length: "+(declaredLength??body.Length)+"\r\n")+
                (extraHeader??"")+"\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(headers),stop.Token).ConfigureAwait(false);
            if(chunked)await stream.WriteAsync(Encoding.ASCII.GetBytes(body.Length.ToString("X")+"\r\n"),stop.Token).ConfigureAwait(false);
            if(body.Length>0)await stream.WriteAsync(body,stop.Token).ConfigureAwait(false);
            if(chunked)await stream.WriteAsync(Encoding.ASCII.GetBytes("\r\n0\r\n\r\n"),stop.Token).ConfigureAwait(false);
        }catch(Exception e) when(e is IOException or SocketException or OperationCanceledException or ObjectDisposedException){
            // Client cancellation or bounded refusal may close the fixture connection.
        }
    }
    public async ValueTask DisposeAsync()
    {
        stop.Cancel();listener.Stop();release.TrySetResult(true);
        try{await server.ConfigureAwait(false);}finally{stop.Dispose();Interlocked.Decrement(ref active);}
    }
}

internal static class RealmRefreshChecks
{
    internal static readonly TimeSpan FixtureTimeout=TimeSpan.FromSeconds(5);
    internal static async Task<string> Header(LocalRealmReply server)=>await server.Seen.WaitAsync(FixtureTimeout);
    internal static bool StatusOnly(string request)=>request.StartsWith("GET /health HTTP/1.1\r\n",StringComparison.Ordinal)&&
        !request.Contains("Authorization:",StringComparison.OrdinalIgnoreCase)&&!request.Contains("Cookie:",StringComparison.OrdinalIgnoreCase)&&
        !request.Contains("Proxy-Authorization:",StringComparison.OrdinalIgnoreCase)&&
        !request.Contains("Content-Length:",StringComparison.OrdinalIgnoreCase);
    static Task<RealmLive> Read(LocalRealmReply server,CancellationToken ct=default)=>
        RealmStatusClient.ReadOriginAsync(server.Origin,FixtureTimeout,ct);
    static async Task Transport(Action<bool,string> must)
    {
        async Task Reject(Func<Task> request,string label){
            try{await request();}
            catch(Exception e) when(e is InvalidDataException or JsonException or System.Net.Http.HttpRequestException or
                OperationCanceledException or ArgumentException){must(true,label);return;}
            must(false,label);
        }
        await using(var zero=new LocalRealmReply("""{"ok":true,"onlinePlayers":0,"maintenance":false,"notice":"zero","passwordChange":true}""")){
            var live=await Read(zero);
            must(live.Players==0&&live.Maintenance==false&&live.Notice=="zero"&&live.PasswordChange==true,"real explicit 0");
            must(StatusOnly(await Header(zero)),"real HTTP only GET health without account/cookies/authorization");
        }
        await using(var absent=new LocalRealmReply("""{"ok":true}""")){
            var live=await Read(absent);must(live.Players==null&&live.Notice==null&&live.Maintenance==null,"legacy omitted facts not zero");
        }
        await using(var malformedFields=new LocalRealmReply("""{"ok":true,"onlinePlayers":-1,"maintenance":"false","notice":"bad\u0001","passwordChange":true}""")){
            var live=await Read(malformedFields);
            must(live.Players==null&&live.Maintenance==null&&live.Notice==null&&!PasswordChangeClient.Available(live,null),
                "invalid individual fields degrade without false zero or password capability");
        }
        await using(var overflow=new LocalRealmReply("""{"ok":true,"onlinePlayers":2147483648,"notice":"valid"}""")){
            must((await Read(overflow)).Players==null,"overflow count unknown");
        }
        await using(var stringCount=new LocalRealmReply("""{"ok":true,"onlinePlayers":"0","notice":"valid"}""")){
            must((await Read(stringCount)).Players==null,"numeric string not accepted as zero");
        }
        foreach(string json in new[]{"{","[]","{\"ok\":false}","{\"ok\":true,\"ok\":true}",
            "{\"ok\":true,\"maintenance\":true,\"Maintenance\":false}"})
        {
            await using var fixture=new LocalRealmReply(json);
            await Reject(()=>Read(fixture),"malformed/unready/duplicate HTTP payload");
        }
        await using(var failed=new LocalRealmReply("""{"ok":true,"onlinePlayers":0}""",503))
            await Reject(()=>Read(failed),"HTTP503 cannot present zero");
        await using(var redirectedTarget=new LocalRealmReply("""{"ok":true,"onlinePlayers":777}"""))
        await using(var redirect=new LocalRealmReply("",302,extraHeader:"Location: "+new Uri(redirectedTarget.Origin,"health")+"\r\n")){
            await Reject(()=>Read(redirect),"redirect refused");
            must(!redirectedTarget.Seen.IsCompleted,"redirect not followed to second real listener");
        }
        await using(var oversize=new LocalRealmReply("",declaredLength:16*1024+1))
            await Reject(()=>Read(oversize),"oversized Content-Length refused");
        await using(var oversizeChunk=new LocalRealmReply(new string('x',17*1024),chunked:true))
            await Reject(()=>Read(oversizeChunk),"streamed/chunked oversized body refused");
        await using(var timeout=new LocalRealmReply("""{"ok":true,"onlinePlayers":0}""",delayed:true)){
            var pending=RealmStatusClient.ReadOriginAsync(timeout.Origin,TimeSpan.FromMilliseconds(450),CancellationToken.None);
            must(StatusOnly(await Header(timeout)),"timeout request was actually received");
            await Reject(()=>pending,"bounded status request timeout");
        }
        await using(var cancelled=new LocalRealmReply("""{"ok":true,"onlinePlayers":0}""",delayed:true)){
            using var cancel=new CancellationTokenSource();
            var pending=Read(cancelled,cancel.Token);
            await Header(cancelled);cancel.Cancel();
            await Reject(()=>pending,"explicit request cancellation");
        }
        await Reject(()=>RealmStatusClient.ReadOriginAsync(new Uri("http://not-authorized.example.invalid/"),FixtureTimeout,CancellationToken.None),
            "external HTTP refused before any network");
        await Reject(()=>RealmStatusClient.ReadOriginAsync(new Uri("https://test.example.invalid/somewhere?x=1"),FixtureTimeout,CancellationToken.None),
            "non-origin URI refused before network");
    }
    internal static int Run()
    {
        int checks=0;Exception? failure=null;
        void Must(bool value,string label){if(!value)throw new InvalidOperationException("fixture assertion: "+label);checks++;}
        try{
            var app=new Application{ShutdownMode=ShutdownMode.OnExplicitShutdown};
            var dispatcher=Dispatcher.CurrentDispatcher;var frame=new DispatcherFrame();
            dispatcher.BeginInvoke(new Action(async ()=>{
                MainWindow? window=null;
                try{
                    await Transport(Must);
                    window=new MainWindow();
                    await window.CheckRealmRefreshControls(Must);
                }catch(Exception e){failure=e;}
                finally{try{window?.Close();}catch{/* may already be closed */}frame.Continue=false;}
            }));
            Dispatcher.PushFrame(frame);
            if(failure!=null)throw failure;
            app.Shutdown();
            Must(LocalRealmReply.Active==0&&LocalRealmReply.Created>0,"all fixture loopback listeners stopped");
            Console.WriteLine($"PASS {checks} realm refresh checks; {LocalRealmReply.Created} real isolated loopback HTTP listeners closed; unshown WPF controls; no real account, external network or game.");
            return 0;
        }catch(Exception e){Console.Error.WriteLine(e is InvalidOperationException?e.Message:"Realm fixture failed: "+e.GetType().Name);return 1;}
    }
}

public partial class MainWindow
{
    internal async Task CheckRealmRefreshControls(Action<bool,string> must)
    {
        // No window.Show() and no actual user profile writes. Only synthetic
        // named realms mapped internally to dynamic loopback fixtures.
        var a=new Realm("A","127.0.0.1","本地 A");
        var b=new Realm("B","realm-b.example.invalid","本地 B",true);
        var c=new Realm("C","realm-c.example.invalid","本地 C");
        _catalog=new(1,[a,b,c]);
        _picking=true;RealmPicker.ItemsSource=_catalog.Realms;_picking=false;
        long now=1000;_realmClockFixture=()=>now;
        int requests=0;
        CancellationToken previousToken=CancellationToken.None;
        await using var slowA=new LocalRealmReply("""{"ok":true,"onlinePlayers":999,"maintenance":true,"notice":"STALE A","passwordChange":true}""",delayed:true);
        await using var fastB=new LocalRealmReply("""{"ok":true,"onlinePlayers":0,"maintenance":false,"notice":"B NEW","passwordChange":true}""");
        _realmFetchFixture=(host,ct)=>{
            requests++;
            if(host==a.Host)previousToken=ct;
            // Deliberately ignore cancellation in the slow fixture to simulate
            // a transport finishing after the UI's generation has changed.
            return RealmStatusClient.ReadOriginAsync(host==a.Host?slowA.Origin:fastB.Origin,
                RealmRefreshChecks.FixtureTimeout,host==a.Host?CancellationToken.None:ct);
        };
        Server.Text=a.Host;SyncRealm();
        must(ReferenceEquals(RealmPicker.SelectedItem,a)&&requests==0&&LiveCount.Text=="在线人数：待检测","initial selection does not connect");
        RefreshRealmBtn.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Button.ClickEvent));
        Task first=_realmUiRequestFixture??throw new InvalidOperationException("WPF refresh button did not start request");
        must(RealmRefreshChecks.StatusOnly(await RealmRefreshChecks.Header(slowA)),"actual WPF refresh button slow A GET");
        must(LiveCount.Text=="在线人数：检测中"&&RegionNotice.Text.Contains("本地 A")&&!ChangePasswordBtn.IsEnabled,
            "refreshing clears old/unknown capability");
        RealmPicker.SelectedItem=b;
        must(Server.Text==b.Host&&requests==2&&previousToken.IsCancellationRequested&&LiveCount.Text=="在线人数：检测中",
            "actual picker starts selected status and cancels previous request");
        must(RegionNotice.Text.Contains("维护中")&&RegionNotice.Text.Contains("本地 B"),"catalog maintenance and local notice preserved");
        await (_realmUiRequestFixture??throw new InvalidOperationException("WPF picker did not start request"));
        must(RealmRefreshChecks.StatusOnly(await RealmRefreshChecks.Header(fastB)),"actual WPF picker B GET");
        must(LiveCount.Text=="在线人数：0"&&RegionNotice.Text=="维护中 · 服务端公告：B NEW"&&!ChangePasswordBtn.IsEnabled,
            "explicit real 0 and local maintenance cannot be cleared remotely");
        slowA.Release();await first;
        must(LiveCount.Text=="在线人数：0"&&RegionNotice.Text=="维护中 · 服务端公告：B NEW",
            "late A success cannot replace selected B");

        await using var staleError=new LocalRealmReply("""{"ok":true}""",503,delayed:true);
        await using var freshC=new LocalRealmReply("""{"ok":true,"onlinePlayers":12,"maintenance":false,"notice":"C NOW","passwordChange":true}""");
        Server.Text=c.Host;
        _realmFetchFixture=(host,ct)=>{requests++;return RealmStatusClient.ReadOriginAsync(staleError.Origin,RealmRefreshChecks.FixtureTimeout,CancellationToken.None);};
        Task older=RefreshRealmAsync();await RealmRefreshChecks.Header(staleError);
        _realmFetchFixture=(host,ct)=>{requests++;return RealmStatusClient.ReadOriginAsync(freshC.Origin,RealmRefreshChecks.FixtureTimeout,ct);};
        await RefreshRealmAsync();
        must(LiveCount.Text=="在线人数：12"&&ChangePasswordBtn.IsEnabled&&RegionNotice.Text=="服务端公告：C NOW",
            "valid fresh selected realm state and password capability");
        staleError.Release();await older;
        must(LiveCount.Text=="在线人数：12"&&ChangePasswordBtn.IsEnabled,"old same-host failure cannot replace newer success");
        now+=29_999;ExpireRealmStatusIfDue();
        must(LiveCount.Text=="在线人数：12","still fresh before limit");
        now++;ExpireRealmStatusIfDue();
        must(LiveCount.Text=="在线人数：状态已过期"&&RegionNotice.Text.Contains("本地 C")&&!ChangePasswordBtn.IsEnabled,
            "expiry removes count/remote notice/capability, not zero");
        await using var unavailable=new LocalRealmReply("""{"ok":true,"onlinePlayers":0}""",503);
        _realmFetchFixture=(host,ct)=>RealmStatusClient.ReadOriginAsync(unavailable.Origin,RealmRefreshChecks.FixtureTimeout,ct);
        await RefreshRealmAsync();
        must(LiveCount.Text=="在线人数：检测失败"&&RegionNotice.Text.Contains("本地 C")&&!ChangePasswordBtn.IsEnabled,
            "current HTTP failure degrades rather than showing zero");
        await using var legacy=new LocalRealmReply("""{"ok":true,"notice":"legacy"}""");
        _realmFetchFixture=(host,ct)=>RealmStatusClient.ReadOriginAsync(legacy.Origin,RealmRefreshChecks.FixtureTimeout,ct);
        await RefreshRealmAsync();
        must(LiveCount.Text=="在线人数：服务端未提供"&&RegionNotice.Text=="服务端公告：legacy"&&!ChangePasswordBtn.IsEnabled,
            "legacy missing online/maintenance distinct from explicit zero");
        await using var maintenance=new LocalRealmReply("""{"ok":true,"onlinePlayers":5,"maintenance":true,"notice":"维护通知","passwordChange":true}""");
        _realmFetchFixture=(host,ct)=>RealmStatusClient.ReadOriginAsync(maintenance.Origin,RealmRefreshChecks.FixtureTimeout,ct);
        await RefreshRealmAsync();
        must(LiveCount.Text=="在线人数：5"&&RegionNotice.Text=="维护中 · 服务端公告：维护通知"&&!ChangePasswordBtn.IsEnabled,
            "actual server maintenance independently preserved");
        int before=requests;
        Server.Text="manual.example.invalid";
        must(RealmPicker.SelectedItem==null&&LiveCount.Text=="在线人数：待检测"&&requests==before,
            "manual address change clears stale facts without connecting");
        Server.Text="invalid://host";
        _realmFetchFixture=(host,ct)=>{requests++;throw new InvalidOperationException("invalid host must not reach transport");};
        await RefreshRealmAsync();
        must(requests==before&&LiveCount.Text=="在线人数：检测失败","invalid manual host rejects without I/O");
        Server.Text=c.Host;
        await using var lateClosed=new LocalRealmReply("""{"ok":true,"onlinePlayers":777}""",delayed:true);
        _realmFetchFixture=(host,ct)=>RealmStatusClient.ReadOriginAsync(lateClosed.Origin,RealmRefreshChecks.FixtureTimeout,CancellationToken.None);
        var closing=RefreshRealmAsync();await RealmRefreshChecks.Header(lateClosed);
        var beforeClose=LiveCount.Text;
        // A never-shown Window has no presentation source and does not arrange
        // its entire visual tree; measure the actual button itself instead.
        must(RefreshRealmBtn!=null&&(string)RefreshRealmBtn.Content=="刷新状态"&&RefreshRealmBtn.IsEnabled,
            "actual WPF refresh button instantiated and enabled");
        RefreshRealmBtn!.Measure(new Size(140,40));
        must(RefreshRealmBtn.DesiredSize.Width>0&&RefreshRealmBtn.DesiredSize.Width<=140,"unshown button direct measure");
        Close();lateClosed.Release();await closing;
        must(LiveCount.Text==beforeClose&&_realmClosed,"closing rejects late asynchronous response");
    }
}
