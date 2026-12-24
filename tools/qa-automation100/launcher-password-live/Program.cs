using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FreshRoot;

static class VerifyLauncherPasswordLive
{
    const BindingFlags Hidden = BindingFlags.Static | BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public;
    static readonly Uri Origin = new("http://127.0.0.1:5052");
    static readonly Assembly Launcher = typeof(Elf.MainWindow).Assembly;
    static readonly Type Client = Launcher.GetType("Elf.PasswordChangeClient", true)!;
    static int checks;
    static void Check(bool ok, string label)
    {
        if (!ok) { Console.WriteLine("FAIL " + label); throw new InvalidOperationException("Regression assertion failed"); }
        Console.WriteLine("PASS " + label); checks++;
    }
    static string Sha(Assembly a)
    {
        using var stream = File.OpenRead(a.Location);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }
    static bool TargetListener() => IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(
        x => x.Port == AuthHttpHost.Port && (x.Address.Equals(IPAddress.Loopback) ||
        x.Address.Equals(IPAddress.Any) || x.Address.Equals(IPAddress.IPv6Any) ||
        x.Address.IsIPv4MappedToIPv6 && x.Address.MapToIPv4().Equals(IPAddress.Loopback)));

    // A real production HTTP handler. The wrapper counts application-level calls,
    // and can discard exactly one ACTUAL accepted response after the server replied.
    sealed class ObserveTransport(HttpMessageHandler inner, bool loseResponse) : DelegatingHandler(inner)
    {
        internal int Health, Mutations, Other, Dropped;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken ct)
        {
            var url=request.RequestUri;
            if (url==null || url.Scheme!="http" || url.Host!="127.0.0.1" || url.Port!=5052 ||
                url.Query.Length!=0 || url.Fragment.Length!=0)
                throw new InvalidOperationException("Only the owned fixture endpoint is permitted");
            if (request.Method==HttpMethod.Get && url.AbsolutePath=="/health") Health++;
            else if(request.Method==HttpMethod.Post && url.AbsolutePath=="/auth/change-password") Mutations++;
            else Other++;
            var reply=await base.SendAsync(request,ct).ConfigureAwait(false);
            if (loseResponse && request.Method==HttpMethod.Post && url.AbsolutePath=="/auth/change-password")
            {
                using(reply)
                {
                    // An actual successful server response was received but is lost
                    // at the transport boundary before the production client sees it.
                    if(reply.StatusCode==HttpStatusCode.OK)
                    {
                        using var body=JsonDocument.Parse(await reply.Content.ReadAsByteArrayAsync(ct));
                        if(body.RootElement.GetProperty("ok").GetBoolean() &&
                            body.RootElement.GetProperty("passwordChanged").GetBoolean())
                            Dropped++;
                    }
                }
                throw new HttpRequestException("synthetic acknowledged-response loss");
            }
            return reply;
        }
    }
    static HttpClientHandler Handler()=>(HttpClientHandler)Client.GetMethod("ProductionHandler",Hidden)!.Invoke(null,null)!;
    static HttpClient ProductionHttp()=>(HttpClient)Client.GetMethod("ProductionHttp",Hidden)!.Invoke(null,null)!;
    static async Task<string> Change(HttpClient http,string account,string oldPassword,string newPassword,CancellationToken ct)
    {
        // Invoke the exact built DnfBridge implementation, not a copy/reimplementation.
        object instance=Activator.CreateInstance(Client,Hidden,null,[http],null)!;
        var task=(Task)Client.GetMethod("SubmitAsync",Hidden)!.Invoke(instance,
            ["127.0.0.1",account,oldPassword,newPassword,newPassword,ct])!;
        await task;
        object result=task.GetType().GetProperty("Result")!.GetValue(task)!;
        return result.GetType().GetProperty("Kind",Hidden)!.GetValue(result)!.ToString()!;
    }
    static async Task<bool> Auth(HttpClient http,string path,string account,string password,int expected,CancellationToken ct)
    {
        // FreshRoot's existing small HTTP reader expects an explicit Content-Length;
        // send the same bounded JSON body style as the production launcher.
        byte[] bytes=JsonSerializer.SerializeToUtf8Bytes(new{account,password,mac="0200000000A1"});
        try
        {
            using var content=new ByteArrayContent(bytes);
            content.Headers.ContentType=new MediaTypeHeaderValue("application/json"){CharSet="utf-8"};
            using var response=await http.PostAsync(new Uri(Origin,path),content,ct);
            using var body=JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
            if((int)response.StatusCode!=expected) Console.WriteLine("Observed auth status "+(int)response.StatusCode+"; expected "+expected);
            return (int)response.StatusCode==expected && body.RootElement.GetProperty("ok").GetBoolean()==(expected==200);
        }
        finally{CryptographicOperations.ZeroMemory(bytes);}
    }
    static bool Audit(string root,string account,int revision,int changed)
    {
        using var db=JsonDocument.Parse(File.ReadAllText(Path.Combine(root,"state","store.json")));
        var row=db.RootElement.GetProperty("Accounts").EnumerateArray().Single();
        var audits=db.RootElement.GetProperty("CredentialAudits").EnumerateArray().ToArray();
        return row.GetProperty("Id").GetString()==account &&
            row.GetProperty("CredentialRevision").GetInt64()==revision &&
            audits.Length==changed && audits.Select((a,i)=>a.GetProperty("AccountId").GetString()==account &&
                a.GetProperty("Revision").GetInt64()==2+i &&
                a.GetProperty("Reason").GetString()=="credential-change:self").All(x=>x);
    }
    static async Task<int> Main(string[] args)
    {
        // Refuse a naked invocation, ambient database mode, TLS override, or occupied endpoint.
        if (!args.SequenceEqual(new[]{"--allow-fixed-loopback"}) ||
            Environment.GetEnvironmentVariable("ELF_STORE")!="file" ||
            Environment.GetEnvironmentVariable("ELF_TLS")!="0" ||
            Environment.GetEnvironmentVariable("CREDENTIALS_DIRECTORY")!=null ||
            Environment.GetEnvironmentVariable("ELF_TLS_DIR")!=null)
        {Console.WriteLine("BLOCKED require explicit isolated file-only loopback environment"); return 2;}
        if(TargetListener()){Console.WriteLine("BLOCKED 5052 already listening; no service stopped");return 2;}
        try
        {
            using var probe=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);
            probe.ExclusiveAddressUse=true; probe.Bind(new IPEndPoint(IPAddress.Loopback,5052));
        }
        catch(SocketException){Console.WriteLine("BLOCKED 5052 not exclusively available; no service stopped");return 2;}
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        var root=Directory.CreateTempSubdirectory("launcher-v4-password-live-");
        var tempParent=Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar,Path.AltDirectorySeparatorChar);
        string account="qa"+Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();
        string oldPassword="A1-"+Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        string newPassword="B2-"+Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        string finalPassword="C3-"+Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        AuthHttpHost? host=null;Task? loop=null;
        using var stop=new CancellationTokenSource();
        using var budget=new CancellationTokenSource(TimeSpan.FromSeconds(50));
        bool failed=false;
        try
        {
            Console.WriteLine("DnfBridge.dll SHA256="+Sha(Launcher));
            Console.WriteLine("FreshRoot.dll SHA256="+Sha(typeof(AuthHttpHost).Assembly));
            var cfg=new AppConfig{NewAccountCera=0};
            var log=new FileLog(root.FullName);
            var store=new CharStore(cfg,log,root.FullName);
            Check(store.Backend=="file-fallback","new isolated file store");
            var pending=new AuthPending();
            var game=new GameServer(cfg,store,log,pending,null,new ChannelHandoff(log));
            var candidate=new AuthHttpHost(store,log,pending,game);
            // Never stop an unrelated process. If the actual public Bind loses a race,
            // this test cannot contact the endpoint and reports failure/blocked.
            if(TargetListener()) throw new InvalidOperationException("FAIL endpoint occupied before bind");
            candidate.Bind(IPAddress.Loopback); host=candidate;
            loop=host.RunAsync(stop.Token);
            Check(TargetListener(),"real FreshRoot auth listener bound");
            using var http=ProductionHttp();
            var ct=budget.Token;
            using(var response=await http.GetAsync(new Uri(Origin,"/health"),ct))
            using(var body=JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct)))
                Check(response.StatusCode==HttpStatusCode.OK && body.RootElement.GetProperty("ok").GetBoolean() &&
                    body.RootElement.GetProperty("passwordChange").GetBoolean() &&
                    !body.RootElement.GetProperty("maintenance").GetBoolean(),"real health advertises password change");
            Check(await Auth(http,"/auth/register",account,oldPassword,200,ct),"ordinary disposable registration");
            Check(await Auth(http,"/auth/register",account,oldPassword,409,ct),"duplicate registration rejected");
            Check(await Auth(http,"/auth/login",account,oldPassword,200,ct),"ordinary old password verified");
            Check(Audit(root.FullName,account,1,0),"initial revision and no audit");

            using var observed=new ObserveTransport(Handler(),false);
            using var actual=new HttpClient(observed){Timeout=TimeSpan.FromSeconds(10),MaxResponseContentBufferSize=16384};
            Check(await Change(actual,account,oldPassword,newPassword,ct)=="Success","production client accepts actual change acknowledgement");
            Check(observed.Health==1 && observed.Mutations==1 && observed.Other==0,"one health and one mutation; no automatic login");
            Check(await Auth(http,"/auth/login",account,oldPassword,401,ct),"old password rejected after change");
            Check(await Auth(http,"/auth/login",account,newPassword,200,ct),"new password verified by ordinary login");
            Check(Audit(root.FullName,account,2,1),"exactly one committed credential revision and audit");
            Check(await Change(actual,account,oldPassword,newPassword,ct)=="InvalidCredentials","stale old password cannot repeat change");
            Check(observed.Health==2 && observed.Mutations==2 && observed.Other==0 && Audit(root.FullName,account,2,1),
                "rejected stale request adds no audit and causes no retry");

            using var lost=new ObserveTransport(Handler(),true);
            using var unreliable=new HttpClient(lost){Timeout=TimeSpan.FromSeconds(10),MaxResponseContentBufferSize=16384};
            Check(await Change(unreliable,account,newPassword,finalPassword,ct)=="Unknown","actual accepted response loss classified unknown");
            Check(lost.Dropped==1 && lost.Health==1 && lost.Mutations==1 && lost.Other==0,"unknown outcome single mutation without automatic retry or login");
            Check(await Auth(http,"/auth/login",account,newPassword,401,ct),"manual ordinary login rejects prior password after lost reply");
            Check(await Auth(http,"/auth/login",account,finalPassword,200,ct),"manual ordinary login confirms changed password after lost reply");
            Check(Audit(root.FullName,account,3,2),"exactly two committed revisions and audits after lost reply");
            var reopened=new CharStore(cfg,log,root.FullName);
            Check(reopened.CheckLogin(account,finalPassword) && !reopened.CheckLogin(account,oldPassword) &&
                !reopened.CheckLogin(account,newPassword),"reopened private store retains final authenticated password");
            bool noSecret=true;
            foreach(string path in Directory.EnumerateFiles(root.FullName,"*",SearchOption.AllDirectories))
            {
                string data=File.ReadAllText(path);
                noSecret &= !data.Contains(oldPassword,StringComparison.Ordinal) &&
                    !data.Contains(newPassword,StringComparison.Ordinal) && !data.Contains(finalPassword,StringComparison.Ordinal);
            }
            Check(noSecret,"private fixture files and logs contain no plaintext passwords");
        }
        catch(Exception e){Console.WriteLine("FAIL live password regression "+e.GetType().Name);failed=true;}
        finally
        {
            stop.Cancel();host?.Stop();
            if(loop!=null)try{await loop.WaitAsync(TimeSpan.FromSeconds(5));}catch(Exception){failed=true;}
            try{if(host!=null)Check(!TargetListener(),"owned auth listener released");}
            catch(Exception){failed=true;}
            // Independently clean the isolated store even when listener verification failed.
            try
            {
                var resolved=Path.GetFullPath(root.FullName);
                if(Directory.GetParent(resolved)?.FullName.TrimEnd(Path.DirectorySeparatorChar,Path.AltDirectorySeparatorChar)!=tempParent ||
                    !root.Name.StartsWith("launcher-v4-password-live-",StringComparison.Ordinal) ||
                    root.Attributes.HasFlag(FileAttributes.ReparsePoint))
                    throw new IOException("Unsafe fixture cleanup path");
                Directory.Delete(resolved,true);
                Check(!Directory.Exists(resolved),"disposable account store and logs removed");
            }catch(Exception){Console.WriteLine("FAIL owned fixture cleanup");failed=true;}
        }
        if(failed)return 1;
        Console.WriteLine($"PASS {checks} actual Launcher/FreshRoot loopback password checks; file fixture removed; no GUI or real account.");
        return 0;
    }
}
