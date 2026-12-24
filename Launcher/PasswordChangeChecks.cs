using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;

namespace Elf;

internal static class PasswordChangeChecks
{
    const string Account="fixture-account";
    const string Old="fixture-old-secret";
    const string Next="fixture-new-strong-secret";
    const string Health="{\"ok\":true,\"maintenance\":false,\"passwordChange\":true}";
    const string ValidSuccess="{\"ok\":true,\"account\":\"fixture-account\",\"passwordChanged\":true,\"reloginRequired\":true,\"disconnectRequested\":1,\"disconnectPending\":false}";
    const string RawMarker="SERVER-RAW-PRIVATE-ERROR";
    static int checks;
    static void Must(bool condition,string label){if(!condition)throw new InvalidOperationException(label);checks++;}

    sealed class FixtureHandler:HttpMessageHandler
    {
        internal List<(string Method,string Uri)> Calls {get;}=new();
        internal bool ExactBody {get;private set;}
        internal string HealthBody=Health;
        internal HttpStatusCode Reply=HttpStatusCode.OK;
        internal string Body=ValidSuccess;
        internal bool FailHealth,FailPost;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken ct)
        {
            Calls.Add((request.Method.Method,request.RequestUri!.AbsoluteUri));
            if(request.Method==HttpMethod.Get)
            {
                if(FailHealth)throw new HttpRequestException("fixture health transport failure "+RawMarker);
                return Response(HttpStatusCode.OK,HealthBody);
            }
            if(request.Method!=HttpMethod.Post)throw new InvalidOperationException("Unexpected test method");
            using var doc=JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(ct));
            var r=doc.RootElement;
            var names=r.EnumerateObject().Select(x=>x.Name).OrderBy(x=>x,StringComparer.Ordinal).ToArray();
            ExactBody=names.SequenceEqual(new[]{"account","newPassword","oldPassword"})&&
                r.GetProperty("account").GetString()==Account&&r.GetProperty("oldPassword").GetString()==Old&&
                r.GetProperty("newPassword").GetString()==Next&&request.Content.Headers.ContentType?.MediaType=="application/json";
            if(FailPost)throw new HttpRequestException("fixture possible lost acknowledgement "+RawMarker);
            var result=Response(Reply,Body);
            if(Reply==HttpStatusCode.TemporaryRedirect)result.Headers.Location=new Uri("https://never-follow.invalid/");
            return result;
        }
        static HttpResponseMessage Response(HttpStatusCode status,string body)=>new(status){
            Content=new StringContent(body,Encoding.UTF8,"application/json")};
    }
    static PasswordChangeResult Call(FixtureHandler handler,string host="127.0.0.1",string old=Old,string next=Next,string confirm=Next)
    {
        using var hc=new HttpClient(handler){MaxResponseContentBufferSize=16384,Timeout=TimeSpan.FromSeconds(5)};
        return new PasswordChangeClient(hc).SubmitAsync(host,Account,old,next,confirm,CancellationToken.None).GetAwaiter().GetResult();
    }
    static string Error(string code,bool unknown=false)=>JsonSerializer.Serialize(new{ok=false,code,error=RawMarker,outcomeUnknown=unknown});
    static void CheckCase(HttpStatusCode code,string body,PasswordChangeKind expected)
    {
        var fixture=new FixtureHandler{Reply=code,Body=body};
        var res=Call(fixture);
        Must(res.Kind==expected,"unexpected status classification "+code+" expected "+expected);
        Must(fixture.Calls.Count==2&&fixture.Calls[0].Method=="GET"&&fixture.Calls[1].Method=="POST"&&fixture.ExactBody,
            "one capability check and one exact mutation invocation");
        Must(!res.Detail.Contains(RawMarker)&&!res.Detail.Contains(Old)&&!res.Detail.Contains(Next),"no raw response or credential text in result");
    }
    internal static int Run()
    {
        checks=0;
        try{
            using(var actual=PasswordChangeClient.ProductionHandler()){
                Must(!actual.AllowAutoRedirect&&!actual.UseProxy&&!actual.UseCookies&&actual.ServerCertificateCustomValidationCallback==null,
                    "production transport does not bypass TLS or follow redirects");
            }
            Must(LauncherPasswordPolicy.Valid(Account,Old,Next,Next),"strong local fixture accepted");
            Must(!LauncherPasswordPolicy.Valid(Account,Old,"12345678901234","12345678901234"),"15 minimum");
            Must(!LauncherPasswordPolicy.New(Account,Old,new string('a',64)+"b"),"64 maximum");
            Must(LauncherPasswordPolicy.New(Account,Old,new string('a',63)+"b"),"64 valid boundary");
            Must(!LauncherPasswordPolicy.New(Account,Old,new string('x',20)),"single repeated scalar rejected");
            Must(!LauncherPasswordPolicy.New(Account,Old,string.Concat(Enumerable.Repeat("😀",8))),"single repeated Unicode scalar rejected");
            Must(!LauncherPasswordPolicy.New(Account,Old,new string(' ',18)),"whitespace-only");
            Must(!LauncherPasswordPolicy.New(Account,Old,"a valid long pass\n"),"control disallowed");
            Must(!LauncherPasswordPolicy.New(Account,Old,"a valid long pass\u200b"),"format disallowed");
            Must(!LauncherPasswordPolicy.New(Account,Old,"a valid long pass\ud800"),"invalid surrogate disallowed");
            Must(LauncherPasswordPolicy.New(Account,Old,"valid  spaces 😀 pass"),"normal spacing and valid Unicode supported");
            Must(!LauncherPasswordPolicy.New(Account,Old,Old),"old password forbidden");
            Must(!LauncherPasswordPolicy.New("fixture-long-account",Old,"FIXTURE-LONG-ACCOUNT"),"account equality case insensitive");
            Must(!LauncherPasswordPolicy.Valid(Account,Old,Next,Next+"x"),"confirmation mismatch");
            var invalid=new FixtureHandler();
            Must(Call(invalid,confirm:Next+"x").Kind==PasswordChangeKind.InvalidInput&&invalid.Calls.Count==0,"local rejection did not request network");
            var external=new FixtureHandler();
            Must(Call(external,"test.example.invalid").Kind==PasswordChangeKind.Success&&external.ExactBody&&
                external.Calls.Select(x=>x.Uri).SequenceEqual(new[]{"https://test.example.invalid:5052/health","https://test.example.invalid:5052/auth/change-password"}),
                "remote origin is verified HTTPS shape and only two paths");
            var ipv4=new FixtureHandler();
            Must(Call(ipv4,"127.0.0.2").Kind==PasswordChangeKind.Success&&ipv4.Calls.All(x=>x.Uri.StartsWith("https://127.0.0.2:5052/")),"other loopback address still HTTPS");
            var local=new FixtureHandler();
            Must(Call(local).Kind==PasswordChangeKind.Success&&local.Calls.Select(x=>x.Uri).SequenceEqual(
                new[]{"http://127.0.0.1:5052/health","http://127.0.0.1:5052/auth/change-password"})&&local.ExactBody,"only literal local is cleartext");
            var invalidHost=new FixtureHandler();
            Must(Call(invalidHost,"http://foreign.invalid/path").Kind==PasswordChangeKind.NotSent&&invalidHost.Calls.Count==0,"reject non-host input");
            foreach(string health in new[]{
                "{\"ok\":true,\"maintenance\":false}", "{\"ok\":true,\"maintenance\":false,\"passwordChange\":false}",
                "{\"ok\":true,\"maintenance\":false,\"passwordChange\":\"true\"}", "{\"ok\":true,\"maintenance\":true,\"passwordChange\":true}",
                "{\"ok\":true,\"passwordChange\":true}"}){
                var f=new FixtureHandler{HealthBody=health};
                Must(Call(f).Kind==PasswordChangeKind.Unsupported&&f.Calls.Count==1&&f.Calls[0].Method=="GET","without current strict capability never POST");
            }
            var failedHealth=new FixtureHandler{FailHealth=true};
            Must(Call(failedHealth).Kind==PasswordChangeKind.NotSent&&failedHealth.Calls.Count==1,"health failure before mutation");
            var malformedHealth=new FixtureHandler{HealthBody="not-json"};
            Must(Call(malformedHealth).Kind==PasswordChangeKind.NotSent&&malformedHealth.Calls.Count==1,"bad health acknowledgement before mutation");
            CheckCase(HttpStatusCode.OK,ValidSuccess,PasswordChangeKind.Success);
            CheckCase(HttpStatusCode.BadRequest,Error("password_policy"),PasswordChangeKind.BadInput);
            CheckCase(HttpStatusCode.Unauthorized,Error("invalid_credentials"),PasswordChangeKind.InvalidCredentials);
            CheckCase((HttpStatusCode)429,Error("rate_limited"),PasswordChangeKind.RateLimited);
            CheckCase(HttpStatusCode.Conflict,Error("credential_conflict"),PasswordChangeKind.Conflict);
            CheckCase(HttpStatusCode.ServiceUnavailable,Error("maintenance"),PasswordChangeKind.Unavailable);
            CheckCase(HttpStatusCode.ServiceUnavailable,Error("service_unavailable"),PasswordChangeKind.Unavailable);
            CheckCase(HttpStatusCode.ServiceUnavailable,Error("outcome_unknown",true),PasswordChangeKind.Unknown);
            CheckCase(HttpStatusCode.ServiceUnavailable,"{\"ok\":false}",PasswordChangeKind.Unknown);
            CheckCase(HttpStatusCode.OK,ValidSuccess.Replace(Account,"other-fixture"),PasswordChangeKind.Unknown);
            CheckCase(HttpStatusCode.OK,"{\"ok\":true,\"passwordChanged\":true}",PasswordChangeKind.Unknown);
            CheckCase(HttpStatusCode.OK,ValidSuccess.Replace("\"disconnectRequested\":1","\"disconnectRequested\":\"1\""),PasswordChangeKind.Unknown);
            CheckCase(HttpStatusCode.TemporaryRedirect,Error("redirect"),PasswordChangeKind.Unknown);
            CheckCase(HttpStatusCode.OK,"not-json",PasswordChangeKind.Unknown);
            CheckCase(HttpStatusCode.NotFound,"{\"ok\":false,\"error\":\"not found\"}",PasswordChangeKind.Unsupported);
            var failedPost=new FixtureHandler{FailPost=true};
            Must(Call(failedPost).Kind==PasswordChangeKind.Unknown&&failedPost.Calls.Count==2,"lost acknowledgement does not retry");
            var offered=new RealmLive(0,false,null,true);
            Must(PasswordChangeClient.Available(offered,null)&&!PasswordChangeClient.Available(offered,new Realm("fixture","127.0.0.1","",true))&&
                !PasswordChangeClient.Available(new RealmLive(0,false,null),null),"UI live and local maintenance gate");
            var app=new Application{ShutdownMode=ShutdownMode.OnExplicitShutdown};
            using var uiHttp=new HttpClient(new FixtureHandler());
            var view=new PasswordChangeDialog("127.0.0.1",Account,new PasswordChangeClient(uiHttp));
            var window=new MainWindow();
            Must(view.CheckUnshownControls(),"unshown dialog has masked input, max length, clear behavior, deliberate button");
            Must(window.CheckPasswordChangeCapabilityControls(),"unshown main capability gate clears for host change and unresolved mutation");
            view.Measure(new Size(460,620));window.Measure(new Size(980,620));view.Close();window.Close();
            Console.WriteLine($"PASS {checks} launcher password-change policy, exact transport, classification and unshown controls; no real account, network or visible game/dialog.");
            return 0;
        }catch(Exception){Console.Error.WriteLine("Launcher password-change fixture failed at assertion "+(checks+1));return 1;}
    }
}
