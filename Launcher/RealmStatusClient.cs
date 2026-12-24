using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Elf;

internal enum RealmStatusPhase {Pending,Refreshing,Ready,Failed,Expired}

// Independent, read-only status GET. No profile save, game/TCP handshake,
// account, password, MAC, token, cookie, proxy or automatic redirect.
internal static class RealmStatusClient
{
    const int MaxBody=16*1024;
    static readonly HttpClient Http=new(new HttpClientHandler{
        AllowAutoRedirect=false,UseProxy=false,UseCookies=false,UseDefaultCredentials=false,
        AutomaticDecompression=DecompressionMethods.None
    }){Timeout=Timeout.InfiniteTimeSpan,MaxResponseContentBufferSize=MaxBody};

    internal static Task<RealmLive> FetchAsync(string host,CancellationToken ct)
        =>ReadOriginAsync(LauncherCatalog.AuthEndpoint(host),TimeSpan.FromSeconds(6),ct);

    // The normal origin is fixed by AuthEndpoint. A test supplies an isolated
    // dynamic 127.0.0.1 origin; never follow a server-provided location.
    internal static async Task<RealmLive> ReadOriginAsync(Uri origin,TimeSpan timeout,CancellationToken ct)
    {
        if(!origin.IsAbsoluteUri||!string.IsNullOrEmpty(origin.UserInfo)||origin.AbsolutePath!="/"||
            !string.IsNullOrEmpty(origin.Query)||!string.IsNullOrEmpty(origin.Fragment)||
            (origin.Scheme!="https"&&!(origin.Scheme=="http"&&origin.Host=="127.0.0.1")))
            throw new ArgumentException("区服状态地址无效。");
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(timeout);
        using var request=new HttpRequestMessage(HttpMethod.Get,new Uri(origin,"health"));
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.CacheControl=new CacheControlHeaderValue{NoCache=true,NoStore=true};
        using var response=await Http.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,deadline.Token).ConfigureAwait(false);
        if(response.StatusCode!=HttpStatusCode.OK)throw new InvalidDataException("服务端状态暂不可用。");
        if(response.Content.Headers.ContentLength is long length&&(length<2||length>MaxBody))
            throw new InvalidDataException("区服状态响应大小无效。");
        using var stream=await response.Content.ReadAsStreamAsync(deadline.Token).ConfigureAwait(false);
        using var body=new MemoryStream();
        byte[] buffer=new byte[4096];
        while(true){
            int n=await stream.ReadAsync(buffer.AsMemory(),deadline.Token).ConfigureAwait(false);
            if(n==0)break;
            if(body.Length+n>MaxBody)throw new InvalidDataException("区服状态响应超限。");
            body.Write(buffer,0,n);
        }
        deadline.Token.ThrowIfCancellationRequested();
        using var doc=JsonDocument.Parse(body.ToArray(),new JsonDocumentOptions{MaxDepth=6});
        return RealmLive.Read(doc.RootElement);
    }
}
