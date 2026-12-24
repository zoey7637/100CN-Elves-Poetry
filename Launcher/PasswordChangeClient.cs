using System;
using System.Buffers;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Elf;

internal enum PasswordChangeKind
{
    InvalidInput, NotSent, Unsupported, Success, BadInput, InvalidCredentials,
    RateLimited, Conflict, Unavailable, Unknown
}

internal sealed record PasswordChangeResult(PasswordChangeKind Kind,string Title,string Detail)
{
    internal static PasswordChangeResult Of(PasswordChangeKind kind)=>kind switch{
        PasswordChangeKind.InvalidInput=>new(kind,"未发送改密请求","请核对账号、旧密码、新密码及两次新密码一致性。"),
        PasswordChangeKind.NotSent=>new(kind,"未发送改密请求","未能重新确认连接及健康状态。请检查服务器、证书或网络，重新检测后再决定。"),
        PasswordChangeKind.Unsupported=>new(kind,"当前区服不能自助改密","未确认服务器提供此功能，或服务器正在维护。不会尝试旧接口或自动重试。"),
        PasswordChangeKind.Success=>new(kind,"密码已修改","服务器确认修改成功；请返回正常登录界面，使用新密码重新登录。不会自动登录或启动游戏。"),
        PasswordChangeKind.BadInput=>new(kind,"改密未受理","服务端未接受输入，请检查新密码规则。不会自动重试。"),
        PasswordChangeKind.InvalidCredentials=>new(kind,"改密未获认证","账号或旧密码不正确，或账号当前不可用。不会区分账号是否存在。"),
        PasswordChangeKind.RateLimited=>new(kind,"请求过于频繁","已收到服务器限流回复。请等待，确认当前状态后再自行决定，不自动重试。"),
        PasswordChangeKind.Conflict=>new(kind,"凭证已变化，改密冲突","本次请求未完成。请先通过正常登录核实当前凭证，不自动重试。"),
        PasswordChangeKind.Unavailable=>new(kind,"改密服务暂不可用","服务器明确回复维护、忙或凭证存储不可用。请稍后正常登录核实，再自行决定。"),
        _=>new(PasswordChangeKind.Unknown,"改密结果未知","本次修改可能已经提交。不要再次发送改密请求；请只用正常登录核实新密码是否生效。若仍无法确认，联系本服管理员。")
    };
}

internal static class LauncherPasswordPolicy
{
    internal static bool Account(string? value)=>value is {Length:>=1 and <=30} && value.All(c=>c>='!'&&c<='~');
    internal static bool Old(string? value)=>value is {Length:>=1 and <=64};
    internal static bool New(string account,string old,string? value)
    {
        if(value is not {Length:>=15 and <=64} || string.IsNullOrWhiteSpace(value) ||
            value.Equals(old,StringComparison.Ordinal) || value.Equals(account,StringComparison.OrdinalIgnoreCase))return false;
        ReadOnlySpan<char> text=value.AsSpan();int first=-1;bool varied=false;
        while(!text.IsEmpty){
            if(Rune.DecodeFromUtf16(text,out var rune,out int used)!=OperationStatus.Done)return false;
            if(Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format)return false;
            if(first<0)first=rune.Value;else if(first!=rune.Value)varied=true;
            text=text[used..];
        }
        return varied;
    }
    internal static bool Valid(string account,string old,string next,string confirm)=>
        Account(account)&&Old(old)&&New(account,old,next)&&string.Equals(next,confirm,StringComparison.Ordinal);
}

internal sealed class PasswordChangeClient
{
    private readonly HttpClient http;
    internal PasswordChangeClient(HttpClient client)=>http=client;
    internal static HttpClientHandler ProductionHandler()=>new(){
        AllowAutoRedirect=false,UseProxy=false,UseCookies=false
        // Do not provide a custom ServerCertificateCustomValidationCallback.
    };
    internal static HttpClient ProductionHttp()=>new(ProductionHandler()){
        Timeout=TimeSpan.FromSeconds(10),MaxResponseContentBufferSize=16384};
    internal static bool Available(RealmLive? live,Realm? realm)=>
        live?.PasswordChange==true && live.Maintenance==false && realm?.Maintenance!=true;

    private static bool True(JsonElement root,string key)=>root.ValueKind==JsonValueKind.Object &&
        root.TryGetProperty(key,out var value)&&value.ValueKind==JsonValueKind.True;
    private static bool False(JsonElement root,string key)=>root.ValueKind==JsonValueKind.Object &&
        root.TryGetProperty(key,out var value)&&value.ValueKind==JsonValueKind.False;
    private static string? String(JsonElement root,string key)=>root.ValueKind==JsonValueKind.Object &&
        root.TryGetProperty(key,out var value)&&value.ValueKind==JsonValueKind.String ?value.GetString():null;
    internal static PasswordChangeKind Classify(HttpStatusCode status,JsonElement root,string account)
    {
        // Never display raw server fields: an untrusted or malfunctioning server could echo credentials.
        if(True(root,"outcomeUnknown")||String(root,"code")=="outcome_unknown")return PasswordChangeKind.Unknown;
        if(status==HttpStatusCode.OK){
            if(True(root,"ok")&&string.Equals(String(root,"account"),account,StringComparison.Ordinal)&&
               True(root,"passwordChanged")&&True(root,"reloginRequired")&&
               root.TryGetProperty("disconnectRequested",out var count)&&count.ValueKind==JsonValueKind.Number&&count.TryGetInt32(out var n)&&n>=0&&
               (True(root,"disconnectPending")||False(root,"disconnectPending")))
                return PasswordChangeKind.Success;
            return PasswordChangeKind.Unknown;
        }
        // Status alone does not imply rejection if a proxy returned HTML/malformed JSON.
        if(!False(root,"ok"))return PasswordChangeKind.Unknown;
        var code=String(root,"code");
        return ((int)status,code) switch{
            (400,"bad_input" or "password_policy")=>PasswordChangeKind.BadInput,
            (401,"invalid_credentials")=>PasswordChangeKind.InvalidCredentials,
            (409,"credential_conflict")=>PasswordChangeKind.Conflict,
            (429,"rate_limited")=>PasswordChangeKind.RateLimited,
            (503,"maintenance" or "service_unavailable") when False(root,"outcomeUnknown")=>PasswordChangeKind.Unavailable,
            (404,_)=>PasswordChangeKind.Unsupported,
            _=>PasswordChangeKind.Unknown
        };
    }

    internal async Task<PasswordChangeResult> SubmitAsync(string host,string account,string oldPassword,string newPassword,string confirmation,
        CancellationToken token)
    {
        if(!LauncherPasswordPolicy.Valid(account,oldPassword,newPassword,confirmation))
            return PasswordChangeResult.Of(PasswordChangeKind.InvalidInput);
        Uri origin;
        try {origin=LauncherCatalog.AuthEndpoint(host);}
        catch(ArgumentException){return PasswordChangeResult.Of(PasswordChangeKind.NotSent);}
        // Fail closed. Only the exact literal loopback is allowed cleartext,
        // and every other accepted host is constructed as HTTPS via AuthEndpoint.
        if(origin.Scheme!="https"&&!(origin.Scheme=="http"&&origin.Host=="127.0.0.1"))
            return PasswordChangeResult.Of(PasswordChangeKind.NotSent);
        try {
            using var health=await http.GetAsync(new Uri(origin,"/health"),token).ConfigureAwait(false);
            if(health.StatusCode!=HttpStatusCode.OK)return PasswordChangeResult.Of(PasswordChangeKind.NotSent);
            using var doc=JsonDocument.Parse(await health.Content.ReadAsByteArrayAsync(token).ConfigureAwait(false),
                new JsonDocumentOptions{MaxDepth=8});
            if(!Available(RealmLive.Read(doc.RootElement),null))
                return PasswordChangeResult.Of(PasswordChangeKind.Unsupported);
            if(token.IsCancellationRequested)return PasswordChangeResult.Of(PasswordChangeKind.NotSent);
        } catch(Exception) {
            // No mutation has been attempted. Do not surface a potentially sensitive exception.
            return PasswordChangeResult.Of(PasswordChangeKind.NotSent);
        }
        byte[]? json=null;
        try{
            // Serialize only the backend's three fields. Confirmation is a local UI check only.
            json=JsonSerializer.SerializeToUtf8Bytes(new{account,oldPassword,newPassword});
            if(token.IsCancellationRequested)return PasswordChangeResult.Of(PasswordChangeKind.NotSent);
            using var request=new HttpRequestMessage(HttpMethod.Post,new Uri(origin,"/auth/change-password"));
            using var content=new ByteArrayContent(json);
            content.Headers.ContentType=new MediaTypeHeaderValue("application/json"){CharSet="utf-8"};
            request.Content=content;
            // Exactly one application-level mutation attempt; no retry, pre-login, redirect or automatic login.
            using var response=await http.SendAsync(request,HttpCompletionOption.ResponseContentRead,token).ConfigureAwait(false);
            using var result=JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(token).ConfigureAwait(false),
                new JsonDocumentOptions{MaxDepth=8});
            return PasswordChangeResult.Of(Classify(response.StatusCode,result.RootElement,account));
        }catch(Exception){
            // Once sending may have begun, even EOF/cancellation/malformed acknowledgement is unknown.
            // Never retry or infer unchanged credentials.
            return PasswordChangeResult.Of(PasswordChangeKind.Unknown);
        }finally{
            if(json!=null)CryptographicOperations.ZeroMemory(json);
        }
    }
}
