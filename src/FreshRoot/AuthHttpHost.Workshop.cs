using System;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
namespace FreshRoot;

public sealed partial class AuthHttpHost
{
    private async Task WorkshopRequestAsync(Stream stream,string method,byte[] body,CancellationToken ct)
    {
        if(method=="GET")
        {
            using var page=typeof(AuthHttpHost).Assembly.GetManifestResourceStream("FreshRoot.workshop.html")!;
            string headers="HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n"+
                "Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n"+
                $"Content-Length: {page.Length}\r\nConnection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(headers),ct);
            await page.CopyToAsync(stream,ct);
            return;
        }
        var (account,password,_,error)=ParseCredentials(body);
        AccountRow? grant=null;
        try { if(method=="POST"&&error==null)grant=_store.VerifyCredential(account,password); }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or Npgsql.NpgsqlException or TimeoutException)
        { await WriteJsonAsync(stream,503,new {ok=false,error="Credential storage unavailable"},ct);return; }
        if(grant==null)
        { await WriteJsonAsync(stream,401,new {ok=false,error="Invalid credentials or account unavailable"},ct);return; }
        try
        {
            using var json=JsonDocument.Parse(body);
            var p=json.RootElement;
            string module=p.GetProperty("module").GetString()??"";
            object result;
            if(module=="characters")
                result=await _game!.ReadAuthenticatedCharactersAsync(account,grant.CredentialRevision);
            else if(module is "workshop" or "guild")
                result=await _game!.WorkshopAsync(module,p.GetProperty("characterId").GetInt32(),p,account,grant.CredentialRevision);
            else throw new InvalidDataException("不支持该操作");
            await WriteJsonAsync(stream,200,new{ok=true,result},ct);
        }
        catch(Exception ex)
        {
            string message=ex is InvalidDataException || ex.GetType()==typeof(InvalidOperationException) ? ex.Message : "操作失败，请核对参数";
            await WriteJsonAsync(stream,400,new{ok=false,error=message},ct);
        }
    }
}
