using System;
using System.Buffers;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace FreshRoot;

internal sealed class CredentialConflictException : Exception { }
internal sealed class CredentialBusyException : Exception { }

internal static class PasswordChangePolicy
{
    internal static bool ValidAccount(string? account)=>
        account is {Length:>=1 and <=30} && account.All(c=>c>='!'&&c<='~');

    internal static bool ValidOld(string? password)=>password is {Length:>=1 and <=64};

    internal static bool ValidNew(string account,string oldPassword,string? password)
    {
        if (password is not {Length:>=15 and <=64} || string.IsNullOrWhiteSpace(password) ||
            string.Equals(password,oldPassword,StringComparison.Ordinal) ||
            string.Equals(password,account,StringComparison.OrdinalIgnoreCase))return false;
        ReadOnlySpan<char> remaining=password.AsSpan();
        int kinds=0;int first=-1;
        while(!remaining.IsEmpty)
        {
            if(Rune.DecodeFromUtf16(remaining,out Rune rune,out int used)!=OperationStatus.Done)return false;
            var ct=Rune.GetUnicodeCategory(rune);
            if(ct is UnicodeCategory.Control or UnicodeCategory.Format)return false;
            if(first<0){first=rune.Value;kinds=1;}else if(rune.Value!=first)kinds=2;
            remaining=remaining[used..];
        }
        return kinds>=2; // reject a single repeated scalar
    }
}

// A bounded, per-account monotonic 60-second attempt window. IP/global auth
// throttling still applies before this gate, including malformed requests.
internal sealed class PasswordChangeLimiter
{
    private readonly TimeProvider clock;
    private readonly object gate=new();
    private readonly Dictionary<string,(int Attempts,long Start)> attempts=new(StringComparer.Ordinal);
    private static readonly TimeSpan Window=TimeSpan.FromMinutes(1);
    internal PasswordChangeLimiter(TimeProvider clock)=>this.clock=clock;
    internal bool Allow(string account)
    {
        lock(gate)
        {
            long now=clock.GetTimestamp();
            bool expired(long start)=>clock.GetElapsedTime(start,now)>=Window;
            if(!attempts.TryGetValue(account,out var item)||expired(item.Start))
            {
                if(attempts.Count>=4096)
                {
                    foreach(string key in attempts.Where(x=>expired(x.Value.Start)).Select(x=>x.Key).ToArray())attempts.Remove(key);
                    if(attempts.Count>=4096)return false;
                }
                item=(0,now);
            }
            if(item.Attempts>=5)return false;
            attempts[account]=(item.Attempts+1,item.Start);
            return true;
        }
    }
}

public sealed partial class AuthHttpHost
{
    private readonly PasswordChangeLimiter passwordChanges=new(TimeProvider.System);

    private static object PasswordFailure(string code,string error,bool outcomeUnknown=false)=>
        new {ok=false,code,error,outcomeUnknown};

    private static (string Account,string Old,string New)? ParsePasswordChange(byte[] body)
    {
        try
        {
            using var doc=JsonDocument.Parse(body);
            var root=doc.RootElement;
            if(root.ValueKind!=JsonValueKind.Object)return null;
            var names=root.EnumerateObject().Select(p=>p.Name).ToArray();
            if(names.Length!=3||!new HashSet<string>(names,StringComparer.Ordinal).SetEquals(new[]{"account","oldPassword","newPassword"}))return null;
            if(root.GetProperty("account").ValueKind!=JsonValueKind.String || root.GetProperty("oldPassword").ValueKind!=JsonValueKind.String ||
                root.GetProperty("newPassword").ValueKind!=JsonValueKind.String)return null;
            string account=root.GetProperty("account").GetString()??"";
            string previous=root.GetProperty("oldPassword").GetString()??"";
            string next=root.GetProperty("newPassword").GetString()??"";
            if(!PasswordChangePolicy.ValidAccount(account) || !PasswordChangePolicy.ValidOld(previous))return null;
            return (account,previous,next);
        }
        catch(JsonException){return null;}
        catch(InvalidOperationException){return null;}
    }

    private async Task ChangePasswordRequestAsync(Stream stream,byte[] body,CancellationToken ct)
    {
        var input=ParsePasswordChange(body);
        if(input==null)
        {
            await WriteJsonAsync(stream,400,PasswordFailure("bad_input","Invalid password-change request."),ct);return;
        }
        var (account,oldPassword,newPassword)=input.Value;
        if(!passwordChanges.Allow(account))
        {
            await WriteJsonAsync(stream,429,PasswordFailure("rate_limited","Too many password-change attempts; wait and try again."),ct);return;
        }
        if(!PasswordChangePolicy.ValidNew(account,oldPassword,newPassword))
        {
            await WriteJsonAsync(stream,400,PasswordFailure("password_policy","New password must contain 15–64 characters, differ from the old password and account, and avoid controls or repeated single characters."),ct);return;
        }

        CharStore.PreparedPasswordChange? proof;
        try { proof=_store.PreparePasswordChange(account,oldPassword,newPassword); }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or Npgsql.NpgsqlException or TimeoutException)
        {
            _log.Write("Password change credential verification unavailable.");
            await WriteJsonAsync(stream,503,PasswordFailure("service_unavailable","Credential storage unavailable."),ct);return;
        }
        if(proof==null)
        {
            await WriteJsonAsync(stream,401,PasswordFailure("invalid_credentials","Invalid credentials or account unavailable."),ct);return;
        }

        (int Requested,bool Pending) result;
        try { result=await _game!.ChangePasswordAsync(proof,ct); }
        catch(CredentialConflictException)
        { await WriteJsonAsync(stream,409,PasswordFailure("credential_conflict","Account credentials changed; authenticate again."),ct);return; }
        catch(CredentialBusyException)
        { await WriteJsonAsync(stream,503,PasswordFailure("service_unavailable","Server busy; try again later."),ct);return; }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or Npgsql.NpgsqlException or TimeoutException or OverflowException)
        {
            // PG commit may have failed after durable success. Do not imply
            // rollback or encourage retry using stale credentials.
            _log.Write("Password change outcome unavailable; verify with a normal login.");
            await WriteJsonAsync(stream,503,PasswordFailure("outcome_unknown","Password change outcome unknown; verify with a normal login.",true),ct);
            return;
        }
        // If this reply is lost, close the connection; never send a second HTTP
        // status or issue a login ticket. The client verifies a normal login.
        await WriteJsonAsync(stream,200,new {ok=true,account,passwordChanged=true,reloginRequired=true,
            disconnectRequested=result.Requested,disconnectPending=result.Pending},ct);
    }
}
