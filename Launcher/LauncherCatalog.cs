using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Elf;

internal sealed record Realm(string Name, string Host, string Notice = "", bool Maintenance = false);
internal sealed record LauncherCatalog(int Version, Realm[] Realms, PatchPin? Patch = null, IntegrityPin? Integrity = null, NpkRepairPin? Repair = null, ClientLayoutPin? Layout = null)
{
    static readonly JsonSerializerOptions Strict = new() { PropertyNameCaseInsensitive = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, MaxDepth = 6 };
    internal static readonly Realm Local = new("本机测试", "127.0.0.1");
    internal static Uri AuthEndpoint(string host)
    {
        if (string.IsNullOrEmpty(host) || host.Length > 253 ||
            Uri.CheckHostName(host) is not (UriHostNameType.IPv4 or UriHostNameType.Dns) ||
            host.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '.' or '-')))
            throw new ArgumentException("只填域名或 IPv4，不带协议和端口。");
        return new UriBuilder(host == "127.0.0.1" ? "http" : "https", host, 5052).Uri;
    }
    internal static LauncherCatalog Load(string path)
    {
        if (!File.Exists(path)) return new(1, [Local]);
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (fs.Length > 65536) throw new InvalidDataException("区服清单过大。");
        // The catalog is the local issuer trust configuration. Reject duplicate
        // properties (including case variants) before using any repair/write pin.
        byte[] bytes=new byte[(int)fs.Length];fs.ReadExactly(bytes);
        int offset=bytes.AsSpan().StartsWith(new byte[]{0xEF,0xBB,0xBF})?3:0;
        using var document=JsonDocument.Parse(bytes.AsMemory(offset),new JsonDocumentOptions{MaxDepth=6});
        ClientAssetAudit.NoDuplicateKeys(document.RootElement);
        var data = document.RootElement.Deserialize<LauncherCatalog>(Strict);
        if(data?.Version != 1 || data.Realms is not {Length: >0 and <=32})
            throw new InvalidDataException("区服清单格式或数量不正确。");
        if(data.Patch is {} pin && (!Plain(pin.Label,48) || pin.Label.Length==0 || !TrustedPatch.IsHash(pin.ManifestSha256) || pin.Sequence<0))
            throw new InvalidDataException("可信补丁标识或摘要无效。");
        if(data.Integrity!=null&&!ClientAssetAudit.ValidPin(data.Integrity))
            throw new InvalidDataException("可信资源清单发行标识或摘要无效。");
        if(data.Repair!=null&&!NpkResourceRepair.ValidPin(data.Repair))
            throw new InvalidDataException("可信NPK修复发行标识或摘要无效。");
        if(data.Layout!=null&&!ClientLayoutAudit.ValidPin(data.Layout))
            throw new InvalidDataException("独立客户端布局清单发行标识或摘要无效。");
        var hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var realm in data.Realms)
        {
            if(realm == null || !Plain(realm.Name, 32) || realm.Name.Length == 0 ||
               !Plain(realm.Notice, 160) || !hosts.Add(realm.Host) || !names.Add(realm.Name))
                throw new InvalidDataException("区服名、地址或公告无效，或存在重复区服。");
            _ = AuthEndpoint(realm.Host);
        }
        return data;
    }
    internal static bool Plain(string? s, int max) =>
        s != null && s.Length <= max && !s.Any(char.IsControl) && !s.Any(c => char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format);
}
internal sealed record RealmPresentation(string Count,string Notice)
{
    // Recompose from current inputs each time; never reuse an earlier visual notice.
    internal static RealmPresentation Compose(Realm? local, RealmLive? live, bool unavailable=false)
    {
        string count = live != null ?
            (live.Players is int n ? "在线人数："+n : "在线人数：服务端未提供") :
            unavailable ? "在线人数：检测失败" : "在线人数：待检测";
        string notice = !string.IsNullOrWhiteSpace(live?.Notice) ? "服务端公告："+live.Notice :
            (!string.IsNullOrWhiteSpace(local?.Notice) ? "区服公告："+local!.Notice : "暂无本地区服公告");
        if (local?.Maintenance==true || live?.Maintenance==true) notice="维护中 · "+notice;
        return new(count,notice);
    }
    internal static RealmPresentation Compose(Realm? local,RealmLive? live,RealmStatusPhase phase){
        if(phase==RealmStatusPhase.Ready&&live!=null)return Compose(local,live);
        var fallback=Compose(local,null,phase==RealmStatusPhase.Failed);
        return phase switch{
            RealmStatusPhase.Refreshing=>fallback with {Count="在线人数：检测中"},
            RealmStatusPhase.Expired=>fallback with {Count="在线人数：状态已过期"},
            _=>fallback
        };
    }
}
internal sealed record RealmLive(int? Players, bool? Maintenance, string? Notice,bool? PasswordChange=null)
{
    internal static RealmLive Read(JsonElement data)
    {
        if(data.ValueKind != JsonValueKind.Object || !data.TryGetProperty("ok",out var ok) || ok.ValueKind != JsonValueKind.True)
            throw new InvalidDataException("服务端还未就绪。");
        var keys=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(var field in data.EnumerateObject())
            if(!keys.Add(field.Name))throw new InvalidDataException("区服状态字段重复。");
        int? count = data.TryGetProperty("onlinePlayers",out var p) && p.ValueKind == JsonValueKind.Number &&
            p.TryGetInt32(out var n) && n >= 0 ? n : null;
        bool? maintenance = data.TryGetProperty("maintenance",out var m) && m.ValueKind is JsonValueKind.True or JsonValueKind.False ? m.GetBoolean() : null;
        string? notice = data.TryGetProperty("notice",out var a) && a.ValueKind == JsonValueKind.String ? a.GetString() : null;
        bool? change=data.TryGetProperty("passwordChange",out var capability) && capability.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? capability.GetBoolean() : null;
        return new(count,maintenance,LauncherCatalog.Plain(notice,512) ? notice : null,change);
    }
}
