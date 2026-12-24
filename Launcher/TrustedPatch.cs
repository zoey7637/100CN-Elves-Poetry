using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Elf;

internal sealed record PatchPin(string Label,string ManifestSha256,int Sequence=0);
internal sealed record PatchFile(string Path,long Length,string Sha256,string? FromSha256);
internal sealed record PatchManifest(int Format,string Version,PatchFile[] Files,int Sequence=0,int BaseSequence=0,string? BaseManifestSha256=null);
internal sealed record PatchReceipt(int Format,int Sequence,string Version,string ManifestSha256);
internal sealed record PatchPreview(string Version,int Sequence,int? InstalledSequence,int Files,int ChangedFiles,long ChangedBytes)
{
    public bool AlreadyMatches => ChangedFiles==0;
    public bool OrderedRelease => Sequence>0;
}

internal static class TrustedPatch
{
    internal const string ReceiptFile = ".elfpoem-verified-patch.json";
    static readonly JsonSerializerOptions Strict=new(){
        MaxDepth=6,PropertyNameCaseInsensitive=true,UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow};

    internal static bool IsHash(string? s)=>s?.Length==64 && s.All(char.IsAsciiHexDigit);
    internal static string Canonical(string path)
    {
        var parts=path.Split('/');
        if (parts.Length==1 && path is "Script.pvf" or "sk.dat") return path;
        if (parts.Length<2 || parts.Length>10 || parts[0]!="ImagePacks2" || !path.EndsWith(".npk",StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("只允许根目录 Script.pvf/sk.dat 或 ImagePacks2 下的 .npk 数据文件。");
        foreach(var name in parts){
            if(name.Length==0 || name.Length>120 || name is "." or ".." || name.EndsWith('.') || name.EndsWith(' ') ||
               name.IndexOfAny(Path.GetInvalidFileNameChars())>=0 || name.Contains('\\'))
                throw new InvalidDataException("补丁文件名无效。");
            var stem=name.Split('.')[0].ToUpperInvariant();
            if(stem is "CON" or "PRN" or "AUX" or "NUL" || (stem.Length==4 && (stem.StartsWith("COM")||stem.StartsWith("LPT")) && char.IsDigit(stem[3])))
                throw new InvalidDataException("补丁包含设备保留名。");
        }
        return Path.Combine(parts);
    }
    static bool HashEquals(string? a,string? b)=>a!=null&&b!=null&&a.Equals(b,StringComparison.OrdinalIgnoreCase);
    static bool Inside(string a,string b)=>a.Equals(b,StringComparison.OrdinalIgnoreCase) ||
        a.StartsWith(b+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase);
    internal static PatchReceipt? ReadReceipt(string root)
    {
        var name=Path.Combine(root,ReceiptFile);
        FileAttributes attributes;
        try {attributes=File.GetAttributes(name);}
        catch(FileNotFoundException){return null;}
        if((attributes&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0)
            throw new InvalidDataException("补丁版本记录不是普通文件，禁止跟随链接。");
        VerifiedRepair.NoLink(name);
        using var stream=new FileStream(name,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(stream.Length<2||stream.Length>4096)throw new InvalidDataException("补丁版本记录大小无效。");
        var r=JsonSerializer.Deserialize<PatchReceipt>(stream,Strict);
        if(r?.Format!=1||r.Sequence<=0||!LauncherCatalog.Plain(r.Version,48)||r.Version.Length==0||!IsHash(r.ManifestSha256))
            throw new InvalidDataException("补丁版本记录无效；请使用已验证的来源重新建立副本。");
        return r;
    }
    internal static void WriteReceipt(string stage,PatchReceipt receipt)
        =>throw CandidateUpdatePolicy.Disabled();
    internal static PatchPreview Inspect(string current,string media,PatchPin pin)
        =>throw CandidateUpdatePolicy.Disabled();
    internal static VerifiedRepair.Result Apply(string current,string media,string destination,PatchPin pin)
        =>throw CandidateUpdatePolicy.Disabled();
}
