using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32.SafeHandles;

namespace Elf;

internal sealed record IntegrityPin(string Label,string ManifestSha256);
internal sealed record IntegrityEntry(string Path,long Length,string Sha256);
internal sealed record IntegrityManifest(int Format,string Release,IntegrityEntry[] Files);
internal sealed record IntegrityIssue(string Path,string Status);
internal sealed record IntegrityObservation(string Release,string ManifestSha256,int ListedFiles,int MatchedFiles,
    int MissingFiles,int SizeMismatches,int HashMismatches,int UnreadableFiles,int UnsafePaths,long ListedBytes,IntegrityIssue[] Issues)
{
    public bool AllListedMatch => MatchedFiles==ListedFiles;
    // This verifies exactly the named files, not the whole client or its playability.
    public string Coverage => "manifest-listed-local-files-only";
    public bool WholeClientVerified => false;
}
internal static class ClientAssetAudit
{
    internal const string ManifestFile="client-integrity-v4.json";
    const int MaxManifest=16*1024*1024,MaxFiles=50_000;
    const long MaxFile=8L*1024*1024*1024,MaxTotal=256L*1024*1024*1024;
    static readonly StringComparison I=StringComparison.OrdinalIgnoreCase;
    static readonly JsonSerializerOptions Strict=new(){
        PropertyNameCaseInsensitive=true,UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters=true,MaxDepth=6};
    sealed class UnsafePathException : IOException
    {
        internal UnsafePathException():base("清单或资源路径不安全；未读取文件内容。"){}
    }
    internal static bool ValidPin(IntegrityPin? pin)=>pin!=null&&LauncherCatalog.Plain(pin.Label,48)&&
        pin.Label.Length>0&&TrustedPatch.IsHash(pin.ManifestSha256);

    internal static bool Inside(string child,string parent)=>child.Equals(parent,I)||child.StartsWith(parent+Path.DirectorySeparatorChar,I);
    internal static bool DriveAbsolute(string path)=>path.Length>=3&&char.IsAsciiLetter(path[0])&&path[1]==':'&&
        path[2] is '\\' or '/';
    internal static string Root(string value)
    {
        if(string.IsNullOrWhiteSpace(value)||!DriveAbsolute(value))throw new UnsafePathException();
        var full=VerifiedRepair.FullLocal(value);
        // Validate from the drive root down, without traversing a link.
        RequireDirectory(full);
        return full;
    }
    internal static void RequireDirectory(string path)
    {
        var chain=new Stack<DirectoryInfo>();
        for(var dir=new DirectoryInfo(path);dir!=null;dir=dir.Parent)chain.Push(dir);
        while(chain.TryPop(out var dir)){
            var a=File.GetAttributes(dir.FullName);
            if((a&FileAttributes.ReparsePoint)!=0 || (a&FileAttributes.Directory)==0)throw new UnsafePathException();
        }
    }
    internal static string Canonical(string value)
    {
        if(string.IsNullOrEmpty(value)||value.Length>512)throw new InvalidDataException("资源清单路径无效。");
        // Existing allowed asset types; executable and script markers are optional READ-only entries.
        if(value=="DNF.exe"||value=="Script.pvf"||value=="sk.dat")return value;
        var relative=TrustedPatch.Canonical(value);
        foreach(var name in value.Split('/')){
            if(name.Trim()!=name||name.Any(c=>char.IsControl(c)||char.IsSurrogate(c)||char.GetUnicodeCategory(c)==UnicodeCategory.Format))
                throw new InvalidDataException("资源名称不安全。");
            var stem=name.Split('.')[0].TrimEnd(' ','.').ToUpperInvariant();
            if(stem is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$" ||
                (stem.Length==4&&(stem.StartsWith("COM",StringComparison.Ordinal)||stem.StartsWith("LPT",StringComparison.Ordinal))&&
                 (char.IsDigit(stem[3])||stem[3] is '\u00b9' or '\u00b2' or '\u00b3')))
                throw new InvalidDataException("资源名称为保留设备名。");
        }
        return relative;
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true,EntryPoint="GetFinalPathNameByHandleW")]
    static extern uint FinalPath(SafeFileHandle file,StringBuilder result,uint size,uint flags);
    internal static FileStream OpenBoundedFile(string root,string relative)
    {
        string expected=Path.GetFullPath(Path.Combine(root,relative));
        if(!Inside(expected,root)||expected.Equals(root,I))throw new UnsafePathException();
        RequireDirectory(Path.GetDirectoryName(expected)!);
        var a=File.GetAttributes(expected);
        if((a&(FileAttributes.Directory|FileAttributes.ReparsePoint|FileAttributes.Device))!=0)throw new UnsafePathException();
        var input=new FileStream(expected,FileMode.Open,FileAccess.Read,FileShare.Read,1<<20,FileOptions.SequentialScan);
        try{
            VerifyOpenedPath(input,expected);
            return input;
        }catch{input.Dispose();throw;}
    }
    internal static void VerifyOpenedPath(FileStream stream,string expected)
    {
        // Check the actual opened local handle BEFORE consuming or writing bytes.
        // Shared by the existing read-only audit and independent NPK staging.
        var text=new StringBuilder(32768);
        uint size=FinalPath(stream.SafeFileHandle,text,(uint)text.Capacity,0);
        if(size==0||size>=text.Capacity)throw new UnsafePathException();
        string actual=text.ToString();
        if(!actual.StartsWith(@"\\?\",StringComparison.Ordinal))throw new UnsafePathException();
        actual=actual[4..];
        if(!DriveAbsolute(actual)||!Path.GetFullPath(actual).Equals(expected,I))throw new UnsafePathException();
    }
    internal static void NoDuplicateKeys(JsonElement node)
    {
        if(node.ValueKind==JsonValueKind.Object){
            var names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach(var property in node.EnumerateObject()){
                if(!names.Add(property.Name))throw new InvalidDataException("资源清单字段重复。");
                NoDuplicateKeys(property.Value);
            }
        }else if(node.ValueKind==JsonValueKind.Array)
            foreach(var item in node.EnumerateArray())NoDuplicateKeys(item);
    }
    internal static IntegrityObservation Inspect(string selectedClient,string selectedMedia,IntegrityPin pin)
    {
        if(!ValidPin(pin))throw new InvalidDataException("未配置可信资源清单发行标识和摘要。");
        var client=Root(selectedClient);var media=Root(selectedMedia);
        if(Inside(client,media)||Inside(media,client))throw new UnsafePathException();
        // Require a recognizable selected client root, without ever reading its marker.
        // Missing optional script/key markers must not block ImagePacks2 audits.
        if(!Directory.Exists(Path.Combine(client,"ImagePacks2"))&&!File.Exists(Path.Combine(client,"DNF.exe")))
            throw new InvalidDataException("目标不是可识别的客户端目录；没有 ImagePacks2 或 DNF.exe。");
        byte[] bytes;
        using(var stream=OpenBoundedFile(media,ManifestFile)){
            if(stream.Length<2||stream.Length>MaxManifest)throw new InvalidDataException("资源清单大小超限。");
            bytes=new byte[(int)stream.Length];stream.ReadExactly(bytes);
        }
        var hash=Convert.ToHexString(SHA256.HashData(bytes));
        if(!hash.Equals(pin.ManifestSha256,I))throw new InvalidDataException("资源清单不是发行方固定摘要对应的文件。");
        using(var json=JsonDocument.Parse(bytes,new JsonDocumentOptions{MaxDepth=6})){NoDuplicateKeys(json.RootElement);}
        var manifest=JsonSerializer.Deserialize<IntegrityManifest>(bytes,Strict);
        if(manifest==null||manifest.Format!=1||!string.Equals(manifest.Release,pin.Label,StringComparison.Ordinal)||
            manifest.Files is not {Length:>0 and <=MaxFiles})
            throw new InvalidDataException("资源清单格式、发行标识或数量不正确。");
        var entries=new List<(IntegrityEntry Entry,string Relative)>();
        var paths=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long total=0;
        // Validate every entry before reading any resource, including nested paths and limits.
        foreach(var e in manifest.Files){
            if(e==null||e.Length<0||e.Length>MaxFile||!TrustedPatch.IsHash(e.Sha256))throw new InvalidDataException("资源清单文件规格无效。");
            string relative=Canonical(e.Path);
            if(!paths.Add(relative))throw new InvalidDataException("资源清单文件路径重复。");
            total=checked(total+e.Length);
            if(total>MaxTotal)throw new InvalidDataException("资源清单总大小超限。");
            entries.Add((e,relative));
        }
        var issues=new List<IntegrityIssue>();
        int match=0,missing=0,size=0,content=0,unreadable=0,unsafePath=0;
        foreach(var row in entries){
            var e=row.Entry;
            try{
                using var file=OpenBoundedFile(client,row.Relative);
                if(file.Length!=e.Length){size++;issues.Add(new(e.Path,"size-mismatch"));continue;}
                if(!Convert.ToHexString(SHA256.HashData(file)).Equals(e.Sha256,I)){
                    content++;issues.Add(new(e.Path,"sha256-mismatch"));continue;
                }
                match++;
            }catch(UnsafePathException){unsafePath++;issues.Add(new(e.Path,"unsafe-path"));}
            catch(FileNotFoundException){missing++;issues.Add(new(e.Path,"missing"));}
            catch(DirectoryNotFoundException){missing++;issues.Add(new(e.Path,"missing"));}
            catch(Exception error) when(error is IOException or UnauthorizedAccessException){unreadable++;issues.Add(new(e.Path,"unreadable"));}
        }
        return new(pin.Label,hash,entries.Count,match,missing,size,content,unreadable,unsafePath,total,issues.ToArray());
    }
}
