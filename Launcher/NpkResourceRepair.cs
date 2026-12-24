using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Elf;

// Repair authority is intentionally separate from the read-only integrity pin.
// The issuer fixes this exact target manifest. No remote source or older-base
// hash is inferred, and no executable/script/key replacement is allowed.
internal sealed record NpkRepairPin(string Label,string ManifestSha256);
internal sealed record NpkRepairBinding(int Sequence,string Version,string ManifestSha256);
internal sealed record NpkRepairManifest(int Format,string Release,IntegrityEntry[] Files,NpkRepairBinding? InstalledPatch=null);
internal sealed record NpkRepairIssue(string Path,string Status);
internal sealed record NpkRepairPreview(string Release,string ManifestSha256,int ListedFiles,int MatchedFiles,int MissingFiles,
    int SizeMismatches,int HashMismatches,long RepairBytes,long RequiredCopyBytes,int? InstalledPatchSequence,NpkRepairIssue[] Issues)
{
    public int RepairFiles=>MissingFiles+SizeMismatches+HashMismatches;
    public bool AlreadyMatches=>RepairFiles==0;
    public string Coverage=>"manifest-listed-imagepacks2-npk-only";
    public bool WholeClientVerified=>false;
}
internal sealed record NpkRepairResult(string Release,string ManifestSha256,int Restored,int FilesCopied,string Output,
    bool ExistingReceiptPreserved);

internal static class NpkResourceRepair
{
    internal const string ManifestFile="npk-repair-v4.json";
    const int MaxManifest=16*1024*1024, MaxFiles=50_000;
    const long MaxFile=8L*1024*1024*1024,MaxTotal=256L*1024*1024*1024;
    static readonly StringComparer PathNames=StringComparer.OrdinalIgnoreCase;
    static readonly StringComparison I=StringComparison.OrdinalIgnoreCase;
    static readonly JsonSerializerOptions Strict=new(){
        MaxDepth=6,PropertyNameCaseInsensitive=true,UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters=true};
    sealed record Entry(IntegrityEntry File,string Relative,string Status,long? ActualLength,string? ActualHash);
    sealed record ReceiptState(PatchReceipt? Receipt,string? FileSha256);
    sealed record Plan(string Client,string Media,NpkRepairPreview Preview,ReceiptState Receipt,Entry[] Entries,TreeEntry[] Tree);
    sealed record TreeEntry(string Relative,bool Directory,long Length,long WriteTicks);
    internal static bool ValidPin(NpkRepairPin? pin)=>pin!=null&&LauncherCatalog.Plain(pin.Label,48)&&
        pin.Label.Length>0&&TrustedPatch.IsHash(pin.ManifestSha256);

    static string CanonicalNpk(string? value)
    {
        // Check the repair allowlist BEFORE reusing the broader read-only path
        // validator. Not even a correctly hashed root marker may be listed here.
        if(value==null||!value.StartsWith("ImagePacks2/",StringComparison.Ordinal)||
            !value.EndsWith(".npk",I))
            throw new InvalidDataException("资源修复只接受 ImagePacks2 下的 .npk，禁止 DNF.exe、Script.pvf、sk.dat 或其它文件。");
        return ClientAssetAudit.Canonical(value);
    }
    static string Hash(FileStream stream)=>Convert.ToHexString(SHA256.HashData(stream));
    static bool Same(string? first,string? second)=>first!=null&&second!=null&&first.Equals(second,I);
    static void RequireDifferent(string a,string b)
    {
        if(ClientAssetAudit.Inside(a,b)||ClientAssetAudit.Inside(b,a))
            throw new InvalidDataException("客户端、可信修复介质和目标必须为独立非嵌套目录。");
    }
    static ReceiptState ReadReceipt(string client)
    {
        // Read only the explicit version metadata, never protected client markers.
        try{
            using var file=ClientAssetAudit.OpenBoundedFile(client,TrustedPatch.ReceiptFile);
            if(file.Length<2||file.Length>4096)throw new InvalidDataException("已有版本记录无效。");
            var bytes=new byte[(int)file.Length];file.ReadExactly(bytes);
            using(var doc=JsonDocument.Parse(bytes,new JsonDocumentOptions{MaxDepth=6}))
                ClientAssetAudit.NoDuplicateKeys(doc.RootElement);
            var r=JsonSerializer.Deserialize<PatchReceipt>(bytes,Strict);
            if(r?.Format!=1||r.Sequence<=0||!LauncherCatalog.Plain(r.Version,48)||r.Version.Length==0||!TrustedPatch.IsHash(r.ManifestSha256))
                throw new InvalidDataException("已有版本记录无效；不重建或抹除它。");
            return new(r,Convert.ToHexString(SHA256.HashData(bytes)));
        }catch(FileNotFoundException){return new(null,null);}
    }
    static bool ValidBinding(NpkRepairBinding expected)=>expected.Sequence>0&&LauncherCatalog.Plain(expected.Version,48)&&
        expected.Version.Length>0&&TrustedPatch.IsHash(expected.ManifestSha256);
    static void CheckBinding(ReceiptState actual,NpkRepairBinding? expected)
    {
        if(expected==null){
            if(actual.Receipt!=null)throw new InvalidDataException("已有有序版本记录；需要发行者明确绑定同一已安装版本的修复清单。");
            return;
        }
        if(!ValidBinding(expected)||
            actual.Receipt is not {} r||r.Sequence!=expected.Sequence||!string.Equals(r.Version,expected.Version,StringComparison.Ordinal)||
            !Same(r.ManifestSha256,expected.ManifestSha256))
            throw new InvalidDataException("已有版本记录与发行者指定版本不匹配；不降级、不新建或替换版本记录。");
    }
    static (string Status,long? Length,string? Hash) ReadCurrent(string client,string relative,IntegrityEntry target)
    {
        try{
            using var f=ClientAssetAudit.OpenBoundedFile(client,relative);
            long len=f.Length;
            if(len!=target.Length)return ("size-mismatch",len,null);
            var hash=Hash(f);
            return (Same(hash,target.Sha256)?"match":"sha256-mismatch",len,hash);
        }catch(FileNotFoundException){return ("missing",null,null);}
        catch(DirectoryNotFoundException){return ("missing",null,null);}
        // All other I/O, unsafe-path or permission failures are refusals, not
        // "corruption" to be overwritten. The user needs an ordinary local file.
    }
    static void VerifiedMedia(string root,string relative,IntegrityEntry target)
    {
        using var fs=ClientAssetAudit.OpenBoundedFile(root,relative);
        if(fs.Length!=target.Length||!Same(Hash(fs),target.Sha256))
            throw new InvalidDataException("可信修复文件的长度或摘要不匹配："+target.Path);
    }
    // One byte/schema/allowlist parser for P0 local repair and P1 signature admission.
    internal static (NpkRepairManifest Manifest,List<(IntegrityEntry File,string Relative)> Targets,string Sha256)
        ParseManifest(byte[] bytes,NpkRepairPin pin)
    {
        if(!ValidPin(pin)||bytes.Length<2||bytes.Length>MaxManifest)
            throw new InvalidDataException("NPK修复清单或独立修复摘要无效。");
        string manifestSha=Convert.ToHexString(SHA256.HashData(bytes));
        if(!Same(manifestSha,pin.ManifestSha256))throw new InvalidDataException("修复清单不是发行者固定摘要对应的文件。");
        using(var doc=JsonDocument.Parse(bytes,new JsonDocumentOptions{MaxDepth=6}))
            ClientAssetAudit.NoDuplicateKeys(doc.RootElement);
        var manifest=JsonSerializer.Deserialize<NpkRepairManifest>(bytes,Strict);
        if(manifest==null||manifest.Format!=1||!string.Equals(manifest.Release,pin.Label,StringComparison.Ordinal)||
            manifest.Files is not {Length:>0 and <=MaxFiles})
            throw new InvalidDataException("不支持的资源修复清单格式、发行标识或文件数。");
        // Validate EVERY allowed path and size before opening any listed asset.
        var targets=new List<(IntegrityEntry File,string Relative)>();
        var unique=new HashSet<string>(PathNames);long total=0;
        foreach(var f in manifest.Files){
            if(f==null||f.Length<0||f.Length>MaxFile||!TrustedPatch.IsHash(f.Sha256))
                throw new InvalidDataException("修复资源文件规格无效。");
            var path=CanonicalNpk(f.Path);
            if(!unique.Add(path))throw new InvalidDataException("修复清单存在重复路径。");
            total=checked(total+f.Length);
            if(total>MaxTotal)throw new InvalidDataException("修复清单总大小超限。");
            targets.Add((f,path));
        }
        if(manifest.InstalledPatch is {} binding&&!ValidBinding(binding))
            throw new InvalidDataException("已安装版本绑定无效。");
        return (manifest,targets,manifestSha);
    }
    static Plan ReadPlan(string current,string media,NpkRepairPin pin)
    {
        if(!ValidPin(pin))throw new InvalidDataException("未配置独立可信资源修复清单。");
        var client=ClientAssetAudit.Root(current);media=ClientAssetAudit.Root(media);
        RequireDifferent(client,media);
        // Metadata-only recognition; never check or require script/key bytes.
        if(!Directory.Exists(Path.Combine(client,"ImagePacks2"))&&!File.Exists(Path.Combine(client,"DNF.exe")))
            throw new InvalidDataException("未找到可识别的客户端目录。");
        byte[] bytes;
        using(var stream=ClientAssetAudit.OpenBoundedFile(media,ManifestFile)){
            if(stream.Length<2||stream.Length>MaxManifest)throw new InvalidDataException("修复清单大小超限。");
            bytes=new byte[(int)stream.Length];stream.ReadExactly(bytes);
        }
        var (manifest,targets,manifestSha)=ParseManifest(bytes,pin);
        var installed=ReadReceipt(client);CheckBinding(installed,manifest.InstalledPatch);
        var entries=new List<Entry>();var issues=new List<NpkRepairIssue>();
        int missing=0,size=0,hash=0,matched=0;long repairBytes=0;
        foreach(var (f,relative) in targets){
            // A valid release medium must contain ALL listed target bytes.
            VerifiedMedia(media,relative,f);
            var observed=ReadCurrent(client,relative,f);
            entries.Add(new(f,relative,observed.Status,observed.Length,observed.Hash));
            if(observed.Status=="match"){matched++;continue;}
            if(observed.Status=="missing")missing++;
            else if(observed.Status=="size-mismatch")size++;
            else hash++;
            repairBytes=checked(repairBytes+f.Length);
            issues.Add(new(f.Path,observed.Status));
        }
        // A complete new copy cannot inherit any unlisted directory links either.
        // Inventory metadata only (no non-target content hashing), and calculate
        // complete copy bytes now rather than advertising an unsafe preflight.
        var tree=Gather(client);
        var replacementPaths=new HashSet<string>(entries.Where(e=>e.Status!="match").Select(e=>e.Relative),PathNames);
        long copyBytes=repairBytes;
        foreach(var item in tree){
            if(item.Directory&&replacementPaths.Contains(item.Relative))throw new IOException("待修复文件路径为目录。");
            if(!item.Directory&&!replacementPaths.Contains(item.Relative))copyBytes=checked(copyBytes+item.Length);
        }
        return new(client,media,new(pin.Label,manifestSha,entries.Count,matched,missing,size,hash,repairBytes,copyBytes,
            installed.Receipt?.Sequence,issues.ToArray()),installed,entries.ToArray(),tree);
    }
    internal static NpkRepairPreview Inspect(string current,string media,NpkRepairPin pin)=>ReadPlan(current,media,pin).Preview;

    static void RequireAbsent(string path)
    {
        try{_ = File.GetAttributes(path);}
        catch(FileNotFoundException){return;}
        catch(DirectoryNotFoundException){return;}
        throw new IOException("目标必须是不存在的新目录；不覆盖文件、目录或链接。");
    }
    static string SafeDestination(string value)
    {
        if(string.IsNullOrWhiteSpace(value)||!ClientAssetAudit.DriveAbsolute(value))
            throw new InvalidDataException("必须指定固定本地磁盘上的新目标目录。");
        var full=VerifiedRepair.FullLocal(value);
        var leaf=Path.GetFileName(full);
        // Reuse strict resource-component checks on the leaf; a suffix does not
        // grant permission to read/write any asset path.
        _=CanonicalNpk("ImagePacks2/"+leaf+"/placeholder.npk");
        _=ClientAssetAudit.Root(Path.GetDirectoryName(full)!);
        RequireAbsent(full);
        return full;
    }
    static TreeEntry[] Gather(string root)
    {
        var list=new List<TreeEntry>();var paths=new HashSet<string>(PathNames);
        var dirs=new Stack<string>();dirs.Push(root);
        while(dirs.TryPop(out var dir)){
            ClientAssetAudit.RequireDirectory(dir);
            foreach(var info in new DirectoryInfo(dir).EnumerateFileSystemInfos()){
                var a=info.Attributes;
                if((a&(FileAttributes.ReparsePoint|FileAttributes.Device))!=0)
                    throw new IOException("当前客户端包含链接或设备路径；拒绝创建副本。");
                string relative=Path.GetRelativePath(root,info.FullName);
                string full=Path.GetFullPath(Path.Combine(root,relative));
                if(!ClientAssetAudit.Inside(full,root)||full.Equals(root,I)||!paths.Add(relative))
                    throw new IOException("当前客户端路径不安全或重复。");
                bool directory=(a&FileAttributes.Directory)!=0;
                // NTFS may update a directory's write timestamp after child creation.
                // Directory identities are the exact paths/type; file length and write
                // timestamps plus final pinned bytes detect meaningful changes.
                list.Add(new(relative,directory,directory?0:((FileInfo)info).Length,directory?0:info.LastWriteTimeUtc.Ticks));
                if(directory)dirs.Push(info.FullName);
            }
        }
        return list.OrderBy(x=>x.Relative,PathNames).ToArray();
    }
    static string StagePath(string stage,string relative)
    {
        string full=Path.GetFullPath(Path.Combine(stage,relative));
        if(!ClientAssetAudit.Inside(full,stage)||full.Equals(stage,I))throw new IOException("副本路径越界。");
        return full;
    }
    static void MakeStageDirectory(string stage,string path)
    {
        if(path.Equals(stage,I)){ClientAssetAudit.RequireDirectory(stage);return;}
        if(!ClientAssetAudit.Inside(path,stage))throw new IOException("副本目录越界。");
        var relative=Path.GetRelativePath(stage,path);
        string next=stage;
        foreach(var part in relative.Split(Path.DirectorySeparatorChar,Path.AltDirectorySeparatorChar)){
            next=Path.Combine(next,part);
            // No following a substituted junction before creating further children.
            if(!Directory.Exists(next)){
                ClientAssetAudit.RequireDirectory(Path.GetDirectoryName(next)!);
                Directory.CreateDirectory(next);
            }
            ClientAssetAudit.RequireDirectory(next);
        }
    }
    static void CopyUnchanged(string source,string stage,TreeEntry entry)
    {
        // Normal Windows File.Copy for ordinary inherited files. Hold the
        // validated read handle (no writer/deletion sharing) and do not use a
        // replacement payload or strip executable/script/key security metadata.
        using var original=ClientAssetAudit.OpenBoundedFile(source,entry.Relative);
        if(original.Length!=entry.Length)throw new IOException("源目录在复制时发生变化。");
        string target=StagePath(stage,entry.Relative);
        MakeStageDirectory(stage,Path.GetDirectoryName(target)!);
        File.Copy(Path.Combine(source,entry.Relative),target,overwrite:false);
        using var copied=ClientAssetAudit.OpenBoundedFile(stage,entry.Relative);
        if(copied.Length!=original.Length)throw new IOException("继承文件复制不完整。");
    }
    static void RepairAsset(string media,string stage,Entry e)
    {
        // Only this function creates replacement payloads, and it accepts
        // exclusively canonical ImagePacks2 .npk entries from the fixed manifest.
        if(!PathNames.Equals(CanonicalNpk(e.File.Path),e.Relative))throw new IOException("资源路径不一致。");
        string target=StagePath(stage,e.Relative);
        MakeStageDirectory(stage,Path.GetDirectoryName(target)!);
        using var original=ClientAssetAudit.OpenBoundedFile(media,e.Relative);
        if(original.Length!=e.File.Length||!Same(Hash(original),e.File.Sha256))
            throw new InvalidDataException("修复介质在复制前发生变化。");
        original.Position=0;
        using var output=new FileStream(target,FileMode.CreateNew,FileAccess.Write,FileShare.None,1<<20,FileOptions.SequentialScan);
        ClientAssetAudit.VerifyOpenedPath(output,target);
        original.CopyTo(output,1<<20);output.Flush(flushToDisk:true);
    }
    internal static NpkRepairResult Apply(string current,string media,string destination,NpkRepairPin pin,Action? beforePublish=null)
    {
        var plan=ReadPlan(current,media,pin);
        if(plan.Preview.AlreadyMatches)throw new InvalidOperationException("清单所列资源已匹配，不创建冗余副本。");
        string dest=SafeDestination(destination);
        RequireDifferent(dest,plan.Client);RequireDifferent(dest,plan.Media);
        var parent=Path.GetDirectoryName(dest)!;
        var tree=plan.Tree;
        var replacements=plan.Entries.Where(x=>x.Status!="match").ToDictionary(x=>x.Relative,PathNames);
        long need=0;
        foreach(var item in tree){
            if(item.Directory&&replacements.ContainsKey(item.Relative))throw new IOException("待修复文件路径为目录。");
            if(!item.Directory&&!replacements.ContainsKey(item.Relative))need=checked(need+item.Length);
        }
        foreach(var target in replacements.Values)need=checked(need+target.File.Length);
        if(need!=plan.Preview.RequiredCopyBytes)throw new IOException("副本空间估算不一致。");
        if(new DriveInfo(Path.GetPathRoot(parent)!).AvailableFreeSpace<checked(need+64L*1024*1024))
            throw new IOException("目标磁盘不足以生成完整独立副本。");
        string stage=dest+".npk-partial-"+Guid.NewGuid().ToString("N");
        RequireAbsent(stage);ClientAssetAudit.RequireDirectory(parent);
        Directory.CreateDirectory(stage);ClientAssetAudit.RequireDirectory(stage);
        int copied=0;
        try{
            foreach(var item in tree){
                if(item.Directory){MakeStageDirectory(stage,StagePath(stage,item.Relative));continue;}
                if(replacements.ContainsKey(item.Relative))continue;
                CopyUnchanged(plan.Client,stage,item);copied++;
            }
            foreach(var item in replacements.Values){RepairAsset(plan.Media,stage,item);copied++;}
            // Validate all listed resources in the staged tree, even unchanged.
            foreach(var item in plan.Entries)VerifiedMedia(stage,item.Relative,item.File);
            if(ReadReceipt(stage)!=plan.Receipt)
                throw new IOException("副本已有版本记录未逐字节保留。");
            var staged=Gather(stage);
            beforePublish?.Invoke();
            // The previous preview is not write authority. Recheck the actual
            // issuer bytes, every media payload, source repair status and source
            // tree immediately before the atomic new-directory publication.
            var latest=ReadPlan(plan.Client,plan.Media,pin);
            if(latest.Receipt!=plan.Receipt||latest.Preview.ManifestSha256!=plan.Preview.ManifestSha256||
                !latest.Entries.SequenceEqual(plan.Entries)||!latest.Tree.SequenceEqual(tree))
                throw new IOException("源目录或发行介质在复制期间变化，不发布。");
            // Even an injected late fixture failure may not publish stale output.
            foreach(var item in plan.Entries)VerifiedMedia(stage,item.Relative,item.File);
            if(ReadReceipt(stage)!=plan.Receipt)throw new IOException("副本版本记录变化，不发布。");
            if(!Gather(stage).SequenceEqual(staged))throw new IOException("未发布暂存副本在核验后发生变化。");
            ClientAssetAudit.RequireDirectory(parent);RequireAbsent(dest);
            Directory.Move(stage,dest);
            return new(pin.Label,plan.Preview.ManifestSha256,replacements.Count,copied,dest,plan.Receipt.Receipt!=null);
        }catch(Exception e){
            // Do not attempt recursive removal (or overwriting) of a source,
            // target or unclear path. The unpublished stage is ours for review.
            throw new IOException("未发布资源修复副本；源目录不变。可以检查本次临时目录："+stage,e);
        }
    }
}
