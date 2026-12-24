using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Elf;

internal static class NpkResourceRepairChecks
{
    static int checks,links;
    static void Must(bool yes,string label){
        if(!yes)throw new InvalidDataException("fixture assertion: "+label);
        checks++;
    }
    static void Reject(Action action,string label){
        try{action();}
        catch(Exception e) when(e is IOException or InvalidDataException or InvalidOperationException or ArgumentException or UnauthorizedAccessException or JsonException){checks++;return;}
        throw new InvalidDataException("unexpected acceptance: "+label);
    }
    static string SHA(string text)=>Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    static Dictionary<string,string> Snapshot(string root)=>Directory.EnumerateFiles(root,"*",SearchOption.AllDirectories)
        .ToDictionary(p=>Path.GetRelativePath(root,p),p=>Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(p))),StringComparer.OrdinalIgnoreCase);
    static bool Same(Dictionary<string,string> a,Dictionary<string,string> b)=>a.Count==b.Count&&a.All(x=>b.TryGetValue(x.Key,out var hash)&&hash==x.Value);
    internal static int Run()
    {
        string root=Directory.CreateTempSubdirectory("elf-npk-repair-fixture-").FullName;
        try{
            string source=Path.Combine(root,"client"),media=Path.Combine(root,"issuer");
            Directory.CreateDirectory(Path.Combine(source,"ImagePacks2"));Directory.CreateDirectory(Path.Combine(media,"ImagePacks2","new"));
            void PutFile(string basePath,string name,string bytes){
                string file=Path.Combine(basePath,name.Replace('/',Path.DirectorySeparatorChar));Directory.CreateDirectory(Path.GetDirectoryName(file)!);File.WriteAllText(file,bytes);
            }
            PutFile(source,"DNF.exe","fixture-exe-original");
            PutFile(source,"Script.pvf","fixture-script-original");
            PutFile(source,"sk.dat","fixture-key-original");
            PutFile(source,"settings/user.ini","fixture-user-original");
            PutFile(source,"ImagePacks2/unlisted.npk","fixture-unlisted");
            PutFile(source,"ImagePacks2/good.npk","good");
            PutFile(source,"ImagePacks2/size.npk","long damaged");
            PutFile(source,"ImagePacks2/hash.npk","xyz");
            PutFile(media,"ImagePacks2/good.npk","good");
            PutFile(media,"ImagePacks2/size.npk","new");
            PutFile(media,"ImagePacks2/hash.npk","abc");
            PutFile(media,"ImagePacks2/new/missing.npk","missing-source");
            // Deliberately conflicting non-NPK payloads from the synthetic
            // issuer are unlisted; NEVER copy them into the output.
            PutFile(media,"DNF.exe","issuer-exe-not-used");
            PutFile(media,"Script.pvf","issuer-script-not-used");
            PutFile(media,"sk.dat","issuer-key-not-used");
            PutFile(media,"settings/user.ini","issuer-user-not-used");
            IntegrityEntry E(string path,string bytes)=>new(path,Encoding.UTF8.GetByteCount(bytes),SHA(bytes));
            var targets=new[]{E("ImagePacks2/good.npk","good"),E("ImagePacks2/size.npk","new"),
                E("ImagePacks2/hash.npk","abc"),E("ImagePacks2/new/missing.npk","missing-source")};
            NpkRepairPin Raw(string bytes,string release="fixture-repair"){
                PutFile(media,NpkResourceRepair.ManifestFile,bytes);return new(release,SHA(bytes));
            }
            NpkRepairPin Manifest(IntegrityEntry[] entries,NpkRepairBinding? binding=null)
                =>Raw(JsonSerializer.Serialize(new NpkRepairManifest(1,"fixture-repair",entries,binding)));
            var pin=Manifest(targets);
            var original=Snapshot(source);var originalMedia=Snapshot(media);
            var preview=NpkResourceRepair.Inspect(source,media,pin);
            Must(preview.ListedFiles==4&&preview.MatchedFiles==1&&preview.MissingFiles==1&&preview.SizeMismatches==1&&preview.HashMismatches==1&&preview.RepairFiles==3,
                "distinct missing, size and hash repairable conditions");
            Must(preview.RepairBytes==20&&preview.RequiredCopyBytes>preview.RepairBytes&&preview.Coverage=="manifest-listed-imagepacks2-npk-only"&&!preview.WholeClientVerified&&
                !preview.AlreadyMatches&&preview.InstalledPatchSequence==null,"scope and repair byte count");
            Must(preview.Issues.All(i=>i.Path.StartsWith("ImagePacks2/",StringComparison.Ordinal)),"report only relative NPK paths");
            Must(Same(original,Snapshot(source))&&Same(originalMedia,Snapshot(media)),"preview read-only for source and media");
            Reject(()=>NpkResourceRepair.Inspect(source,media,new("fixture-repair",SHA("wrong"))),"manifest bad SHA");
            Reject(()=>NpkResourceRepair.Inspect(source,media,new("other",pin.ManifestSha256)),"manifest wrong release");
            Reject(()=>NpkResourceRepair.Inspect(source,source,pin),"same source and media");
            Reject(()=>NpkResourceRepair.Inspect(source,Path.Combine(source,"ImagePacks2"),pin),"nested media");
            Reject(()=>NpkResourceRepair.Inspect(@"\\localhost\never-read",media,pin),"UNC source");
            Reject(()=>NpkResourceRepair.Inspect(@"\\?\C:\never-read",media,pin),"device source");
            Reject(()=>NpkResourceRepair.Inspect(".",media,pin),"relative source");
            string[] invalid={"DNF.exe","Script.pvf","sk.dat","user.ini","ImagePacks2/evil.dll","ImagePacks2/evil.exe",
                "ImagePacks2/../outside.npk","ImagePacks2/a/../../outside.npk","../outside.npk","C:/outside.npk",
                @"ImagePacks2\good.npk","ImagePacks2//x.npk","ImagePacks2/./x.npk","ImagePacks2/CON.npk","ImagePacks2/COM\u00b9.npk",
                "ImagePacks2/NUL .npk","ImagePacks2/x:ads.npk","ImagePacks2/x.npk ","ImagePacks2/a\u202E.npk"};
            foreach(string path in invalid)
                Reject(()=>NpkResourceRepair.Inspect(source,media,Manifest([targets[0],E(path,"abc")])),"unauthorized resource: "+path);
            Reject(()=>NpkResourceRepair.Inspect(source,media,Manifest([targets[0],E("ImagePacks2/GOOD.npk","good")])),"case duplicate");
            Reject(()=>NpkResourceRepair.Inspect(source,media,Manifest([new IntegrityEntry("ImagePacks2/good.npk",-1,SHA("good"))])),"negative size");
            Reject(()=>NpkResourceRepair.Inspect(source,media,Manifest([new IntegrityEntry("ImagePacks2/good.npk",4,"not-hash")])),"bad target hash");
            Reject(()=>NpkResourceRepair.Inspect(source,media,Manifest([])),"empty repair list");
            Reject(()=>NpkResourceRepair.Inspect(source,media,Raw("""{"Format":1,"format":1,"Release":"fixture-repair","Files":[]}""")),"duplicate manifest field");
            Reject(()=>NpkResourceRepair.Inspect(source,media,Raw("""{"Format":2,"Release":"fixture-repair","Files":[]}""")),"unknown format");
            var noLength=$$"""{"Format":1,"Release":"fixture-repair","Files":[{"Path":"ImagePacks2/good.npk","Sha256":"{{SHA("good")}}"}]}""";
            Reject(()=>NpkResourceRepair.Inspect(source,media,Raw(noLength)),"missing entry length");
            var duplicateField=$$"""{"Format":1,"Release":"fixture-repair","Files":[{"Path":"ImagePacks2/good.npk","path":"ImagePacks2/good.npk","Length":4,"Sha256":"{{SHA("good")}}"}]}""";
            Reject(()=>NpkResourceRepair.Inspect(source,media,Raw(duplicateField)),"duplicate entry JSON field");

            pin=Manifest(targets);
            var newCopy=Path.Combine(root,"repaired");
            PutFile(media,"ImagePacks2/hash.npk","bad");
            Reject(()=>NpkResourceRepair.Apply(source,media,newCopy,pin),"media tampered after preview");
            Must(!Directory.Exists(newCopy)&&Same(original,Snapshot(source)),"bad media no publication");
            PutFile(media,"ImagePacks2/hash.npk","abc");originalMedia=Snapshot(media);
            Reject(()=>NpkResourceRepair.Apply(source,media,Path.Combine(source,"nested"),pin),"nested destination source");
            Reject(()=>NpkResourceRepair.Apply(source,media,Path.Combine(media,"nested"),pin),"nested destination media");
            var occupied=Path.Combine(root,"occupied");Directory.CreateDirectory(occupied);
            Reject(()=>NpkResourceRepair.Apply(source,media,occupied,pin),"existing directory");
            File.WriteAllText(Path.Combine(root,"occupied-file"),"keep");
            Reject(()=>NpkResourceRepair.Apply(source,media,Path.Combine(root,"occupied-file"),pin),"existing file");
            Reject(()=>NpkResourceRepair.Apply(source,media,Path.Combine(root,"absent","copy"),pin),"missing destination parent");

            // Exercise actual atomic failure after staged replacement bytes exist.
            var aborted=Path.Combine(root,"aborted");bool stageObserved=false;
            Reject(()=>NpkResourceRepair.Apply(source,media,aborted,pin,()=>{
                var stage=Directory.GetDirectories(root,"aborted.npk-partial-*").Single();
                stageObserved=File.ReadAllText(Path.Combine(stage,"ImagePacks2","hash.npk"))=="abc";
                // Unexpected post-validation content must not be published.
                PutFile(stage,"unexpected.txt","late");
            }),"late stage mutation");
            Must(stageObserved&&!Directory.Exists(aborted)&&Same(original,Snapshot(source)),"late stage mutation refuses publication and preserves source");
            var mediaChanged=Path.Combine(root,"media-changed");
            Reject(()=>NpkResourceRepair.Apply(source,media,mediaChanged,pin,()=>{
                PutFile(media,"ImagePacks2/hash.npk","bad");
            }),"late media mutation");
            Must(!Directory.Exists(mediaChanged)&&Same(original,Snapshot(source)),"late media mutation no publication");
            PutFile(media,"ImagePacks2/hash.npk","abc");originalMedia=Snapshot(media);

            var applied=NpkResourceRepair.Apply(source,media,newCopy,pin);
            Must(applied.Restored==3&&applied.Output==newCopy&&!applied.ExistingReceiptPreserved,"three real NPK repairs");
            var exact=NpkResourceRepair.Inspect(newCopy,media,pin);
            Must(exact.AlreadyMatches&&exact.MatchedFiles==4&&exact.RepairFiles==0,"published all listed target digests");
            Must(File.ReadAllText(Path.Combine(newCopy,"ImagePacks2","size.npk"))=="new"&&
                File.ReadAllText(Path.Combine(newCopy,"ImagePacks2","hash.npk"))=="abc"&&
                File.ReadAllText(Path.Combine(newCopy,"ImagePacks2","new","missing.npk"))=="missing-source","published repaired bytes");
            var after=Snapshot(newCopy);
            foreach(var path in new[]{"DNF.exe","Script.pvf","sk.dat",Path.Combine("settings","user.ini"),Path.Combine("ImagePacks2","unlisted.npk")})
                Must(after[path]==original[path],"inherited non-target fixture bytes retained exactly: "+path);
            Must(Same(original,Snapshot(source))&&Same(originalMedia,Snapshot(media)),"successful repair leaves both inputs unchanged");
            Must(!File.Exists(Path.Combine(newCopy,TrustedPatch.ReceiptFile)),"unversioned repair never creates receipt");
            Reject(()=>NpkResourceRepair.Apply(newCopy,media,Path.Combine(root,"redundant"),pin),"already matches no copy");

            var cfg=Path.Combine(root,"catalog.json");
            Must(LauncherCatalog.Load(cfg).Repair==null,"default repair authority absent");
            File.WriteAllText(cfg,JsonSerializer.Serialize(new LauncherCatalog(1,[LauncherCatalog.Local],null,new("audit",SHA("audit")))));
            Must(LauncherCatalog.Load(cfg).Repair==null,"read-only integrity pin cannot authorize repair");
            File.WriteAllText(cfg,JsonSerializer.Serialize(new LauncherCatalog(1,[LauncherCatalog.Local],null,null,pin)));
            Must(LauncherCatalog.Load(cfg).Repair==pin,"independent valid repair pin");
            File.WriteAllText(cfg,JsonSerializer.Serialize(new LauncherCatalog(1,[LauncherCatalog.Local],null,null,new("repair","invalid"))));
            Reject(()=>LauncherCatalog.Load(cfg),"invalid repair pin");
            var unambiguous=JsonSerializer.Serialize(new LauncherCatalog(1,[LauncherCatalog.Local],null,null,pin));
            File.WriteAllText(cfg,unambiguous[..^1]+",\"repair\":"+JsonSerializer.Serialize(new NpkRepairPin("ambiguous",pin.ManifestSha256))+"}");
            Reject(()=>LauncherCatalog.Load(cfg),"ambiguous duplicate repair pin");

            var previous=new PatchReceipt(1,7,"release-7",SHA("prior release"));
            string receiptText=JsonSerializer.Serialize(previous)+"\n ";
            PutFile(source,TrustedPatch.ReceiptFile,receiptText);
            var boundOriginal=Snapshot(source);
            Reject(()=>NpkResourceRepair.Inspect(source,media,Manifest(targets)),"existing receipt requires binding");
            Reject(()=>NpkResourceRepair.Inspect(source,media,Manifest(targets,new(6,"release-7",previous.ManifestSha256))),"wrong sequence");
            Reject(()=>NpkResourceRepair.Inspect(source,media,Manifest(targets,new(7,"other",previous.ManifestSha256))),"wrong version");
            Reject(()=>NpkResourceRepair.Inspect(source,media,Manifest(targets,new(7,"release-7",SHA("other")))),"wrong receipt digest");
            var bound=Manifest(targets,new(7,"release-7",previous.ManifestSha256));
            Must(NpkResourceRepair.Inspect(source,media,bound).InstalledPatchSequence==7,"existing exact bound receipt");
            string boundOut=Path.Combine(root,"bound-repair");
            var fixedBound=NpkResourceRepair.Apply(source,media,boundOut,bound);
            Must(fixedBound.ExistingReceiptPreserved&&File.ReadAllText(Path.Combine(boundOut,TrustedPatch.ReceiptFile))==receiptText,
                "existing ordered receipt retained byte-for-byte, no new release");
            Must(Same(boundOriginal,Snapshot(source)),"bound repair source unchanged");
            Reject(()=>NpkResourceRepair.Inspect(newCopy,media,bound),"binding cannot fabricate missing installed receipt");
            PutFile(source,TrustedPatch.ReceiptFile,"{}");
            Reject(()=>NpkResourceRepair.Inspect(source,media,bound),"invalid source receipt cannot be ignored");
            PutFile(source,TrustedPatch.ReceiptFile,receiptText);

            // Actual link fixture only if normal permissions allow symbolic links;
            // use independent CLI junction test otherwise. No UAC requested.
            string outside=Path.Combine(root,"outside");Directory.CreateDirectory(outside);
            PutFile(outside,"unit.npk","abc");
            var link=Path.Combine(source,"ImagePacks2","link");
            bool linkCreated=false;
            try{Directory.CreateSymbolicLink(link,outside);linkCreated=true;}
            catch(Exception e) when(e is IOException or UnauthorizedAccessException or PlatformNotSupportedException){}
            if(linkCreated)try{
                PutFile(media,"ImagePacks2/link/unit.npk","abc");
                var linkPin=Manifest([E("ImagePacks2/link/unit.npk","abc")],new(7,"release-7",previous.ManifestSha256));
                Reject(()=>NpkResourceRepair.Inspect(source,media,linkPin),"real linked target must fail closed");
                links++;
            }finally{Directory.Delete(link);}
            Console.WriteLine($"PASS {checks} NPK-only repair checks; symbolic link fixtures={links}; no real client, network or GUI.");
            return 0;
        }catch(Exception e){Console.Error.WriteLine("FAIL NPK repair after "+checks+" checks: "+e.GetType().Name+" "+e.Message);if(e.InnerException is {} inner)Console.Error.WriteLine("fixture inner: "+inner.GetType().Name+" "+inner.Message);return 7;}
        finally{
            var parent=Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.GetTempPath()));
            if(string.Equals(Path.GetDirectoryName(root),parent,StringComparison.OrdinalIgnoreCase)&&
                Path.GetFileName(root).StartsWith("elf-npk-repair-fixture-",StringComparison.Ordinal)&&
                Directory.Exists(root)&&!File.GetAttributes(root).HasFlag(FileAttributes.ReparsePoint))
                Directory.Delete(root,true);
        }
    }
}
