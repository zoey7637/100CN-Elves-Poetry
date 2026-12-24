using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Elf;
internal static class ClientAssetAuditChecks
{
    static int checks;
    static int links;
    static void Must(bool yes,string label){if(!yes)throw new InvalidDataException(label);checks++;}
    static void Reject(Action body,string label){
        try{body();}catch(Exception e) when(e is IOException or InvalidDataException or ArgumentException or UnauthorizedAccessException or JsonException){checks++;return;}
        throw new InvalidDataException(label);
    }
    static string Hash(string data)=>Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(data)));
    internal static int Run()
    {
        string root=Directory.CreateTempSubdirectory("elf-resource-audit-").FullName;
        try{
            var client=Path.Combine(root,"client");var media=Path.Combine(root,"media");
            var assets=Path.Combine(client,"ImagePacks2");
            Directory.CreateDirectory(assets);Directory.CreateDirectory(media);
            var good=Path.Combine(assets,"good.npk");var wrongSize=Path.Combine(assets,"size.npk");var wrongHash=Path.Combine(assets,"hash.npk");
            File.WriteAllText(good,"abc");File.WriteAllText(wrongSize,"longer");File.WriteAllText(wrongHash,"xyz");
            File.WriteAllText(Path.Combine(assets,"unlisted.npk"),"ignore");
            Directory.CreateDirectory(Path.Combine(assets,"directory.npk"));
            IntegrityEntry E(string name,string text="abc")=>new(name,Encoding.UTF8.GetByteCount(text),Hash(text));
            IntegrityPin PutRaw(string data,string name="fixture"){
                File.WriteAllText(Path.Combine(media,ClientAssetAudit.ManifestFile),data);
                return new(name,Hash(data));
            }
            IntegrityPin Put(params IntegrityEntry[] files)=>PutRaw(JsonSerializer.Serialize(new IntegrityManifest(1,"fixture",files)));
            var valid=E("ImagePacks2/good.npk");
            var pin=Put(valid,E("ImagePacks2/size.npk"),E("ImagePacks2/hash.npk"),E("ImagePacks2/missing.npk"),E("ImagePacks2/directory.npk"),E("ImagePacks2/absent/a.npk"));
            var res=ClientAssetAudit.Inspect(client,media,pin);
            Must(res.ListedFiles==6&&res.MatchedFiles==1&&res.MissingFiles==2&&res.SizeMismatches==1&&res.HashMismatches==1&&res.UnsafePaths==1&&res.UnreadableFiles==0,"distinct result classifications");
            Must(res.Issues.Length==5&&res.Issues.Any(x=>x.Path=="ImagePacks2/missing.npk"&&x.Status=="missing"),"relative issue identifies optional repair target");
            Must(!res.AllListedMatch&&!res.WholeClientVerified&&res.Coverage=="manifest-listed-local-files-only","no whole-client claim");
            Must(!File.Exists(Path.Combine(client,"Script.pvf"))&&!File.Exists(Path.Combine(client,"sk.dat"))&&!File.Exists(Path.Combine(client,"DNF.exe")),"no mandatory script/key/exe");
            Must(File.ReadAllText(good)=="abc"&&File.ReadAllText(wrongSize)=="longer"&&File.ReadAllText(wrongHash)=="xyz"&&File.ReadAllText(Path.Combine(assets,"unlisted.npk"))=="ignore","read only no writes");
            pin=Put(valid);
            var exact=ClientAssetAudit.Inspect(client,media,pin);
            Must(exact.AllListedMatch&&exact.ListedFiles==1&&exact.ListedBytes==3&&exact.Issues.Length==0&&!exact.WholeClientVerified,"scoped successful asset verification");
            Reject(()=>ClientAssetAudit.Inspect(client,media,new("fixture",Hash("wrong"))),"wrong digest");
            Reject(()=>ClientAssetAudit.Inspect(client,media,new("other",pin.ManifestSha256)),"wrong release");
            Reject(()=>ClientAssetAudit.Inspect(client,client,pin),"same root");
            Reject(()=>ClientAssetAudit.Inspect(client,Path.Combine(client,"ImagePacks2"),pin),"nested manifest root");
            Reject(()=>ClientAssetAudit.Inspect(media,client,pin),"wrong selected client");
            Reject(()=>ClientAssetAudit.Inspect(@"\\localhost\C$\not-used",media,pin),"UNC refused before reading");
            Reject(()=>ClientAssetAudit.Inspect(@"\\?\C:\not-used",media,pin),"device namespace refused before reading");
            Reject(()=>ClientAssetAudit.Inspect(".",media,pin),"relative path refused");
            string[] paths={"../outside.npk","ImagePacks2/../outside.npk","ImagePacks2/a/../../outside.npk","C:/outside.npk",
                @"ImagePacks2\good.npk","ImagePacks2//x.npk","ImagePacks2/./x.npk","ImagePacks2/NUL.npk","ImagePacks2/COM\u00b9.npk",
                "ImagePacks2/LPT1 .npk","ImagePacks2/asset:stream.npk","ImagePacks2/x.npk ","ImagePacks2/x.npk.","ImagePacks2/a\u202E.npk",
                "assets/x.npk","config.json","server.json","ImagePacks2/evil.dll","ImagePacks2/evil.exe"};
            foreach(string path in paths)Reject(()=>ClientAssetAudit.Inspect(client,media,Put(valid,E(path))),"unsafe or unauthorized manifest path");
            Reject(()=>ClientAssetAudit.Inspect(client,media,Put(valid,E("ImagePacks2/GOOD.npk"))),"case-insensitive duplicate paths");
            Reject(()=>ClientAssetAudit.Inspect(client,media,Put(new IntegrityEntry("ImagePacks2/good.npk",-1,Hash("abc")))),"negative size");
            Reject(()=>ClientAssetAudit.Inspect(client,media,Put(new IntegrityEntry("ImagePacks2/good.npk",3,"not a digest"))),"invalid sha");
            Reject(()=>ClientAssetAudit.Inspect(client,media,Put()),"empty coverage");
            Reject(()=>ClientAssetAudit.Inspect(client,media,PutRaw("""{"Format":1,"format":1,"Release":"fixture","Files":[]}""")),"duplicate JSON key");
            Reject(()=>ClientAssetAudit.Inspect(client,media,PutRaw("""{"Format":2,"Release":"fixture","Files":[]}""")),"unknown format");
            Reject(()=>ClientAssetAudit.Inspect(client,media,PutRaw("""{"Format":1,"Release":"fixture","Files":[{"Path":"ImagePacks2/good.npk","Sha256":""}]}""")),"missing length");
            var duplicateFields=$$"""{"Format":1,"Release":"fixture","Files":[{"Path":"ImagePacks2/good.npk","path":"ImagePacks2/good.npk","Length":3,"Sha256":"{{Hash("abc")}}"}]}""";
            Reject(()=>ClientAssetAudit.Inspect(client,media,PutRaw(duplicateFields)),"duplicate entry key");
            var cfg=Path.Combine(root,"catalog.json");
            Must(LauncherCatalog.Load(cfg).Integrity==null,"default unconfigured");
            var standard=JsonSerializer.Serialize(new LauncherCatalog(1,[LauncherCatalog.Local],null,new("fixture",Hash("fixed"))));
            File.WriteAllText(cfg,standard);
            Must(LauncherCatalog.Load(cfg).Integrity?.Label=="fixture","trusted optional issuer pin");
            File.WriteAllText(cfg,standard.Replace(Hash("fixed"),"not-a-pin"));
            Reject(()=>LauncherCatalog.Load(cfg),"invalid issuer pin");
            // Old release markers are permission-scoped optional read-only listings, not required.
            pin=Put(valid,E("DNF.exe"),E("Script.pvf"),E("sk.dat"));
            var optional=ClientAssetAudit.Inspect(client,media,pin);
            Must(optional.MissingFiles==3&&optional.MatchedFiles==1,"explicit optional markers can be observed without changing them");
            Must(!File.Exists(Path.Combine(client,"Script.pvf"))&&!File.Exists(Path.Combine(client,"sk.dat")),"optional script and key remain untouched");
            // Actual file-link test where normal Windows user permissions support it;
            // never request elevation merely for a test. The fixture's junction check
            // may also be performed externally without testing a real client.
            var outside=Path.Combine(root,"outside");Directory.CreateDirectory(outside);
            var secret=Path.Combine(outside,"unit.npk");File.WriteAllText(secret,"abc");
            var link=Path.Combine(assets,"link");
            bool linkCreated=false;
            try{Directory.CreateSymbolicLink(link,outside);linkCreated=true;}
            catch(Exception e) when(e is IOException or UnauthorizedAccessException or PlatformNotSupportedException){}
            if(linkCreated){
                try{
                    var blocked=ClientAssetAudit.Inspect(client,media,Put(E("ImagePacks2/link/unit.npk")));
                    Must(blocked.UnsafePaths==1&&blocked.MatchedFiles==0,"actual directory link does not expose outside contents");
                    links++;
                }finally{Directory.Delete(link);}
            }
            Console.WriteLine($"PASS {checks} pinned resource audit checks; real link fixtures={links}; no real client, network, writes or GUI.");
            return 0;
        }catch(Exception e){Console.Error.WriteLine("FAIL resource audit after "+checks+" checks "+e.GetType().Name+": "+e.Message);return 7;}
        finally{
            var parent=Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.GetTempPath()));
            if(string.Equals(Path.GetDirectoryName(root),parent,StringComparison.OrdinalIgnoreCase)&&
                Path.GetFileName(root).StartsWith("elf-resource-audit-",StringComparison.Ordinal)&&
                Directory.Exists(root)&&!File.GetAttributes(root).HasFlag(FileAttributes.ReparsePoint))
                Directory.Delete(root,true);
        }
    }
}
