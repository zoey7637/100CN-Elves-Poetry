using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Elf;

internal static class ClientLayoutChecks
{
    static byte[] Bytes(string s)=>Encoding.UTF8.GetBytes(s);
    static string Sha(byte[] b)=>Convert.ToHexString(SHA256.HashData(b));
    static string At(string root,string path)=>Path.Combine(root,path.Replace('/',Path.DirectorySeparatorChar));
    static void Put(string root,string path,byte[] data){
        string full=At(root,path);Directory.CreateDirectory(Path.GetDirectoryName(full)!);File.WriteAllBytes(full,data);
    }
    static void Put(string root,string path,string data)=>Put(root,path,Bytes(data));
    internal static int Run()
    {
        string? root=null;int checks=0,links=0;
        void Must(bool ok,string name){if(!ok)throw new InvalidOperationException("fixture assertion: "+name);checks++;}
        void Reject(Action action,string name){
            try{action();}catch(Exception e) when(e is IOException or InvalidDataException or JsonException or UnauthorizedAccessException or ArgumentException){
                checks++;return;
            }
            throw new InvalidOperationException("unexpected acceptance: "+name);
        }
        try{
            root=Directory.CreateTempSubdirectory("elf-client-layout-fixture-").FullName;
            string client=Path.Combine(root,"client"),media=Path.Combine(root,"issuer");
            Directory.CreateDirectory(client);Directory.CreateDirectory(media);
            var a=ClientLayoutAudit.Inspect(client);
            Must(a.Status=="required-missing"&&a.ExitCode==6&&a.RequiredPresent==0&&a.ConfigState=="missing-config","empty root missing ordinary layout");
            Put(client,"DNF.exe","synthetic game marker");
            Put(client,"dnf_launcher.exe","root-placement");
            Put(client,"DnfBridge.exe","root-placement");
            Put(client,"Config/launcher.json","{\"clientDirectory\":\".\"}");
            a=ClientLayoutAudit.Inspect(client);
            Must(a.RootLevelLauncherPlacement&&a.RequiredPresent==1&&a.Status=="required-missing"&&a.ExitCode==6,
                "root-level copied launcher not accepted as author child layout");
            string folder=ClientLayoutAudit.LauncherFolder;
            string[] names=["DNF.exe",folder+"/dnf_launcher.exe",folder+"/DnfBridge.exe",folder+"/DnfBridge.dll"];
            string[] payloads=["synthetic game marker","synthetic launcher","synthetic bridge exe","synthetic bridge dll"];
            for(int i=0;i<names.Length;i++)Put(client,names[i],payloads[i]);
            // Deliberately unsuitable protected paths. They are not requirements
            // and must never be opened as a layout entry (even when pinned).
            Directory.CreateDirectory(At(client,"Script.pvf"));
            Directory.CreateDirectory(At(client,"sk.dat"));
            string cfg=ClientLayoutAudit.NestedConfig, direct=ClientLayoutAudit.DirectConfig;
            const string sensitive="fixture-private-account-password-ticket-sentinel";
            void Config(string path=ClientLayoutAudit.NestedConfig,string directory="..")=>
                Put(client,path,JsonSerializer.Serialize(new{clientDirectory=directory,privateFixture=sensitive}));
            Config();
            a=ClientLayoutAudit.Inspect(client);
            Must(a.Status=="issuer-unknown"&&a.ExitCode==5&&a.RequiredPresent==4&&a.ConfigState=="matches-selected-root"&&
                a.ConfigRelativePath==cfg&&!a.WholeClientVerified&&!a.PlayabilityVerified,"canonical structural layout, unknown issuer");
            Must(!JsonSerializer.Serialize(a).Contains(sensitive,StringComparison.Ordinal)&&!JsonSerializer.Serialize(a).Contains(root,StringComparison.Ordinal),
                "report does not echo config contents or absolute paths");
            a=ClientLayoutAudit.Inspect(client,Path.Combine(root,"not-a-media-directory"));
            Must(a.Status=="issuer-unknown"&&a.IssuerState=="no-layout-authority","unknown issuer media not inspected by default");
            Config(directory:client);
            Must(ClientLayoutAudit.Inspect(client).ConfigState=="matches-selected-root","absolute explicitly matching client path");
            Config(directory:Path.Combine(root,"alias","..","client"));
            Must(ClientLayoutAudit.Inspect(client).ConfigState=="invalid-client-directory","absolute dot-segment alias refused");
            Config(directory:client+Path.DirectorySeparatorChar);
            Must(ClientLayoutAudit.Inspect(client).ConfigState=="matches-selected-root","ordinary absolute trailing separator");
            Config(directory:"../");
            Must(ClientLayoutAudit.Inspect(client).ConfigState=="matches-selected-root","normal relative parent");
            Config(directory:Path.Combine(root,"different"));
            a=ClientLayoutAudit.Inspect(client);
            Must(a.Status=="config-invalid"&&a.ExitCode==7&&a.ConfigState=="client-directory-mismatch"&&
                !JsonSerializer.Serialize(a).Contains("different"),"different directory lexical mismatch without opening it");
            foreach(string bad in new[]{".","../../another",@"\\server\share",@"C:relative","http://example.invalid",".. /","..\u0001"}){
                Config(directory:bad);
                Must(ClientLayoutAudit.Inspect(client).ConfigState=="invalid-client-directory","invalid unsupported client path");
            }
            Put(client,cfg,"{");
            Must(ClientLayoutAudit.Inspect(client).ConfigState=="invalid-config-json","bad config JSON");
            Put(client,cfg,new byte[]{0xFF,0xFE,0x00});
            Must(ClientLayoutAudit.Inspect(client).ConfigState=="invalid-config-json","invalid UTF8 config");
            Put(client,cfg,"{\"other\":true}");
            Must(ClientLayoutAudit.Inspect(client).ConfigState=="missing-client-directory","no client path");
            Put(client,cfg,"{\"clientDirectory\":1}");
            Must(ClientLayoutAudit.Inspect(client).ConfigState=="invalid-client-directory","nonstring client path");
            Put(client,cfg,"{\"clientDirectory\":\"..\",\"ClientDirectory\":\"different\"}");
            Must(ClientLayoutAudit.Inspect(client).ConfigState=="invalid-config-json","ambiguous duplicate path field");
            Put(client,cfg,new string('x',65537));
            Must(ClientLayoutAudit.Inspect(client).ConfigState=="invalid-config-json","config bounded");
            Put(client,cfg,new byte[]{0xEF,0xBB,0xBF}.Concat(Bytes("{\"clientDirectory\":\"..\"}")).ToArray());
            Must(ClientLayoutAudit.Inspect(client).ConfigState=="matches-selected-root","normal BOM config accepted");
            Config();Config(direct);
            Must(ClientLayoutAudit.Inspect(client).ConfigState=="ambiguous-config","both recognized config paths are ambiguous, not guessed");
            File.Delete(At(client,cfg));
            a=ClientLayoutAudit.Inspect(client);
            Must(a.ConfigRelativePath==direct&&a.ConfigState=="matches-selected-root","documented direct config variant");
            File.Delete(At(client,direct));Config();
            File.Delete(At(client,names[3]));
            Must(ClientLayoutAudit.Inspect(client).Status=="required-missing","missing required ordinary DLL");
            Directory.CreateDirectory(At(client,names[3]));
            Must(ClientLayoutAudit.Inspect(client).Status=="unsafe-layout","directory at ordinary DLL path refused");
            Directory.Delete(At(client,names[3]),false);Put(client,names[3],payloads[3]);

            var goodFiles=new LayoutFileSpec[]{new(names[0],Bytes(payloads[0]).Length,Sha(Bytes(payloads[0]))),
                new(names[1]),new(names[2],Bytes(payloads[2]).Length),new(names[3],null,Sha(Bytes(payloads[3])))};
            ClientLayoutPin Manifest(LayoutFileSpec[] items,string path=ClientLayoutAudit.NestedConfig,string release="fixture-layout"){
                byte[] data=JsonSerializer.SerializeToUtf8Bytes(new ClientLayoutManifest(1,release,path,items));
                Put(media,ClientLayoutAudit.ManifestFile,data);return new(release,Sha(data));
            }
            var pin=Manifest(goodFiles);
            a=ClientLayoutAudit.Inspect(client,null,pin);
            Must(a.Status=="issuer-unknown"&&a.IssuerState=="missing-issuer-media","configured pin but no media cannot claim release");
            a=ClientLayoutAudit.Inspect(client,media,pin);
            Must(a.Status=="layout-matches-pinned-manifest"&&a.ExitCode==0&&a.IssuerState=="manifest-pin-matched"&&
                a.ManifestFiles==4&&a.ManifestMatched==4&&a.SizesChecked==2&&a.Sha256Checked==2&&!a.AllListedFilesShaChecked,
                "valid pinned scope, optional presence/size/hash distinguished");
            Must(!a.WholeClientVerified&&!a.PlayabilityVerified&&a.ConfigState=="matches-selected-root",
                "success does not certify entire client or game startup");
            string sourceBefore=Sha(File.ReadAllBytes(At(client,cfg)));
            var allHash=names.Select((n,i)=>new LayoutFileSpec(n,null,Sha(Bytes(payloads[i])))).ToArray();
            var allPin=Manifest(allHash);
            Must(ClientLayoutAudit.Inspect(client,media,allPin).AllListedFilesShaChecked,"issuer lists all four with exact hashes");
            Must(Sha(File.ReadAllBytes(At(client,cfg)))==sourceBefore,"config bytes unchanged");
            a=ClientLayoutAudit.Inspect(client,media,new("fixture-layout",new string('F',64)));
            Must(a.Status=="manifest-rejected"&&a.ExitCode==4&&a.IssuerState=="manifest-rejected","wrong fixed manifest digest");
            Must(ClientLayoutAudit.Inspect(client,media,new("other-label",allPin.ManifestSha256)).Status=="manifest-rejected","wrong issuer label");
            Must(ClientLayoutAudit.Inspect(client,client,allPin).Status=="manifest-rejected","same client/issuer root refused");
            Directory.CreateDirectory(Path.Combine(client,"untrusted-media"));
            Must(ClientLayoutAudit.Inspect(client,Path.Combine(client,"untrusted-media"),allPin).Status=="manifest-rejected","nested issuer media refused");
            foreach(string prohibited in new[]{"Script.pvf","sk.dat","TCLS/anything.dll","AntiCheatExpert/anything.dll",
                "ImagePacks2/a.npk","2.0登录器/TCLS.dll","2.0登录器/Config/launcher.json","2.0登录器/../DNF.exe",
                "2.0登录器/data/user.ini","DNF.exe:ads","/DNF.exe","dnf.exe","2.0登录器\\DnfBridge.dll"}){
                var invalid=Manifest(goodFiles.Concat([new LayoutFileSpec(prohibited)]).ToArray());
                a=ClientLayoutAudit.Inspect(client,media,invalid);
                Must(a.Status=="manifest-rejected"&&a.Sha256Checked==0&&a.ManifestFiles==0,"protected/other/alias manifest path rejected before hashing");
            }
            var partial=Manifest(goodFiles[..3]);
            Must(ClientLayoutAudit.Inspect(client,media,partial).Status=="manifest-rejected","issuer cannot omit required binary");
            var duplicate=Manifest(goodFiles.Concat([goodFiles[0]]).ToArray());
            Must(ClientLayoutAudit.Inspect(client,media,duplicate).Status=="manifest-rejected","duplicate layout entry");
            var badLength=Manifest(goodFiles.Select((x,i)=>i==0?x with {Length=-1}:x).ToArray());
            Must(ClientLayoutAudit.Inspect(client,media,badLength).Status=="manifest-rejected","invalid optional length");
            var badHash=Manifest(goodFiles.Select((x,i)=>i==0?x with {Sha256="bad"}:x).ToArray());
            Must(ClientLayoutAudit.Inspect(client,media,badHash).Status=="manifest-rejected","invalid optional hash");
            var mismatchCfg=Manifest(goodFiles,direct);
            a=ClientLayoutAudit.Inspect(client,media,mismatchCfg);
            Must(a.Status=="listed-files-mismatch"&&a.ExitCode==8&&a.Issues.Any(x=>x.State=="manifest-config-layout-mismatch"),
                "pinned config path and actual variant mismatch");
            var badCfg=Manifest(goodFiles,"Config/launcher.json");
            Must(ClientLayoutAudit.Inspect(client,media,badCfg).Status=="manifest-rejected","manifest can't authorize root placement");
            pin=Manifest(goodFiles);
            Put(client,names[0],payloads[0]+"-longer");
            a=ClientLayoutAudit.Inspect(client,media,pin);
            Must(a.Status=="listed-files-mismatch"&&a.Issues.Any(x=>x.Path==names[0]&&x.State=="size-mismatch"&&!x.Sha256Checked),
                "size mismatch without expensive hash");
            Put(client,names[0],payloads[0]);
            Put(client,names[3],"other synthetic dll!");
            a=ClientLayoutAudit.Inspect(client,media,pin);
            Must(a.Status=="listed-files-mismatch"&&a.Issues.Any(x=>x.Path==names[3]&&x.State=="sha256-mismatch"&&x.Sha256Checked),
                "optional hash mismatch distinct");
            Put(client,names[3],payloads[3]);
            var extra=new LayoutFileSpec(folder+"/flutter_windows.dll");
            var ext=Manifest(goodFiles.Concat([extra]).ToArray());
            a=ClientLayoutAudit.Inspect(client,media,ext);
            Must(a.Status=="listed-files-mismatch"&&a.Issues.Any(x=>x.Path==extra.Path&&x.State=="missing"),
                "listed ordinary optional dependency missing");
            Put(client,extra.Path,"fixture ordinary runtime");
            Must(ClientLayoutAudit.Inspect(client,media,ext).Status=="layout-matches-pinned-manifest","explicit ordinary optional dependency present");

            // A symlink, where ordinary account access supports creation, must
            // never be followed. No elevation requested; external junction CLI
            // tests may independently supplement this optional fixture.
            string linkClient=Path.Combine(root,"link-client");
            Directory.CreateDirectory(linkClient);Put(linkClient,"DNF.exe","fixture");
            string target=At(client,folder),linkPath=At(linkClient,folder);
            bool made=false;
            try{Directory.CreateSymbolicLink(linkPath,target);made=true;}
            catch(Exception e) when(e is IOException or UnauthorizedAccessException or PlatformNotSupportedException){/* optional OS permission */}
            if(made){
                try{
                    Must(ClientLayoutAudit.Inspect(linkClient).Status=="unsafe-layout","launcher directory link refused");
                    links++;
                }finally{Directory.Delete(linkPath,false);}
            }
            string catalog=Path.Combine(root,"catalog.json");
            Must(LauncherCatalog.Load(catalog).Layout==null,"default no independent layout pin");
            File.WriteAllText(catalog,JsonSerializer.Serialize(new LauncherCatalog(1,[LauncherCatalog.Local],null,new("audit",new string('A',64)))));
            Must(LauncherCatalog.Load(catalog).Layout==null,"read-only asset pin not layout authority");
            File.WriteAllText(catalog,JsonSerializer.Serialize(new LauncherCatalog(1,[LauncherCatalog.Local],Layout:pin)));
            Must(LauncherCatalog.Load(catalog).Layout==pin,"explicit independent catalog pin");
            File.WriteAllText(catalog,JsonSerializer.Serialize(new LauncherCatalog(1,[LauncherCatalog.Local],Layout:new("bad","invalid"))));
            Reject(()=>LauncherCatalog.Load(catalog),"invalid layout pin");
            string validCatalog=JsonSerializer.Serialize(new LauncherCatalog(1,[LauncherCatalog.Local],Layout:pin));
            File.WriteAllText(catalog,validCatalog[..^1]+",\"layout\":"+JsonSerializer.Serialize(pin)+"}");
            Reject(()=>LauncherCatalog.Load(catalog),"duplicate case-variant layout pin refused");
            Must(Directory.Exists(At(client,"Script.pvf"))&&Directory.Exists(At(client,"sk.dat"))&&
                Sha(File.ReadAllBytes(At(client,cfg)))==sourceBefore,"ignored protected markers and user configuration never modified by preflight");
            Console.WriteLine($"PASS {checks} client layout preflight checks; symbolic directory fixtures={links}; no real client, writes to client, network, GUI or game launch.");
            return 0;
        }catch(Exception e){Console.Error.WriteLine(e is InvalidOperationException?e.Message:"Layout fixture failed: "+e.GetType().Name);return 1;}
        finally{
            if(root!=null)try{
                var actual=VerifiedRepair.FullLocal(root);var temp=Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.GetTempPath()));
                if(Path.GetDirectoryName(actual)?.Equals(temp,StringComparison.OrdinalIgnoreCase)==true&&
                    Path.GetFileName(actual).StartsWith("elf-client-layout-fixture-",StringComparison.Ordinal)){
                    void Clean(string dir){
                        VerifiedRepair.NoLink(dir);
                        foreach(var file in Directory.GetFiles(dir)){VerifiedRepair.NoLink(file);File.Delete(file);}
                        foreach(var child in Directory.GetDirectories(dir)){VerifiedRepair.NoLink(child);Clean(child);}
                        Directory.Delete(dir,false);
                    }
                    Clean(actual);
                }
            }catch{/* retain unsafe fixture, never follow links */}
        }
    }
}
