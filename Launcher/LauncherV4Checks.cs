using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Elf;

internal static class LauncherV4Checks
{
    static void Must(bool ok,string message){if(!ok)throw new InvalidDataException(message);}
    static void Reject(Action action) {
        try{action();}catch(Exception e) when(e is IOException or InvalidDataException or InvalidOperationException or ArgumentException or JsonException){return;}
        throw new Exception("unexpected acceptance");
    }
    internal static int Run(){
        string root=Path.GetFullPath(Path.Combine(Path.GetTempPath(),"elf-launcher-v4-"+Guid.NewGuid().ToString("N")));
        if(Directory.Exists(root)||File.Exists(root))return 8;
        Directory.CreateDirectory(root);
        try{
            var config=Path.Combine(root,"realms.json");
            Must(LauncherCatalog.Load(config).Realms.Length==1,"local fallback");
            File.WriteAllText(config,"""{"version":1,"realms":[{"name":"one","host":"127.0.0.1","notice":"offline"},{"name":"two","host":"second.test","maintenance":true}]}""");
            var catalog=LauncherCatalog.Load(config);
            Must(catalog.Realms[1].Maintenance && catalog.Realms[0].Notice=="offline","multi realm / notice");
            File.WriteAllText(config,"""{"version":1,"realms":[{"name":"x","host":"127.0.0.1"},{"name":"X","host":"a.test"}]}""");
            Reject(()=>LauncherCatalog.Load(config));
            File.WriteAllText(config,"""{"version":1,"realms":[{"name":"x","host":"https://invalid.test/x"}]}""");
            Reject(()=>LauncherCatalog.Load(config));
            File.WriteAllText(config,"""{"version":1,"realms":[{"name":"x","host":"127.0.0.1","extra":1}]}""");
            Reject(()=>LauncherCatalog.Load(config));
            using var old=JsonDocument.Parse("""{"ok":true,"registration":true}""");
            var absent=RealmLive.Read(old.RootElement); Must(absent.Players==null && absent.Notice==null && absent.Maintenance==null,"legacy health");
            using var current=JsonDocument.Parse("""{"ok":true,"onlinePlayers":0,"maintenance":true,"notice":"notice"}""");
            var stat=RealmLive.Read(current.RootElement); Must(stat.Players==0 && stat.Maintenance==true && stat.Notice=="notice","current health");
            using var bad=JsonDocument.Parse("""{"ok":true,"onlinePlayers":-5,"notice":12}""");
            Must(RealmLive.Read(bad.RootElement).Players==null && RealmLive.Read(bad.RootElement).Notice==null,"bad metrics");
            var local=new Realm("local","127.0.0.1","local notice",true);
            var shown=RealmPresentation.Compose(local,new RealmLive(3,true,null));
            Must(shown.Count=="在线人数：3" && shown.Notice=="维护中 · 区服公告：local notice","one maintenance prefix");
            var refreshed=RealmPresentation.Compose(local with {Maintenance=false},new RealmLive(0,false,"remote notice"));
            Must(refreshed.Count=="在线人数：0" && refreshed.Notice=="服务端公告：remote notice","maintenance cleared");
            var failed=RealmPresentation.Compose(local with {Maintenance=false},null,true);
            Must(failed.Count=="在线人数：检测失败" && failed.Notice=="区服公告：local notice","failed probe discards stale online and remote notice");
            var missing=RealmPresentation.Compose(local with {Maintenance=false},absent);
            Must(missing.Count=="在线人数：服务端未提供","legacy count not zero");
            string src=Path.Combine(root,"custom"),pack=Path.Combine(root,"reference"),dest=Path.Combine(root,"repaired");
            Directory.CreateDirectory(src);Directory.CreateDirectory(pack);
            // The combined release deliberately disables mixed legacy
            // replacement, including its previously writable test paths.
            foreach(var f in new[]{"DNF.exe","Script.pvf","sk.dat"}){
                File.WriteAllText(Path.Combine(src,f),"inert-source-"+f);
                File.WriteAllText(Path.Combine(pack,f),"inert-media-"+f);
            }
            Reject(()=>VerifiedRepair.Create(src,pack,dest));
            Reject(()=>TrustedPatch.Inspect(src,pack,new PatchPin("legacy",new string('A',64))));
            Reject(()=>TrustedPatch.Apply(src,pack,dest,new PatchPin("legacy",new string('A',64))));
            Must(!Directory.Exists(dest)&&!File.Exists(Path.Combine(src,TrustedPatch.ReceiptFile)),"legacy paths refused before publication");
            foreach(var f in new[]{"DNF.exe","Script.pvf","sk.dat"})
                Must(File.ReadAllText(Path.Combine(src,f))=="inert-source-"+f,"legacy protection fixture unchanged");
            Reject(()=>TrustedPatch.Canonical("ImagePacks2/../unit.npk"));
            Reject(()=>TrustedPatch.Canonical("ImagePacks2/NUL.npk"));
            Reject(()=>TrustedPatch.Canonical("hook.dll"));
            var server=Path.Combine(root,"local-server");Directory.CreateDirectory(server);
            var oldRoot=Environment.GetEnvironmentVariable("ELF_LOCAL_SERVER_ROOT");
            try{
                Environment.SetEnvironmentVariable("ELF_LOCAL_SERVER_ROOT",server);
                File.WriteAllText(Path.Combine(server,"config.json"),"""{"publicAddress":"127.0.0.1","channelPort":7001}""");
                Must(DnfLauncher.ClientLauncher.BuildStartInfo(src,"127.0.0.1",7001,"test").Environment["DNF100_SERVER_ROOT"]==server,"explicit local server");
                Must(DnfLauncher.ClientLauncher.BuildStartInfo(src,"192.0.2.2",7001,"test").Environment["DNF100_SERVER_ROOT"]==src,"remote root unchanged");
                File.WriteAllText(Path.Combine(server,"config.json"),"""{"publicAddress":"192.0.2.10","channelPort":7001}""");
                Reject(()=>DnfLauncher.ClientLauncher.BuildStartInfo(src,"127.0.0.1",7001,"test"));
            }finally{Environment.SetEnvironmentVariable("ELF_LOCAL_SERVER_ROOT",oldRoot);}
            return 0;
        }catch(Exception ex){Console.Error.WriteLine(ex);return 7;}
        finally{
            var parent=Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.GetTempPath()));
            if(string.Equals(Path.GetDirectoryName(root),parent,StringComparison.OrdinalIgnoreCase) &&
                Path.GetFileName(root).StartsWith("elf-launcher-v4-",StringComparison.Ordinal) && Directory.Exists(root))
                Directory.Delete(root,true);
        }
    }
}
