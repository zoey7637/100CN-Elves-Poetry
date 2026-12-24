using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Windows;

namespace Elf;
internal static class CombinedUpdatePolicyChecks
{
    internal static int Run()
    {
        int count=0;string? root=null;
        void Must(bool ok,string label){if(!ok)throw new InvalidOperationException("combined policy fixture: "+label);count++;}
        void Refuse(Action action,string label){
            try{action();}catch(InvalidOperationException e) when(e.Message==CandidateUpdatePolicy.DisabledMessage){count++;return;}
            throw new InvalidOperationException("unexpected legacy entry behavior: "+label);
        }
        try{
            foreach(var (verb,length) in new[]{("--repair-client-copy",4),("--inspect-local-patch",3),
                ("--apply-local-patch",4),("--repair-npk-copy",4)}){
                var args=new[]{verb}.Concat(Enumerable.Repeat("not-a-real-path",length-1)).ToArray();
                Must(CandidateUpdatePolicy.BlockedCommandExit(args)==5,"correct old/write command blocked");
                Must(CandidateUpdatePolicy.BlockedCommandExit([verb])==4,"bad argument count rejected");
                Must(CandidateUpdatePolicy.BlockedCommandExit(args.Concat(["extra"]).ToArray())==4,"extra argument rejected");
            }
            Must(CandidateUpdatePolicy.BlockedCommandExit(["--REPAIR-NPK-COPY","a","b","c"])==5,"case alias cannot activate");
            Must(CandidateUpdatePolicy.BlockedCommandExit(["--inspect-resource-repair","a","b"])==null,"read-only NPK preview retained");
            Must(CandidateUpdatePolicy.BlockedCommandExit(["--inspect-client-layout","a"])==null,"read-only layout preflight retained");
            Must(CandidateUpdatePolicy.BlockedCommandExit(["--inspect-client-integrity","a","b"])==null,"read-only integrity retained");
            Must(CandidateUpdatePolicy.BlockedCommandExit(["--check-client","a"])==null,"explicit read-only original marker check retained");
            root=Directory.CreateTempSubdirectory("elf-combined-policy-fixture-").FullName;
            string source=Path.Combine(root,"client"),media=Path.Combine(root,"media"),dest=Path.Combine(root,"dest");
            Directory.CreateDirectory(source);Directory.CreateDirectory(media);
            foreach(var name in new[]{"DNF.exe","Script.pvf","sk.dat"}){
                File.WriteAllText(Path.Combine(source,name),"inert-original-"+name);
                File.WriteAllText(Path.Combine(media,name),"inert-not-to-replace-"+name);
            }
            string Digest(string path)=>Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
            var before=Directory.GetFiles(source).ToDictionary(f=>Path.GetFileName(f)!,Digest);
            Refuse(()=>VerifiedRepair.Create(source,media,dest),"old repair public entry");
            Refuse(()=>VerifiedRepair.Create(source,media,dest,[("Script.pvf",1,new string('A',64))]),"old repair custom pins");
            Refuse(()=>VerifiedRepair.Create(source,media,dest,[("sk.dat",1,new string('A',64))],true,new(1,1,"legacy",new string('A',64))),
                "mixed patch path with receipt");
            Refuse(()=>TrustedPatch.Apply(source,media,dest,new("legacy",new string('A',64))),"old mixed apply");
            Refuse(()=>TrustedPatch.Inspect(source,media,new("legacy",new string('A',64))),"old mixed preview");
            Refuse(()=>TrustedPatch.WriteReceipt(source,new(1,1,"legacy",new string('A',64))),"old receipt write");
            Must(!Directory.Exists(dest)&&!Directory.EnumerateDirectories(root,"dest*").Any(),"no legacy staging or copy");
            Must(!File.Exists(Path.Combine(source,TrustedPatch.ReceiptFile)),"no old receipt created");
            Must(before.Count==Directory.GetFiles(source).Length&&Directory.GetFiles(source).All(f=>before[Path.GetFileName(f)!]==Digest(f)),
                "all inert protected original fixture bytes remain identical");
            Must(!PublisherReleaseVerifier.Embedded.Enabled,"production issuer disabled");
            try{
                _=new PersistentPublisherCheckpoint(Path.Combine(root,"unconfigured"),null);
                throw new InvalidOperationException("unexpected production witness acceptance");
            }catch(InvalidDataException){count++;}
            Must(!Directory.Exists(Path.Combine(root,"unconfigured")),"unconfigured trusted witness does not write");

            var catalogPath=Path.Combine(root,"catalog.json");
            var fallback=LauncherCatalog.Load(catalogPath);
            Must(fallback.Repair==null&&fallback.Layout==null&&fallback.Patch==null&&fallback.Integrity==null,"all pins default disabled");
            var catalog=new LauncherCatalog(1,[LauncherCatalog.Local],
                Patch:new("legacy",new string('A',64)),
                Integrity:new("asset-read-only",new string('B',64)),
                Repair:new("npk-read-only",new string('C',64)),
                Layout:new("layout-read-only",new string('D',64)));
            File.WriteAllText(catalogPath,JsonSerializer.Serialize(catalog));
            var parsed=LauncherCatalog.Load(catalogPath);
            Must(parsed.Patch==catalog.Patch&&parsed.Integrity==catalog.Integrity&&parsed.Repair==catalog.Repair&&parsed.Layout==catalog.Layout,
                "single strict catalog keeps separate independent pin types");
            string raw=JsonSerializer.Serialize(catalog);
            File.WriteAllText(catalogPath,raw[..^1]+",\"layout\":"+JsonSerializer.Serialize(catalog.Layout)+"}");
            try{_ = LauncherCatalog.Load(catalogPath);throw new InvalidOperationException("duplicate pin accepted");}
            catch(InvalidDataException){count++;}
            File.WriteAllText(catalogPath,raw[..^1]+",\"repair\":"+JsonSerializer.Serialize(catalog.Repair)+"}");
            try{_ = LauncherCatalog.Load(catalogPath);throw new InvalidOperationException("duplicate repair accepted");}
            catch(InvalidDataException){count++;}
            var app=new Application{ShutdownMode=ShutdownMode.OnExplicitShutdown};
            var window=new MainWindow();
            Must(window.CheckCombinedUpdateButtons(fallback),"default unshown WPF both legacy buttons disabled");
            Must(window.CheckCombinedUpdateButtons(parsed),"even valid explicit pins cannot enable combined write buttons");
            window.Close();app.Shutdown();
            Console.WriteLine($"PASS {count} combined update policy checks; all legacy and unsigned write routes refused; unshown WPF controls and inert markers only.");
            return 0;
        }catch(Exception e){Console.Error.WriteLine(e is InvalidOperationException?e.Message:"Combined fixture failed: "+e.GetType().Name);return 1;}
        finally{
            if(root!=null)try{
                string actual=VerifiedRepair.FullLocal(root),parent=Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.GetTempPath()));
                if(Path.GetDirectoryName(actual)?.Equals(parent,StringComparison.OrdinalIgnoreCase)==true&&
                    Path.GetFileName(actual).StartsWith("elf-combined-policy-fixture-",StringComparison.Ordinal)){
                    void Clean(string dir){
                        VerifiedRepair.NoLink(dir);
                        foreach(var file in Directory.GetFiles(dir)){VerifiedRepair.NoLink(file);File.Delete(file);}
                        foreach(var child in Directory.GetDirectories(dir)){VerifiedRepair.NoLink(child);Clean(child);}
                        Directory.Delete(dir,false);
                    }
                    Clean(actual);
                }
            }catch{}
        }
    }
}
