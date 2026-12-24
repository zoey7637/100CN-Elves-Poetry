using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Elf;

// Synthetic control-plane stand-in. The independently supplied anchor is held
// by the parent fixture process, not read from local client state. This public
// expected digest is NOT a production witness implementation or authentication
// protocol. Restoring both test files cannot fool the parent-held anchor.
internal sealed class FixtureCheckpointWitness : IPublisherCheckpointWitness
{
    internal const string Current="witness.json",Pending="witness-pending.json",LockName="witness.lock";
    readonly string root;
    PublisherCheckpoint anchor;
    readonly bool refuseCas;
    internal FixtureCheckpointWitness(string authority,PublisherCheckpoint independentlyTrustedAnchor,bool refuseCas=false)
    {
        root=ClientAssetAudit.Root(authority);anchor=independentlyTrustedAnchor;this.refuseCas=refuseCas;
        if(!PublisherCheckpointFile.Valid(anchor))throw new InvalidDataException("Fixture authority anchor invalid.");
    }
    PublisherCheckpoint ReadLocked()
    {
        if(PublisherCheckpointFile.EntryExists(root,Pending))throw new InvalidDataException("Fixture witness transaction incomplete.");
        var actual=PublisherCheckpointFile.Read(root,Current);
        if(actual!=anchor)throw new InvalidDataException("Fixture witness differs from independent trusted anchor.");
        return actual;
    }
    public PublisherCheckpoint Read()
    {
        using var locked=PublisherCheckpointFile.Lock(root,LockName);
        return ReadLocked();
    }
    public bool CompareExchange(PublisherCheckpoint expected,PublisherCheckpoint next)
    {
        using var locked=PublisherCheckpointFile.Lock(root,LockName);
        if(ReadLocked()!=expected||!PublisherCheckpointFile.Next(expected,next)||refuseCas)return false;
        PublisherCheckpointFile.WriteNew(root,Pending,next);
        PublisherCheckpointFile.Publish(root,Pending,Current,next);
        anchor=next;
        return ReadLocked()==next;
    }
}

internal static class PublisherCheckpointChecks
{
    const string Release="fixture-checkpoint-r1";
    const string RootPrefix="elf-publisher-checkpoint-fixture-";
    const string FixtureMarker="publisher-checkpoint-synthetic-fixture-v1";
    static readonly PublisherCheckpoint Genesis=new(0,null);
    static byte[] Utf8(string value)=>Encoding.UTF8.GetBytes(value);
    static string Sha(byte[] data)=>Convert.ToHexString(SHA256.HashData(data));
    static void Put(string dir,string file,byte[] bytes)
    {
        var path=Path.Combine(dir,file.Replace('/',Path.DirectorySeparatorChar));
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path,bytes);
    }
    static void Put(string dir,string file,string value)=>Put(dir,file,Utf8(value));
    static byte[] ReadBounded(string dir,string name,int max)
    {
        using var file=ClientAssetAudit.OpenBoundedFile(dir,name);
        if(file.Length<1||file.Length>max)throw new InvalidDataException("Fixture metadata bound.");
        byte[] raw=new byte[(int)file.Length];file.ReadExactly(raw);return raw;
    }
    static string RequireFixtureRoot(string value)
    {
        string root=ClientAssetAudit.Root(value),temp=Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.GetTempPath()));
        if(Path.GetDirectoryName(root)?.Equals(temp,StringComparison.OrdinalIgnoreCase)!=true||
            !Path.GetFileName(root).StartsWith(RootPrefix,StringComparison.Ordinal)||
            !ReadBounded(root,"fixture-marker.txt",128).AsSpan().SequenceEqual(Utf8(FixtureMarker)))
            throw new InvalidDataException("Only the isolated synthetic checkpoint fixture may use this worker.");
        return root;
    }
    // Worker is intentionally inaccessible as a real update command: it
    // accepts only a synthetic nonce TEMP fixture, fixed scenario/modes,
    // parent-supplied PUBLIC anchor and temporary PUBLIC test-key fingerprint.
    internal static int Worker(string[] args)
    {
        if(args.Length!=8)return 4;
        try{
            string root=RequireFixtureRoot(args[1]),scenario=args[2],mode=args[3];
            if(scenario is not ("success" or "pending" or "copy" or "witness" or "conflict" or "bad-proof" or "late-media" or "late-local")||
                mode is not ("read" or "apply" or "crash-pending" or "crash-copy" or "crash-witness" or "cas-conflict" or "tamper-media" or "tamper-local"))
                throw new InvalidDataException("Unknown fixture worker mode.");
            string sub=ClientAssetAudit.Root(Path.Combine(root,scenario));
            var anchor=new PublisherCheckpoint(long.Parse(args[4],CultureInfo.InvariantCulture),args[5]=="-"?null:args[5]);
            var witness=new FixtureCheckpointWitness(Path.Combine(sub,"authority"),anchor,mode=="cas-conflict");
            var store=new PersistentPublisherCheckpoint(Path.Combine(sub,"journal"),witness);
            if(mode=="read"){
                if(store.ReadCurrent()!=anchor)throw new InvalidDataException("Fixture read differs from trusted reference.");
                Console.WriteLine("PASS checkpoint read");return 0;
            }
            byte[] spki=ReadBounded(root,"fixture-public.der",256);
            if(Sha(spki)!=args[6])throw new InvalidDataException("Fixture public key does not match independent parent fingerprint.");
            var verifier=new PublisherReleaseVerifier([new("fixture-authority",spki)],Genesis);
            var pin=new NpkRepairPin(Release,args[7]);var client=Path.Combine(sub,"client");var media=Path.Combine(sub,"media");
            var preview=store.Inspect(verifier,client,media,pin);
            void Crash(CheckpointCommitStage stage){
                if(mode=="crash-pending"&&stage==CheckpointCommitStage.PendingDurable)Environment.Exit(70);
                if(mode=="crash-copy"&&stage==CheckpointCommitStage.CopyPublished)Environment.Exit(71);
                if(mode=="crash-witness"&&stage==CheckpointCommitStage.WitnessAdvanced)Environment.Exit(72);
                if(mode=="tamper-media"&&stage==CheckpointCommitStage.PendingDurable)
                    Put(media,"ImagePacks2/a.npk","bad");
                if(mode=="tamper-local"&&stage==CheckpointCommitStage.WitnessAdvanced)
                    Put(Path.Combine(sub,"journal"),PersistentPublisherCheckpoint.CurrentFile,
                        PublisherCheckpointFile.Serialize(new(1,new string('F',64))));
            }
            var applied=store.Apply(verifier,client,media,Path.Combine(sub,"new-copy"),pin,preview.Admission,Crash);
            if(applied.Repair.Restored!=1||store.ReadCurrent()!=applied.Admission.NextCheckpoint)
                throw new InvalidDataException("Fixture publication not confirmed.");
            Console.WriteLine("PASS checkpoint apply");return 0;
        }catch(Exception e) when(e is IOException or InvalidDataException or UnauthorizedAccessException or
            JsonException or CryptographicException or ArgumentException or FormatException or OverflowException or InvalidOperationException){
            // No paths, test credentials, key bytes, exception messages or
            // private data leave a failed worker.
            Console.WriteLine("REJECT checkpoint");return 4;
        }
    }

    internal static int Run()
    {
        string? root=null;int checks=0,children=0,abrupt=0;
        void Must(bool ok,string label){if(!ok)throw new InvalidOperationException("fixture assertion: "+label);checks++;}
        try{
            root=Directory.CreateTempSubdirectory(RootPrefix).FullName;
            Put(root,"fixture-marker.txt",FixtureMarker);
            root=RequireFixtureRoot(root);
            // Test issuer private key lives only here; its SPKI and synthetic
            // proof can be read by workers. No private key is exported.
            using var signer=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] spki=signer.ExportSubjectPublicKeyInfo();Put(root,"fixture-public.der",spki);
            byte[] target=Utf8("new");
            var manifest=JsonSerializer.SerializeToUtf8Bytes(new NpkRepairManifest(1,Release,[new("ImagePacks2/a.npk",target.Length,Sha(target))]));
            var statement=PublisherReleaseVerifier.CanonicalStatement(new(1,PublisherReleaseVerifier.Purpose,
                "fixture-authority",1,Release,manifest.Length,Sha(manifest),null));
            var signature=signer.SignData(PublisherReleaseVerifier.SigningInput(statement),HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            var next=new PublisherCheckpoint(1,Sha(statement));var initialBytes=PublisherCheckpointFile.Serialize(Genesis);
            var advancedBytes=PublisherCheckpointFile.Serialize(next);
            string PathIn(string scenario,string relative)=>Path.Combine(root,scenario,relative.Replace('/',Path.DirectorySeparatorChar));
            void Init(string scenario){
                string sub=Path.Combine(root,scenario);Directory.CreateDirectory(sub);
                Directory.CreateDirectory(Path.Combine(sub,"journal"));Directory.CreateDirectory(Path.Combine(sub,"authority"));
                Put(sub,"journal/"+PersistentPublisherCheckpoint.CurrentFile,initialBytes);
                Put(sub,"journal/"+PersistentPublisherCheckpoint.LockFile,[]);
                Put(sub,"authority/"+FixtureCheckpointWitness.Current,initialBytes);
                Put(sub,"authority/"+FixtureCheckpointWitness.LockName,[]);
                Put(sub,"client/ImagePacks2/a.npk","bad");
                foreach(var f in new[]{"DNF.exe","Script.pvf","sk.dat","settings/user.ini"})Put(sub,"client/"+f,"synthetic-original-"+f);
                Put(sub,"media/ImagePacks2/a.npk",target);
                Put(sub,"media/"+NpkResourceRepair.ManifestFile,manifest);
                Put(sub,"media/"+SignedNpkRepairGate.StatementFile,statement);
                Put(sub,"media/"+SignedNpkRepairGate.SignatureFile,signature);
            }
            int Child(string scenario,string mode,PublisherCheckpoint anchor)
            {
                string executable=Environment.ProcessPath??throw new InvalidOperationException("No fixture process host.");
                var info=new ProcessStartInfo(executable){UseShellExecute=false,CreateNoWindow=true,
                    RedirectStandardOutput=true,RedirectStandardError=true,WorkingDirectory=root};
                if(Path.GetFileName(executable).Equals("dotnet.exe",StringComparison.OrdinalIgnoreCase))
                    info.ArgumentList.Add(typeof(PublisherCheckpointChecks).Assembly.Location);
                foreach(var a in new[]{"--fixture-checkpoint-worker",root,scenario,mode,anchor.Sequence.ToString(CultureInfo.InvariantCulture),
                    anchor.StatementSha256??"-",Sha(spki),Sha(manifest)})info.ArgumentList.Add(a);
                using var process=Process.Start(info)??throw new InvalidOperationException("Fixture child failed to start.");
                children++;
                var stdout=process.StandardOutput.ReadToEndAsync();var stderr=process.StandardError.ReadToEndAsync();
                if(!process.WaitForExit(30000)){
                    // Exact own benign worker only. Never terminate other processes.
                    process.Kill();process.WaitForExit();
                    throw new InvalidOperationException("Fixture child timed out.");
                }
                string output=stdout.GetAwaiter().GetResult();_ = stderr.GetAwaiter().GetResult();
                int code=process.ExitCode;
                if(code==0&&!output.StartsWith("PASS checkpoint ",StringComparison.Ordinal)||
                    code==4&&!output.StartsWith("REJECT checkpoint",StringComparison.Ordinal))
                    throw new InvalidOperationException("Fixture child produced unexpected terminal contract.");
                if(code is 70 or 71 or 72)abrupt++;
                return code;
            }
            void ReadPass(string s,PublisherCheckpoint a,string why)=>Must(Child(s,"read",a)==0,why);
            void ReadReject(string s,PublisherCheckpoint a,string why)=>Must(Child(s,"read",a)==4,why);
            bool Present(string s,string name)=>File.Exists(PathIn(s,name));
            bool Destination(string s)=>Directory.Exists(PathIn(s,"new-copy"));
            PublisherCheckpoint Local(string s)=>PublisherCheckpointFile.Read(PathIn(s,"journal"),PersistentPublisherCheckpoint.CurrentFile);
            PublisherCheckpoint Authority(string s)=>PublisherCheckpointFile.Read(PathIn(s,"authority"),FixtureCheckpointWitness.Current);
            bool Pending(string s)=>Present(s,"journal/"+PersistentPublisherCheckpoint.PendingFile);
            void SourceUnchanged(string s){
                Must(File.ReadAllText(PathIn(s,"client/ImagePacks2/a.npk"))=="bad","original NPK unchanged");
                foreach(var f in new[]{"DNF.exe","Script.pvf","sk.dat","settings/user.ini"})
                    Must(File.ReadAllText(PathIn(s,"client/"+f))=="synthetic-original-"+f,"original protected fixture unchanged");
            }
            void OutputValid(string s){
                Must(Destination(s)&&File.ReadAllBytes(PathIn(s,"new-copy/ImagePacks2/a.npk")).AsSpan().SequenceEqual(target),
                    "actual isolated repaired copy");
                foreach(var f in new[]{"DNF.exe","Script.pvf","sk.dat","settings/user.ini"})
                    Must(File.ReadAllBytes(PathIn(s,"new-copy/"+f)).AsSpan().SequenceEqual(File.ReadAllBytes(PathIn(s,"client/"+f))),"inherited fixture bytes retained");
            }

            bool blocked=false;
            try{_ =new PersistentPublisherCheckpoint(Path.Combine(root,"unprovisioned"),null);}
            catch(InvalidDataException){blocked=true;}
            Must(blocked&&!Directory.Exists(Path.Combine(root,"unprovisioned")),"no production witness means disabled before filesystem");
            Must(!PublisherReleaseVerifier.Embedded.Enabled,"no production issuer");

            const string s="success";
            Init(s);ReadPass(s,Genesis,"initial independently provisioned read");
            ReadPass(s,Genesis,"second separate process reads same durable initial checkpoint");
            Must(Child(s,"apply",Genesis)==0,"real signed copy and durable compare-exchange");
            Must(Local(s)==next&&Authority(s)==next&&!Pending(s),"committed witness and local agree; no pending");
            OutputValid(s);SourceUnchanged(s);
            ReadPass(s,next,"new process reads advanced trusted checkpoint");
            Must(Child(s,"apply",next)==4&&!Pending(s),"signed old release replay rejected before reservation");

            string local=PathIn(s,"journal/"+PersistentPublisherCheckpoint.CurrentFile);
            string authority=PathIn(s,"authority/"+FixtureCheckpointWitness.Current);
            File.WriteAllBytes(local,initialBytes);ReadReject(s,next,"old valid local checkpoint rollback");
            File.WriteAllBytes(local,advancedBytes);
            File.WriteAllBytes(local,PublisherCheckpointFile.Serialize(new(1,new string('F',64))));
            ReadReject(s,next,"shape-valid modified local checkpoint");
            File.WriteAllBytes(local,Utf8("{\"format\":1}"));ReadReject(s,next,"truncated local checkpoint");
            File.Delete(local);ReadReject(s,next,"local checkpoint missing refuses bootstrap");
            File.WriteAllBytes(local,advancedBytes);ReadPass(s,next,"restored exact witnessed record");
            Put(PathIn(s,"journal"),PersistentPublisherCheckpoint.PendingFile,"bad");
            ReadReject(s,next,"unparseable pending marker refuses");
            File.Delete(PathIn(s,"journal/"+PersistentPublisherCheckpoint.PendingFile));
            string lockPath=PathIn(s,"journal/"+PersistentPublisherCheckpoint.LockFile);
            File.Delete(lockPath);ReadReject(s,next,"missing journal lock refuses");
            File.WriteAllBytes(lockPath,[]);
            using(var locked=PublisherCheckpointFile.Lock(PathIn(s,"journal"),PersistentPublisherCheckpoint.LockFile))
                ReadReject(s,next,"another process cannot read or commit while journal locked");
            ReadPass(s,next,"OS lock released after holder exits scope");
            File.WriteAllBytes(authority,initialBytes);ReadReject(s,next,"witness rollback conflicts with independent anchor");
            File.WriteAllBytes(local,initialBytes);ReadReject(s,next,"dual file rollback rejected against external trusted reference");
            File.WriteAllBytes(local,advancedBytes);File.WriteAllBytes(authority,advancedBytes);
            File.Delete(authority);ReadReject(s,next,"missing witness refuses");
            File.WriteAllBytes(authority,Utf8("wrong"));ReadReject(s,next,"corrupt witness refuses");
            File.WriteAllBytes(authority,advancedBytes);
            Put(PathIn(s,"authority"),FixtureCheckpointWitness.Pending,initialBytes);
            ReadReject(s,next,"incomplete witness commit refuses");
            File.Delete(PathIn(s,"authority/"+FixtureCheckpointWitness.Pending));
            ReadPass(s,next,"exact trusted restored state readable, no automatic recovery");

            foreach(var (scenario,mode,exit,expectedAuthority,published) in new[]{
                ("pending","crash-pending",70,Genesis,false),
                ("copy","crash-copy",71,Genesis,true),
                ("witness","crash-witness",72,next,true),
                ("conflict","cas-conflict",4,Genesis,true)}){
                Init(scenario);
                Must(Child(scenario,mode,Genesis)==exit,"actual worker terminal state "+mode);
                Must(Local(scenario)==Genesis&&Authority(scenario)==expectedAuthority&&Pending(scenario),
                    "interruption leaves durable refusal marker "+mode);
                Must(Destination(scenario)==published,"expected copy publication before interruption "+mode);
                if(published)OutputValid(scenario);
                SourceUnchanged(scenario);
                ReadReject(scenario,expectedAuthority,"fresh process refuses incomplete "+mode);
                Must(Child(scenario,"apply",expectedAuthority)==4,
                    "fresh process refuses new copy attempt after "+mode);
            }
            Must(abrupt==3,"three actual abrupt child exits");
            const string lateMedia="late-media";
            Init(lateMedia);
            Must(Child(lateMedia,"tamper-media",Genesis)==4&&Pending(lateMedia)&&!Destination(lateMedia),
                "payload tamper after pending cannot publish or advance");
            Must(Local(lateMedia)==Genesis&&Authority(lateMedia)==Genesis,"late media tamper preserves old witness");
            ReadReject(lateMedia,Genesis,"late media failure retains pending refusal");
            SourceUnchanged(lateMedia);
            const string lateLocal="late-local";
            Init(lateLocal);
            Must(Child(lateLocal,"tamper-local",Genesis)==4&&Pending(lateLocal)&&Destination(lateLocal),
                "local modification after witness CAS refuses final commit");
            Must(Authority(lateLocal)==next&&Local(lateLocal)!=next,"modified local record not accepted as witnessed");
            ReadReject(lateLocal,next,"late local modification rejects next process");
            OutputValid(lateLocal);SourceUnchanged(lateLocal);
            const string bad="bad-proof";
            Init(bad);Put(PathIn(bad,"media"),SignedNpkRepairGate.SignatureFile,new byte[64]);
            Must(Child(bad,"apply",Genesis)==4&&!Pending(bad)&&!Destination(bad),"bad signature rejected before durable reservation");
            Must(Local(bad)==Genesis&&Authority(bad)==Genesis,"no checkpoint advancement for bad signature");
            ReadPass(bad,Genesis,"valid old checkpoint remains usable after rejected signature");
            SourceUnchanged(bad);
            Console.WriteLine($"PASS {checks} persistent checkpoint checks; {children} actual child processes; {abrupt} abrupt exits; synthetic external trusted anchor only; no production witness, real client, network or GUI.");
            return 0;
        }catch(Exception e){Console.Error.WriteLine(e is InvalidOperationException?e.Message:"Checkpoint fixture failure: "+e.GetType().Name);return 1;}
        finally{
            if(root!=null)try{
                var actual=RequireFixtureRoot(root);
                void Clean(string dir){
                    VerifiedRepair.NoLink(dir);
                    foreach(var file in Directory.GetFiles(dir)){VerifiedRepair.NoLink(file);File.Delete(file);}
                    foreach(var child in Directory.GetDirectories(dir)){VerifiedRepair.NoLink(child);Clean(child);}
                    Directory.Delete(dir,false);
                }
                Clean(actual);
            }catch{/* retain unsafe fixture instead of following a path */}
        }
    }
}
