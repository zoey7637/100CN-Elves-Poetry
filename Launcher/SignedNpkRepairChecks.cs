using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Elf;

internal static class SignedNpkRepairChecks
{
    static byte[] Utf8(string s)=>Encoding.UTF8.GetBytes(s);
    static string Sha(byte[] b)=>Convert.ToHexString(SHA256.HashData(b));
    static byte[] Sign(ECDsa key,byte[] statement)=>key.SignData(
        Utf8("ElfPoem/P1/signed-npk-release/v1\0").Concat(statement).ToArray(),
        HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    static byte[] Statement(string kid,long sequence,string release,byte[] manifest,string? prior)=>
        PublisherReleaseVerifier.CanonicalStatement(new(1,"elfpoem.npk-repair.v1",kid,sequence,release,manifest.Length,Sha(manifest),prior));
    static void Put(string root,string relative,byte[] data){
        var path=Path.Combine(root,relative.Replace('/',Path.DirectorySeparatorChar));
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);File.WriteAllBytes(path,data);
    }
    static void Put(string root,string relative,string data)=>Put(root,relative,Utf8(data));
    sealed record Item(long Length,long WriteTicks,string Hash);
    static Dictionary<string,Item> Snapshot(string root)=>Directory.EnumerateFiles(root,"*",SearchOption.AllDirectories)
        .ToDictionary(p=>Path.GetRelativePath(root,p).Replace(Path.DirectorySeparatorChar,'/'),
            p=>new Item(new FileInfo(p).Length,File.GetLastWriteTimeUtc(p).Ticks,Sha(File.ReadAllBytes(p))),StringComparer.OrdinalIgnoreCase);
    static bool Same(Dictionary<string,Item> a,Dictionary<string,Item> b)=>a.Count==b.Count&&a.All(x=>b.TryGetValue(x.Key,out var v)&&v==x.Value);
    static IntegrityEntry Target(string relative,string data)=>new(relative,Utf8(data).Length,Sha(Utf8(data)));
    internal static int Run()
    {
        string? root=null;int checks=0;
        void Must(bool condition,string label){if(!condition)throw new InvalidOperationException("fixture assertion: "+label);checks++;}
        void Reject(Action action,string label,Func<Exception,bool>? expected=null){
            try{action();}
            catch(Exception e) when(e is InvalidDataException or IOException or UnauthorizedAccessException or JsonException or CryptographicException or ArgumentException or InvalidOperationException){
                if(expected!=null&&!expected(e))throw new InvalidOperationException("unexpected refusal category: "+label);
                checks++;return;
            }
            throw new InvalidOperationException("unexpected acceptance: "+label);
        }
        try{
            root=Directory.CreateTempSubdirectory("elf-signed-npk-fixture-").FullName;
            string source=Path.Combine(root,"client"),media=Path.Combine(root,"issuer"),dest=Path.Combine(root,"copy");
            Directory.CreateDirectory(source);Directory.CreateDirectory(media);
            using var signer=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var rotated=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var stranger=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var initial=new PublisherCheckpoint(0,null);
            var trust=new PublisherReleaseVerifier([new("fixture-one",signer.ExportSubjectPublicKeyInfo()),
                new("fixture-rotated",rotated.ExportSubjectPublicKeyInfo())],initial);
            // All marker data consists solely of synthetic inert strings.
            foreach(var path in new[]{"DNF.exe","Script.pvf","sk.dat","settings/user.ini","ImagePacks2/unlisted.npk"}){
                Put(source,path,"source-"+path);
                Put(media,path,"UNLISTED-issuer-"+path);
            }
            Put(source,"ImagePacks2/good.npk","correct");
            Put(source,"ImagePacks2/size.npk","too-long");
            Put(source,"ImagePacks2/hash.npk","bad");
            Put(media,"ImagePacks2/good.npk","correct");
            Put(media,"ImagePacks2/size.npk","new");
            Put(media,"ImagePacks2/hash.npk","yes");
            Put(media,"ImagePacks2/nested/missing.npk","absent-before");
            var binding=new NpkRepairBinding(4,"installed-v4",new string('A',64));
            var receipt=new PatchReceipt(1,binding.Sequence,binding.Version,binding.ManifestSha256);
            Put(source,TrustedPatch.ReceiptFile,JsonSerializer.SerializeToUtf8Bytes(receipt));
            IntegrityEntry[] targets=[Target("ImagePacks2/good.npk","correct"),Target("ImagePacks2/size.npk","new"),
                Target("ImagePacks2/hash.npk","yes"),Target("ImagePacks2/nested/missing.npk","absent-before")];
            byte[] manifest=JsonSerializer.SerializeToUtf8Bytes(new NpkRepairManifest(1,"release-1",targets,binding));
            byte[] statement=Statement("fixture-one",1,"release-1",manifest,null),signature=Sign(signer,statement);
            var pin=new NpkRepairPin("release-1",Sha(manifest));
            void SetProof(byte[] m,byte[] s,byte[] sig){
                Put(media,NpkResourceRepair.ManifestFile,m);
                Put(media,SignedNpkRepairGate.StatementFile,s);
                Put(media,SignedNpkRepairGate.SignatureFile,sig);
            }
            SetProof(manifest,statement,signature);
            var original=Snapshot(source);var issuerOriginal=Snapshot(media);
            var preview=SignedNpkRepairGate.Inspect(trust,source,media,pin,initial);
            Must(preview.Admission.RepairPin==pin&&preview.Admission.ListedFiles==4&&
                 preview.Admission.NextCheckpoint==new PublisherCheckpoint(1,Sha(statement)),"verified signed release matches exact independent pin");
            Must(preview.Repair.ListedFiles==4&&preview.Repair.MatchedFiles==1&&preview.Repair.MissingFiles==1&&
                 preview.Repair.HashMismatches==1&&preview.Repair.SizeMismatches==1&&preview.Repair.RepairFiles==3,
                 "real P0 signed preflight classified missing/size/hash");
            Must(preview.Repair.Coverage=="manifest-listed-imagepacks2-npk-only"&&!preview.Repair.WholeClientVerified&&
                 preview.Repair.InstalledPatchSequence==binding.Sequence,"signed preflight retains NPK and installed receipt scope");
            Must(Same(original,Snapshot(source))&&Same(issuerOriginal,Snapshot(media))&&!Directory.Exists(dest),"preflight read-only");
            void Apply(string target,PublisherReleaseVerifier? v=null,NpkRepairPin? p=null,PublisherCheckpoint? at=null,Action? hook=null)=>
                SignedNpkRepairGate.Apply(v??trust,source,media,target,p??pin,at??initial,preview.Admission,hook);
            void NoPublish(string target,string name,bool noStage=true){
                Must(!Directory.Exists(target)&&!File.Exists(target)&&Same(original,Snapshot(source)),name+" no publication or source mutation");
                if(noStage)Must(!Directory.EnumerateDirectories(root,Path.GetFileName(target)+".npk-partial-*").Any(),name+" no staging before admission");
            }
            string absent=Path.Combine(root,"nonexistent");
            Reject(()=>SignedNpkRepairGate.Inspect(PublisherReleaseVerifier.Embedded,absent,absent,pin,initial),
                "default disabled precedes any source/media access",e=>e is InvalidDataException&&e.Message.Contains("not provisioned"));
            Reject(()=>SignedNpkRepairGate.Inspect(trust,absent,absent,null,initial),
                "missing independent authority precedes source/media",e=>e is InvalidDataException&&e.Message.Contains("independent"));
            var disabled=Path.Combine(root,"disabled");
            Reject(()=>Apply(disabled,PublisherReleaseVerifier.Embedded),"default disabled apply");NoPublish(disabled,"disabled");
            var noSig=Path.Combine(root,"unsigned");File.Delete(Path.Combine(media,SignedNpkRepairGate.SignatureFile));
            Reject(()=>Apply(noSig),"missing detached signature");NoPublish(noSig,"missing signature");
            SetProof(manifest,statement,signature);
            var wrongSig=Path.Combine(root,"wrong-signature");
            Put(media,SignedNpkRepairGate.SignatureFile,Sign(stranger,statement));
            Reject(()=>Apply(wrongSig),"untrusted signing key");NoPublish(wrongSig,"wrong signature");
            var truncated=Path.Combine(root,"truncated");Put(media,SignedNpkRepairGate.SignatureFile,signature[..63]);
            Reject(()=>Apply(truncated),"truncated signature");NoPublish(truncated,"truncated");
            SetProof(manifest,statement,signature);
            var invalidClient=Path.Combine(root,"absent-client");
            Put(media,SignedNpkRepairGate.SignatureFile,new byte[64]);
            Reject(()=>SignedNpkRepairGate.Inspect(trust,invalidClient,media,pin,initial),"signature precedes source access",
                e=>e is InvalidDataException&&e.Message.Contains("signature"));
            SetProof(manifest,statement,signature);
            var wrongPin=Path.Combine(root,"pin");
            Reject(()=>Apply(wrongPin,p:new("release-1",new string('F',64))),"signed media still needs matching independent pin");
            NoPublish(wrongPin,"wrong independent pin");
            var changedManifest=Path.Combine(root,"altered-manifest");
            Put(media,NpkResourceRepair.ManifestFile,manifest.Concat(new byte[]{10}).ToArray());
            Reject(()=>Apply(changedManifest),"post-preview raw manifest mutation");NoPublish(changedManifest,"manifest mutation");
            SetProof(manifest,statement,signature);
            var missingPayload=Path.Combine(root,"missing-payload");
            File.Delete(Path.Combine(media,"ImagePacks2","hash.npk"));
            Reject(()=>Apply(missingPayload),"signed metadata alone cannot replace actual media");NoPublish(missingPayload,"missing payload");
            Put(media,"ImagePacks2/hash.npk","yes");
            var corruptPayload=Path.Combine(root,"corrupt-payload");
            Put(media,"ImagePacks2/hash.npk","BAD");
            Reject(()=>Apply(corruptPayload),"valid signature with wrong NPK payload");NoPublish(corruptPayload,"bad payload");
            Put(media,"ImagePacks2/hash.npk","yes");
            // Valid signatures cannot expand the P0 NPK-only write authority.
            foreach(var path in new[]{"DNF.exe","Script.pvf","sk.dat","settings/user.ini","ImagePacks2/../outside.npk"}){
                var raw=JsonSerializer.SerializeToUtf8Bytes(new NpkRepairManifest(1,"release-1",[Target(path,"bytes")],binding));
                var proof=Statement("fixture-one",1,"release-1",raw,null);
                SetProof(raw,proof,Sign(signer,proof));
                var target=Path.Combine(root,"forbidden-"+Guid.NewGuid().ToString("N"));
                Reject(()=>SignedNpkRepairGate.Apply(trust,source,media,target,new("release-1",Sha(raw)),initial,preview.Admission),
                    "signed forbidden path "+path);
                NoPublish(target,"signed forbidden path");
            }
            SetProof(manifest,statement,signature);
            var replay=Path.Combine(root,"replay");
            Reject(()=>Apply(replay,at:preview.Admission.NextCheckpoint),"trusted checkpoint rejects signed replay");NoPublish(replay,"replay");
            var fork=Statement("fixture-rotated",1,"release-1",manifest,null);
            byte[] forkSignature=Sign(rotated,fork);
            SetProof(manifest,fork,forkSignature);
            Must(SignedNpkRepairGate.Inspect(trust,source,media,pin,initial).Admission.NextCheckpoint!=preview.Admission.NextCheckpoint,
                "alternate pretrusted signed statement has different identity");
            var swapped=Path.Combine(root,"swapped-release");
            Reject(()=>Apply(swapped),"valid signed alternative differs from selected preview");NoPublish(swapped,"different selected statement");
            SetProof(manifest,statement,signature);
            var late=Path.Combine(root,"late-signature");bool stageObserved=false;
            Reject(()=>Apply(late,hook:()=>{
                string stage=Directory.EnumerateDirectories(root,"late-signature.npk-partial-*").Single();
                stageObserved=File.ReadAllText(Path.Combine(stage,"ImagePacks2","hash.npk"))=="yes";
                Put(media,SignedNpkRepairGate.SignatureFile,new byte[64]);
            }),"detached proof tampered after real staging");
            Must(stageObserved,"late signature test really reached staged NPK write");
            NoPublish(late,"late signature",noStage:false);
            SetProof(manifest,statement,signature);
            var lateFork=Path.Combine(root,"late-valid-fork");
            Reject(()=>Apply(lateFork,hook:()=>SetProof(manifest,fork,forkSignature)),"late valid fork rejected");
            NoPublish(lateFork,"late valid fork",noStage:false);
            SetProof(manifest,statement,signature);
            // P0 can still reject target/path/receipt failures; signature alone
            // never writes or creates an authority-bearing receipt.
            var occupied=Path.Combine(root,"occupied");Directory.CreateDirectory(occupied);
            Put(occupied,"keep.txt","sentinel");
            Reject(()=>Apply(occupied),"preexisting target refused");
            Must(File.ReadAllText(Path.Combine(occupied,"keep.txt"))=="sentinel","existing target unchanged");
            Reject(()=>Apply(Path.Combine(source,"nested")),"nested source destination refused");
            Must(!Directory.Exists(Path.Combine(source,"nested"))&&Same(original,Snapshot(source)),"nested source not written");

            var issuerBeforeSuccess=Snapshot(media);
            var published=SignedNpkRepairGate.Apply(trust,source,media,dest,pin,initial,preview.Admission);
            Must(published.Repair.Restored==3&&published.Repair.Output==dest&&published.Repair.ExistingReceiptPreserved,
                "real new copy contains three repairs with old receipt unchanged");
            Must(published.Admission==preview.Admission,"copy reports only exact authenticated statement checkpoint proposal");
            Must(Same(original,Snapshot(source))&&Same(issuerBeforeSuccess,Snapshot(media)),"successful publication leaves both inputs unchanged");
            var output=Snapshot(dest);
            foreach(var path in new[]{"DNF.exe","Script.pvf","sk.dat","settings/user.ini","ImagePacks2/unlisted.npk",TrustedPatch.ReceiptFile})
                Must(output[path].Hash==original[path].Hash,"protected/user/unlisted/receipt bytes identical "+path);
            foreach(var t in targets)Must(output[t.Path].Length==t.Length&&output[t.Path].Hash==t.Sha256,"published target exact SHA "+t.Path);
            Must(SignedNpkRepairGate.Inspect(trust,dest,media,pin,initial).Repair.AlreadyMatches,"matching published NPKs under same admission");
            Reject(()=>SignedNpkRepairGate.Inspect(trust,dest,media,pin,published.Admission.NextCheckpoint),"authenticated sequence cannot be replayed after advancing caller checkpoint");
            // Real successor proof with sequence+prior digest, no checkpoint
            // write or automatic repair; demonstrate the chain can continue.
            byte[] nextManifest=JsonSerializer.SerializeToUtf8Bytes(new NpkRepairManifest(1,"release-2",targets,binding));
            byte[] nextStatement=Statement("fixture-rotated",2,"release-2",nextManifest,published.Admission.NextCheckpoint.StatementSha256);
            var nextPin=new NpkRepairPin("release-2",Sha(nextManifest));
            SetProof(nextManifest,nextStatement,Sign(rotated,nextStatement));
            var next=SignedNpkRepairGate.Inspect(trust,source,media,nextPin,published.Admission.NextCheckpoint);
            Must(next.Admission.NextCheckpoint==new PublisherCheckpoint(2,Sha(nextStatement))&&next.Repair.RepairFiles==3,
                "authorized exact successor signed preflight");
            Reject(()=>SignedNpkRepairGate.Inspect(trust,source,media,nextPin,initial),"skip sequence refused");
            SetProof(manifest,statement,signature);
            Reject(()=>SignedNpkRepairGate.Inspect(trust,source,media,pin,next.Admission.NextCheckpoint),"downgrade refused after successor");
            Must(Same(original,Snapshot(source)),"source fully unchanged throughout");
            Console.WriteLine($"PASS {checks} signed NPK integration checks; actual isolated new copy; ephemeral test keys only; no real client, network, GUI or production trust.");
            return 0;
        }catch(Exception e){Console.Error.WriteLine(e is InvalidOperationException?e.Message:"Signed NPK fixture failed: "+e.GetType().Name);return 1;}
        finally{
            // Only clean the nonce fixture under verified TEMP with no links;
            // never recursively delete a path supplied by the user.
            if(root!=null)try{
                var actual=VerifiedRepair.FullLocal(root);var temp=Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.GetTempPath()));
                if(Path.GetDirectoryName(actual)?.Equals(temp,StringComparison.OrdinalIgnoreCase)==true&&
                    Path.GetFileName(actual).StartsWith("elf-signed-npk-fixture-",StringComparison.Ordinal)){
                    void Clean(string dir){
                        VerifiedRepair.NoLink(dir);
                        foreach(var file in Directory.GetFiles(dir)){VerifiedRepair.NoLink(file);File.Delete(file);}
                        foreach(var child in Directory.GetDirectories(dir)){VerifiedRepair.NoLink(child);Clean(child);}
                        Directory.Delete(dir,false);
                    }
                    Clean(actual);
                }
            }catch{/* fixture retained if not safe to clean */}
        }
    }
}
