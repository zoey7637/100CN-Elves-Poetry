using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Elf;

// Offline signing *test* tool. Only synthetic in-memory fixtures, with fresh
// ephemeral test keys disposed here. No user input, network, file I/O, private
// key exports, key persistence, or production signer.
internal static class PublisherReleaseChecks
{
    static byte[] JsonBytes(string json)=>Encoding.UTF8.GetBytes(json);
    static string Sha(byte[] value)=>Convert.ToHexString(SHA256.HashData(value));
    static byte[] Manifest(string release,params string[] files)=>JsonSerializer.SerializeToUtf8Bytes(
        new NpkRepairManifest(1,release,files.Select(f=>new IntegrityEntry(f,3,Sha([1,2,3]))).ToArray()));
    static PublisherNpkStatement Spec(string kid,long sequence,string release,byte[] manifest,string? previous)=>new(
        1,"elfpoem.npk-repair.v1",kid,sequence,release,manifest.Length,Sha(manifest),previous);
    static byte[] Statement(PublisherNpkStatement value)=>PublisherReleaseVerifier.CanonicalStatement(value);
    // Independent implementation of the test issuer's domain prefix, not the
    // verify method's SigningInput. Only these test fixture statements are signed.
    static byte[] Sign(ECDsa signer,byte[] statement,string domain="ElfPoem/P1/signed-npk-release/v1\0",
        DSASignatureFormat format=DSASignatureFormat.IeeeP1363FixedFieldConcatenation)=>
        signer.SignData(JsonBytes(domain).Concat(statement).ToArray(),HashAlgorithmName.SHA256,format);
    static NpkRepairPin Pin(string release,byte[] manifest)=>new(release,Sha(manifest));
    static byte[] Flip(byte[] bytes,int index){var copy=bytes.ToArray();copy[index]^=1;return copy;}
    internal static int Run()
    {
        int checks=0;
        void Assert(bool ok,string id){if(!ok)throw new InvalidOperationException("FAIL "+id);checks++;}
        void Reject(Action f,string id){
            try{f();}
            catch(Exception e) when(e is InvalidDataException or JsonException or CryptographicException or ArgumentException){
                checks++;return;
            }
            throw new InvalidOperationException("FAIL did not reject "+id);
        }
        try{
            using var signer=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var rotated=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var stranger=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var wrongCurve=ECDsa.Create(ECCurve.NamedCurves.nistP384);
            byte[] publicKey=signer.ExportSubjectPublicKeyInfo(),rotatedKey=rotated.ExportSubjectPublicKeyInfo();
            var root=new PublisherCheckpoint(0,null);
            var trust=new PublisherReleaseVerifier([new("fixture-alpha",publicKey),new("fixture-next",rotatedKey)],root);
            var manifest=Manifest("r1","ImagePacks2/verified.npk","ImagePacks2/nested/next.NPK");
            var pin=Pin("r1",manifest);
            var spec=Spec("fixture-alpha",1,"r1",manifest,null);
            var statement=Statement(spec);
            string independentJson="{\"format\":1,\"purpose\":\"elfpoem.npk-repair.v1\",\"kid\":\"fixture-alpha\",\"sequence\":1,\"release\":\"r1\",\"manifestLength\":"+manifest.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)+",\"manifestSha256\":\""+Sha(manifest)+"\",\"previousStatementSha256\":null}";
            Assert(statement.AsSpan().SequenceEqual(JsonBytes(independentJson)),"independent canonical envelope format");
            var signature=Sign(signer,statement);
            Assert(signature.Length==64,"P1363 detached length");
            Assert(!PublisherReleaseVerifier.Embedded.Enabled,"no production trust provisioned");
            Reject(()=>PublisherReleaseVerifier.Embedded.VerifyNext(statement,signature,manifest,pin,root),"default disabled");
            Assert(trust.Enabled,"fixture public key trust");
            var result=trust.VerifyNext(statement,signature,manifest,pin,root);
            Assert(result.Kid=="fixture-alpha"&&result.Release=="r1"&&result.ListedFiles==2,"verified release identity and NPK count");
            Assert(result.RepairPin==pin,"independent P0 pin retained");
            Assert(result.NextCheckpoint==new PublisherCheckpoint(1,Sha(statement)),"exact signed statement checkpoint");
            Assert(NpkResourceRepair.ParseManifest(manifest,result.RepairPin).Targets.Count==2,"same P0 parser and pin");
            byte[] secondSignature=Sign(signer,statement);
            Assert(trust.VerifyNext(statement,secondSignature,manifest,pin,root).NextCheckpoint==result.NextCheckpoint,
                "alternate valid ECDSA signature cannot create another statement hash");
            Reject(()=>trust.VerifyNext(statement,secondSignature,manifest,pin,result.NextCheckpoint),"alternate valid signature replay");
            var equivalentPin=new NpkRepairPin("r1",pin.ManifestSha256.ToLowerInvariant());
            Assert(trust.VerifyNext(statement,signature,manifest,equivalentPin,root).RepairPin==pin,"existing SHA pin case compatibility");
            Reject(()=>trust.VerifyNext(statement,signature,manifest,null,root),"signature not independent authority");
            Reject(()=>trust.VerifyNext(statement,signature,manifest,new("r2",pin.ManifestSha256),root),"wrong independent pin label");
            Reject(()=>trust.VerifyNext(statement,signature,manifest,new("r1",new string('A',64)),root),"wrong independent pin digest");
            Reject(()=>trust.VerifyNext(statement,signature,manifest,new("r1","bad"),root),"malformed independent pin");
            Reject(()=>trust.VerifyNext(statement,signature,manifest,pin,null!),"missing checkpoint");
            Reject(()=>trust.VerifyNext(statement,signature,manifest,pin,new(-1,null)),"negative checkpoint");
            Reject(()=>trust.VerifyNext(statement,signature,manifest,pin,new(0,new string('A',64))),"fake genesis");
            Reject(()=>trust.VerifyNext(statement,signature,manifest,pin,new(1,"bad")),"malformed checkpoint");
            Reject(()=>trust.VerifyNext(statement,signature,manifest,pin,result.NextCheckpoint),"same statement replay");
            var forked=Manifest("r1","ImagePacks2/fork.npk");
            var forkSpec=Spec("fixture-alpha",1,"r1",forked,null);
            Reject(()=>trust.VerifyNext(Statement(forkSpec),Sign(signer,Statement(forkSpec)),forked,Pin("r1",forked),result.NextCheckpoint),"signed same sequence different digest");

            var nextManifest=Manifest("r2","ImagePacks2/other.npk");
            var nextPin=Pin("r2",nextManifest);
            var nextSpec=Spec("fixture-next",2,"r2",nextManifest,result.NextCheckpoint.StatementSha256);
            byte[] nextStatement=Statement(nextSpec);
            var nextSig=Sign(rotated,nextStatement);
            var next=trust.VerifyNext(nextStatement,nextSig,nextManifest,nextPin,result.NextCheckpoint);
            Assert(next.NextCheckpoint==new PublisherCheckpoint(2,Sha(nextStatement))&&next.Kid=="fixture-next","explicit pretrusted rotation and exact chain");
            Reject(()=>trust.VerifyNext(nextStatement,nextSig,nextManifest,nextPin,root),"sequence gap");
            Reject(()=>trust.VerifyNext(nextStatement,nextSig,nextManifest,nextPin,new(1,new string('A',64))),"wrong prior statement chain");
            Reject(()=>trust.VerifyNext(nextStatement,nextSig,nextManifest,nextPin,next.NextCheckpoint),"rotated statement replay");
            Reject(()=>trust.VerifyNext(statement,signature,manifest,pin,next.NextCheckpoint),"downgrade");
            var anchored=new PublisherReleaseVerifier([new("fixture-next",rotatedKey)],result.NextCheckpoint);
            Assert(anchored.VerifyNext(nextStatement,nextSig,nextManifest,nextPin,result.NextCheckpoint).NextCheckpoint==next.NextCheckpoint,"nonzero compiled checkpoint");
            Reject(()=>anchored.VerifyNext(nextStatement,nextSig,nextManifest,nextPin,root),"below compiled floor");
            Reject(()=>anchored.VerifyNext(nextStatement,nextSig,nextManifest,nextPin,new(1,new string('B',64))),"different digest at compiled floor");
            Reject(()=>trust.VerifyNext(nextStatement,nextSig,nextManifest,nextPin,new(long.MaxValue,new string('C',64))),"sequence overflow");

            // Import strict SPKI; no fixture ever exports its private key.
            Reject(()=>new PublisherReleaseVerifier([new("fixture-alpha",wrongCurve.ExportSubjectPublicKeyInfo())],root),"P384 key");
            Reject(()=>new PublisherReleaseVerifier([new("fixture-alpha",publicKey.Concat(new byte[]{1}).ToArray())],root),"SPKI trailing byte");
            Reject(()=>new PublisherReleaseVerifier([new("fixture-alpha",[1,2,3])],root),"malformed SPKI");
            Reject(()=>new PublisherReleaseVerifier([new("fixture-alpha",publicKey),new("fixture-alpha",rotatedKey)],root),"duplicate kid");
            Reject(()=>new PublisherReleaseVerifier([new("fixture-alpha",publicKey),new("fixture-other",publicKey)],root),"public key alias");
            Reject(()=>new PublisherReleaseVerifier([new("FIXTURE-ALPHA",publicKey)],root),"noncanonical kid");
            Reject(()=>new PublisherReleaseVerifier([new("fixture-alpha",publicKey)],new(0,"bad")),"invalid embedded minimum");
            byte[] mutableKey=publicKey.ToArray();
            var cloned=new PublisherReleaseVerifier([new("fixture-alpha",mutableKey)],root);
            Array.Clear(mutableKey);
            Assert(cloned.VerifyNext(statement,signature,manifest,pin,root).NextCheckpoint==result.NextCheckpoint,"trusted keys defensively cloned");

            Reject(()=>trust.VerifyNext(statement,Sign(stranger,statement),manifest,pin,root),"unknown key with trusted kid");
            Reject(()=>trust.VerifyNext(statement,Sign(rotated,statement),manifest,pin,root),"trusted but wrong kid key");
            Reject(()=>trust.VerifyNext(statement,Flip(signature,0),manifest,pin,root),"signature bit flip");
            Reject(()=>trust.VerifyNext(statement,new byte[64],manifest,pin,root),"zero signature");
            Reject(()=>trust.VerifyNext(statement,signature[..63],manifest,pin,root),"truncated signature");
            Reject(()=>trust.VerifyNext(statement,signature.Concat(new byte[]{0}).ToArray(),manifest,pin,root),"oversize signature");
            Reject(()=>trust.VerifyNext(statement,Sign(signer,statement,format:DSASignatureFormat.Rfc3279DerSequence),manifest,pin,root),"DER not P1363");
            Reject(()=>trust.VerifyNext(statement,Sign(signer,statement,"wrong-domain"),manifest,pin,root),"domain separation");
            Reject(()=>trust.VerifyNext(Statement(spec with {Release="r2"}),signature,manifest,pin,root),"signed statement altered");
            Reject(()=>trust.VerifyNext(statement,signature,Flip(manifest,manifest.Length-4),pin,root),"manifest byte altered");
            Reject(()=>trust.VerifyNext(statement,signature,manifest.Concat(new byte[]{10}).ToArray(),pin,root),"manifest raw length changed");
            Reject(()=>trust.VerifyNext(new byte[4097],signature,manifest,pin,root),"statement bound");
            Reject(()=>trust.VerifyNext(statement,signature,new byte[16*1024*1024+1],pin,root),"manifest bound");

            void RejectStatement(PublisherNpkStatement bad,string label){
                byte[] raw=Statement(bad);Reject(()=>trust.VerifyNext(raw,Sign(signer,raw),manifest,pin,root),label);
            }
            RejectStatement(spec with {Kid="fixture-unknown"},"unknown kid");
            RejectStatement(spec with {Kid="Fixture-alpha"},"case variant kid");
            RejectStatement(spec with {Kid="fixture/alpha"},"unsafe kid");
            RejectStatement(spec with {Purpose="elfpoem.other-purpose"},"wrong purpose");
            RejectStatement(spec with {Format=2},"unknown statement format");
            RejectStatement(spec with {Sequence=0},"zero sequence");
            RejectStatement(spec with {Sequence=1,PreviousStatementSha256=new string('A',64)},"genesis predecessor");
            RejectStatement(spec with {Sequence=2,PreviousStatementSha256=null},"missing predecessor");
            RejectStatement(spec with {Release="r 1"},"noncanonical release");
            RejectStatement(spec with {Release=""},"empty release");
            RejectStatement(spec with {ManifestLength=manifest.Length-1},"signed wrong length");
            RejectStatement(spec with {ManifestSha256=spec.ManifestSha256.ToLowerInvariant()},"noncanonical digest");
            RejectStatement(spec with {ManifestSha256=new string('F',64)},"signed wrong manifest digest");
            string json=Encoding.UTF8.GetString(statement);
            void RejectRaw(byte[] raw,string label)=>Reject(()=>trust.VerifyNext(raw,Sign(signer,raw),manifest,pin,root),label);
            RejectRaw(JsonBytes(" "+json),"signed leading whitespace");
            RejectRaw(JsonBytes(json+"\n"),"signed trailing newline");
            RejectRaw(JsonBytes(json.Replace("\"kid\":","\"KID\":")),"signed alternate property case");
            RejectRaw(JsonBytes(json.Replace("\"fixture-alpha\"","\"fixture-\\u0061lpha\"")),"signed alternate escaped spelling");
            RejectRaw(JsonBytes(json.Replace("\"sequence\":1","\"sequence\":1.0")),"signed alternate number encoding");
            RejectRaw(JsonBytes(json.Insert(1,"\"format\":1,")),"signed duplicate property");
            RejectRaw(JsonBytes(json.Insert(1,"\"Format\":1,")),"signed case-duplicate property");
            RejectRaw(JsonBytes(json.Insert(1,"\"unknown\":true,")),"signed unknown property");
            RejectRaw(JsonBytes(json.Replace(",\"previousStatementSha256\":null","")),"missing explicit null predecessor");
            RejectRaw(new byte[]{0xEF,0xBB,0xBF}.Concat(statement).ToArray(),"signed statement BOM");
            RejectRaw(new byte[]{0xFF,0xFE}.Concat(statement).ToArray(),"signed invalid UTF8");
            RejectRaw(JsonBytes("{\"purpose\":\"elfpoem.npk-repair.v1\",\"format\":1"+json[(json.IndexOf(",\"kid\"",StringComparison.Ordinal))..]),"signed property reorder");

            void RejectManifest(byte[] raw,string label){
                var signed=Statement(Spec("fixture-alpha",1,"r1",raw,null));
                Reject(()=>trust.VerifyNext(signed,Sign(signer,signed),raw,Pin("r1",raw),root),label);
            }
            foreach(string path in new[]{"Script.pvf","sk.dat","DNF.exe","ImagePacks2/Script.pvf","ImagePacks2/sk.dat",
                "ImagePacks2/DNF.exe","Other/a.npk","ImagePacks2/../a.npk","ImagePacks2/a.npk:stream",
                "ImagePacks2/CON.npk","ImagePacks2/a\\bad.npk","ImagePacks2//a.npk","imagepacks2/a.npk",
                "ImagePacks2/a.npk/","ImagePacks2/a.npk ","ImagePacks2/./a.npk"})
                RejectManifest(Manifest("r1",path),"signed forbidden path "+path);
            RejectManifest(Manifest("r1","ImagePacks2/a.npk","ImagePacks2/A.NPK"),"duplicate resource paths");
            RejectManifest(Manifest("r1"),"signed empty file list");
            RejectManifest(Manifest("different","ImagePacks2/a.npk"),"signed manifest label differs");
            var mtext=Encoding.UTF8.GetString(manifest);
            RejectManifest(JsonBytes(mtext.Insert(1,"\"format\":1,")),"manifest case-duplicate field");
            RejectManifest(JsonBytes(mtext.Insert(1,"\"source\":\"bad\",")),"manifest unknown field");
            RejectManifest(new byte[]{0xEF,0xBB,0xBF}.Concat(manifest).ToArray(),"manifest BOM");
            RejectManifest(new byte[]{0xFF,0xFE}.Concat(manifest).ToArray(),"manifest invalid UTF8");
            RejectManifest(JsonBytes(mtext.Replace("verified.npk","\\uD800.npk")),"unpaired escaped UTF16 surrogate");
            RejectManifest(JsonBytes(mtext.Replace("verified.npk","\\u0000.npk")),"escaped path control");
            RejectManifest(new byte[]{0xC0,0xAF}.Concat(manifest).ToArray(),"overlong UTF8");
            var utf8=JsonBytes(mtext.Replace("verified.npk","资源.npk"));
            var utf8Statement=Statement(Spec("fixture-alpha",1,"r1",utf8,null));
            Assert(trust.VerifyNext(utf8Statement,Sign(signer,utf8Statement),utf8,Pin("r1",utf8),root).ListedFiles==2,"valid non-ASCII manifest UTF8");
            RejectManifest(JsonBytes(mtext.Replace("\"Length\":3","\"Length\":-1")),"manifest negative length");
            RejectManifest(JsonBytes(mtext.Replace("\"Length\":3","\"Length\":8589934593")),"manifest oversized target");
            RejectManifest(JsonBytes(mtext.Replace(Sha([1,2,3]),"bad")),"manifest bad digest");
            RejectManifest(JsonBytes(mtext.Replace("\"InstalledPatch\":null","\"InstalledPatch\":{\"Sequence\":0,\"Version\":\"v\",\"ManifestSha256\":\"bad\"}")),"invalid installed binding");
            // Valid raw manifest formatting is part of the signed SHA; it does
            // not need to share canonical envelope formatting or be reserialized.
            var formatted=JsonBytes(mtext+"\n");
            var formattedStatement=Statement(Spec("fixture-alpha",1,"r1",formatted,null));
            Assert(trust.VerifyNext(formattedStatement,Sign(signer,formattedStatement),formatted,Pin("r1",formatted),root).ListedFiles==2,
                "exact raw manifest can contain formatting when signed and pinned");
            Reject(()=>trust.VerifyNext(statement,signature,formatted,Pin("r1",formatted),root),"same logical manifest but different raw bytes");
            var bound=JsonSerializer.SerializeToUtf8Bytes(new NpkRepairManifest(1,"r1",
                [new("ImagePacks2/a.npk",3,Sha([1,2,3]))],new(4,"v4",new string('A',64))));
            var boundStatement=Statement(Spec("fixture-alpha",1,"r1",bound,null));
            Assert(trust.VerifyNext(boundStatement,Sign(signer,boundStatement),bound,Pin("r1",bound),root).ListedFiles==1,
                "valid installed-patch binding remains separate; no receipt reads");
            Console.WriteLine($"PASS {checks} publisher signature checks; ephemeral test keys only; no production trust, files, network or GUI.");
            return 0;
        }catch(Exception e){Console.Error.WriteLine(e.Message);return 1;}
    }
}
