using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Elf;

// P1 authenticates admissions to a single NPK repair release stream. It never
// writes a client, changes a P0 pin, reads media, downloads, or signs anything.
// A trusted admission checkpoint is NOT the client-controlled patch receipt.
internal sealed record PublisherCheckpoint(long Sequence,string? StatementSha256);
internal sealed record PublisherKey(string Kid,byte[] SubjectPublicKeyInfo);
internal sealed record PublisherNpkStatement(
    [property:JsonPropertyOrder(0)] int Format,
    [property:JsonPropertyOrder(1)] string Purpose,
    [property:JsonPropertyOrder(2)] string Kid,
    [property:JsonPropertyOrder(3)] long Sequence,
    [property:JsonPropertyOrder(4)] string Release,
    [property:JsonPropertyOrder(5)] int ManifestLength,
    [property:JsonPropertyOrder(6)] string ManifestSha256,
    [property:JsonPropertyOrder(7)] string? PreviousStatementSha256);
internal sealed record VerifiedPublisherNpk(string Kid,string Release,int ListedFiles,NpkRepairPin RepairPin,
    PublisherCheckpoint NextCheckpoint);

internal sealed class PublisherReleaseVerifier
{
    internal const string Purpose="elfpoem.npk-repair.v1";
    internal const int MaxStatementBytes=4096;
    const int MaxManifestBytes=16*1024*1024;
    static readonly byte[] Domain=Encoding.ASCII.GetBytes("ElfPoem/P1/signed-npk-release/v1\0");
    static readonly UTF8Encoding Utf8=new(false,true);
    static readonly JsonSerializerOptions Json=new(){
        PropertyNamingPolicy=JsonNamingPolicy.CamelCase,UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters=true,MaxDepth=3,WriteIndented=false
    };
    readonly Dictionary<string,byte[]> keys=new(StringComparer.Ordinal);
    readonly PublisherCheckpoint foundation;

    // No legitimate issuer key/checkpoint has been provisioned yet. A future
    // issuer must intentionally build a new verifier with its real PUBLIC key
    // and trusted minimum checkpoint. Never populate this from launcher JSON,
    // a download, a client receipt, a test key, or a signature file.
    internal static PublisherReleaseVerifier Embedded {get;}=new([],new(0,null));
    internal bool Enabled=>keys.Count!=0;

    // Constructor is internal for the compiled policy and isolated fixture.
    // Material is cloned; not even mutation of a caller's byte[] changes trust.
    internal PublisherReleaseVerifier(IEnumerable<PublisherKey> trustedKeys,PublisherCheckpoint compiledMinimum)
    {
        if(!ValidCheckpoint(compiledMinimum))throw new InvalidDataException("Invalid embedded publisher checkpoint.");
        foundation=compiledMinimum;
        foreach(var key in trustedKeys){
            if(key==null||!ValidKid(key.Kid)||key.SubjectPublicKeyInfo is not {Length:>0 and <=256}||
                keys.ContainsKey(key.Kid))
                throw new InvalidDataException("Invalid or duplicate embedded publisher key.");
            byte[] bytes=key.SubjectPublicKeyInfo.ToArray();
            using var parsed=ImportP256(bytes);
            // Reject aliasing the same public key under distinct kid values.
            if(keys.Values.Any(v=>v.AsSpan().SequenceEqual(bytes)))
                throw new InvalidDataException("Duplicate embedded publisher public key.");
            keys.Add(key.Kid,bytes);
        }
    }

    static bool ValidKid(string? s)=>s is {Length:>0 and <=48}&&char.IsAsciiLetterOrDigit(s[0])&&
        s.All(c=>char.IsAsciiDigit(c)||char.IsAsciiLetterLower(c)||c is '.' or '_' or '-');
    static bool ValidRelease(string? s)=>s is {Length:>0 and <=48}&&char.IsAsciiLetterOrDigit(s[0])&&
        s.All(c=>char.IsAsciiLetterOrDigit(c)||c is '.' or '_' or '-');
    static bool CanonicalHash(string? s)=>s is {Length:64}&&s.All(c=>char.IsAsciiDigit(c)||c is >= 'A' and <= 'F');
    static bool ValidCheckpoint(PublisherCheckpoint? c)=>c!=null&&c.Sequence>=0&&
        (c.Sequence==0?c.StatementSha256==null:CanonicalHash(c.StatementSha256));

    static ECDsa ImportP256(byte[] spki)
    {
        var key=ECDsa.Create();
        try{
            key.ImportSubjectPublicKeyInfo(spki,out int consumed);
            var p=key.ExportParameters(false);
            if(consumed!=spki.Length||key.KeySize!=256||p.Curve.Oid.Value!="1.2.840.10045.3.1.7"||
                p.Q.X is not {Length:32}||p.Q.Y is not {Length:32}||
                !key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(spki))
                throw new InvalidDataException("Publisher key must be exactly canonical P-256 SPKI.");
            return key;
        }catch{key.Dispose();throw;}
    }

    static void StrictUtf8(ReadOnlySpan<byte> bytes)
    {
        if(bytes.Length<2||bytes.StartsWith(new byte[]{0xEF,0xBB,0xBF}))
            throw new InvalidDataException("Expected BOM-free, exact UTF-8 JSON bytes.");
        try{_ = Utf8.GetCharCount(bytes);}
        catch(DecoderFallbackException ex){throw new InvalidDataException("Malformed UTF-8 JSON bytes.",ex);}
    }
    internal static byte[] CanonicalStatement(PublisherNpkStatement value)=>JsonSerializer.SerializeToUtf8Bytes(value,Json);
    internal static byte[] SigningInput(ReadOnlySpan<byte> statement)
    {
        if(statement.Length<2||statement.Length>MaxStatementBytes)throw new InvalidDataException("Publisher statement length is invalid.");
        byte[] data=new byte[Domain.Length+statement.Length];
        Domain.CopyTo(data,0);
        statement.CopyTo(data.AsSpan(Domain.Length));
        return data;
    }

    // Pure, bounded validation. The caller must supply a trusted current
    // checkpoint from the compiled minimum or previously authenticated state.
    // The result proposes the next checkpoint; this function cannot persist or
    // protect it across restarts. It must not be called with an untrusted receipt
    // or rolled-back file as the current checkpoint. No automatic pin promotion.
    internal VerifiedPublisherNpk VerifyNext(ReadOnlySpan<byte> statementBytes,ReadOnlySpan<byte> detachedP1363,
        ReadOnlySpan<byte> manifestBytes,NpkRepairPin? dedicatedRepairPin,PublisherCheckpoint current)
    {
        if(!Enabled)throw new InvalidDataException("Publisher signature verification is not provisioned.");
        if(!NpkResourceRepair.ValidPin(dedicatedRepairPin))throw new InvalidDataException("No independent NPK repair pin.");
        if(!ValidCheckpoint(current)||current.Sequence<foundation.Sequence||
            (current.Sequence==foundation.Sequence&&current.StatementSha256!=foundation.StatementSha256))
            throw new InvalidDataException("Trusted publisher checkpoint is below or differs from the compiled minimum.");
        if(statementBytes.Length<2||statementBytes.Length>MaxStatementBytes||detachedP1363.Length!=64||
            manifestBytes.Length<2||manifestBytes.Length>MaxManifestBytes)
            throw new InvalidDataException("Signed release inputs exceed the strict format limits.");
        // Snapshot all caller buffers once before parsing or cryptography.
        byte[] statement=statementBytes.ToArray(),signature=detachedP1363.ToArray(),manifest=manifestBytes.ToArray();
        StrictUtf8(statement);
        StrictUtf8(manifest);
        PublisherNpkStatement spec;
        try{
            using(var doc=JsonDocument.Parse(statement,new JsonDocumentOptions{MaxDepth=3}))
                ClientAssetAudit.NoDuplicateKeys(doc.RootElement);
            spec=JsonSerializer.Deserialize<PublisherNpkStatement>(statement,Json)
                ??throw new InvalidDataException("Missing signed publisher statement.");
        }catch(JsonException ex){throw new InvalidDataException("Malformed publisher statement.",ex);}
        if(spec.Format!=1||spec.Purpose!=Purpose||!ValidKid(spec.Kid)||!ValidRelease(spec.Release)||
            spec.Sequence<=0||spec.ManifestLength!=manifest.Length||!CanonicalHash(spec.ManifestSha256)||
            (spec.Sequence==1?spec.PreviousStatementSha256!=null:!CanonicalHash(spec.PreviousStatementSha256)))
            throw new InvalidDataException("Publisher statement schema is invalid.");
        // The signed envelope has exactly one byte representation; alternate
        // field order, whitespace, escaped spellings and unknown keys are refused.
        if(!statement.AsSpan().SequenceEqual(CanonicalStatement(spec)))
            throw new InvalidDataException("Publisher statement is not canonical exact UTF-8.");
        if(!keys.TryGetValue(spec.Kid,out var publicKey))
            throw new InvalidDataException("Unknown publisher kid.");
        using var key=ImportP256(publicKey);
        if(!key.VerifyData(SigningInput(statement),signature,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw new InvalidDataException("Publisher signature is invalid.");
        // Bind the whole original manifest byte-by-byte, not a reserialized
        // object or caller-computed digest. The P0 authorization must separately
        // agree on the SAME actual bytes and release, before schema/path checks.
        string manifestSha=Convert.ToHexString(SHA256.HashData(manifest));
        if(manifestSha!=spec.ManifestSha256||!string.Equals(manifestSha,dedicatedRepairPin!.ManifestSha256,StringComparison.OrdinalIgnoreCase)||
            spec.Release!=dedicatedRepairPin.Label)
            throw new InvalidDataException("Signed manifest and independent repair pin do not agree.");
        if(current.Sequence==long.MaxValue||spec.Sequence!=current.Sequence+1||
            spec.PreviousStatementSha256!=current.StatementSha256)
            throw new InvalidDataException("Replay, downgrade, sequence gap or previous statement mismatch.");
        // Reuse the same P0 parser and exact allowlist, including all target
        // paths and shape of the optional installed-patch binding. A valid
        // signature never authorizes executable, script or key replacement.
        var parsed=NpkResourceRepair.ParseManifest(manifest,dedicatedRepairPin);
        return new(spec.Kid,spec.Release,parsed.Targets.Count,new(spec.Release,manifestSha),
            new(spec.Sequence,Convert.ToHexString(SHA256.HashData(statement))));
    }
}
