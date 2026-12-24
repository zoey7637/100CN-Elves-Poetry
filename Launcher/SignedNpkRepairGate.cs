using System;
using System.IO;

namespace Elf;

// Offline proof-of-integration only. No production entry point supplies trust
// or a checkpoint today. Keep this separate from the existing P0 static-pin
// commands, and never promote a signed statement into local authority silently.
internal sealed record SignedNpkPreview(VerifiedPublisherNpk Admission,NpkRepairPreview Repair);
internal sealed record SignedNpkCopy(VerifiedPublisherNpk Admission,NpkRepairResult Repair);
internal static class SignedNpkRepairGate
{
    internal const string StatementFile="npk-release-v4.json";
    internal const string SignatureFile="npk-release-v4.sig";
    static byte[] ReadBounded(string media,string relative,int minimum,int maximum)
    {
        using var f=ClientAssetAudit.OpenBoundedFile(media,relative);
        if(f.Length<minimum||f.Length>maximum)throw new InvalidDataException("Signed NPK metadata length is invalid.");
        byte[] bytes=new byte[(int)f.Length];f.ReadExactly(bytes);return bytes;
    }
    static VerifiedPublisherNpk VerifyMedia(PublisherReleaseVerifier verifier,string media,NpkRepairPin? pin,PublisherCheckpoint current)
    {
        // Failure with disabled trust or missing independent authority does not
        // even enter the media directory, let alone inspect a client.
        if(!verifier.Enabled)throw new InvalidDataException("Publisher signature verification is not provisioned.");
        if(!NpkResourceRepair.ValidPin(pin))throw new InvalidDataException("No independent NPK repair pin.");
        media=ClientAssetAudit.Root(media);
        // All these opened handles are ordinary bounded local files; no URLs,
        // symlinks/reparse paths or arbitrary filenames from a manifest.
        var statement=ReadBounded(media,StatementFile,2,PublisherReleaseVerifier.MaxStatementBytes);
        var signature=ReadBounded(media,SignatureFile,64,64);
        var manifest=ReadBounded(media,NpkResourceRepair.ManifestFile,2,16*1024*1024);
        return verifier.VerifyNext(statement,signature,manifest,pin,current);
    }

    internal static SignedNpkPreview Inspect(PublisherReleaseVerifier verifier,string client,string media,NpkRepairPin? pin,PublisherCheckpoint current)
    {
        var admission=VerifyMedia(verifier,media,pin,current);
        // P0 independently re-reads the exact pinned manifest and verifies
        // every media asset. Never trust a preview or a signed statement alone.
        var preview=NpkResourceRepair.Inspect(client,media,admission.RepairPin);
        if(preview.ManifestSha256!=admission.RepairPin.ManifestSha256)
            throw new InvalidDataException("Verified signed release and NPK preview do not agree.");
        return new(admission,preview);
    }

    internal static SignedNpkCopy Apply(PublisherReleaseVerifier verifier,string client,string media,string destination,
        NpkRepairPin? pin,PublisherCheckpoint current,VerifiedPublisherNpk expected,Action? fixtureBeforePublish=null)
    {
        var admission=VerifyMedia(verifier,media,pin,current);
        if(admission!=expected)throw new InvalidDataException("Signed release differs from the selected verified preview.");
        // Re-read and re-verify the detached proof after staging, before P0's
        // final complete source/media/payload checks and atomic publication.
        // A same-sequence valid fork or replaced signature fails closed here.
        var result=NpkResourceRepair.Apply(client,media,destination,admission.RepairPin,()=>{
            fixtureBeforePublish?.Invoke();
            if(VerifyMedia(verifier,media,pin,current)!=admission)
                throw new InvalidDataException("Signed release changed before publication.");
        });
        // Only a real successful new-copy publication reaches this result.
        // Its checkpoint is merely a proposal; no persistent state is changed.
        return new(admission,result);
    }
}
