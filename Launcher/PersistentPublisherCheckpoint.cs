using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Elf;

// The production trust boundary is external to the rollbackable client volume.
// A real implementation must be authenticated, durably monotonic and support
// atomic compare/exchange across processes. No production witness is supplied.
internal interface IPublisherCheckpointWitness
{
    PublisherCheckpoint Read();
    bool CompareExchange(PublisherCheckpoint expected,PublisherCheckpoint next);
}

internal static class PublisherCheckpointFile
{
    const int MaxBytes=1024;
    sealed record Envelope(int Format,string Purpose,long Sequence,string? StatementSha256);
    static readonly JsonSerializerOptions Json=new(){PropertyNamingPolicy=JsonNamingPolicy.CamelCase,
        RespectRequiredConstructorParameters=true,UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,MaxDepth=3};
    internal static bool Valid(PublisherCheckpoint? v)=>v!=null&&v.Sequence>=0&&
        (v.Sequence==0?v.StatementSha256==null:v.StatementSha256 is {Length:64}&&
         v.StatementSha256.All(c=>char.IsAsciiDigit(c)||c is >= 'A' and <= 'F'));
    internal static bool Next(PublisherCheckpoint previous,PublisherCheckpoint next)=>Valid(previous)&&Valid(next)&&
        previous.Sequence<long.MaxValue&&next.Sequence==previous.Sequence+1;
    internal static byte[] Serialize(PublisherCheckpoint checkpoint)
    {
        if(!Valid(checkpoint))throw new InvalidDataException("Invalid checkpoint.");
        return JsonSerializer.SerializeToUtf8Bytes(new Envelope(1,PublisherReleaseVerifier.Purpose,
            checkpoint.Sequence,checkpoint.StatementSha256),Json);
    }
    internal static PublisherCheckpoint Read(string root,string file)
    {
        using var input=ClientAssetAudit.OpenBoundedFile(root,file);
        if(input.Length<2||input.Length>MaxBytes)throw new InvalidDataException("Checkpoint file length invalid.");
        byte[] data=new byte[(int)input.Length];input.ReadExactly(data);
        using(var document=JsonDocument.Parse(data,new JsonDocumentOptions{MaxDepth=3}))
            ClientAssetAudit.NoDuplicateKeys(document.RootElement);
        var envelope=JsonSerializer.Deserialize<Envelope>(data,Json)??throw new InvalidDataException("Missing checkpoint.");
        var cp=new PublisherCheckpoint(envelope.Sequence,envelope.StatementSha256);
        if(envelope.Format!=1||envelope.Purpose!=PublisherReleaseVerifier.Purpose||!Valid(cp)||
            !data.AsSpan().SequenceEqual(Serialize(cp)))
            throw new InvalidDataException("Checkpoint file is not canonical.");
        return cp;
    }
    internal static void WriteNew(string root,string name,PublisherCheckpoint checkpoint)
    {
        ClientAssetAudit.RequireDirectory(root);
        string path=Path.Combine(root,name);
        // All names are constants selected by the caller; never a manifest path.
        if(!Path.GetFullPath(path).Equals(path,StringComparison.OrdinalIgnoreCase)||Path.GetFileName(path)!=name)
            throw new InvalidDataException("Checkpoint file path invalid.");
        using var output=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None,4096,FileOptions.WriteThrough);
        ClientAssetAudit.VerifyOpenedPath(output,path);
        output.Write(Serialize(checkpoint));output.Flush(flushToDisk:true);
    }
    internal static bool EntryExists(string root,string name)=>Directory.EnumerateFileSystemEntries(root)
        .Any(p=>Path.GetFileName(p).Equals(name,StringComparison.OrdinalIgnoreCase));
    internal static FileStream Lock(string root,string name)
    {
        ClientAssetAudit.RequireDirectory(root);
        string path=Path.Combine(root,name);
        var a=File.GetAttributes(path);
        if((a&(FileAttributes.ReparsePoint|FileAttributes.Device|FileAttributes.Directory))!=0)
            throw new InvalidDataException("Invalid checkpoint lock.");
        var stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.None);
        try{
            ClientAssetAudit.VerifyOpenedPath(stream,path);
            if(stream.Length!=0)throw new InvalidDataException("Invalid checkpoint lock marker.");
            return stream;
        }catch{stream.Dispose();throw;}
    }
    internal static void Publish(string root,string pending,string current,PublisherCheckpoint expected)
    {
        if(Read(root,pending)!=expected)
            throw new InvalidDataException("Pending checkpoint changed.");
        // The existing current record must be an ordinary file, not a symlink.
        _=Read(root,current);
        ClientAssetAudit.RequireDirectory(root);
        File.Move(Path.Combine(root,pending),Path.Combine(root,current),overwrite:true);
        if(Read(root,current)!=expected)throw new IOException("Checkpoint publication was not confirmed.");
    }
}

internal enum CheckpointCommitStage {PendingDurable,CopyPublished,WitnessAdvanced}

// Offline integration candidate. It never initializes a missing journal, never
// infers authority from a client receipt, and has no production CLI/witness.
// A crash after reserving deliberately leaves a refusal marker; independent
// copy may exist, but no successful acceptance can be returned automatically.
internal sealed class PersistentPublisherCheckpoint
{
    internal const string CurrentFile="checkpoint.json",PendingFile="checkpoint-pending.json",LockFile="checkpoint.lock";
    readonly string root;
    readonly IPublisherCheckpointWitness witness;
    internal PersistentPublisherCheckpoint(string isolatedJournal,IPublisherCheckpointWitness? configuredWitness)
    {
        witness=configuredWitness??throw new InvalidDataException("No authenticated monotonic checkpoint witness configured.");
        root=ClientAssetAudit.Root(isolatedJournal);
    }

    void NoPending()
    {
        if(PublisherCheckpointFile.EntryExists(root,PendingFile))
            throw new InvalidDataException("Incomplete checkpoint transaction; trusted reconciliation required.");
    }
    PublisherCheckpoint ReadUnderLock()
    {
        NoPending();
        var first=witness.Read();
        var local=PublisherCheckpointFile.Read(root,CurrentFile);
        var second=witness.Read();
        if(!PublisherCheckpointFile.Valid(first)||first!=second||first!=local)
            throw new InvalidDataException("Checkpoint is missing, rolled back, changed or not equal to the trusted witness.");
        NoPending();
        return first;
    }
    internal PublisherCheckpoint ReadCurrent()
    {
        using var locked=PublisherCheckpointFile.Lock(root,LockFile);
        return ReadUnderLock();
    }
    internal SignedNpkPreview Inspect(PublisherReleaseVerifier verifier,string client,string media,NpkRepairPin? pin)
    {
        using var locked=PublisherCheckpointFile.Lock(root,LockFile);
        return SignedNpkRepairGate.Inspect(verifier,client,media,pin,ReadUnderLock());
    }
    internal SignedNpkCopy Apply(PublisherReleaseVerifier verifier,string client,string media,string destination,NpkRepairPin? pin,
        VerifiedPublisherNpk selected,Action<CheckpointCommitStage>? fixtureCrash=null)
    {
        using var locked=PublisherCheckpointFile.Lock(root,LockFile);
        var current=ReadUnderLock();
        // Verify signature, independent pin, next sequence+predecessor and all
        // P0 media BEFORE creating the journal reservation. The caller cannot
        // promote a locally edited checkpoint or preview into authority.
        var fresh=SignedNpkRepairGate.Inspect(verifier,client,media,pin,current);
        if(fresh.Admission!=selected||!PublisherCheckpointFile.Next(current,fresh.Admission.NextCheckpoint))
            throw new InvalidDataException("Authenticated selected next release does not agree.");
        var next=fresh.Admission.NextCheckpoint;
        if(witness.Read()!=current||PublisherCheckpointFile.Read(root,CurrentFile)!=current)
            throw new InvalidDataException("Checkpoint changed before reservation.");
        NoPending();
        PublisherCheckpointFile.WriteNew(root,PendingFile,next);
        fixtureCrash?.Invoke(CheckpointCommitStage.PendingDurable);
        // Only successful actual NPK independent-copy staging and publication
        // is eligible for witness advance. A failure leaves pending fail-closed.
        var result=SignedNpkRepairGate.Apply(verifier,client,media,destination,pin,current,selected);
        fixtureCrash?.Invoke(CheckpointCommitStage.CopyPublished);
        if(result.Admission.NextCheckpoint!=next||result.Admission!=fresh.Admission||
            PublisherCheckpointFile.Read(root,PendingFile)!=next||
            PublisherCheckpointFile.Read(root,CurrentFile)!=current||witness.Read()!=current)
            throw new InvalidDataException("Checkpoint transaction diverged before trusted commit.");
        if(!witness.CompareExchange(current,next)||witness.Read()!=next)
            throw new InvalidDataException("Trusted witness did not confirm durable monotonic advancement.");
        fixtureCrash?.Invoke(CheckpointCommitStage.WitnessAdvanced);
        // Move the flushed, verified pending record into the exact local slot.
        // Power loss/disk failure at any point may leave local/witness disagreeing;
        // next launch refuses until an authenticated recovery, never rewinds.
        if(PublisherCheckpointFile.Read(root,CurrentFile)!=current)
            throw new InvalidDataException("Current checkpoint changed before local publication.");
        PublisherCheckpointFile.Publish(root,PendingFile,CurrentFile,next);
        if(ReadUnderLock()!=next)throw new IOException("Trusted checkpoint commit not confirmed.");
        return result;
    }
}
