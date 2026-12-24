using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace FreshRoot;

public sealed partial class GameServer
{
    // Native client 4B8B136 registers with {U16 kind=0,U16 size=13,
    // U32 source,U32 destination,U8 compressed=0}; both IDs are its login ID.
    // 4B8B775 sends kind=2 keepalives. 4B8B89D..4B8B8A3 explicitly
    // sets data kind=1 before compression/send. Data is delivered
    // to 4341D30, which checks destination@8 before consuming the peer payload.
    private sealed record RelayConnection(GameSession Owner, Guid Revision, TcpClient Client, SemaphoreSlim WriteGate);
    private sealed record RelayRoute(uint PartyId,Guid Incarnation,object DuelRoom);
    private sealed record PendingDuelRelayFrame(RelayConnection Source,RelayRoute Route,byte[] Frame,DateTime CreatedUtc);
    private static readonly TimeSpan RelayWriterWait=TimeSpan.FromSeconds(2);
    private static readonly TimeSpan RelayWriteTimeout=TimeSpan.FromSeconds(3);
    private readonly ConcurrentDictionary<uint, RelayConnection> _relayClients = new();
    private readonly ConcurrentDictionary<uint, ConcurrentQueue<PendingDuelRelayFrame>> _pendingDuelRelayFrames = new();
    private readonly SemaphoreSlim _relayCapacity = new(64, 64);
    private int _relayRejectedHeaders;

    public async Task RunRelayAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await listener.AcceptTcpClientAsync(ct); }
            catch (OperationCanceledException) { break; }
            if (!_relayCapacity.Wait(0)) { client.Dispose(); continue; }
            _connectionWorkers.Track(HandleRelayAsync(client, ct));
        }
    }

    private static async Task<byte[]> ReadRelayFrameAsync(Stream stream, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        byte[] header = new byte[13];
        await stream.ReadExactlyAsync(header, timeout.Token);
        int length = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(2));
        if (length < 13 || length > 8192) throw new InvalidDataException("relay frame bounds");
        byte[] frame = new byte[length];
        header.CopyTo(frame, 0);
        if (length > 13) await stream.ReadExactlyAsync(frame.AsMemory(13), timeout.Token);
        return frame;
    }

    private GameSession? FindRelayOwner(uint peer, string address) => _online.Values.FirstOrDefault(s =>
        (uint)s.Peer == peer && s.RemoteAddress == address && CurrentPlayer(s));

    private bool ExactRelay(RelayConnection link)=>
        _relayClients.TryGetValue((uint)link.Owner.Peer,out var current)&&ReferenceEquals(current,link);

    private bool CurrentRelayOwner(RelayConnection link)=>
        ExactRelay(link)&&link.Owner.Stream!=null&&link.Owner.ModerationRevision==link.Revision&&CurrentPlayer(link.Owner);

    private void CloseExactRelay(RelayConnection link,string reason)
    {
        if(!ExactRelay(link))return;
        try{link.Client.Dispose();}
        catch(Exception ex) when(ex is IOException or SocketException or ObjectDisposedException or InvalidOperationException)
        {_log.Write("Relay transport closure pending.");}
        _log.Write($"DIAG relay-target-close peer={link.Owner.Peer} reason={reason}");
        // Its own handler owns exact map removal and the single capacity release.
    }

    private void CloseRelayForOwner(GameSession session)
    {
        if(!_relayClients.TryGetValue((uint)session.Peer,out var link)||link.Owner!=session||link.Revision!=session.ModerationRevision)return;
        CloseExactRelay(link,"owner disconnected");
    }

    private RelayRoute CaptureRelayRoute(GameSession owner)
    {
        if(owner.Phase=="DuelRoom"&&_duelMembership.TryGetValue(owner,out var room))
            return new(0,Guid.Empty,room);
        uint party=owner.PartyId;var incarnation=_parties.Incarnation(party);
        return party!=0&&incarnation!=Guid.Empty?new(party,incarnation,null):null;
    }

    private bool RelayMembers(RelayRoute route,GameSession from,GameSession to)
    {
        if (from.Stream==null||to.Stream==null||!CurrentPlayer(from) || !CurrentPlayer(to) || from == to ||
            from.GamePort != to.GamePort ||
            (from.DungeonId != to.DungeonId && !(from.Phase=="Town" && to.Phase=="Town"))) return false;

        // Free-duel room members are not party members. Keep their native P2P
        // combat relay scoped to the exact same server-owned room instead of
        // dropping every frame on the party-only path below.
        if(route.DuelRoom!=null)
            return _duelMembership.TryGetValue(from,out var fromDuelRoom)&&
                _duelMembership.TryGetValue(to,out var toDuelRoom)&&
                ReferenceEquals(fromDuelRoom,route.DuelRoom)&&ReferenceEquals(toDuelRoom,route.DuelRoom)&&
                from.Phase=="DuelRoom"&&to.Phase=="DuelRoom";

        var fromRole=from.Selected;var toRole=to.Selected;
        return fromRole!=null&&toRole!=null&&route.PartyId!=0&&from.PartyId==route.PartyId&&to.PartyId==route.PartyId&&
            _parties.ContainsPair(route.PartyId,route.Incarnation,from.Account,(uint)fromRole.Id,to.Account,(uint)toRole.Id);
    }

    private bool CanForwardRelay(RelayConnection source,RelayConnection destination,RelayRoute route)=>
        CurrentRelayOwner(source)&&CurrentRelayOwner(destination)&&RelayMembers(route,source.Owner,destination.Owner);

    private async Task<bool> EnterRelayWriterAsync(RelayConnection source,RelayConnection destination,RelayRoute route,CancellationToken ct)
    {
        if(!CanForwardRelay(source,destination,route))return false;
        if(await destination.WriteGate.WaitAsync(RelayWriterWait,ct))return true;
        // A stale route must not punish a different/current healthy target.
        if(CanForwardRelay(source,destination,route))CloseExactRelay(destination,"target writer wait exceeded");
        return false;
    }

    private async Task<bool> WriteRelayDestinationAsync(RelayConnection destination,byte[] outgoing,CancellationToken ct)
    {
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(RelayWriteTimeout);
        try
        {
            await destination.Client.GetStream().WriteAsync(outgoing,timeout.Token);
            return true;
        }
        catch(OperationCanceledException) when(!ct.IsCancellationRequested)
        {CloseExactRelay(destination,"target write deadline");return false;}
        catch(Exception ex) when(ex is IOException or SocketException or ObjectDisposedException or InvalidOperationException)
        {
            ct.ThrowIfCancellationRequested();
            CloseExactRelay(destination,"target transport unavailable");
            return false;
        }
    }

    private async Task HandleRelayAsync(TcpClient client, CancellationToken ct)
    {
        uint identity = 0;
        RelayConnection? connection = null;
        string remote = client.Client.RemoteEndPoint?.ToString() ?? "?";
        int received = 0, forwarded = 0, heartbeats = 0, missing = 0, denied = 0;
        try
        {
            using (client)
            {
                var stream = client.GetStream();
                byte[] first = await ReadRelayFrameAsync(stream, ct);
                identity = BinaryPrimitives.ReadUInt32LittleEndian(first.AsSpan(4));
                var owner = FindRelayOwner(identity, ((IPEndPoint)client.Client.RemoteEndPoint!).Address.ToString());
                if (first.Length != 13 || BinaryPrimitives.ReadUInt16LittleEndian(first) != 0 || first[12] != 0 ||
                    identity == 0 || BinaryPrimitives.ReadUInt32LittleEndian(first.AsSpan(8)) != identity || owner == null)
                    throw new InvalidDataException("relay registration rejected");
                connection = new RelayConnection(owner, owner.ModerationRevision, client, new SemaphoreSlim(1, 1));
                if (!_relayClients.TryAdd(identity, connection)) throw new InvalidDataException("relay identity already connected");
                // A credential revocation or game disconnect can race registration.
                RequireCurrentCredential(owner);
                if (!CurrentRelayOwner(connection)) throw new InvalidDataException("relay owner no longer online");
                _log.Write($"DIAG relay-registered peer={identity} char={owner.Selected!.Id} remote={remote}");
                await FlushPendingDuelRelayFramesAsync(identity, connection, ct);
                uint auditedMap=0;int auditCount=0;
                while (!ct.IsCancellationRequested && CurrentRelayOwner(connection))
                {
                    byte[] frame = await ReadRelayFrameAsync(stream, ct);
                    if (!CurrentRelayOwner(connection)) throw new InvalidDataException("relay owner no longer online");
                    ushort kind = BinaryPrimitives.ReadUInt16LittleEndian(frame);
                    uint source = BinaryPrimitives.ReadUInt32LittleEndian(frame.AsSpan(4));
                    uint target = BinaryPrimitives.ReadUInt32LittleEndian(frame.AsSpan(8));
                    if (kind == 2 && frame.Length == 13 && source == 0 && target == 0 && frame[12] == 0) { heartbeats++; continue; }
                    if (++received <= 4)
                        _log.Write($"DIAG relay-received peer={identity} kind={kind} source={source} target={target} bytes={frame.Length} compressed={frame[12]}");
                    if (kind != 1 || frame.Length == 13 || source != identity || frame[12] > 1)
                    {
                        if (Interlocked.Increment(ref _relayRejectedHeaders) <= 16)
                            _log.Write($"DIAG relay-rejected-header peer={identity} bytes={frame.Length} header13={Convert.ToHexString(frame.AsSpan(0,13))}");
                        throw new InvalidDataException("relay data header rejected");
                    }
                    var route=CaptureRelayRoute(owner);
                    if(route==null){denied++;continue;}
                    RelayConnection[] destinations;
                    bool discovery = target == 0;
                    if (discovery && owner.Phase == "DuelRoom" && _duelMembership.TryGetValue(owner, out var duelRoom))
                    {
                        destinations = duelRoom.Members.Where(member => member != owner)
                            .Select(member => _relayClients.TryGetValue((uint)member.Peer, out var link) && link.Owner == member ? link : null)
                            .Where(link => link != null).Cast<RelayConnection>().ToArray();
                        if (received <= 8)
                            _log.Write($"DIAG duel-relay-discovery room={duelRoom.Id} source={identity} targets=[{string.Join(",", destinations.Select(d => d.Owner.Peer))}]");
                    }
                    else if (discovery)
                    {
                        var ownerRole=owner.Selected;
                        if(ownerRole==null)continue;
                        var members = _parties.Members(owner.PartyId);
                        int sourceSlot = members.FindIndex(m => m.Item1 == owner.Account && m.Item2 == (uint)ownerRole.Id);
                        // Captured 34-byte bootstrap: native type2, payload size12,
                        // source slot@20 (4B88E65), stream slot0@21. This is the
                        // bounded initial discovery control, not arbitrary data.
                        if (members.Count < 2 || members.Count > 4 || frame.Length != 34 || frame[12] != 0 ||
                            frame[13] != 2 || BinaryPrimitives.ReadUInt16LittleEndian(frame.AsSpan(18)) != 12 ||
                            sourceSlot < 0 || frame[20] != sourceSlot || frame[21] != 0)
                        {
                            if (++missing <= 4) _log.Write($"DIAG relay-drop-bootstrap source={identity} party={owner.PartyId} sourceSlot={sourceSlot}");
                            continue;
                        }
                        destinations = members.Where(m => m.Item1 != owner.Account)
                            .Select(m => _online.TryGetValue((int)m.Item2, out var member) && member.Account == m.Item1 &&
                                _relayClients.TryGetValue((uint)member.Peer, out var link) && link.Owner == member ? link : null)
                            .Where(link => link != null).Cast<RelayConnection>().ToArray();
                        if (received <= 4)
                            _log.Write($"DIAG relay-bootstrap-routing source={identity} slot={sourceSlot} party={owner.PartyId} targets=[{string.Join(",",destinations.Select(d=>d.Owner.Peer))}]");
                    }
                    else if (_relayClients.TryGetValue(target, out var link)) destinations = new[] { link };
                    else
                    {
                        if (route.DuelRoom!=null && TryQueueDuelRelayFrame(connection,route,target,frame))
                        {
                            if (missing++ < 4)
                                _log.Write($"DIAG duel-relay-queued source={identity} target={target} bytes={frame.Length}");
                            // Registration may race the queue insertion. Recheck and
                            // drain immediately if the peer appeared in that window.
                            if (_relayClients.TryGetValue(target, out var appeared))
                                await FlushPendingDuelRelayFramesAsync(target, appeared, ct);
                            continue;
                        }
                        if (++missing <= 4)
                            _log.Write($"DIAG relay-drop-target peer={identity} target={target} connected=[{string.Join(",",_relayClients.Keys.Order())}]");
                        continue;
                    }
                    foreach (var destination in destinations)
                    {
                    target = (uint)destination.Owner.Peer;
                    if(!await EnterRelayWriterAsync(connection,destination,route,ct)){denied++;continue;}
                    try
                    {
                        // Recheck exact socket, selected generation and the
                        // captured party incarnation after waiting for the writer.
                        if (!CanForwardRelay(connection,destination,route))
                        {
                            if (++denied <= 4)
                                _log.Write($"DIAG relay-drop-members source={identity} target={target} fromChar={owner.Selected?.Id} toChar={destination.Owner.Selected?.Id} parties={owner.PartyId}/{destination.Owner.PartyId} ports={owner.GamePort}/{destination.Owner.GamePort} phases={owner.Phase}/{destination.Owner.Phase} dungeons={owner.DungeonId}/{destination.Owner.DungeonId}");
                            continue;
                        }
                        byte[] outgoing = frame;
                        if (discovery)
                        {
                            outgoing = (byte[])frame.Clone();
                            BinaryPrimitives.WriteUInt32LittleEndian(outgoing.AsSpan(8), target);
                        }
                        if(owner.Phase=="Dungeon"&&owner.Selected is {} sourceRole&&destination.Owner.Selected is {} destinationRole){
                            if(auditedMap!=owner.MapId){auditedMap=owner.MapId;auditCount=0;}
                            if(auditCount++<16){var slots=_parties.Members(owner.PartyId);int fromSlot=slots.FindIndex(m=>m.Item2==(uint)sourceRole.Id);int toSlot=slots.FindIndex(m=>m.Item2==(uint)destinationRole.Id);
                             _log.Write($"DIAG combat-relay party={owner.PartyId} dungeon={owner.DungeonId} map={owner.MapId} sourceChar={sourceRole.Id} sourcePeer={identity} sourceSlot={fromSlot} targetChar={destinationRole.Id} targetPeer={target} targetSlot={toSlot} compressed={outgoing[12]} bytes={outgoing.Length} payload64={Convert.ToHexString(outgoing.AsSpan(13,Math.Min(64,outgoing.Length-13)))} sha256={Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(outgoing))}");
                            }
                        }
                        if(!await WriteRelayDestinationAsync(destination,outgoing,ct))continue;
                        if (++forwarded <= 4)
                            _log.Write($"DIAG relay-forward source={identity} target={target} bytes={frame.Length}");
                    }
                    finally { destination.WriteGate.Release(); }
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or SocketException or OperationCanceledException or ObjectDisposedException)
        { _log.Write($"DIAG relay-closed peer={identity} remote={remote} reason={ex.Message}"); }
        finally
        {
            client.Dispose();
            if (connection != null)
                _log.Write($"DIAG relay-summary peer={identity} received={received} forwarded={forwarded} heartbeats={heartbeats} missingTarget={missing} deniedMembership={denied}");
            if (connection != null)
                ((System.Collections.Generic.ICollection<System.Collections.Generic.KeyValuePair<uint, RelayConnection>>)_relayClients)
                    .Remove(new(identity, connection));
            _relayCapacity.Release();
        }
    }

    private bool TryQueueDuelRelayFrame(RelayConnection source,RelayRoute route,uint target,byte[] frame)
    {
        if(target==0||frame.Length<=13||frame.Length>64||frame[12]!=0||!CurrentRelayOwner(source)||
            route.DuelRoom==null||!_duelMembership.TryGetValue(source.Owner,out var room)||!ReferenceEquals(room,route.DuelRoom)||
            !room.Members.Any(member=>(uint)member.Peer==target))return false;

        var queue = _pendingDuelRelayFrames.GetOrAdd(target, _ => new ConcurrentQueue<PendingDuelRelayFrame>());
        // Initial P2P setup is a short burst. Keep a small, bounded queue and
        // expire it quickly; never retain arbitrary combat traffic for a peer
        // that is not connected.
        while (queue.Count >= 32) queue.TryDequeue(out _);
        queue.Enqueue(new PendingDuelRelayFrame(source,route,(byte[])frame.Clone(),DateTime.UtcNow));
        return true;
    }

    private async Task FlushPendingDuelRelayFramesAsync(uint target, RelayConnection destination, CancellationToken ct)
    {
        if (!_pendingDuelRelayFrames.TryRemove(target, out var queue)) return;
        while (queue.TryDequeue(out var pending))
        {
            if(DateTime.UtcNow-pending.CreatedUtc>TimeSpan.FromSeconds(5)||
                !CanForwardRelay(pending.Source,destination,pending.Route))continue;
            if(!await EnterRelayWriterAsync(pending.Source,destination,pending.Route,ct))continue;
            try
            {
                if(DateTime.UtcNow-pending.CreatedUtc>TimeSpan.FromSeconds(5)||
                    !CanForwardRelay(pending.Source,destination,pending.Route))continue;
                if(await WriteRelayDestinationAsync(destination,pending.Frame,ct))
                    _log.Write($"DIAG duel-relay-replay source={pending.Source.Owner.Peer} target={target} bytes={pending.Frame.Length}");
            }
            finally { destination.WriteGate.Release(); }
        }
    }
}
