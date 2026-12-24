#nullable enable
using System;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Threading;

namespace FreshRoot;

// One instance serves all channel listeners attached to one GameServer.
// This is an aggregate resource bound, not a per-IP/NAT player restriction.
// The defaults are admission safety limits, not verified WAN player capacity.
internal sealed class GameConnectionBudget
{
    internal const int DefaultTotal=256,DefaultPending=32;
    internal static readonly TimeSpan DefaultHandshake=TimeSpan.FromSeconds(30);
    private readonly object _gate=new();
    private readonly int _maxTotal,_maxPending;
    private readonly TimeSpan _handshake;
    private int _total,_pending;

    internal GameConnectionBudget(int maxTotal,int maxPending,TimeSpan handshake)
    {
        if(maxTotal<1||maxPending<1||maxPending>maxTotal||handshake<=TimeSpan.Zero||handshake>TimeSpan.FromMinutes(5))
            throw new ArgumentOutOfRangeException(nameof(maxTotal),"Invalid game connection budget.");
        _maxTotal=maxTotal;_maxPending=maxPending;_handshake=handshake;
    }
    internal (int Total,int Pending) Snapshot
    {
        get{lock(_gate)return (_total,_pending);}
    }

    internal GameConnectionLease? TryAcquire(TcpClient client,CancellationToken shutdown)
    {
        lock(_gate)
        {
            if(shutdown.IsCancellationRequested||_total>=_maxTotal||_pending>=_maxPending)return null;
            _total++;_pending++;
        }
        try{return new GameConnectionLease(this,client,shutdown,_handshake);}
        catch{Release(pending:true);throw;}
    }

    internal void Authenticated(){lock(_gate)_pending--;}
    internal void Release(bool pending)
    {
        lock(_gate){_total--;if(pending)_pending--;}
    }
}

// A lease is unique to its accepted TCP client and owned by its handler.
// Authentication and cancellation race under the same lock: timeout can
// never dispose a transport after successful promotion, and a late successful
// credential database check may not resurrect an expired handshake.
internal sealed class GameConnectionLease:IDisposable
{
    private readonly object _gate=new();
    private readonly GameConnectionBudget _owner;
    private readonly TcpClient _client;
    private readonly CancellationTokenSource _initial;
    private readonly CancellationTokenRegistration _registration;
    private readonly long _started=Stopwatch.GetTimestamp();
    private readonly TimeSpan _timeout;
    private bool _pending=true,_expired,_disposed;

    internal GameConnectionLease(GameConnectionBudget owner,TcpClient client,CancellationToken shutdown,TimeSpan timeout)
    {
        _owner=owner;_client=client;_timeout=timeout;
        _initial=CancellationTokenSource.CreateLinkedTokenSource(shutdown);
        _registration=_initial.Token.Register(static state=>((GameConnectionLease)state!).Expire(),this);
        _initial.CancelAfter(timeout);
    }

    internal CancellationToken HandshakeToken=>_initial.Token;

    private void Expire()
    {
        lock(_gate)
        {
            if(_disposed||!_pending)return;
            _expired=true;
        }
        // Cancellation alone may not interrupt a server write or a partially
        // read frame. Closing the exact pending transport unwinds both without
        // touching authenticated peers. The handler still owns both counters.
        try{_client.Dispose();}
        catch(Exception ex)when(ex is IOException or SocketException or ObjectDisposedException){}
    }

    internal void MarkAuthenticated()
    {
        lock(_gate)
        {
            if(_disposed||_expired||(_pending&&(_initial.IsCancellationRequested||Stopwatch.GetElapsedTime(_started)>=_timeout)))
                throw new IOException("Authentication deadline expired.");
            if(!_pending)return;
            _initial.CancelAfter(Timeout.InfiniteTimeSpan);
            _pending=false;
            _owner.Authenticated();
        }
    }

    public void Dispose()
    {
        bool pending;
        lock(_gate)
        {
            if(_disposed)return;
            _disposed=true;pending=_pending;_pending=false;
        }
        // Dispose registrations outside the lock (a callback may be running).
        // Regardless of cancellation cleanup, release the exact lease once.
        try{_registration.Dispose();_initial.Dispose();}
        finally{_owner.Release(pending);}
    }
}