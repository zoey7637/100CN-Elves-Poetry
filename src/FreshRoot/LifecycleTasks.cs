using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace FreshRoot;

// Accepted connections and work spawned by live handlers must outlive the
// accept loop in the shutdown accounting. Completed tasks are removed and
// exceptions observed; the shutdown path drains only after producers stop.
internal sealed class LifecycleTasks
{
    private readonly object _gate = new();
    private readonly HashSet<Task> _running = new();
    private bool _faulted;
    internal int ActiveCount { get { lock (_gate) return _running.Count; } }
    internal bool Faulted { get { lock (_gate) return _faulted; } }

    internal void Track(Task task)
    {
        lock (_gate) _running.Add(task);
        _ = task.ContinueWith(done => {
            lock (_gate)
            {
                if(done.IsFaulted) { _ = done.Exception; _faulted=true; }
                _running.Remove(done);
            }
        }, System.Threading.CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }

    // Call after accept/producers have stopped. A running background task can
    // spawn a successor before it finishes, so continue until actually empty.
    internal async Task DrainAsync()
    {
        while(true)
        {
            Task[] pending;
            lock (_gate) { if(_running.Count==0)return; pending=_running.ToArray(); }
            try { await Task.WhenAll(pending); }
            catch(Exception) { /* Track observes faults; caller verifies Faulted. */ }
            await Task.Yield();
        }
    }
}
