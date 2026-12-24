# 100 V4 game connection admission / absolute handshake lifetime

Scope: ordinary game TCP connections across the listeners sharing one
GameServer. Does not change HTTP auth, channel-directory service, relay
listener quota, credential verification, selected-player idling or existing
invalid-ticket protocol response. Limits do not guarantee a particular WAN
player count or constitute production load/soak evidence.

Production centralized defaults: 256 total accepted game transport leases,
32 concurrently awaiting genuine game authentication, 30-second absolute
handshake lifetime from server admission. No per-IP restriction: multiple
players behind one NAT are permitted within the aggregate budget. Reject excess
new sockets without evicting or penalizing already authenticated players.
These are protective upper bounds, not recommended public-server capacity.

Real C585/other existing BindCredential paths verify the current credential
before promoting the exact lease. Successful promotion releases only the
pending quota and stops the handshake deadline. An authenticated character-list
connection may stay open beyond that deadline; the selected player's normal
timer/relay/party/gameplay and total lease continue as before. Release the
total lease only once when the owning handler unwinds. Registration and timeout
race under one lock; a check completing after the deadline cannot publish a
late credential. The deadline cancels waiting reads, partial frames and queue
waits and disposes the exact pending socket. Incoming partial bytes or rejected
credentials never move the deadline. An unowned connection has no gameplay
timer/town visibility work to run. A handler still unwinding (e.g., a slow
synchronous DB operation) continues to hold its budget; closing a transport
does not falsely claim that in-flight resources have already been freed.
Normal authenticated cleanup remains authoritative.

## Evidence and reproduction

Pre-fix observation (same private 100 snapshot): three actual TCP peers on
two dynamic loopback listeners, one sending only a partial legitimate frame,
all remained open and unverified after 3.2 seconds; a real fourth connection
still logged in via production HTTP and selected a synthetic role. Code
inspection established the absence of any separate timeout/count bound.
Baseline probe exited 2 to distinguish the observed gap from a passing fix.
The optional --baseline mode is restricted to an unmodified pre-fix server,
not a test of the corrected 30-second defaults.

Offline build (local NuGet cache):
dotnet build tools/verify-game-admission-v4.tests/VerifyGameAdmissionV4.csproj -c Release --source <localNuGetCache> -p:NuGetAudit=false

File:
dotnet tools/verify-game-admission-v4.tests/bin/Release/net10.0/VerifyGameAdmissionV4.dll

File + fully new isolated PostgreSQL (Windows):
python tools/verify-game-admission-v4.tests/run-isolated-pg.py --dotnet <SDK> --pg-bin <localPostgreSQLBin> --work-dir <separateEvidenceDir>

Required machine terminal: PASS game admission file + actual isolated
PostgreSQL: 125 checks, runner rc=0, unique dynamic loopback PG init/start/stop,
no live postmaster or password/PID file. File-only is not PG evidence. The
runner cannot attach to a pre-existing PG; it creates and stops only its own
temporary SCRAM-authenticated cluster.

Fixture injects the identical budget/deadline implementation through an
internal constructor with tiny limits four total/two pending and three-second
deadline; production constants are explicitly asserted. This verifies the
logic with at most four admitted game sockets plus one transient refused
socket, not 256 concurrent players or a measured production 30-second
network test. All synthetic authenticated game peers are on the same
loopback IP, two dynamic game channels, plus actual independent relay
listener. Tests cover pending/full limits, half-frame absolute expiry,
no displacement of current players, no timeout of authorized role-selection
screen, protocol error then deadline for stale handoff, exact active
credential/total leases, queued valid authentication expiring behind a
busy gameplay gate, malformed frame exception release, normal disconnect,
real C3/C585/C4 handoff, new relay unaffected by old release, and server
cancellation to empty budgets. File and actual PostgreSQL branches repeat
the full sequence; nothing uses real accounts, production storage, public
network interfaces, Script.pvf or sk.dat.

Independent future work: authenticated slow writers and full transaction
timeouts, connection budgets in unrelated services, multi-host WAN/NAT,
real DNF GUI, and multi-hour/day stable soak under expected deployment load.