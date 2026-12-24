# 100 V4 party-number reuse and relay destination isolation

Scope is only the existing PartyHub, ordinary party invitation and TCP relay
paths. The original game client, auth protocol, actual game sessions and
other service listeners are unchanged. No production data, external network,
large party allocation/load, kernel socket saturation or GUI automation.

## Before and after evidence

Original production behavior with the allocator cursor advanced in a synthetic
component (no 65K parties created):
WIRE_PROJECTION 1->1 65535->65535 65536->0 65537->1; reserved sentinel allocated 9999.
The actual party projection collided with a still-live party's native U16 ID.
Three actual synthetic login/selected roles and their TCP relays on distinct
loopback addresses showed six independently observed issues:
1. U16 overflow and active wire identity collision.
2. Native party-removal sentinel 9999 allocated as an active party.
3. Actual pending C10 invitation accepted by C11 after old party dissolution
   and forced reuse of the same wire ID by the same party leader.
4. A healthy source's delayed frame attempted to use a disposed former relay
   destination after that role's replacement relay had registered; its healthy
   source connection was lost.
5. A queued frame crossed into the new incarnation of the same numeric party.
   The held writer and actual TCP marker face a fast, synthetic exact-seat
   release/recreate under the existing real PartyHub.
6. With one destination writer held by the fixture, a second frame to the
   unrelated healthy teammate was still waiting after 3.6 seconds; releasing
   the held writer delivered it. This models a waiting writer, not a flooding
   or real kernel-buffer saturation benchmark.

Pre-fix terminal: PARTY_RELAY_BOUNDARY_PROBE file-only PASS=61 CONFIRMED_DEFECT=6
(rc=2). The test uses just three synthetic selected roles, three active relays,
and a handful of one-byte marker payloads and local component transitions.

## Corrected contract

Party IDs 1 through 65534, excluding native removal sentinel 9999. Ring
allocation skips still-active IDs. Zero/65535 never become active IDs.
Exhaustion fails closed without creating a partial party or removing a source
squad seat, and released ID reuse has a new private GUID incarnation. Actual
invitation acceptance requires the incarnation captured when invited; numeric
identity alone is insufficient. Real delayed relay routing captures the
party incarnation (or actual server-owned duel room), exact source and
destination relay instances, exact game selection generation, and verifies
actual membership both before queuing a destination write and after acquiring
the writer.

Writer-gate acquisition is bounded at 2 seconds; actual destination write
uses the existing 3-second deadline. A delayed/obsolete route is discarded.
A still-current, truly blocked or failing destination has only its exact
relay transport retired; its game session and the healthy source/other
recipients remain connected. A replacement relay is never retired using
an obsolete reference. The exact relay handler remains the owner of map
removal and single capacity release. Bytes already sent to TCP cannot be
recalled; this change protects pending/queued writes. It does not implement
a network-loss/retransmission protocol or authenticated game-send backpressure
outside the relay.

Pending free-duel bootstrap uses the actual original source relay instance and
server-owned room, rechecks expiry/room/current endpoints after writer wait,
and replays once to a valid new destination. A component-mode synthetic
duel-room membership with real TCP relay verified ordinary pending replay,
discarding an old replaced source's pending bootstrap, and fresh traffic;
this does not establish real duel GUI or content acceptance.

## Reproduce

Offline build:
dotnet build tools/verify-party-relay-boundary-v4.tests/VerifyPartyRelayBoundaryV4.csproj -c Release --source <localNuGetCache> -p:NuGetAudit=false

File branch:
dotnet tools/verify-party-relay-boundary-v4.tests/bin/Release/net10.0/VerifyPartyRelayBoundaryV4.dll

Both file and new isolated local PostgreSQL, Windows:
python tools/verify-party-relay-boundary-v4.tests/run-isolated-pg.py --dotnet <SDK> --pg-bin <localPostgreSQLBin> --work-dir <separateEvidenceDir>

Requires runner rc=0 and internal terminal
PARTY_RELAY_BOUNDARY_PROBE file + actual isolated PostgreSQL PASS=180 CONFIRMED_DEFECT=0
plus successful owned PG shutdown, no postmaster PID/password file.
The final independent regression deliberately excludes the separate,
unmerged game-admission/deadline changes, using the 8d2fb6c baseline for
those files. Tests use an internal three-ID allocator to really exhaust
the range, prove failed destination allocation preserves old exact seat,
and prove released slot reuse with new incarnation. This does not require
allocating 65,534 parties or connecting a large number of peers.

This is local Windows loopback evidence. Real WAN/NAT, client GUI, multi-hour
or day-long soak, TCP kernel buffer/full latency conditions, and actual
end-to-end production player capacity remain separate acceptance gates.