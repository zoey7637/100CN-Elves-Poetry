# 100 V4 network/session/party short regression

This is a real local transport regression, not a real WAN/NAT, internet,
DNF GUI, latency benchmark, or long-duration acceptance. Three distinct IPv4
loopback source addresses (127.0.0.1/2/3), two dynamically allocated game
listeners and a dynamic relay listener run actual HTTP login and C585/C8/C4,
C36 shared town, C10/C11 party and TCP P2P relay handlers. Four synthetic
roles use three synthetic accounts. The test creates its own isolated storage
and never touches real players, game files, or any standard game port.

## Verified issues and narrow fixes

Before changes: NETWORK_STABILITY_PROBE file-only PASS=109 CONFIRMED_DEFECT=3,
nonzero exit 2:
- A second role belonging to an existing non-leader party account could gain
  PartyId despite absent roster membership; disconnecting that extra role
  removed the real teammate. A party seat is now the exact account+role.
  Joining, creating a leader/applicant pair, restoring, transferring between
  raid squads, and leaving validate membership/capacity under PartyHub lock.
  Failed acceptance does not publish PartyId; failed transfers preserve both
  parties. Normal, raid, channel/character return, and disconnect paths remove
  only the exact role and notify remaining matching members. Same-account
  siblings remain allowed to log in as distinct roles; no ghost party seat.
- Normal game TCP close previously left an idle relay lease occupied until
  client close or the existing 30-second relay receive timeout. Exact game
  session/selection-revision now requests disposal immediately; relay handler
  still owns its exact dictionary removal and single capacity release.
  Registration and forwarding revalidate the current selected generation;
  old connection cleanup cannot close a new connection. Same-party transfer
  remains allowed, non-party sender and recipient remain denied.
- The actual one-use handoff remains bound to credential revision, selected
  role is registered on next dynamic listener and consumed old ticket cannot
  admit another authenticated session. Existing invalid-ticket error-frame
  behavior is intentionally unchanged.

After changes the original exact-transport probe passed all 112 observations.
The enhanced fixture additionally runs exact capacity contention (64 legitimate
attempts on an in-memory limited party), wrong-role removal, stale ID denial,
failed/full and valid atomic squad transfer, true rejoin and new relay message
after old socket cleanup, exact C3 channel departure, four rounds of eight
bounded legitimate transport reconnect sessions including resource cleanup,
and actual PG persistence without file fallback. All test storage is disposable.

## Run

Offline build:
dotnet build tools/verify-network-stability-v4.tests/VerifyNetworkStabilityV4.csproj -c Release --source <localNuGetCache> -p:NuGetAudit=false

File branch:
dotnet tools/verify-network-stability-v4.tests/bin/Release/net10.0/VerifyNetworkStabilityV4.dll

File and real fresh local PostgreSQL branch, Windows:
python tools/verify-network-stability-v4.tests/run-isolated-pg.py --dotnet <SDK> --pg-bin <localPostgreSQLBin> --work-dir <separateEvidenceDir>

The runner creates an isolated SCRAM-authenticated temporary loopback PG cluster,
refuses known game/default ports, stops only its own PG, and removes the password
file. To mark both branches as passed require runner rc0, unique actual PG start
and stop, no postmaster PID, and internal terminal
NETWORK_STABILITY_PROBE file + actual isolated PostgreSQL PASS=241 CONFIRMED_DEFECT=0.
File-only cannot establish PostgreSQL or WAN support. Existing seven business
suites and separate RaidChecks remain required for other content features.

## Remaining acceptance limits

Do not describe this short loopback run as a long-term public-server load test.
The identity checks and relay transfer above were exercised by independent
addresses on one loopback adapter; real WAN, separate NAT/ISP, actual DNF GUI,
dungeon synchronization, loss/reordering/latency, and multi-hour/day
soak benchmarks remain separate. The ordinary game accept loop currently has
no explicit global connection-budget or unauthenticated handshake deadline;
gameplay command gate includes writes to peers (slow receiver/backpressure
limits merit independent work). Party IDs are wider in memory than the native
U16 projection, so a long-running server should validate rollover and stale
references before reaching that bound. No changes to those areas are implied.