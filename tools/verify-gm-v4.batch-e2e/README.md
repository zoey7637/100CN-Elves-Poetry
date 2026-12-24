# GM V4 authoritative read-only E2E (real production backend, isolated fixture)

This is not a game deployment or Web item-grant test. It verifies the actual
compiled GmWeb HTTP handler, FreshRoot's production owner-only named pipe and
PG store, account/session gates, authoritative catalog and advisory inventory
forecast. One **explicitly authorized synthetic fixture** grant runs directly
through owner IPC only, to the two fixture accounts in a freshly initialized
private PostgreSQL cluster. This creates a historical receipt to be read by
Web; no Web send/commit endpoint exists, and Web sends zero items.

The runner only uses the explicitly SHA-256-pinned compiled artifacts. It
creates one small temporary project referencing copies of the production
assemblies, not a source/project reference to FreshRoot; it does not rebuild
shared projects, create a large clone, launch full fixed-port FreshRoot, or
read original databases/player data, configuration/PVF. It uses actual
`CharStore`, `GameServer`, `GmApplication`, `GmPipeHost`, and `AuthHttpHost`
from the pinned DLL, including real dynamic loopback authentication/TCP
handlers (the same fixture pattern as the existing server's 134 checks).
GmWeb is the actual pinned executable assembly in a private copy.

## Reproduce on Windows

Required: trusted local .NET 10 SDK, PostgreSQL binaries, an already built
FreshRoot artifact and GmWeb artifact, matching explicit SHA values. Work
directory must be under this new integration repository's private `.git/verify`.
The example pins the exact FreshRoot DLL loaded by the server's previously
passed 134-case acceptance runner (copied by the ProjectReference into the
test output 04:32:55; verified result 04:33:16; SHA
489577F44B4DB73FF24DA6164DB8C509570FFA1C37DF0A9E533DC443B87E0534).
The original sources can continue independent work; this frozen artifact is
not the newly rebuilt network experiment. Explicitly check the SHA for a new
artifact before substituting it.

```powershell
python -B -X utf8 tools\verify-gm-v4.batch-e2e\run.py `
  --dotnet "F:\dotnet-sdk10\dotnet.exe" `
  --pg-bin "E:\ServerCN100\PostgreSQL\bin" `
  --backend-dll ".git\verify\accept-batch-items-ef10e13\tools\verify-batch-items-v4.tests\bin\Release\net10.0\FreshRoot.dll" `
  --backend-sha "489577F44B4DB73FF24DA6164DB8C509570FFA1C37DF0A9E533DC443B87E0534" `
  --gm-dll "GmWeb\bin\Release\net10.0\GmWeb.dll" `
  --gm-sha "8B7B1AF7CEBB4B276B3DC437B6D85371D69DB253DC9E8F0F4E13ECE82AC151BF" `
  --work-dir ".git\verify"
```

The script creates a new SCRAM cluster with a random cluster name and
dynamic 127.0.0.1 port, rejects reserved ports before binding, checks cluster
identity and empty schema before initialization, then uses only explicit
fixture accounts/roles. It uses a separate dynamic loopback HTTP port for
GmWeb and ephemeral paired real authentication/game TCP handlers. Web token
files/database password and synthetic fixture data live solely in the new
private temp root. Requests use explicit bounded Content-Length as required
by GmWeb; chunked test input is deliberately not used.

Successful verification includes: exact source/copied artifact SHA, actual
Web anonymous/admin/operator boundary, six embedded catalog items, existing
and new ordinary stack forecasts, precise ownership, banned/no-credential
accounts, full bag/stack overflow, generic batch hard deny and absent send
route. Compare entire fixture character/revision/receipt snapshots before and
after read phases. Create exactly one synthetic receipt through the real
owner pipe, confirm expected delta and single ledger row. Verify historical
readback when fresh, when its account is authenticated before selecting a
role, when selected online, and after reopening the real CharStore/GmPipeHost
on PG; same-ID changed content is rejected. The independent actual TCP peer
fixture verifies an authenticated account and its offline sibling are blocked
until fully logged out. A historical receipt is not proof of current
eligibility and never describes a new Web send.

Require exit 0 and terminal evidence:
- `PASS real GM Web read-only owner IPC + isolated PostgreSQL: 43 checks; owner fixture grants=1; Web grants=0.`
- Production backend log contains exactly one authorized synthetic owner
  grant; Web audit contains only fixed batch catalog/preview reads and
  no grant forwarding/credentials/fixture account/reason.
- Exact owned GM/PG process and their dynamic ports stopped, source artifact
  hashes unchanged, temp artifacts/credentials/PG state cleaned, `PASS E2E
  complete: 0 Web grants ...`.

Results are saved in a new private `.git/verify/gm-real-batch-read-e2e-*/result.txt`.
No protected data is retained. The actual verified Windows/isolated fixture
is not evidence of public server deployment, Linux/Ubuntu operation,
multi-process shared-database safety, real DNF client/human gameplay, or
approval to enable Web sends.
