# 100 V4 bounded offline ordinary inventory grants

This is **not** batch mail, online delivery, currency, equipment, or arbitrary
item injection. It supports only the verified ordinary consumable item IDs
1106/1107/1108/1112/1113/1114. The service checks the embedded unrestricted NPC
store offer and free cargo policy, plus normal consumable category and absence
of special equipment/expansion handling. New stacks go only into slots 65–120;
one unambiguous existing ordinary stack may be topped up, never above 1000.
Full bags, duplicate/ambiguous stacks, bad state, mismatched ownership, banned
accounts, accounts lacking a credential, and **any** recipient account with
a still-authenticated game connection (even before selection, or playing a
different role) reject the entire new request. An old committed receipt may
still be read even if a recipient is now online, consumed items, or deleted
the original character.

## Trusted local administration

The existing owner-only Windows named pipe / Unix socket is the backend
authority; no new HTTP, TCP or public endpoints are created. Keep a single
FreshRoot process and single authoritative store per deployment (all channel
listeners share the same GameServer and gameplay gate). A distributed cluster
sharing a database is not supported by this offline-session guarantee.
The role-checked GM Web must block generic batch forwarding; only a separately
reviewed superadmin-specific confirmation flow may invoke a write. Existing
Web preview is not the backend commit path and remains read-only.

- operation: batch-item-catalog; payload must be exactly an empty JSON object.
  Returns delivery=offline-inventory, itemIds, maxRecipients=20,
  maxCountPerRecipient=1000, maxTotalCount=20000, stackLimit=1000.
- batch-item-preview and batch-item-grant accept exactly
  {requestId, fingerprint, itemId, countPerRecipient, reason, recipients}.
  requestId is a nonempty GUID D; fingerprint is the uppercase SHA256 of the
  existing GmWeb canonical gm-batch-plan-v1 JSON (requestId excluded). The
  reason is trimmed and bounded to 120 characters; control/malformed UTF-8
  text is prohibited. Each recipient has only {characterId,accountId}, exact
  account text, unique characterId. Sort positive IDs ascending before
  hashing; the service recomputes the entire digest. 1–20 recipients,
  1–1000 per recipient and at most 20000 total.
- Response data contains requestId, fingerprint, itemId, countPerRecipient,
  totalCount, reason, recipients (each characterId/accountId/itemId/count/
  slot/before/after), createdUtc, committed, replayed, delivery=offline-
  inventory, authority=local-owner-management. New preview has committed=false,
  replayed=false, createdUtc=null, and never writes. A successful new grant has
  committed=true, replayed=false and an immutable timestamp. Repeating the
  exact request or previewing the committed request returns the original
  receipt with replayed=true; live inventories are not recalculated.
- Preview is advisory; grant revalidates all recipients under the gameplay gate
  and the atomic store transaction. Reuse the exact GUID and fingerprint
  when reconciling a lost response through preview; never generate a fresh
  ID on retry. A failed reply or lost transport may be ambiguous, so stop
  automatic writes and read the original receipt first.
- PG uses a real unique receipt key and transaction: locks accounts/roles,
  checks revision and exact prior state, validates every target, writes
  all character snapshots and receipt in one transaction. Lock wait 1.5s /
  statement 4s; no fallback to file. File uses one in-process lock and strict
  atomic same-directory store replacement including every recipient and
  receipt; failed persistence restores prior in-memory records. Ledger lives
  in the authoritative store (not process log), is not pruned or deleted when
  a recipient is deleted, and is included when backing up that whole store.
  Protect backups as account/management data; never independently truncate or
  restore the ledger. A full point-in-time restore intentionally rolls back
  state and receipts together; reconcile post-backup request IDs separately
  before allowing new grants. No transport notification is required for commit.

## Reproducible verification

Offline build, using the existing local package cache:
dotnet build tools/verify-batch-items-v4.tests/VerifyBatchItemsV4.csproj -c Release --source <localNuGetCache> -p:NuGetAudit=false

File only:
dotnet tools/verify-batch-items-v4.tests/bin/Release/net10.0/VerifyBatchItemsV4.dll

Both File and actual PostgreSQL (Windows, fresh private loopback cluster):
python tools/verify-batch-items-v4.tests/run-isolated-pg.py --dotnet <SDK> --pg-bin <localPostgreSQLBin> --work-dir <separateEvidenceDir>

The runner initializes a unique temporary SCRAM cluster on a dynamically
allocated loopback port, explicitly refuses standard/reserved game ports,
uses unique fixture databases/accounts with synthetic data only, and in
finally stops only its own cluster. It never tests on a pre-existing DB and
does not modify Script.pvf or sk.dat. All TCP authentication/selection and
owner pipe checks are real protocol with synthetic local peers; no DNF GUI or
public game acceptance is implied.

Machine success requires runner exit 0, initdb/start/stop success, final
"PASS bounded offline inventory batch file + actual isolated PostgreSQL:
134 checks" (do not accept file-only for PG), and no live postmaster. Tests
cover canonical digest agreement with actual GM plan, whitelist, bounds,
capacity, ownership, selected and unselected real session exclusion, no side
mail/auction writes, strict old-schema migration, real transaction/audit
fault rollback, file persistence fault, no PG fallback, concurrent request
collision/replay, persistent receipt after usage/deletion/reopen, corrupted
receipt refusal and bounded locked-row failure, real owner IPC and readback.