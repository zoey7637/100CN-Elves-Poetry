#!/usr/bin/env python3
"""100 regression adapter: only committed project tests; no imported third-party driver or real client launch."""
from __future__ import annotations
import argparse, contextlib, datetime as dt, hashlib, importlib.util, json, os
from pathlib import Path
import re, secrets, shutil, socket, stat, subprocess as sp, sys, tempfile, uuid

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MANIFEST = HERE / "scenarios.json"
from git_private_verify import private_verify_root
METHODS = {"launcher.offline","launcher.safe_update_policy","launcher.integrity_audit","launcher.password_change","launcher.password_change_live","server.password_change","server.dynamic","server.network_stability","server.credentials","gm.permissions","gm.batch_plan","postgres.multiplayer","postgres.backup_restore","server.batch_items","postgres.restore_preflight","server.http_gm_persistence","gm.credentials_web","gm.authoritative_preview","client.real_scene"}
FAST_METHODS={"launcher.offline","launcher.safe_update_policy","launcher.integrity_audit","launcher.password_change","server.dynamic","gm.permissions","gm.batch_plan"}
PASSWORD_METHODS={"launcher.password_change","launcher.password_change_live","server.password_change"}
STORAGE_METHODS={"server.batch_items","postgres.restore_preflight"}
# Stable business completion labels, not historical random-route assertion totals.
# All dual-store suites must produce every label in BOTH storage branches.
SUITES = {
    "TownHandoffChecks": (),
    "MultiplayerThirdChecks": (
        "career preview isolation, awakening, locks, two skill trees, cost and replay",
        "9 crystal recipes, missing/locked/full inventory",
        "island entry, time, sealed tower, keys, night hunter, warp, full bag, duplicate kills and ticket",
        "Hope shared entry, rollback, mirrored kills, room costs, card, reconnect and ticket",
        "Grave 100 floors, timeout, six seats, mail, cap and replay",
        "Ruby all 60 floors, hidden tomb, one mix, 5 boxes, weekly reset, reload and unrelated saves"),
    "MultiplayerFourthChecks": (
        "expedition prerequisites, shared field, party entry, room, death, pickup, result, reload",
        "account levels, daily, workshop, collection, boss, payment, timeout",
        "15-byte C38, single receipt, 6532 and 6597, replays, map and life checks",
        "weekly inactive, account progress, 3-character limit, paid mail and duplicates",
        "two-squad auction, original raid reservations, escrow, overbid, dropped sessions, offline settlement and dividend",
        "legacy keys and unrelated saves"),
    "MultiplayerFifthChecks": (
        "waypoints","53 books","background","pets","tower","fragments","gear","career","contacts","outfit",
        "grief 1 50 100","arena","four brackets","altars","five pits","prey","disguise jar dimension",
        "privilege","challenges","supply and material failures","dimension and fragments"),
    "MultiplayerSixChecks": (
        "weekly roster, filters and same-account only notifications",
        "adventure points, preset IDs, GB18030 name, duplicate/cross-account denial",
        "personal/shared collection, denial on full bag, duplicate, cross-account and simultaneous withdrawal",
        "pet name and both card containers, no charge on open, same-area replication",
        "forge C430 native / portable, invalid NPC, C80 duplicate",
        "advanced, rare and artifact options, invalid grade and choice, no duplicate spend",
        "reload, preserved unknown fields and uninvolved account",
        "locking, expired and stacked outfits, dungeon rejection, full stacks and stale writes"),
    "MultiplayerNineChecks": (
        "63 jobs, six exact create slots each","ordinary cards exclude cosmetics","eight skill fields",
        "rune edit, materials, town, replay, item identity",
        "armor unequip and equip, worn notification before mastery refresh",
        "adventure member and hire EXP, caps, account isolation and restart",
        "destiny whitelist, repeated choice and payment statement",
        "Ozma peer broadcast, throne limit, camp and support",
        "Black Crow rescue, use limit, cooldown, reset, party broadcasts and detours",
        "Miang admission, remaining counters, trial, wrong run, concurrent recovery, restart dedup",
        "PostgreSQL concurrent capsule spend, rune upgrade, ticket commit and clear"),
    "MultiplayerTenChecks": (
        "pattern conversion, duplicate slot, insufficient and replay",
        "Ozma set, paid preview, reconnect and single claim",
        "two supported myth tickets, Blade Song exclusion and lock",
        "all three choice boxes, source-bound exchanges and legacy denial",
        "fallen gauge, duplicate slot and remodel grade",
        "terranium prices, refine, NPC gate, daily caps and concurrent last sale",
        "avatar tint, same color denial, sockets, swap, sorting and wash",
        "Gabriel shared shelf, token debit, sold state and close",
        "elite parties, account and duplicate checks, APC actor data, daily assignment",
        "NPC daily limits, dyes, account milestones and unrelated rows",
        "full bag preserves draft, stale writes, dungeon denial and concurrency"),
}
PROJECTS = {"server":"src/FreshRoot/FreshRoot.csproj","gm":"GmWeb/GmWeb.csproj","launcher":"Launcher/Elf.csproj",
            "dynamic":"tools/verify-server-v4.tests/VerifyServerV4.csproj",
            "credentials":"tools/verify-credential-v4.tests/VerifyCredentialV4.csproj",
            "password":"tools/verify-password-v4.tests/VerifyPasswordV4.csproj",
            "password_live":"tools/qa-automation100/launcher-password-live/VerifyLauncherPasswordLive.csproj",
            "batch":"tools/verify-gm-v4.batch.tests/VerifyBatchPlan.csproj",
            "batch_items":"tools/verify-batch-items-v4.tests/VerifyBatchItemsV4.csproj",
            "network":"tools/verify-network-stability-v4.tests/VerifyNetworkStabilityV4.csproj",
            **{s:f"tools/{s}/{s}.csproj" for s in SUITES}}
DLLS = {"server":"src/FreshRoot/bin/Release/net10.0/FreshRoot.dll","gm":"GmWeb/bin/Release/net10.0/GmWeb.dll",
        "launcher":"Launcher/bin/Release/net10.0-windows/DnfBridge.dll",
        "dynamic":"tools/verify-server-v4.tests/bin/Release/net10.0/VerifyServerV4.dll",
        "credentials":"tools/verify-credential-v4.tests/bin/Release/net10.0/VerifyCredentialV4.dll",
        "password":"tools/verify-password-v4.tests/bin/Release/net10.0/VerifyPasswordV4.dll",
        "password_live":"tools/qa-automation100/launcher-password-live/bin/Release/net10.0-windows/VerifyLauncherPasswordLive.dll",
        "batch":"tools/verify-gm-v4.batch.tests/bin/Release/net10.0/VerifyBatchPlan.dll",
        "batch_items":"tools/verify-batch-items-v4.tests/bin/Release/net10.0/VerifyBatchItemsV4.dll",
        "network":"tools/verify-network-stability-v4.tests/bin/Release/net10.0/VerifyNetworkStabilityV4.dll",
        **{s:f"tools/{s}/bin/Release/net10.0/{s}.dll" for s in SUITES}}
DEPENDENCIES = {"launcher.offline":("launcher",),"launcher.safe_update_policy":("launcher",),"launcher.integrity_audit":("launcher",),
                "launcher.password_change":("launcher",),"launcher.password_change_live":("server","launcher","password_live"),
                "server.password_change":("password",),"server.batch_items":("batch_items",),"postgres.restore_preflight":(),
                "server.network_stability":("network",),"gm.authoritative_preview":("server","gm"),
                "server.dynamic":("dynamic",),"server.credentials":("credentials",),"gm.permissions":("gm",),"gm.batch_plan":("batch",),
                "postgres.multiplayer":tuple(SUITES),"postgres.backup_restore":("server",),
                "server.http_gm_persistence":("server","gm","launcher"),"gm.credentials_web":("server","gm"),"client.real_scene":()}
class Blocked(Exception): pass
def clean_current_linked_checkout(checkout,wanted):
    root=Path(checkout).resolve(strict=True)
    env={k:v for k,v in os.environ.items() if not k.upper().startswith("GIT_")}
    def git(*args):
        return sp.check_output(["git","-C",str(root),*args],env=env,text=True,encoding="utf-8").strip()
    if not (root/".git").is_file() or Path(git("rev-parse","--show-toplevel")).resolve(strict=True)!=root:
        raise Blocked("Explicit current-linked-worktree mode requires the top-level linked Git worktree")
    meta=Path(git("rev-parse","--absolute-git-dir")).resolve(strict=True)
    common=Path(git("rev-parse","--path-format=absolute","--git-common-dir")).resolve(strict=True)
    if meta==common or meta.parent!=common/"worktrees":
        raise Blocked("Current checkout is not a recognized distinct linked Git worktree")
    head=git("rev-parse","HEAD")
    if not re.fullmatch(r"[0-9a-f]{40}",wanted) or head!=wanted:
        raise Blocked("Current worktree HEAD must match the exact selected immutable commit")
    if git("status","--porcelain","--untracked-files=all"):
        raise Blocked("Current worktree must be clean; no source changes are made automatically")
    return root,common
def new_linked_evidence_root(checkout,common,requested):
    root=Path(checkout).resolve(strict=True)
    common=Path(common).resolve(strict=True)
    p=Path(requested)
    if not p.is_absolute() or ".." in p.parts or p.name in ("",".","..") or p.exists() or p.is_symlink():
        raise Blocked("Evidence directory must be an explicitly selected absolute new path; no existing root reuse")
    # Do not follow redirects, enter shared Git metadata, cross to another drive,
    # or write inside the source. Parent must already exist as a normal directory.
    parent=p.parent.resolve(strict=True)
    if parent!=p.parent or not parent.is_dir() or any(x.is_symlink() or getattr(x,"is_junction",lambda:False)() for x in (parent,*parent.parents)):
        raise Blocked("Evidence parent is missing or redirected")
    p=parent/p.name
    if p.drive.casefold()!=root.drive.casefold() or p.is_relative_to(root) or root.is_relative_to(p) or p.is_relative_to(common) or common.is_relative_to(p):
        raise Blocked("Evidence directory must stay on the current worktree drive, outside source/shared Git metadata")
    return p
def digest(p):
    h=hashlib.sha256()
    with Path(p).open("rb") as f:
        for b in iter(lambda:f.read(1024*1024),b""):h.update(b)
    return h.hexdigest()
def get_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))
def supports_launcher_flag(source,flag):
    # Older WinExe entry points open their regular window for an unknown argument.
    # Prove the argument is explicitly handled at the frozen entry point before invoking.
    q=re.escape('"'+flag+'"')
    return re.search(r"argv\s*\[\s*0\s*\]\s*==\s*"+q,source) is not None or re.search(r"argv\s*\.\s*Contains\s*\(\s*"+q+r"\s*\)",source) is not None

def validate(spec):
    if spec.get("format")!=1 or spec.get("target",{}).get("game_version")!="V34.1.6.0 (100)":raise ValueError("Wrong scenario version")
    seen=set()
    for item in spec["steps"]:
        method=item["method"]
        if method not in METHODS or item["id"]!=method or method in seen:raise ValueError("Unknown or duplicate method")
        seen.add(method)
        if set(item)!={"id","method","expectation","capability"}:raise ValueError("Only fixed allowlisted methods")
        if not item["expectation"]:raise ValueError("Missing assertions")
        for a in item["expectation"]:
            if len(a)!=2 or not a["path"].startswith("/") or not (("equals" in a)^("minimum" in a)):raise ValueError("Invalid expectation")
            if "minimum" in a and type(a["minimum"]) is not int:raise ValueError("Invalid numeric threshold")
    if seen!=METHODS:raise ValueError("Incomplete capability manifest")
def pointer(obj,path):
    for s in path[1:].split("/"):
        k=s.replace("~1","/").replace("~0","~")
        obj=obj[int(k)] if isinstance(obj,list) else obj[k]
    return obj
def compare(observed, expectations):
    result=[]
    for a in expectations:
        try:
            v=pointer(observed,a["path"])
            ok=(type(v) is type(a["equals"]) and v==a["equals"]) if "equals" in a else (type(v) is int and v>=a["minimum"])
        except (KeyError,ValueError,TypeError,IndexError):v=None;ok=False
        result.append({**a,"actual":v,"status":"PASS" if ok else "FAIL"})
    return result
def outcome(rows):
    return "FAIL" if any(r["status"]=="FAIL" for r in rows) else ("BLOCKED" if any(r["status"]=="BLOCKED" for r in rows) else "PASS")
def suite_observation(suite,text,rc):
    wanted=SUITES[suite]
    if suite=="TownHandoffChecks":
        modes=sorted(set(map(int,re.findall(r"^PASS entry=(\d+), landing once, normal movement and channel departure$",text,re.M))))
        return {"exitCode":rc,"assertions":len(modes),"townModes":modes,"pgBranchObserved":None,
                "status":"PASS" if rc==0 and modes==[0,35,623] else "FAIL"}
    summary=re.findall(r"^PASS total (\d+)\s*$",text,re.M)
    count=int(summary[-1]) if summary else 0
    markers=re.findall(r"^PASS \d+ (.+)$",text,re.M)
    missing={}
    if suite=="MultiplayerNineChecks":
        # The suite uses a mixed fixture; the final explicit PostgreSQL-only stage is mandatory.
        pg_observed=wanted[-1] in markers
        absent=[x for x in wanted if x not in markers]
        missing["combined"]=absent
        status=rc==0 and len(summary)==1 and count>0 and pg_observed and not absent
    else:
        # Segment by the actual backend markers, don't allow PASS from one branch to satisfy the other.
        branches=re.split(r"^(file|PostgreSQL)\s*$",text,flags=re.M)
        pg_observed=False
        if len(branches)==5 and branches[1]=="file" and branches[3]=="PostgreSQL":
            for backend,body in ((branches[1],branches[2]),(branches[3],branches[4])):
                actual=re.findall(r"^PASS \d+ (.+)$",body,re.M)
                missing[backend]=[x for x in wanted if x not in actual]
            pg_observed=True
        else:
            missing={"file":list(wanted),"PostgreSQL":list(wanted)}
        status=rc==0 and len(summary)==1 and count>0 and pg_observed and not any(missing.values())
    return {"exitCode":rc,"assertions":count,"pgBranchObserved":pg_observed,
            "requiredStageCountPerBranch":len(wanted),"missingStages":missing,"status":"PASS" if status else "FAIL"}
def credential_summary(text):
    # Only trust the explicitly combined real file+PG terminal, not a file-only PASS.
    hits=re.findall(r"^PASS credential moderation file \+ actual isolated PostgreSQL: (\d+) checks$",text,re.M)
    return int(hits[0]) if len(hits)==1 else 0
def password_summary(text):
    m=re.findall(r"^PASS password change file \+ actual isolated PostgreSQL: (\d+) checks$",text,re.M)
    return int(m[0]) if len(m)==1 else 0
def batch_items_summary(text):
    m=re.findall(r"^PASS bounded offline inventory batch file \+ actual isolated PostgreSQL: (\d+) checks$",text,re.M)
    return int(m[0]) if len(m)==1 else 0
BATCH_ITEM_BOTH={
  "boundedWhitelist":("six verified embedded ordinary stackables",*(f"non-whitelist item rejected {n}" for n in (1,42,3037,100060745,99999999)),
      "21 recipient request rejected","1001 count rejected","hard maximum 20 x 1000 committed exactly","maximum batch cannot double-grant on retry"),
  "readOnlyPreview":("real v1 frontend digest and deterministic read-only capacity preview","preview leaves both stocks and receipt ledger unchanged","real IPC preview is read-only"),
  "atomicExactlyOnce":("atomic direct grant stored commit receipt","both exact inventory deltas and one receipt",
      "same ID reordered recipients same fingerprint exactly-once","same request ID with different legitimate fingerprint rejected",
      "reopen and item consumption preserve immutable original receipt, no regrant","failure rolls back all targets","failed batch has no committed receipt",
      "known rolled-back request can later commit exactly once","concurrent same ID commits once and replays once",
      "concurrent replay exact delta and single durable receipt","simultaneous same ID different digest one wins atomically",
      "real owner IPC grant commits exactly once","real IPC readback retrieves durable commit receipt",
      "real IPC changed digest cannot repeat request","character deletion and reopen preserve receipt without recreating role"),
  "offlineOwnerGuard":("actual loopback credential login","actual authenticated unselected account","unselected session blocks entire batch, preview and write",
      "online recipient permits only historical exact replay","actual selected character online","selected account blocks its offline sibling and all other targets",
      "normal TCP disconnect relinquishes credential and online slots","only fully disconnected accounts eligible","real owner IPC catalog returns exact whitelist"),
  "noMailOrAuctionWrites":("ordinary inventory batch never writes mail or auction files",),
}
BATCH_PG_ONLY=("previous schema not silently batch-capable","malformed receipt migration fails closed preserving legacy characters",
    "compatible receipt migration is validated and idempotent","injected final audit/receipt write failure rejected",
    "PG receipt failure rolls back all changed characters and reservation","blocked real account row yields bounded fail-closed operation",
    "lock timeout leaves both targets and receipt unchanged","unavailable real character table fails closed",
    "failed request and all prior PG writes never fall back to file shadow","damaged persisted receipt cannot cause a duplicate grant")
def batch_item_stages(text):
    lines=set(text.splitlines())
    result={name:all("PASS "+backend+" "+label in lines for backend in ("file","postgres") for label in labels)
            for name,labels in BATCH_ITEM_BOTH.items()}
    result["pgAtomicMigrationAndFailureGuards"]=all("PASS postgres "+label in lines for label in BATCH_PG_ONLY)
    result["fileDamagedReceiptRejected"]="PASS file damaged existing file receipt cannot cause a duplicate grant" in lines
    return result
def network_summary(text):
    m=re.findall(r"^NETWORK_STABILITY_PROBE file \+ actual isolated PostgreSQL PASS=(\d+) CONFIRMED_DEFECT=(\d+)$",text,re.M)
    return (int(m[0][0]),int(m[0][1])) if len(m)==1 else (0,None)
NETWORK_BOTH={
 "exactPartySeats":("actual cross-source same-channel party membership","same-account sibling must never acquire phantom party id (role 103 vs member 102)",
                    "sibling disconnect must not remove legitimate role 102's party seat","fresh exact role can rejoin after old game transport"),
 "relayIsolationAndCleanup":("real relay forwards exact harmless fixture payload across source IPs","real relay blocks unrelated player's destination",
                    "real relay blocks unrelated player's sender","normal game disconnect promptly closes idle exact-owner relay and releases capacity",
                    "new relay unaffected by old transport cleanup","channel departure releases exact old relay and party seat"),
 "oneUseHandoff":("one-use channel handoff inherits real roster","role selected on second dynamic channel","channel handoff fresh peer/revision",
                  "consumed handoff cannot create another session"),
 "shortReconnectCleanup":("all real sessions, relay leases, invite, town and party maps released",
             *(f"short churn round {n} {stage}" for n in range(4) for stage in ("real relay leases","complete cleanup")),
             "all original fixture role ownership remains unchanged")
}
NETWORK_HUB=("concurrent exact joins enforce capacity atomically","same-account wrong role cannot join/remove exact occupied seat",
    "missing party id never silently creates a party","full destination rejects exact transfer without removing old seat",
    "valid exact transfer updates both squads atomically")
def network_stages(text,count,defects):
    lines=text.splitlines()
    result={key:all(lines.count("PASS "+label)==2 for label in labels) for key,labels in NETWORK_BOTH.items()}
    result["hubCapacityTransfer"]=all(lines.count("PASS "+x)==1 for x in NETWORK_HUB)
    result["pgNoFileFallback"]=lines.count("PASS actual isolated PostgreSQL schema")==1 and lines.count("PASS real PG game sessions never fall back to file store")==1
    result["assertionLinesMatchCount"]=count>0 and sum(x.startswith("PASS ") for x in lines)==count
    result["noDefects"]=defects==0 and not any(x.startswith("CONFIRMED_DEFECT ") for x in lines)
    return result
def gm_authority_summary(text):
    m=re.findall(r"^PASS real GM Web read-only owner IPC \+ isolated PostgreSQL: (\d+) checks; owner fixture grants=1; Web grants=0\.$",text,re.M)
    return int(m[0]) if len(m)==1 else 0
GM_AUTHORITY_STAGES={
 "roleAndCatalog":("actual Web distinct roles / exact private endpoint","true Web read endpoints protect superadmin boundary",
       "real existing stack and new ordinary bag slot predictions exactly match own PG data","real live catalog excludes unreviewed item"),
 "readOnlyAndDenials":("real PG rejects wrong exact ownership","real PG rejects full ordinary bag, whole batch","real PG rejects 1000-stack overflow",
    "real PG rejects banned account","real PG rejects account without credential","actual Web has no send or commit route",
    "all Web catalog, previews, denials left every fixture character/revision and ledger byte-identical (zero writes)",
    "Web audit only fixed catalog/preview reads; no grant forwarding, no token/account/reason/password"),
 "historicalReceipt":("one explicit owner-only synthetic receipt committed (NOT Web)","only direct owner fixture write produced one receipt and exact item deltas",
    "real Web reads exact committed historical receipt without sending","real durable same-ID different plan refused",
    "fresh real CharStore/owner IPC reopened same PG and returned immutable receipt","one durable receipt, no duplicate grant after reopen",
    "production audit contains exactly one authorized synthetic owner grant, never a Web grant"),
 "sessionEligibility":("real Web rejects pre-selection account and sibling batch","real history still readable with recipient authenticated before selection",
    "real Web rejects selected account including offline sibling","history remains exact while selected character online, no current eligibility",
    "actual dynamic peers disconnected and cleaned","fresh read eligible only after complete logout","post-logout Web read made zero changes; only owner fixture grant persists"),
 "cleaned":("owned GM process stopped; dynamic GM listener closed","owned temporary PG stopped and its dynamic loopback listener closed",
    "source artifacts unchanged byte-for-byte","temporary PostgreSQL data, isolated backend/Web copies, test credentials, and scratch cleaned")
}
def gm_authority_stages(text,count):
    lines=text.splitlines();seen=set(lines)
    result={key:all("PASS "+x in seen for x in values) for key,values in GM_AUTHORITY_STAGES.items()}
    result["readOnlyAndDenials"] &= lines.count("PASS actual generic batch namespace blocked")>=5
    result["readOnlyAndDenials"] &= "PASS E2E complete: 0 Web grants, 1 explicitly authorized owner-only synthetic receipt, no real account or fixed port" in seen
    start=[i for i,x in enumerate(lines) if x=="PASS loaded production FreshRoot assembly matches confirmed artifact SHA"]
    end=[i for i,x in enumerate(lines) if re.fullmatch(r"PASS real GM Web read-only owner IPC \+ isolated PostgreSQL: \d+ checks; owner fixture grants=1; Web grants=0\.",x)]
    result["assertionLinesMatchCount"]=len(start)==len(end)==1 and end[0]>start[0] and sum(x.startswith("PASS ") for x in lines[start[0]:end[0]])==count
    return result
def preflight_summary(text):
    m=re.findall(r"^PASS (\d+) checks; no real dataset accessed, no restore executed\.$",text,re.M)
    return int(m[0]) if len(m)==1 else 0
PREFLIGHT_STAGES={
    "archiveCoreShapeDecoded":("valid archive with wrong metadata version: FRESHROOT_BASELINE_UNSUPPORTED",
      "valid archive with old credential column shape: FRESHROOT_SCHEMA_MISMATCH",
      "valid archive missing current V4 audit TOC: FRESHROOT_TOC_MISSING"),
    "corruptArchiveRejected":("single-byte mutation rejected: CHECKSUM_MISMATCH","declared size wrong: CHECKSUM_MISMATCH",
      "forged manifest hash not accepted: BUNDLE_FORMAT_UNSUPPORTED",
      "manifest duplicate field rejected: MANIFEST_INVALID","manifest unknown field rejected: MANIFEST_INVALID",
      "incomplete backup refused: BUNDLE_INCOMPLETE","ambiguous partial backup refused: BUNDLE_INCOMPLETE"),
    "pathAclAndTargetGuard":("bundle traversal: PATH_UNSAFE","target root overlaps backup: TARGET_OVERLAP",
      "target root ancestor of backup: TARGET_OVERLAP","target name traversal: TARGET_NAME_UNSAFE",
      "UNC input rejected before access: PATH_UNSAFE","device path rejected before access: PATH_UNSAFE",
      "existing target directory refused: TARGET_EXISTS","existing target file refused: TARGET_EXISTS",
      "nonempty possible existing cluster refused: TARGET_NOT_EMPTY",
      "hardlinked archive refused: FILE_UNSAFE","linked bundle directory refused: DIRECTORY_UNSAFE",
      "nonprivate target ACL/mode refused: ACL_UNSAFE","nonprivate bundle ACL/mode refused: ACL_UNSAFE","nonprivate archive ACL/mode refused: ACL_UNSAFE"),
    "offlineNoMutation":("no false restore/recovery/capacity/authenticity claims",
      "successful preflight leaves source bundles and target unchanged","all attempts leave target parent empty",
      "all original generated archives and manifests retained byte-for-byte","linked synthetic outside data untouched"),
    "sourcePgStoppedBeforePreflight":("source test PG stopped before preflight","temporary dynamic loopback port closed"),
    "privateFixtureCleaned":("private temporary PG, credentials, test archives and target cleaned",),
}
PREFLIGHT_LEGACY_LABELS=("real custom archive hash + TOC/column/marker + full decoding",
    "tampered archive still passes recomputed hash, TOC, schema and marker",
    "full stream decoder catches damaged synthetic account-data stream: ARCHIVE_TOOL_FAILED")
PREFLIGHT_RECEIPT_LABELS=("real custom archive hash + current V4 ledger table/PK + marker + full decoding, not history completeness",
    "pre-batch v1 archive missing durable receipt table: FRESHROOT_TOC_MISSING",
    "archive with ledger schema but omitted TABLE DATA: FRESHROOT_TOC_MISSING",
    "archive has same named receipt key on wrong column: BATCH_RECEIPT_KEY_MISMATCH",
    "archive has incompatible receipt schema: FRESHROOT_SCHEMA_MISMATCH",
    "tampered account stream still passes recomputed hash, TOC, schema and marker",
    "full stream decoder catches damaged synthetic account data stream: ARCHIVE_TOOL_FAILED",
    "tampered receipt-ledger stream still passes recomputed hash, TOC, schema and marker",
    "full stream decoder catches damaged synthetic receipt-ledger data stream: ARCHIVE_TOOL_FAILED")
def restore_contract(production,verifier):
    # New receipt-aware contract must be explicitly present in BOTH frozen files;
    # any partial/mismatched migration is BLOCKED, never a fallback to the old 52.
    prod=("gm_batch_item_receipts","gm_batch_item_receipts_pkey","BATCH_RECEIPT_KEY_MISMATCH",
          "batchReceiptTableShapeVerified","batchReceiptHistoryCompletenessVerified")
    test=("gm_batch_item_receipts","RECEIPT_SECRET","receipt-ledger","batchReceiptTableShapeVerified",
          "batchReceiptHistoryCompletenessVerified","pre-batch v1 archive missing durable receipt table",
          "archive with ledger schema but omitted TABLE DATA","archive has same named receipt key on wrong column",
          "archive has incompatible receipt schema","BATCH_RECEIPT_KEY_MISMATCH")
    present=[x in production for x in prod]+[x in verifier for x in test]
    if all(present):return "receipt-aware-v4",58
    legacy=("real custom archive hash + TOC/column/marker + full decoding",
            "tampered archive still passes recomputed hash, TOC, schema and marker",
            "full stream decoder catches damaged synthetic account-data stream")
    if not any(present) and all(x in verifier for x in legacy):return "legacy-core-v4",52
    raise Blocked("Incomplete or unknown receipt-aware/legacy preflight contract in frozen sources")
def preflight_stages(text,contract):
    lines=text.splitlines();seen=set(lines)
    result={name:all("PASS "+label in seen for label in labels) for name,labels in PREFLIGHT_STAGES.items()}
    result["corruptArchiveRejected"] &= any("PASS truncated archive despite recomputed hash: "+code in seen for code in ("ARCHIVE_TOOL_FAILED","ARCHIVE_HEADER_INVALID"))
    modern=contract=="receipt-aware-v4"
    labels=PREFLIGHT_RECEIPT_LABELS if modern else PREFLIGHT_LEGACY_LABELS
    result["archiveCoreShapeDecoded"] &= "PASS "+labels[0] in seen
    result["corruptArchiveRejected"] &= all("PASS "+x in seen for x in (labels[5:] if modern else labels[1:]))
    receipt_shape=modern and all("PASS "+label in seen for label in PREFLIGHT_RECEIPT_LABELS)
    legacy_scope=not modern and all("PASS "+label in seen for label in PREFLIGHT_LEGACY_LABELS) and not any("PASS "+label in seen for label in PREFLIGHT_RECEIPT_LABELS)
    result["receiptContractObserved"]=receipt_shape or legacy_scope
    result["receiptLedgerShapeVerified"]=receipt_shape
    result["receiptHistoryCompletenessVerified"]=False
    result["cliRedacted"]=all("PASS "+label in seen for label in ("CLI exit 0 JSON on actual candidate","CLI exit 1 JSON on invalid schema version")) and lines.count(
       "PASS CLI report no SQL, rows, credential fixture, hash, or absolute data path")==2
    return result
def preflight_assertion_count(text,count,folder):
    # pg_backup itself emits exactly one real backup-production line, outside
    # the verifier's check counter. Verify that one path is the own synthetic
    # fixture created here. Never simply subtract arbitrary extra PASS lines.
    hits=re.findall(r"^PASS logical backup and full archive verification: (.+)$",text,re.M)
    produced=False
    if len(hits)==1:
        try:
            relative=Path(hits[0]).resolve().relative_to(folder.resolve())
            produced=(len(relative.parts)==3 and relative.parts[0].startswith("elf-restore-preflight-fixture-")
                      and relative.parts[1:]==("fixtures","valid-v4"))
        except (OSError,ValueError):pass
    count_ok=produced and count>0 and sum(line.startswith("PASS ") for line in text.splitlines())==count+2
    return produced,count_ok
def pass_line_count_matches(text,count):
    # Existing verifiers emit one assertion line per check and one final summary.
    return count>0 and sum(line.startswith("PASS ") for line in text.splitlines())==count+1
def integrity_summary(text):
    m=re.findall(r"^PASS (\d+) pinned resource audit checks; real link fixtures=(\d+); no real client, network, writes or GUI\.$",text,re.M)
    return (int(m[0][0]),int(m[0][1])) if len(m)==1 else (0,0)
def integrity_observed(report,expected):
    return all(type(report.get(k)) is type(v) and report.get(k)==v for k,v in expected.items())
def launcher_password_summary(text):
    m=re.findall(r"^PASS (\d+) launcher password-change policy, exact transport, classification and unshown controls; no real account, network or visible game/dialog\.$",text,re.M)
    return int(m[0]) if len(m)==1 else 0
def live_password_summary(text):
    m=re.findall(r"^PASS (\d+) actual Launcher/FreshRoot loopback password checks; file fixture removed; no GUI or real account\.$",text,re.M)
    return int(m[0]) if len(m)==1 else 0
LIVE_PASSWORD_STAGES={
    "registeredAndVerified":("ordinary disposable registration","duplicate registration rejected","ordinary old password verified"),
    "oldRejectedAndNewAccepted":("production client accepts actual change acknowledgement","old password rejected after change","new password verified by ordinary login","exactly one committed credential revision and audit"),
    "unknownNoRetry":("actual accepted response loss classified unknown","unknown outcome single mutation without automatic retry or login","one health and one mutation; no automatic login","rejected stale request adds no audit and causes no retry"),
    "manualRevalidationAndDurability":("manual ordinary login rejects prior password after lost reply","manual ordinary login confirms changed password after lost reply","exactly two committed revisions and audits after lost reply","reopened private store retains final authenticated password"),
    "fixtureRemoved":("disposable account store and logs removed",),
    "noPlaintext":("private fixture files and logs contain no plaintext passwords",),
}
def live_password_stages(text):
    lines=set(text.splitlines())
    return {name:all("PASS "+stage in lines for stage in stages) for name,stages in LIVE_PASSWORD_STAGES.items()}
def gm_credential_web_summary(txt):
    m=re.findall(r"^PASS (\d+) real local Web/IPC/PG credential and cleanup checks; no production data or GUI\.$",txt,re.M)
    return int(m[0]) if len(m)==1 else 0
def self_check(spec):
    validate(spec)
    assert compare({"a":{"b":0}},[{"path":"/a/b","equals":0}])[0]["status"]=="PASS"
    assert compare({"a":True},[{"path":"/a","equals":1}])[0]["status"]=="FAIL"
    assert compare({"n":52},[{"path":"/n","minimum":53}])[0]["status"]=="FAIL"
    assert compare({},[{"path":"/lost","equals":None}])[0]["status"]=="FAIL"
    assert outcome([{"status":"PASS"},{"status":"BLOCKED"}])=="BLOCKED"
    assert outcome([{"status":"FAIL"},{"status":"BLOCKED"}])=="FAIL"
    bad=json.loads(json.dumps(spec));bad["steps"][0]["method"]="shell.run"
    try:validate(bad)
    except ValueError:pass
    else:raise AssertionError("Unknown method accepted")
    stages=SUITES["MultiplayerThirdChecks"]
    stage_lines="".join("PASS "+str(1+i)+" "+x+"\n" for i,x in enumerate(stages))
    fake_both="file\n"+stage_lines+"PostgreSQL\n"+stage_lines+"PASS total 4953\n"
    assert suite_observation("MultiplayerThirdChecks",fake_both,0)["status"]=="PASS"
    assert suite_observation("MultiplayerThirdChecks",fake_both.replace("4953","4821"),0)["status"]=="PASS"
    incomplete="file\n"+stage_lines+"PostgreSQL\n"+stage_lines.replace(stages[-1],"missing Ruby stage")+"PASS total 6000\n"
    assert suite_observation("MultiplayerThirdChecks",incomplete,0)["status"]=="FAIL"
    assert suite_observation("MultiplayerThirdChecks",fake_both,1)["status"]=="FAIL"
    assert supports_launcher_flag('if(argv[0]=="--check-v4")return 0;', "--check-v4")
    assert supports_launcher_flag('if (argv.Contains("--check"))return 0;', "--check")
    assert not supports_launcher_flag('return new Application().Run(new MainWindow());', "--inspect-local-patch")
    assert not supports_launcher_flag('string example="--check-v4";', "--check-v4")
    assert credential_summary("PASS credential moderation file only: 89 checks (PostgreSQL not run)")==0
    assert credential_summary("PASS credential moderation file + actual isolated PostgreSQL: 89 checks")==89
    assert credential_summary("PASS credential moderation file + actual isolated PostgreSQL: 89 checks\nPASS credential moderation file + actual isolated PostgreSQL: 89 checks")==0
    assert gm_credential_web_summary("PASS 51 real local Web/IPC/PG credential and cleanup checks; no production data or GUI.")==51
    assert gm_credential_web_summary("PASS final own PG stop\nPASS temporary token and plaintext configuration files removed")==0
    web=next(x for x in spec["steps"] if x["id"]=="gm.credentials_web")
    full={"exitCode":0,"credentialWebChecks":51,"frozenBinariesMatched":True,"ownedPgStopped":True,
          "ownedChildrenStopped":True,"fixtureRemoved":True,"temporaryCredentialsRemoved":True,
          "fixedListenersReleased":True,"persistentBanAndUnban":True,"oldTicketRejected":True,"ordinaryRoleWritesRejected":True,"realGuiVerified":False}
    assert outcome(compare(full,web["expectation"]))=="PASS"
    assert outcome(compare({**full,"exitCode":1},web["expectation"]))=="FAIL"
    assert outcome(compare({**full,"fixedListenersReleased":False},web["expectation"]))=="FAIL"
    credentials=next(x for x in spec["steps"] if x["id"]=="server.credentials")
    good={"exitCode":0,"credentialChecks":89,"fileAndActualPostgres":True,"ownedPgStopped":True,"temporaryCredentialsRemoved":True}
    assert outcome(compare(good,credentials["expectation"]))=="PASS"
    assert outcome(compare({**good,"credentialChecks":88},credentials["expectation"]))=="FAIL"
    assert outcome(compare({**good,"ownedPgStopped":False},credentials["expectation"]))=="FAIL"
    batch=next(x for x in spec["steps"] if x["id"]=="gm.batch_plan")
    assert outcome(compare({"exitCode":0,"checks":30,"planningOnly":True,"grantDeliveryVerified":False},batch["expectation"]))=="PASS"
    assert outcome(compare({"exitCode":0,"checks":29,"planningOnly":True,"grantDeliveryVerified":False},batch["expectation"]))=="FAIL"
    assert outcome(compare({"exitCode":0,"checks":30,"planningOnly":True,"grantDeliveryVerified":True},batch["expectation"]))=="FAIL"
    batch_end="PASS bounded offline inventory batch file + actual isolated PostgreSQL: 134 checks"
    assert batch_items_summary(batch_end)==134
    assert batch_items_summary("PASS bounded offline inventory batch file only: 134 checks (PostgreSQL not run)")==0
    assert batch_items_summary(batch_end+"\n"+batch_end)==0
    batch_stages="\n".join(sorted({"PASS "+backend+" "+label for backend in ("file","postgres") for labels in BATCH_ITEM_BOTH.values() for label in labels} |
        {"PASS postgres "+label for label in BATCH_PG_ONLY} | {"PASS file damaged existing file receipt cannot cause a duplicate grant"}))
    assert all(batch_item_stages(batch_stages).values())
    assert not batch_item_stages(batch_stages.replace("PASS postgres real IPC preview is read-only","omitted"))["readOnlyPreview"]
    assert not batch_item_stages(batch_stages.replace("PASS file failure rolls back all targets","omitted"))["atomicExactlyOnce"]
    assert not batch_item_stages(batch_stages.replace("PASS postgres failed request and all prior PG writes never fall back to file shadow","omitted"))["pgAtomicMigrationAndFailureGuards"]
    assert not pass_line_count_matches(batch_end,134)
    batch_step=next(x for x in spec["steps"] if x["id"]=="server.batch_items")
    batch_ok={"exitCode":0,"batchChecks":134,"assertionLinesMatchCount":True,"fileAndActualPostgres":True,
      "dynamicLoopbackOnly":True,"ownedPgStopped":True,"dynamicPortClosed":True,"temporaryCredentialsRemoved":True,
      "recoveryCleanupUsed":False,"mailDeliveryVerified":False,"arbitraryItemGrantVerified":False,"webGrantVerified":False,"realGuiVerified":False,**batch_item_stages(batch_stages)}
    assert outcome(compare(batch_ok,batch_step["expectation"]))=="PASS"
    for key in ("ownedPgStopped","dynamicPortClosed","temporaryCredentialsRemoved","atomicExactlyOnce","boundedWhitelist","offlineOwnerGuard"):
        assert outcome(compare({**batch_ok,key:False},batch_step["expectation"]))=="FAIL"
    assert outcome(compare({**batch_ok,"recoveryCleanupUsed":True},batch_step["expectation"]))=="FAIL"
    net_end="NETWORK_STABILITY_PROBE file + actual isolated PostgreSQL PASS=241 CONFIRMED_DEFECT=0"
    assert network_summary(net_end)==(241,0)
    assert network_summary("NETWORK_STABILITY_PROBE file-only PASS=241 CONFIRMED_DEFECT=0")== (0,None)
    assert network_summary(net_end+"\n"+net_end)==(0,None)
    net_lines="\n".join(["PASS "+x for labels in NETWORK_BOTH.values() for x in labels]*2+
        ["PASS "+x for x in NETWORK_HUB]+["PASS actual isolated PostgreSQL schema","PASS real PG game sessions never fall back to file store"])
    assert network_stages(net_lines,0,0)["exactPartySeats"] and network_stages(net_lines,0,0)["shortReconnectCleanup"]
    assert not network_stages(net_lines.replace("PASS consumed handoff cannot create another session","omitted",1),0,0)["oneUseHandoff"]
    assert not network_stages(net_lines+"\nCONFIRMED_DEFECT hidden",0,0)["noDefects"]
    net_step=next(x for x in spec["steps"] if x["id"]=="server.network_stability")
    net_ok={"exitCode":0,"networkChecks":241,"confirmedDefects":0,"fileAndActualPostgres":True,"assertionLinesMatchCount":True,
        "dynamicLoopbackOnly":True,"ownedPgStopped":True,"dynamicPortClosed":True,"temporaryCredentialsRemoved":True,
        "recoveryCleanupUsed":False,"realWanVerified":False,"longDurationVerified":False,"realGuiVerified":False,**{k:True for k in NETWORK_BOTH},
        "hubCapacityTransfer":True,"pgNoFileFallback":True,"noDefects":True}
    assert outcome(compare(net_ok,net_step["expectation"]))=="PASS"
    assert outcome(compare({**net_ok,"confirmedDefects":1},net_step["expectation"]))=="FAIL"
    assert outcome(compare({**net_ok,"shortReconnectCleanup":False},net_step["expectation"]))=="FAIL"
    gm_end="PASS real GM Web read-only owner IPC + isolated PostgreSQL: 43 checks; owner fixture grants=1; Web grants=0."
    assert gm_authority_summary(gm_end)==43
    assert gm_authority_summary(gm_end.replace("Web grants=0","Web grants=1"))==0
    gm_step=next(x for x in spec["steps"] if x["id"]=="gm.authoritative_preview")
    gm_ok={"exitCode":0,"webChecks":43,"frozenBinariesMatched":True,"dynamicLoopbackOnly":True,"dynamicPortsClosed":True,
           "temporaryCredentialsRemoved":True,"fixtureRemoved":True,"webGrants":0,"ownerFixtureGrants":1,
           "realGuiVerified":False,"publicNetworkVerified":False,"assertionLinesMatchCount":True,**{k:True for k in GM_AUTHORITY_STAGES}}
    assert outcome(compare(gm_ok,gm_step["expectation"]))=="PASS"
    assert outcome(compare({**gm_ok,"webGrants":1},gm_step["expectation"]))=="FAIL"
    assert outcome(compare({**gm_ok,"readOnlyAndDenials":False},gm_step["expectation"]))=="FAIL"
    pre_end="PASS 52 checks; no real dataset accessed, no restore executed."
    assert preflight_summary(pre_end)==52
    assert preflight_summary("PASS 52 checks")==0
    pre_base="\n".join(sorted({"PASS "+label for labels in PREFLIGHT_STAGES.values() for label in labels}))
    pre_base+="\nPASS truncated archive despite recomputed hash: ARCHIVE_TOOL_FAILED\nPASS CLI exit 0 JSON on actual candidate\nPASS CLI exit 1 JSON on invalid schema version\n"
    pre_base+="PASS CLI report no SQL, rows, credential fixture, hash, or absolute data path\n"*2
    pre_lines=pre_base+"\n"+"\n".join("PASS "+label for label in PREFLIGHT_LEGACY_LABELS)
    modern_lines=pre_base+"\n"+"\n".join("PASS "+label for label in PREFLIGHT_RECEIPT_LABELS)
    legacy=preflight_stages(pre_lines,"legacy-core-v4");modern=preflight_stages(modern_lines,"receipt-aware-v4")
    assert legacy["receiptContractObserved"] and not legacy["receiptLedgerShapeVerified"] and not legacy["receiptHistoryCompletenessVerified"]
    assert modern["receiptContractObserved"] and modern["receiptLedgerShapeVerified"] and not modern["receiptHistoryCompletenessVerified"]
    assert not preflight_stages(pre_lines,"receipt-aware-v4")["receiptContractObserved"]
    assert not preflight_stages(modern_lines,"legacy-core-v4")["receiptContractObserved"]
    assert not preflight_stages(modern_lines.replace("PASS archive with ledger schema but omitted TABLE DATA: FRESHROOT_TOC_MISSING","omitted"),"receipt-aware-v4")["receiptContractObserved"]
    assert not preflight_stages(pre_lines.replace("PASS source test PG stopped before preflight","omitted"),"legacy-core-v4")["sourcePgStoppedBeforePreflight"]
    assert not preflight_stages(pre_lines.replace("PASS full stream decoder catches damaged synthetic account-data stream: ARCHIVE_TOOL_FAILED","omitted"),"legacy-core-v4")["corruptArchiveRejected"]
    assert not preflight_stages(pre_lines.replace("PASS CLI report no SQL, rows, credential fixture, hash, or absolute data path\n","",1),"legacy-core-v4")["cliRedacted"]
    assert restore_contract("", "\n".join(PREFLIGHT_LEGACY_LABELS))==("legacy-core-v4",52)
    try:restore_contract("gm_batch_item_receipts","\n".join(PREFLIGHT_LEGACY_LABELS))
    except Blocked:pass
    else:raise AssertionError("Partial receipt contract fell back to legacy")
    example_dir=Path.cwd()/"qa-fixture-selfcheck"
    auxiliary="PASS logical backup and full archive verification: "+str(example_dir/"elf-restore-preflight-fixture-fake"/"fixtures"/"valid-v4")
    synthetic="PASS fixture check\n"+pre_end+"\n"+auxiliary
    assert preflight_assertion_count(synthetic,1,example_dir)==(True,True)
    assert preflight_assertion_count(synthetic+"\nPASS extra",1,example_dir)==(True,False)
    assert preflight_assertion_count(synthetic.replace(auxiliary,"PASS logical backup and full archive verification: "+str(example_dir/"outside")),1,example_dir)==(False,False)
    pre_step=next(x for x in spec["steps"] if x["id"]=="postgres.restore_preflight")
    pre_ok={"exitCode":0,"preflightChecks":52,"assertionLinesMatchCount":True,"actualSyntheticPgArchiveObserved":True,
       "versionedChecksSatisfied":True,"dynamicLoopbackOnly":True,"dynamicPortClosed":True,
       "temporaryRootEmpty":True,"temporaryCredentialsRemoved":True,"recoveryCleanupUsed":False,"restoreExecuted":False,
       "realDatabaseAccessed":False,"completeBusinessRecoveryVerified":False,**legacy}
    assert outcome(compare(pre_ok,pre_step["expectation"]))=="PASS"
    for key in ("privateFixtureCleaned","sourcePgStoppedBeforePreflight","temporaryRootEmpty","pathAclAndTargetGuard","offlineNoMutation","cliRedacted","dynamicPortClosed"):
        assert outcome(compare({**pre_ok,key:False},pre_step["expectation"]))=="FAIL"
    assert outcome(compare({**pre_ok,"restoreExecuted":True},pre_step["expectation"]))=="FAIL"
    assert outcome(compare({**pre_ok,"versionedChecksSatisfied":False},pre_step["expectation"]))=="FAIL"
    assert outcome(compare({**pre_ok,"receiptContractObserved":False},pre_step["expectation"]))=="FAIL"
    assert outcome(compare({**pre_ok,"actualSyntheticPgArchiveObserved":False},pre_step["expectation"]))=="FAIL"
    assert supports_launcher_flag('if(argv.Length>0 && argv[0]=="--inspect-client-integrity"){return 0;}',"--inspect-client-integrity")
    assert supports_launcher_flag('if(argv.Length>0 && argv[0]=="--check-integrity-manifest")return 0;', "--check-integrity-manifest")
    assert not supports_launcher_flag('string usage="--inspect-client-integrity";', "--inspect-client-integrity")
    assert not supports_launcher_flag('return new Application().Run(new MainWindow());',"--check-integrity-manifest")
    assert integrity_summary("PASS 46 pinned resource audit checks; real link fixtures=0; no real client, network, writes or GUI.")==(46,0)
    assert integrity_summary("PASS 46 checks")==(0,0)
    assert not integrity_observed({"ListedFiles":True},{"ListedFiles":1})
    assert integrity_observed({"WholeClientVerified":False,"MatchedFiles":1},{"WholeClientVerified":False,"MatchedFiles":1})
    assert not integrity_observed({"WholeClientVerified":True,"MatchedFiles":1},{"WholeClientVerified":False,"MatchedFiles":1})
    audit=next(x for x in spec["steps"] if x["id"]=="launcher.integrity_audit")
    accepted={"selfCheckExitCode":0,"selfCheckAssertions":46,"defaultSourceExitCode":5,"validExitCode":0,
        "validScopeVerified":True,"differenceExitCode":6,"differenceVerified":True,"linkedMediaExitCode":4,
        "badPinExitCode":4,"traversalExitCode":4,"unapprovedEntryExitCode":4,"nestedMediaExitCode":4,
        "junctionsVerified":True,"junctionsRemoved":True,"sourceUnchanged":True,"metadataUnchanged":True,"profileUnchanged":True,
        "scriptAndKeyNotRequested":True,"realClientModified":False,"realGuiVerified":False}
    assert outcome(compare(accepted,audit["expectation"]))=="PASS"
    assert outcome(compare({**accepted,"selfCheckAssertions":45},audit["expectation"]))=="FAIL"
    assert outcome(compare({**accepted,"differenceVerified":False},audit["expectation"]))=="FAIL"
    assert outcome(compare({**accepted,"junctionsRemoved":False},audit["expectation"]))=="FAIL"
    assert outcome(compare({**accepted,"scriptAndKeyNotRequested":False},audit["expectation"]))=="FAIL"
    assert outcome(compare({**accepted,"metadataUnchanged":False},audit["expectation"]))=="FAIL"
    assert supports_launcher_flag('if(argv.Length==1 && argv[0]=="--check-password-change")return 0;', "--check-password-change")
    assert not supports_launcher_flag('string example="--check-password-change";', "--check-password-change")
    assert password_summary("PASS password change file only: 149 checks (PostgreSQL not run)")==0
    assert password_summary("PASS password change file + actual isolated PostgreSQL: 149 checks")==149
    assert password_summary("PASS password change file + actual isolated PostgreSQL: 149 checks\nPASS password change file + actual isolated PostgreSQL: 149 checks")==0
    assert launcher_password_summary("PASS 76 launcher password-change policy, exact transport, classification and unshown controls; no real account, network or visible game/dialog.")==76
    assert launcher_password_summary("PASS 76 checks")==0
    assert live_password_summary("PASS 23 actual Launcher/FreshRoot loopback password checks; file fixture removed; no GUI or real account.")==23
    assert live_password_summary("PASS 23 checks")==0
    markers="\n".join("PASS "+label for labels in LIVE_PASSWORD_STAGES.values() for label in labels)
    assert all(live_password_stages(markers).values())
    assert not live_password_stages(markers.replace("PASS unknown outcome single mutation without automatic retry or login","omitted"))["unknownNoRetry"]
    live=next(x for x in spec["steps"] if x["id"]=="launcher.password_change_live")
    present={"exitCode":0,"checks":23,"frozenBinariesMatched":True,"fixedListenersReleased":True,"realGuiVerified":False,**live_password_stages(markers)}
    assert outcome(compare(present,live["expectation"]))=="PASS"
    assert outcome(compare({**present,"unknownNoRetry":False},live["expectation"]))=="FAIL"
    assert outcome(compare({**present,"fixedListenersReleased":False},live["expectation"]))=="FAIL"
    assert outcome(compare({**present,"exitCode":1},live["expectation"]))=="FAIL"
    pass_scene=next(x for x in spec["steps"] if x["id"]=="server.password_change")
    pg={"exitCode":0,"passwordChecks":149,"fileAndActualPostgres":True,"ownedPgStopped":True,"temporaryCredentialsRemoved":True}
    assert outcome(compare(pg,pass_scene["expectation"]))=="PASS"
    assert outcome(compare({**pg,"fileAndActualPostgres":False},pass_scene["expectation"]))=="FAIL"
    # Pure path preflight: no evidence directory is created by validation.
    with tempfile.TemporaryDirectory(prefix="elf100-evidence-check-") as d:
        root=Path(d).resolve();checkout=root/"source";checkout.mkdir();common=root/"common";common.mkdir()
        wanted=root/"new-evidence"
        assert new_linked_evidence_root(checkout,common,wanted)==wanted and not wanted.exists()
        for bad in (root,checkout/"new",common/"new",checkout,Path("relative"),root/"missing"/"child"):
            try:new_linked_evidence_root(checkout,common,bad)
            except (Blocked,OSError):pass
            else:raise AssertionError("Unsafe evidence root accepted")
    print("PASS manifest, pointer/readback assertions, random-path completion proof, password/integrity/batch/backup gates, linked evidence path preflight, missing-stage rejection and tri-state aggregation")
def imported(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    if spec is None or spec.loader is None:raise RuntimeError("Missing local test interface")
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
@contextlib.contextmanager
def overlay(env):
    original=dict(os.environ)
    os.environ.clear();os.environ.update(env)
    try:yield
    finally:os.environ.clear();os.environ.update(original)
def base_env(run,dotnet,nuget):
    avoid=("ELF_","FRESHROOT_","DNF100_","PG","DOTNET_","NUGET_","MSBUILD","GIT_")
    env={k:v for k,v in os.environ.items() if not k.upper().startswith(avoid) and k.upper() not in
         {"HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","NO_PROXY","PVF_PATH","CREDENTIALS_DIRECTORY","PYTHONPATH","PYTHONHOME","THIRD_SNAPSHOT","FOURTH_SNAPSHOT","FIFTH_SNAPSHOT","SIX_SNAPSHOT","NINE_SNAPSHOT","TEN_SNAPSHOT"}}
    for d in ("tmp","dotnet-home","profile"):(run/d).mkdir()
    env.update(DOTNET_ROOT=str(dotnet.parent),DOTNET_ROOT_X64=str(dotnet.parent),DOTNET_CLI_HOME=str(run/"dotnet-home"),
               DOTNET_CLI_TELEMETRY_OPTOUT="1",DOTNET_NOLOGO="1",DOTNET_CLI_UI_LANGUAGE="en",
               NUGET_PACKAGES=str(nuget),NUGET_CERT_REVOCATION_MODE="offline",ELF_BIND="127.0.0.1",
               ELF_STORE="file",ELF_TLS="0",ELF_REGISTER="0",ELF_LAUNCHER_PROFILE_DIR=str(run/"profile"),
               TEMP=str(run/"tmp"),TMP=str(run/"tmp"),TMPDIR=str(run/"tmp"),PYTHONUTF8="1",
               PYTHONDONTWRITEBYTECODE="1",GIT_TERMINAL_PROMPT="0",GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL=os.devnull,PATH=str(dotnet.parent)+os.pathsep+env.get("PATH",""))
    return env
def locator(s,kind):
    try:p=Path(s).expanduser().resolve(strict=True)
    except (FileNotFoundError,OSError):raise Blocked(f"Missing trusted local {kind}")
    return p
def output(path):
    return path.read_text(encoding="utf-8-sig",errors="replace")
def scrub(p,values):
    if not p.is_file() or not values:return
    b=p.read_bytes()
    for v in values:
        if v:b=b.replace(v.encode(),b"[redacted-test-credential]")
    p.write_bytes(b)
class Runner:
    def __init__(self,args,spec,run):
        self.args=args;self.spec=spec;self.run=run;self.repo=run/"checkout";self.logs=run/"logs";self.logs.mkdir()
        self.builds={};self.fingerprints={};self.scenes=[];self.commit=None;self.env=None
    def rel(self,p):return Path(p).relative_to(self.run).as_posix()
    def make_log(self,label):return self.logs/(label+".log")
    def run_command(self,args,log,cwd=None,env=None,timeout=None):
        with log.open("wb") as stream:
            p=sp.run([str(x) for x in args],cwd=cwd or self.repo,env=env or self.env,
                     stdout=stream,stderr=sp.STDOUT,timeout=timeout,creationflags=getattr(sp,"CREATE_NO_WINDOW",0))
        return p.returncode
    def setup(self):
        self.dotnet=locator(self.args.dotnet,".NET SDK")
        self.nuget=locator(self.args.nuget,"offline NuGet cache")
        if not self.dotnet.is_file() or not self.nuget.is_dir():raise Blocked("Invalid local SDK/cache")
        self.env=base_env(self.run,self.dotnet,self.nuget)
        self.commit=sp.check_output(["git","-C",str(ROOT),"rev-parse","--verify",self.args.commit+"^{commit}"],
            env=self.env,stderr=sp.DEVNULL,text=True).strip()
        if not re.fullmatch(r"[0-9a-f]{40}",self.commit):raise Blocked("Local commit not found")
        self.sdk=sp.check_output([str(self.dotnet),"--version"],cwd=self.run,env=self.env,text=True).strip()
        if not self.sdk.startswith("10."):raise Blocked("Expected .NET SDK 10")
        if getattr(self.args,"use_current_linked_worktree",False):
            self.repo,_=clean_current_linked_checkout(ROOT,self.commit)
            log=self.make_log("use-current-linked-worktree")
            log.write_text("PASS explicitly selected clean linked checkout "+self.commit+"; evidence external to shared Git metadata\n",encoding="utf8")
        elif getattr(self.args,"reuse_worktree",None):
            requested=Path(self.args.reuse_worktree).resolve(strict=True)
            private=(ROOT/".git/verify").resolve(strict=True)
            if requested==ROOT or requested==private or not requested.is_relative_to(private):
                raise Blocked("Reuse must be an existing independent checkout under this integration's private verify directory")
            private_verify_root(requested,create=True)
            head=sp.check_output(["git","-C",requested,"rev-parse","HEAD"],env=self.env,text=True).strip()
            if head!=self.commit:raise Blocked("Existing worktree HEAD does not match requested frozen commit")
            dirty=sp.check_output(["git","-C",requested,"status","--porcelain"],env=self.env,text=True)
            if dirty.strip():raise Blocked("Requested worktree has uncommitted source; no changes automatically made")
            self.repo=requested
            log=self.make_log("reuse-worktree");log.write_text("PASS exact clean existing checkout "+head+"\n",encoding="utf8")
        else:
            log=self.make_log("clone")
            if self.run_command(["git","-c","core.hooksPath="+os.devnull,"clone","--no-hardlinks","--local","--no-checkout","--",ROOT,self.repo],log,cwd=self.run,timeout=120):
                raise RuntimeError("Local frozen checkout failed")
            log=self.make_log("checkout")
            if self.run_command(["git","-C",self.repo,"-c","core.hooksPath="+os.devnull,"checkout","--detach",self.commit],log,timeout=120):
                raise RuntimeError("Frozen checkout failed")
        self.source_tree=sp.check_output(["git","-C",str(self.repo),"rev-parse","HEAD^{tree}"],env=self.env,text=True).strip()
        self.pg=None
        try:self.pg=locator(self.args.pg_bin,"PostgreSQL bin")
        except Blocked:pass
        self.fingerprints["manifest"]={"path":"tools/qa-automation100/scenarios.json","sha256":digest(MANIFEST)}
        self.fingerprints["runner"]={"path":"tools/qa-automation100/run.py","sha256":digest(Path(__file__))}
    def build(self,key):
        if key in self.builds:return self.builds[key]["status"]=="PASS"
        p=self.repo/PROJECTS[key];dll=self.repo/DLLS[key];log=self.make_log("build-"+key)
        if not p.is_file():
            self.builds[key]={"status":"BLOCKED","reason":"Project unavailable at frozen commit"};return False
        rc=self.run_command([self.dotnet,"build",p,"-c","Release","--source",self.nuget,"-p:NuGetAudit=false",
                             "-p:UseSharedCompilation=false","-m:1","-nr:false","-v:q"],log,timeout=420)
        ok=rc==0 and dll.is_file()
        self.builds[key]={"status":"PASS" if ok else "FAIL","exitCode":rc,"evidence":self.rel(log),"project":PROJECTS[key]}
        if ok:self.fingerprints[key]={"path":DLLS[key],"sha256":digest(dll)}
        return ok
    def require_pg(self,names=("initdb","pg_ctl","psql","createdb","pg_dump","pg_restore")):
        if self.pg is None or not self.pg.is_dir():raise Blocked("PostgreSQL tools not available")
        if any(not(self.pg/(n+(".exe" if os.name=="nt" else ""))).is_file() for n in names):raise Blocked("Missing isolated PostgreSQL utility")
    def selected(self,method):
        if self.args.scope=="offline-dynamic":return method in FAST_METHODS
        if self.args.scope=="password":return method in PASSWORD_METHODS
        if self.args.scope=="integrity":return method=="launcher.integrity_audit"
        if self.args.scope=="storage-v4":return method in STORAGE_METHODS
        return method!="client.real_scene"
    def observe(self,method):
        if method=="client.real_scene":
            raise Blocked("No legitimate V34.1.6.0 client driver observed. Real UI/role/town/dungeon not verified; Initial Windows 740 was followed by TCLS Parsing Failed via the normal original 2.0 and V4 paths; no real gameplay verified.")
        if not self.selected(method):
            raise Blocked("Not run in "+self.args.scope+" scope; no result inferred for this scenario")
        if method in ("server.http_gm_persistence","gm.credentials_web","launcher.password_change_live") and not self.args.allow_fixed_loopback:
            raise Blocked("Fixed 127.0.0.1 ports require coordinated --allow-fixed-loopback")
        flags={"launcher.offline":("--check-launch-errors","--check","--check-v4"),
               "launcher.safe_update_policy":("--check-combined-update-policy","--check-launch-diagnostics","--check-realm-refresh","--check-client-layout","--check-publisher-checkpoint","--check-signed-npk-repair","--check-publisher-signatures","--check-npk-repair"),
               "launcher.integrity_audit":("--check-integrity-manifest","--inspect-client-integrity"),
               "launcher.password_change":("--check-password-change",),
               "server.http_gm_persistence":("--check",)}.get(method,())
        if flags:
            entry=self.repo/"Launcher/MainWindow.xaml.cs"
            if not entry.is_file():raise Blocked("No compatible launcher entry point at frozen commit")
            supported=entry.read_text(encoding="utf-8-sig")
            missing=[flag for flag in flags if not supports_launcher_flag(supported,flag)]
            if missing:raise Blocked("Frozen executable would not recognize offline checks: "+", ".join(missing)+"; did not launch it")
        deps=DEPENDENCIES[method]
        if any(not self.build(k) for k in deps):
            failures=[k for k in deps if self.builds.get(k,{}).get("status")=="FAIL"]
            if failures:raise RuntimeError("Build failed: "+",".join(failures))
            raise Blocked("Missing build prerequisite")
        if method=="launcher.offline":
            logs=[];completed=0;rc=0
            for mode in ("--check-launch-errors","--check","--check-v4"):
                log=self.make_log("launcher-"+mode[2:]);logs.append(self.rel(log))
                rc=self.run_command([self.dotnet,self.repo/DLLS["launcher"],mode],log,timeout=65)
                if rc:break
                completed+=1
            return {"exitCode":rc,"completed":completed,"profileUnchanged":not any((self.run/"profile").iterdir()),"logs":logs,"graphicalGame":False}
        if method=="launcher.safe_update_policy":return self.safe_update_policy()
        if method=="launcher.integrity_audit":return self.integrity_audit()
        if method=="launcher.password_change":
            log=self.make_log("launcher-password-change")
            rc=self.run_command([self.dotnet,self.repo/DLLS["launcher"],"--check-password-change"],log,timeout=65)
            return {"exitCode":rc,"checks":launcher_password_summary(output(log)),
                    "profileUnchanged":not any((self.run/"profile").iterdir()),"realGuiVerified":False,"logs":[self.rel(log)]}
        if method=="launcher.password_change_live":return self.launcher_password_live()
        if method=="server.password_change":
            if os.name!="nt":raise Blocked("Current isolated password PG wrapper requires Windows tools")
            self.require_pg(("initdb","pg_ctl","psql"));return self.password_pg()
        if method=="gm.batch_plan":
            log=self.make_log("gm-batch-plan")
            rc=self.run_command([self.dotnet,self.repo/DLLS["batch"]],log,timeout=65)
            t=output(log)
            m=re.findall(r"^PASS (\d+) isolated batch-plan syntax, explicit recipient limits and fingerprint checks\. No route, mailbox, credentials, database or grant\.$",t,re.M)
            return {"exitCode":rc,"checks":int(m[0]) if len(m)==1 else 0,"planningOnly":len(m)==1,
                    "grantDeliveryVerified":False,"logs":[self.rel(log)]}
        if method=="server.dynamic":
            log=self.make_log("server-53");rc=self.run_command([self.dotnet,self.repo/DLLS["dynamic"]],log,timeout=180)
            m=re.findall(r"^PASS (\d+) checks:",output(log),re.M)
            return {"exitCode":rc,"assertions":int(m[-1]) if m else 0,"logs":[self.rel(log)]}
        if method=="server.network_stability":
            if os.name!="nt":raise Blocked("Current isolated network PG wrapper requires Windows tools")
            self.require_pg(("initdb","pg_ctl","psql"));return self.network_pg()
        if method=="gm.authoritative_preview":
            if os.name!="nt":raise Blocked("Actual GM owner pipe fixture requires Windows")
            self.require_pg(("initdb","pg_ctl","psql","pg_dump","pg_restore"));return self.gm_authoritative()
        if method=="server.batch_items":
            if os.name!="nt":raise Blocked("Current isolated batch-item PG wrapper requires Windows tools")
            self.require_pg(("initdb","pg_ctl","psql"));return self.batch_items_pg()
        if method=="postgres.restore_preflight":
            if os.name!="nt":raise Blocked("This 52-check Windows restore preflight gate requires the matching Windows PG and ACL fixture")
            self.require_pg(("postgres","initdb","pg_ctl","psql","createdb","pg_dump","pg_restore"));return self.restore_preflight()
        if method=="server.credentials":
            if os.name!="nt":raise Blocked("Current isolated credential PG wrapper requires Windows tools")
            self.require_pg(("initdb","pg_ctl","psql"))
            return self.credentials()
        if method=="gm.permissions":
            log=self.make_log("gm-40")
            # Existing script binds a new dynamic loopback port and disposable IPC; it owns and stops its processes.
            rc=self.run_command([sys.executable,"-B",self.repo/"tools/verify-gm-v4.py","--dotnet",self.dotnet,"--gm-dll",self.repo/DLLS["gm"]],log)
            t=output(log);return {"exitCode":rc,"passLines":sum(x.startswith("PASS ") for x in t.splitlines()),
                                   "summary":"PASS GM V4 authorization suite;" in t,"logs":[self.rel(log)]}
        if method=="postgres.multiplayer":
            self.require_pg(("initdb","pg_ctl","psql"))
            return self.multi()
        if method=="postgres.backup_restore":
            self.require_pg()
            folder=self.run/"backup-drill";folder.mkdir();log=self.make_log("backup-restore")
            rc=self.run_command([sys.executable,"-B",self.repo/"tools/backup-v4/verify_backup.py","--pg-bin",self.pg,
                                 "--dotnet",self.dotnet,"--work-dir",folder],log)
            files=list(folder.rglob("drill.pgpass"))
            vals=[]
            for p in files:
                vals.append(output(p).strip().split(":")[-1]);p.unlink(missing_ok=True)
            scrub(log,vals)
            t=output(log)
            stopped=not any(folder.rglob("postmaster.pid"))
            return {"exitCode":rc,"restoredFixture":"PASS restored game fixture matches source" in t,
                    "sourcePreserved":"PASS source preserved" in t,
                    "pgStopped":stopped and "PASS both new clusters stopped" in t,"logs":[self.rel(log)]}
        if method=="server.http_gm_persistence":
            self.require_pg(("initdb","pg_ctl","psql"));return self.fixed()
        if method=="gm.credentials_web":
            if os.name!="nt":raise Blocked("Current live GM credential wrapper requires Windows")
            self.require_pg(("initdb","pg_ctl","psql"));return self.gm_credentials_web()
        raise AssertionError("Invalid method")
    def integrity_audit(self):
        # This is a Windows launcher-only fixture. Never copy or inspect actual game data.
        if os.name!="nt":raise Blocked("Resource audit requires the Windows launcher and normal NTFS junction fixture")
        root=self.run/"integrity-audit-fixture";root.mkdir()
        app=root/"app";app.mkdir()
        client=root/"client";client.mkdir()
        assets=client/"ImagePacks2";assets.mkdir()
        media=root/"media";media.mkdir()
        outside=root/"outside";outside.mkdir()
        for name in ("DnfBridge.dll","DnfBridge.deps.json","DnfBridge.runtimeconfig.json","DnfBridge.exe","launcher-v4.json"):
            shutil.copyfile((self.repo/DLLS["launcher"]).parent/name,app/name)
        config=app/"launcher-v4.json";default=config.read_bytes()
        # Only a version's unconfigured official default is tested; do not silently
        # remove a pin from production artifacts in order to claim it was disabled.
        if get_json(config).get("integrity") is not None:
            raise Blocked("Frozen publisher default contains a configured integrity source; no assumed disabled-source test")
        for name,data in {"good.npk":b"abc","size.npk":b"longer","hash.npk":b"xyz","unlisted.npk":b"ignore"}.items():
            (assets/name).write_bytes(data)
        (outside/"unit.npk").write_bytes(b"abc")
        def snap(folder):
            return {p.relative_to(folder).as_posix():digest(p) for p in folder.rglob("*") if p.is_file()}
        profile=self.run/"profile"
        original=snap(client);external=snap(outside);original_profile=snap(profile)
        manifest=media/"client-integrity-v4.json"
        logs=[];metadata_unchanged=True
        def metadata():
            return {str(p):digest(p) if p.is_file() else None for p in (config,manifest,app/"DnfBridge.dll")}
        def invoke(label,*args):
            nonlocal metadata_unchanged
            before=metadata()
            log=self.make_log("integrity-"+label);logs.append(self.rel(log))
            rc=self.run_command([self.dotnet,app/"DnfBridge.dll",*args],log,cwd=app,timeout=90)
            metadata_unchanged &= before==metadata()
            return rc,log
        def install(entries,pin=None):
            b=json.dumps({"format":1,"release":"fixture","files":entries},separators=(",",":")).encode()
            manifest.write_bytes(b)
            cfg=json.loads(default.decode("utf-8-sig"))
            cfg["integrity"]={"label":"fixture","manifestSha256":pin or hashlib.sha256(b).hexdigest()}
            config.write_text(json.dumps(cfg,ensure_ascii=False),encoding="utf8")
        def entry(name,data=b"abc"):
            return {"path":name,"length":len(data),"sha256":hashlib.sha256(data).hexdigest()}
        result={}
        def inspect(label,field,cur=client,source=media,expected=None):
            rc,log=invoke(label,"--inspect-client-integrity",cur,source)
            result[field+"ExitCode"]=rc
            if expected is not None:
                verify_field="validScopeVerified" if field=="valid" else "differenceVerified"
                expected={"Release":"fixture","ManifestSha256":digest(manifest).upper(),**expected}
                try:verified=integrity_observed(get_json(log),expected)
                except (ValueError,OSError):verified=False
                result[verify_field]=verified
        self_rc,self_log=invoke("selfcheck","--check-integrity-manifest")
        self_total,self_links=integrity_summary(output(self_log))
        result.update(selfCheckExitCode=self_rc,selfCheckAssertions=self_total,selfCheckLinkFixtures=self_links)
        inspect("default-unconfigured","defaultSource")
        good=entry("ImagePacks2/good.npk")
        install([good]);inspect("valid-scoped","valid",expected={
            "ListedFiles":1,"MatchedFiles":1,"MissingFiles":0,"SizeMismatches":0,"HashMismatches":0,
            "UnreadableFiles":0,"UnsafePaths":0,"AllListedMatch":True,"WholeClientVerified":False,
            "Coverage":"manifest-listed-local-files-only","ListedBytes":3,"Issues":[]})
        # Junction targets are fixed new synthetic directories under this exact run
        # only; never substitute a user folder. Creation and removal are nonrecursive.
        command=r"""
$ErrorActionPreference='Stop'
$base=(Resolve-Path -LiteralPath $env:QA100_ASSET_ROOT).Path
if(-not (Test-Path -LiteralPath (Join-Path $base 'client\ImagePacks2') -PathType Container)){throw 'Missing owned fixture'}
$pairs=@(
  @{Link=(Join-Path $base 'client\ImagePacks2\link');Target=(Join-Path $base 'outside')},
  @{Link=(Join-Path $base 'media-link');Target=(Join-Path $base 'media')}
)
if($env:QA100_ASSET_LINK_ACTION -eq 'create'){
  foreach($pair in $pairs){
    if(Test-Path -LiteralPath $pair.Link){throw 'Refuse existing link path'}
    if(-not(Test-Path -LiteralPath $pair.Target -PathType Container)){throw 'Missing owned target'}
    New-Item -ItemType Junction -Path $pair.Link -Target $pair.Target -ErrorAction Stop | Out-Null
    $item=Get-Item -LiteralPath $pair.Link -Force
    if($item.LinkType -ne 'Junction' -or -not($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Not an actual junction'}
  }
  Write-Output 'QA100_JUNCTIONS_CREATED=2'
}elseif($env:QA100_ASSET_LINK_ACTION -eq 'remove'){
  foreach($pair in $pairs){
    $item=Get-Item -LiteralPath $pair.Link -Force -ErrorAction SilentlyContinue
    if($null -ne $item){
      if($item.LinkType -ne 'Junction' -or -not($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Refuse non-junction removal'}
      if(-not $item.FullName.Equals($pair.Link,[StringComparison]::OrdinalIgnoreCase) -or
         -not $item.FullName.StartsWith($base+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){
        throw 'Refuse outside owned link path'
      }
      # Windows PowerShell 5 may prompt for Remove-Item on a nonempty target.
      # RemoveDirectory without recursion removes this verified junction entry only.
      [IO.Directory]::Delete($item.FullName,$false)
    }
  }
  if((Test-Path -LiteralPath $pairs[0].Link) -or (Test-Path -LiteralPath $pairs[1].Link)){throw 'Owned junction still present'}
  Write-Output 'QA100_JUNCTIONS_REMOVED=2'
}else{throw 'Unknown link action'}
"""
        def links(action):
            log=self.make_log("integrity-junction-"+action);logs.append(self.rel(log))
            rc=self.run_command(["powershell.exe","-NoProfile","-NonInteractive","-Command",command],log,env={
                **self.env,"QA100_ASSET_ROOT":str(root),"QA100_ASSET_LINK_ACTION":action},timeout=30)
            return rc==0 and f"QA100_JUNCTIONS_{'CREATED' if action=='create' else 'REMOVED'}=2" in output(log).splitlines()
        creation=False;removed=False
        try:
            creation=links("create")
            if not creation:raise Blocked("Normal Windows junction fixture unavailable; cannot verify actual link rejection without elevation")
            install([good,entry("ImagePacks2/missing.npk"),entry("ImagePacks2/size.npk"),
                     entry("ImagePacks2/hash.npk"),entry("ImagePacks2/link/unit.npk")])
            inspect("difference-and-junction","difference",expected={
                "ListedFiles":5,"MatchedFiles":1,"MissingFiles":1,"SizeMismatches":1,"HashMismatches":1,
                "UnsafePaths":1,"UnreadableFiles":0,"ListedBytes":15,"AllListedMatch":False,"WholeClientVerified":False,
                "Coverage":"manifest-listed-local-files-only","Issues":[
                    {"Path":"ImagePacks2/missing.npk","Status":"missing"},
                    {"Path":"ImagePacks2/size.npk","Status":"size-mismatch"},
                    {"Path":"ImagePacks2/hash.npk","Status":"sha256-mismatch"},
                    {"Path":"ImagePacks2/link/unit.npk","Status":"unsafe-path"}]})
            inspect("linked-media-root","linkedMedia",source=root/"media-link")
        finally:
            removed=links("remove")
            if not removed:raise RuntimeError("Owned integrity fixture junction cleanup failed")
        result.update(junctionsVerified=creation,junctionsRemoved=removed)
        install([good],pin=hashlib.sha256(b"wrong").hexdigest());inspect("bad-publisher-pin","badPin")
        install([good,entry("ImagePacks2/../outside.npk")]);inspect("trusted-pin-invalid-traversal","traversal")
        install([good,entry("server.json")]);inspect("trusted-pin-unapproved-path","unapprovedEntry")
        install([good]);inspect("nested-media-rejected","nestedMedia",source=assets)
        config.write_bytes(default)
        result.update(sourceUnchanged=original==snap(client) and external==snap(outside),
                      metadataUnchanged=metadata_unchanged,profileUnchanged=original_profile==snap(profile),
                      scriptAndKeyNotRequested=not any((client/name).exists() for name in ("DNF.exe","Script.pvf","sk.dat")),
                      realClientModified=False,realGuiVerified=False,logs=logs)
        return result
    def safe_update_policy(self):
        # Replaces the obsolete ordered mixed/protected-file write scenario.
        # Invoke only explicitly handled offline operations and the pre-file-access
        # deny policy. Never generate or apply a real or synthetic mixed patch.
        entry=(self.repo/"Launcher/MainWindow.xaml.cs").read_text(encoding="utf-8-sig")
        policy_path=self.repo/"Launcher/CandidateUpdatePolicy.cs"
        if not policy_path.is_file() or "CandidateUpdatePolicy.TryBlockedCommand(argv,out int blocked)" not in entry:
            raise Blocked("No explicit combined write-denial policy in frozen source; no obsolete write CLI invoked")
        policy=policy_path.read_text(encoding="utf-8-sig")
        verbs={"--repair-client-copy":3,"--inspect-local-patch":2,"--apply-local-patch":3,"--repair-npk-copy":3}
        if any(('"' + verb + '"=>'+str(n+1)) not in policy for verb,n in verbs.items()):
            raise Blocked("Frozen legacy command is not explicitly refused; no write CLI invoked")
        modes={"--check-combined-update-policy":35,"--check-launch-diagnostics":38,"--check-realm-refresh":42,
               "--check-client-layout":66,"--check-publisher-checkpoint":118,"--check-signed-npk-repair":81,
               "--check-publisher-signatures":111,"--check-npk-repair":74}
        logs=[];completed=0;counts={}
        for flag,minimum in modes.items():
            log=self.make_log("safe-update-"+flag[2:]);logs.append(self.rel(log))
            rc=self.run_command([self.dotnet,self.repo/DLLS["launcher"],flag],log,timeout=180)
            totals=re.findall(r"^PASS (\d+) ",output(log),re.M)
            count=int(totals[-1]) if totals else 0;counts[flag]=count
            if rc!=0 or count<minimum:raise RuntimeError("Combined launcher check failed: "+flag)
            completed+=1
        absent=self.run/"disabled-update-nonexistent-inputs"
        if absent.exists():raise RuntimeError("Nonexistent refusal fixture unexpectedly exists")
        denials=0
        for verb,n in verbs.items():
            for count,expected in ((n,5),(0,4)):
                log=self.make_log("safe-update-deny-"+verb[2:]+"-"+str(count));logs.append(self.rel(log))
                rc=self.run_command([self.dotnet,self.repo/DLLS["launcher"],verb,*[absent/str(i) for i in range(count)]],log,timeout=30)
                if rc!=expected or absent.exists():raise RuntimeError("Legacy write refusal failed: "+verb)
                denials+=1
        return {"exitCode":0,"selfChecks":completed,"policyDenials":denials,"assertionCounts":counts,
                "absentInputsUnchanged":not absent.exists(),"profileUnchanged":not any((self.run/"profile").iterdir()),
                "legacyMixedWriteObsolete":True,"realClientModified":False,"realGuiVerified":False,"logs":logs}
    def credentials(self):
        # This wrapper is version-specific and creates its own unique, loopback PostgreSQL cluster.
        # No ambient PG vars or real data root are forwarded, no fixed game ports opened.
        script=self.repo/"tools/verify-credential-v4.tests/run-isolated-pg.py"
        if not script.is_file():raise Blocked("Frozen revision has no approved isolated credential wrapper")
        folder=self.run/"credentials";folder.mkdir()
        wrapper=self.make_log("credentials-file-pg")
        rc=self.run_command([sys.executable,"-B",script,"--dotnet",self.dotnet,"--pg-bin",self.pg,"--work-dir",folder],wrapper)
        files=list(folder.glob("credential-v4-pg-run-*"))
        # Preserve output, but clean any temporary password file left on an early error in this owned run only.
        residual=[]
        for root in files:
            pw=root/"pg.pass"
            if pw.is_file():
                secret=output(pw).strip()
                if secret:
                    scrub(wrapper,[secret])
                    for evidence in root.rglob("*.stdout"):scrub(evidence,[secret])
                pw.unlink()
            if pw.exists():residual.append(self.rel(pw))
        actual_count=0;stopped=False;nested=[]
        if len(files)==1:
            run=files[0];core=run/"credential-file-and-pg.stdout";status=run/"pg-status-after-stop.stdout"
            if core.is_file():actual_count=credential_summary(output(core))
            # Wrapper checks pg_ctl status of its own PGDATA; require both its output and our separate PID-file check.
            if status.is_file():
                stopped=(re.search(r"no server running|server is not running",output(status),re.I) is not None and
                         "PASS stop-owned-pg" in output(wrapper) and not (run/"pg/postmaster.pid").exists())
            for p in sorted(run.glob("*.stdout")):nested.append({"path":self.rel(p),"sha256":digest(p),"bytes":p.stat().st_size})
        t=output(wrapper)
        combined=actual_count>0 and all(line in t for line in ("PASS initdb","PASS start-pg","PASS credential-file-and-pg"))
        return {"exitCode":rc,"credentialChecks":actual_count,"fileAndActualPostgres":combined,
                "ownedPgStopped":stopped,"temporaryCredentialsRemoved":not residual and bool(files),
                "logs":[self.rel(wrapper)],"nestedEvidence":nested,"passwordChangeVerified":False}
    def password_pg(self):
        # Approved actual file+PG fixture, never a real user account or attached database.
        script=self.repo/"tools/verify-password-v4.tests/run-isolated-pg.py"
        if not script.is_file():raise Blocked("Frozen revision has no approved isolated password wrapper")
        folder=self.run/"password";folder.mkdir()
        wrapper=self.make_log("password-file-pg")
        rc=self.run_command([sys.executable,"-B",script,"--dotnet",self.dotnet,"--pg-bin",self.pg,"--work-dir",folder],wrapper)
        files=list(folder.glob("password-v4-pg-run-*"))
        residual=[]
        for root in files:
            pw=root/"pg.pass"
            if pw.is_file():
                secret=output(pw).strip()
                if secret:
                    scrub(wrapper,[secret])
                    for evidence in root.rglob("*.stdout"):scrub(evidence,[secret])
                pw.unlink()
            if pw.exists():residual.append(self.rel(pw))
        count=0;stopped=False;nested=[]
        t=output(wrapper)
        if len(files)==1:
            run=files[0];core=run/"password-file-and-pg.stdout";status=run/"pg-status-after-stop.stdout"
            if core.is_file():count=password_summary(output(core))
            if status.is_file():stopped=(re.search(r"no server running|server is not running",output(status),re.I) is not None and
                "PASS stop-owned-pg" in t and not (run/"pg/postmaster.pid").exists())
            for evidence in sorted(run.glob("*.stdout")):nested.append({"path":self.rel(evidence),"sha256":digest(evidence),"bytes":evidence.stat().st_size})
        return {"exitCode":rc,"passwordChecks":count,"fileAndActualPostgres":count>0 and all(x in t.splitlines() for x in
                ("PASS initdb","PASS start-pg","PASS password-file-and-pg")),
                "ownedPgStopped":stopped,"temporaryCredentialsRemoved":not residual and bool(files),
                "logs":[self.rel(wrapper)],"nestedEvidence":nested}
    def launcher_password_live(self):
        # This fixture binds only the normal public auth port. Do not reserve other
        # game ports, run the game, or discard a conflicting external listener.
        ports=self.fixed_preflight([5052])
        log=self.make_log("launcher-password-live")
        rc=self.run_command([self.dotnet,self.repo/DLLS["password_live"],"--allow-fixed-loopback"],log,timeout=105)
        t=output(log)
        if rc==2 and any(x.startswith("BLOCKED ") for x in t.splitlines()):
            raise Blocked("Live password fixture declined occupied port or unsafe environment")
        fingerprint=all(f"{stem}.dll SHA256="+self.fingerprints[key]["sha256"] in t.splitlines() for stem,key in
                        (("DnfBridge","launcher"),("FreshRoot","server")))
        occupied=self.fixed_listeners(ports)
        stages=live_password_stages(t)
        # Refuse superficially successful stdout if a private credential store remains.
        stages["fixtureRemoved"] &= not any((self.run/"tmp").glob("launcher-v4-password-live-*"))
        return {"exitCode":rc,"checks":live_password_summary(t),"frozenBinariesMatched":fingerprint,
                "fixedListenersReleased":not occupied and "PASS owned auth listener released" in t.splitlines(),
                "remainingFixedListeners":occupied,"realGuiVerified":False,"logs":[self.rel(log)],**stages}
    def local_port_closed(self,port):
        if not isinstance(port,int) or not 1024<port<=65535:return False
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as c:
            c.settimeout(.5)
            return c.connect_ex(("127.0.0.1",port))!=0
    def recover_private_pg(self,cluster,owned,logs,label):
        # The normal committed wrapper owns its cleanup. This is only a fail-closed
        # fallback for a surviving PID file under a NEW run-owned exact data directory.
        # Never stop by PID, port, process name, or a caller-provided database path.
        pid=cluster/"postmaster.pid"
        if not pid.exists():return False
        try:
            owner=owned.resolve(strict=True);data=cluster.resolve(strict=True)
            if not data.is_relative_to(owner) or data==owner or data!=cluster.absolute():return False
            for part in (owner,*[p for p in reversed(data.parents) if p.is_relative_to(owner)],data,pid):
                attributes=part.lstat()
                if stat.S_ISLNK(attributes.st_mode) or getattr(attributes,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0):return False
            lines=output(pid).splitlines()
            if len(lines)<4 or not lines[0].strip().isdigit() or Path(lines[1]).resolve(strict=True)!=data:return False
            log=self.make_log(label+"-status");logs.append(self.rel(log))
            status=self.run_command([self.pg/"pg_ctl.exe","-D",data,"status"],log,timeout=30)
            if status!=0:return False
            log=self.make_log(label+"-stop");logs.append(self.rel(log))
            self.run_command([self.pg/"pg_ctl.exe","-D",data,"-w","-t","45","-m","fast","stop"],log,timeout=65)
            # Any recovery attempt remains a failed normal cleanup contract,
            # even if it succeeded. Do not hide the original wrapper failure.
            return True
        except (OSError,ValueError,sp.TimeoutExpired):return False
    def batch_items_pg(self):
        shared,core=self.isolated_transport_pg("batch-items","verify-batch-items-v4.tests","batch-items-file-and-pg","batch-items-pg-run-*")
        count=batch_items_summary(core)
        return {**shared,"batchChecks":count,"assertionLinesMatchCount":pass_line_count_matches(core,count),
                "fileAndActualPostgres":count>0 and shared["wrapperInitialized"],
                "mailDeliveryVerified":False,"arbitraryItemGrantVerified":False,"webGrantVerified":False,"realGuiVerified":False,**batch_item_stages(core)}
    def network_pg(self):
        shared,core=self.isolated_transport_pg("network-stability","verify-network-stability-v4.tests","network-file-and-pg","network-stability-pg-run-*")
        count,defects=network_summary(core)
        return {**shared,"networkChecks":count,"confirmedDefects":defects,"fileAndActualPostgres":count>0 and shared["wrapperInitialized"],
                "realWanVerified":False,"longDurationVerified":False,"realGuiVerified":False,**network_stages(core,count,defects)}
    def isolated_transport_pg(self,name,project,core_label,prefix):
        script=self.repo/"tools"/project/"run-isolated-pg.py"
        if not script.is_file():raise Blocked("Frozen revision has no approved isolated "+name+" wrapper")
        folder=self.run/name;folder.mkdir()
        wrapper=self.make_log(name+"-file-pg");logs=[self.rel(wrapper)]
        try:rc=self.run_command([sys.executable,"-B","-X","utf8",script,"--dotnet",self.dotnet,"--pg-bin",self.pg,"--work-dir",folder],wrapper)
        except (OSError,sp.TimeoutExpired):rc=-1
        directories=list(folder.glob(prefix));nested=[];recovery=False
        for run in directories:
            if (run/"pg/postmaster.pid").exists():
                recovery |= self.recover_private_pg(run/"pg",folder,logs,name+"-owned-recovery")
            pw=run/"pg.pass"
            if pw.is_file():
                secret=output(pw).strip()
                if secret:
                    scrub(wrapper,[secret])
                    for evidence in run.rglob("*.stdout"):scrub(evidence,[secret])
                pw.unlink()
        core_text="";port=None;own_pg=False;dynamic=False
        if len(directories)==1:
            run=directories[0];core=run/(core_label+".stdout");status=run/"pg-status-after-stop.stdout";pglog=run/"pg.stdout"
            if core.is_file():core_text=output(core)
            if status.is_file():
                own_pg=re.search(r"no server running|server is not running",output(status),re.I) is not None and not (run/"pg/postmaster.pid").exists()
            if pglog.is_file():
                all_listeners=[x for x in output(pglog).splitlines() if "listening on " in x]
                loop=re.findall(r'listening on IPv4 address "127\.0\.0\.1", port (\d+)',output(pglog))
                ports=set(map(int,loop))
                if len(ports)==1 and len(all_listeners)==len(loop):
                    port=next(iter(ports))
                    dynamic=1024<port<=65535 and port not in set(self.fixed_ports())|{5432}
            for evidence in sorted(run.glob("*.stdout")):nested.append({"path":self.rel(evidence),"sha256":digest(evidence),"bytes":evidence.stat().st_size})
        t=output(wrapper);lines=set(t.splitlines())
        temp_clean=bool(directories) and not any(x.is_file() for filename in ("pg.pass","postmaster.pid") for x in folder.rglob(filename))
        return {"exitCode":rc,"wrapperInitialized":all(x in lines for x in ("PASS initdb","PASS start-pg","PASS "+core_label)),
                "dynamicLoopbackOnly":dynamic,"selectedPgPort":port,"ownedPgStopped":own_pg and "PASS stop-owned-pg" in lines,
                "dynamicPortClosed":dynamic and self.local_port_closed(port),"temporaryCredentialsRemoved":temp_clean,
                "recoveryCleanupUsed":recovery,"logs":logs,"nestedEvidence":nested},core_text
    def restore_preflight(self):
        script=self.repo/"tools/backup-v4/verify_restore_preflight.py"
        helper=self.repo/"tools/backup-v4/pg_backup.py"
        production=self.repo/"tools/backup-v4/restore_preflight.py"
        if not all(x.is_file() for x in (script,helper,production)):raise Blocked("Frozen revision lacks approved restore preflight verification component")
        contract,minimum=restore_contract(production.read_text("utf-8-sig"),script.read_text("utf-8-sig"))
        folder=self.run/"restore-preflight-tmp";folder.mkdir()
        log=self.make_log("restore-preflight");logs=[self.rel(log)]
        # Invoke the committed test unchanged via runpy. The sole guard is on
        # pg_backup's existing bind-port-0 allocator: reject reserved game/PG
        # ports before initdb/start, and print just the selected ephemeral port.
        code=r"""
import json, runpy, sys
from pathlib import Path
script=Path(sys.argv[1]).resolve(strict=True);pgbin=sys.argv[2];reserved=set(json.loads(sys.argv[3]))
sys.path.insert(0,str(script.parent))
import pg_backup
if Path(pg_backup.__file__).resolve()!=script.parent/"pg_backup.py":raise RuntimeError("Unexpected backup helper")
original=pg_backup.new_port
def guarded():
    for _ in range(32):
        port=original()
        if 1024<port<=65535 and port not in reserved:
            print("QA100_RESTORE_PREFLIGHT_DYNAMIC_PORT="+str(port),flush=True)
            return port
    raise RuntimeError("No isolated ephemeral PG port available")
pg_backup.new_port=guarded
sys.argv=[str(script),"--pg-bin",pgbin]
runpy.run_path(str(script),run_name="__main__")
"""
        reserved=set(self.fixed_ports())|{5432}
        try:rc=self.run_command([sys.executable,"-B","-X","utf8","-c",code,script,self.pg,json.dumps(sorted(reserved))],
            log,env={**self.env,"TEMP":str(folder),"TMP":str(folder),"TMPDIR":str(folder)})
        except (OSError,sp.TimeoutExpired):rc=-1
        recovery=False
        for private in folder.glob("elf-restore-preflight-fixture-*"):
            cluster=private/"source-cluster/cluster"
            if (cluster/"postmaster.pid").exists():
                recovery|=self.recover_private_pg(cluster,folder,logs,"restore-preflight-owned-recovery")
            for name in ("init.pass","drill.pgpass"):
                pw=private/"source-cluster"/name
                if pw.is_file():
                    value=output(pw).strip().split(":")[-1]
                    if value:scrub(log,[value])
                    pw.unlink()
        t=output(log);count=preflight_summary(t)
        actual_archive,count_match=preflight_assertion_count(t,count,folder)
        versioned=preflight_stages(t,contract)
        candidates=re.findall(r"^QA100_RESTORE_PREFLIGHT_DYNAMIC_PORT=(\d+)$",t,re.M)
        port=int(candidates[0]) if len(candidates)==1 else None
        dynamic=port is not None and 1024<port<=65535 and port not in reserved
        cleaned=not any(folder.iterdir())
        temp_clean=not any(x.is_file() for name in ("init.pass","drill.pgpass","postmaster.pid") for x in folder.rglob(name))
        return {"exitCode":rc,"preflightChecks":count,"assertionLinesMatchCount":count_match,
                "actualSyntheticPgArchiveObserved":actual_archive,"frozenPreflightContract":contract,"requiredPreflightChecks":minimum,
                "versionedChecksSatisfied":count>=minimum and versioned["receiptContractObserved"],
                "dynamicLoopbackOnly":dynamic,"selectedPgPort":port,"dynamicPortClosed":dynamic and self.local_port_closed(port),
                "temporaryRootEmpty":cleaned,"temporaryCredentialsRemoved":temp_clean,"recoveryCleanupUsed":recovery,
                "restoreExecuted":False,"realDatabaseAccessed":False,"completeBusinessRecoveryVerified":False,
                "logs":logs,**versioned}
    def multi(self):
        folder=self.run/"multiplayer";folder.mkdir()
        pg=imported(self.repo/"tools/backup-v4/pg_backup.py","qa100_pg")
        rows=[];values=[]
        with overlay(self.env):
            try:
                with pg.fresh_cluster(str(self.pg),folder/"private") as (u,port,pf,e):
                    pwd=output(pf).strip().split(":")[-1];values.append(pwd)
                    env={**self.env,"FRESHROOT_TEST_DB_HOST":"127.0.0.1","FRESHROOT_TEST_DB_PORT":str(port),
                         "FRESHROOT_TEST_DB_USER":u,"FRESHROOT_TEST_DB_PASSWORD":pwd,
                         "FRESHROOT_TEST_DB_MAINTENANCE":"postgres","ELF_STORE":"file"}
                    for suite in SUITES:
                        log=self.make_log(suite)
                        rc=self.run_command([self.dotnet,self.repo/DLLS[suite]],log,env=env,timeout=400)
                        scrub(log,values)
                        evidence=suite_observation(suite,output(log),rc)
                        rows.append({"suite":suite,**evidence,"log":self.rel(log)})
            finally:
                for p in folder.rglob("drill.pgpass"):p.unlink(missing_ok=True)
        return {"exitCode":0 if all(r["status"]=="PASS" for r in rows) and len(rows)==7 else 1,
                "suitesPassed":sum(r["status"]=="PASS" for r in rows),"suites":rows,
                "pgStopped":not any(folder.rglob("postmaster.pid"))}
    def fixed_ports(self):
        # ChannelTable injects extra special/dungeon rows. Match approved wrapper's
        # bounded reserve envelope around the frozen channel table, not other addresses.
        raw=(self.repo/"channel_info.etc").read_bytes()
        rows=len(re.findall(rb"(?m)^\s*\d+\s+\x60[^\x60]+\x60\s+\d+\s+",raw))
        if not 1<=rows<=4000:raise Blocked("Unrecognized frozen channel table")
        return sorted({5051,5052,7001,10019,10068,20181,*range(20000,20000+rows+8)})
    def fixed_listeners(self,ports):
        if os.name!="nt":
            active=[]
            for port in ports:
                with socket.socket() as c:
                    c.settimeout(.2)
                    if c.connect_ex(("127.0.0.1",port))==0:active.append(port)
            return active
        # Exact Windows listener inventory distinguishes another bound address
        # (e.g. 127.0.0.2) from our loopback or overlapping wildcard. No process is touched.
        numbers=",".join(str(int(p)) for p in ports)
        command=("$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
                 f"$ports=@({numbers});"
                 "$matches=@(Get-NetTCPConnection -State Listen | Where-Object {"
                 "$_.LocalPort -in $ports -and $_.LocalAddress -in @('127.0.0.1','0.0.0.0','::','::ffff:127.0.0.1')"
                 "} | Select-Object -ExpandProperty LocalPort -Unique);"
                 "Write-Output ('QA100_LISTENERS='+($matches -join ','))")
        r=sp.run(["powershell.exe","-NoProfile","-NonInteractive","-Command",command],env=self.env,capture_output=True,
                 encoding="utf8",errors="replace",timeout=25,creationflags=getattr(sp,"CREATE_NO_WINDOW",0))
        lines=[x for x in r.stdout.splitlines() if x.startswith("QA100_LISTENERS=")]
        if r.returncode or len(lines)!=1:raise Blocked("Unable to verify exact local/wildcard listeners")
        value=lines[0].split("=",1)[1]
        if value and not re.fullmatch(r"\d+(,\d+)*",value):raise Blocked("Unexpected local listener probe output")
        return [int(n) for n in value.split(",")] if value else []
    def fixed_preflight(self,ports=None):
        ports=self.fixed_ports() if ports is None else list(ports)
        active=self.fixed_listeners(ports)
        if active:raise Blocked("Required 127.0.0.1/wildcard port already listening: "+",".join(map(str,active))+"; no process stopped")
        held=[]
        try:
            for port in ports:
                sock=socket.socket()
                try:
                    if hasattr(socket,"SO_EXCLUSIVEADDRUSE"):sock.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
                    sock.bind(("127.0.0.1",port));held.append(sock)
                except OSError:sock.close();raise Blocked(f"Required 127.0.0.1 port {port} not exclusively available; did not start or stop a service")
        finally:
            for sock in held:sock.close()
        return ports
    def gm_credentials_web(self):
        script=self.repo/"tools/verify-gm-v4-credential-e2e.py"
        if not script.is_file():raise Blocked("Frozen revision has no approved Web/PG credential wrapper")
        ports=self.fixed_preflight()
        # Actual Git-dir/verify works for normal clones and registered worktrees.
        parent=private_verify_root(self.repo,create=True);folder=parent/("qa-gm-credential-web-"+self.run.name);folder.mkdir()
        log=self.make_log("gm-credential-web")
        rc=self.run_command([sys.executable,"-B",script,"--dotnet",self.dotnet,"--pg-bin",self.pg,"--work-dir",folder],log)
        text=output(log)
        matches=list(folder.glob("gm-credential-web-e2e-*/result.txt"))
        report_text=output(matches[0]) if len(matches)==1 else ""
        # The committed wrapper hashes the actual DLLs it opened; verify against this build.
        fingerprints=all(f"{entry}.dll SHA256="+self.fingerprints[key]["sha256"] in report_text
                         for entry,key in (("FreshRoot","server"),("GmWeb","gm")))
        own_pg="PASS final own PG stop confirmed stopped" in report_text
        own_children="PASS captured test child processes stopped" in report_text
        removed="PASS isolated temporary cluster and fixture removed" in report_text and not any(folder.rglob("private-fixture-*"))
        secrets_removed="PASS temporary token and plaintext configuration files removed" in report_text
        stopped="PASS no 127.0.0.1 or wildcard listener at any test port after cleanup" in report_text and "result=GM_LISTENERS=" in report_text
        additional_active=self.fixed_listeners(ports)
        persistent=all(x in report_text for x in ("PASS ban persists across service plus PG restart",
                                                "PASS unban and original password persist across service plus PG restart"))
        old_ticket=("PASS old unredeemed ticket fails roster after same-process unban" in report_text or
                    "PASS old unredeemed ticket connection closed after same-process unban" in report_text)
        permissions=all("PASS ordinary GM rejected "+op in report_text and "PASS anonymous rejected "+op in report_text
                        for op in ("moderation-account","moderation-ban","moderation-unban"))
        # If the wrapper itself observed a collision in its preflight (race), do not claim a test was run.
        if rc!=0 and "not free; abort, no other process stopped" in text and "PASS disposable test account registered" not in report_text:
            raise Blocked("Wrapper observed a conflicting loopback port; no fixture service started")
        nested=[self.wrapper_evidence(x,"gm-credential-web") for x in matches]
        return {"exitCode":rc,"credentialWebChecks":gm_credential_web_summary(report_text),"frozenBinariesMatched":fingerprints,
                "ownedPgStopped":own_pg,"ownedChildrenStopped":own_children,"fixtureRemoved":removed,
                "temporaryCredentialsRemoved":secrets_removed and not any(x.name in ("db.pass","admin.token","operator.token","postmaster.pid") for x in folder.rglob("*") if x.is_file()),
                "fixedListenersReleased":stopped and not additional_active,"remainingFixedListeners":additional_active,
                "persistentBanAndUnban":persistent,"oldTicketRejected":old_ticket,"ordinaryRoleWritesRejected":permissions,
                "realGuiVerified":False,"logs":[self.rel(log)],"nestedEvidence":nested}
    def wrapper_evidence(self,source,name):
        # Actual worktree Git metadata may live outside this run. Copy only
        # scrubbed result.txt, not raw credentials, databases or fixtures.
        if source.is_relative_to(self.run):p=source
        else:
            folder=self.run/"wrapper-evidence";folder.mkdir(exist_ok=True)
            p=folder/(name+"-result.txt")
            if p.exists():raise RuntimeError("Unexpected duplicate wrapper evidence")
            shutil.copyfile(source,p)
            if digest(p)!=digest(source):raise RuntimeError("Wrapper evidence copy SHA mismatch")
        return {"path":self.rel(p),"sha256":digest(p),"bytes":p.stat().st_size}
    def gm_authoritative(self):
        script=self.repo/"tools/verify-gm-v4.batch-e2e/run.py"
        if not script.is_file():raise Blocked("Frozen revision lacks actual owner-IPC PG batch preview verification")
        parent=private_verify_root(self.repo,create=True)
        folder=parent/("qa-gm-authoritative-"+self.run.name);folder.mkdir()
        log=self.make_log("gm-authoritative-preview")
        back=self.repo/DLLS["server"];gm=self.repo/DLLS["gm"]
        backend_sha=self.fingerprints["server"]["sha256"];gm_sha=self.fingerprints["gm"]["sha256"]
        rc=self.run_command([sys.executable,"-B","-X","utf8",script,"--dotnet",self.dotnet,"--pg-bin",self.pg,
                 "--backend-dll",back,"--backend-sha",backend_sha,"--gm-dll",gm,"--gm-sha",gm_sha,"--work-dir",folder],log)
        reports=list(folder.glob("gm-real-batch-read-e2e-*/result.txt"))
        t=output(reports[0]) if len(reports)==1 else ""
        count=gm_authority_summary(t);lines=set(t.splitlines());stages=gm_authority_stages(t,count)
        hits=re.findall(r"^PASS fresh independent PostgreSQL and unique dynamic loopback GM=(\d+), PostgreSQL=(\d+)$",t,re.M)
        dynamic_ports=list(map(int,hits[0])) if len(hits)==1 else []
        reserved=set(self.fixed_ports())|{5432,18081,*range(20000,20101)}
        dynamic=len(dynamic_ports)==2 and len(set(dynamic_ports))==2 and all(1024<p<=65535 and p not in reserved for p in dynamic_ports)
        exact=("FreshRoot production SHA256="+backend_sha.upper() in lines and "GmWeb production SHA256="+gm_sha.upper() in lines and
               "PASS offline harness build; copied DLL hash identical to explicitly pinned original and no shared project rebuilt" in lines and
               digest(back)==backend_sha and digest(gm)==gm_sha)
        fixture_removed=stages["cleaned"] and not any(folder.rglob("private-fixture-*"))
        creds_removed=fixture_removed and not any(x.is_file() for n in ("admin.token","operator.token","drill.pgpass","init.pass","postmaster.pid") for x in folder.rglob(n))
        nested=[self.wrapper_evidence(p,"gm-authoritative-preview") for p in reports]
        return {"exitCode":rc,"webChecks":count,"frozenBinariesMatched":exact,"dynamicLoopbackOnly":dynamic,
                "dynamicPorts":dynamic_ports,"dynamicPortsClosed":dynamic and all(self.local_port_closed(p) for p in dynamic_ports),
                "temporaryCredentialsRemoved":creds_removed,"fixtureRemoved":fixture_removed,"webGrants":0 if count>0 else None,
                "ownerFixtureGrants":1 if count>0 else None,"realGuiVerified":False,"publicNetworkVerified":False,
                "logs":[self.rel(log)],"nestedEvidence":nested,**stages}
    def fixed(self):
        ports=self.fixed_preflight()
        folder=self.run/"fixed-http";folder.mkdir();log=self.make_log("real-http-gm-pg")
        mod=imported(self.repo/"tools/verify-local-v4.py","qa100_http");original=mod.request
        operator=secrets.token_hex(32);keyfile=folder/"operator.token";keyfile.write_text(operator,encoding="ascii")
        values=[operator];roles=0;auth=False;tested=False
        def request(port,uri,data=None,token=None):
            nonlocal roles,auth,tested
            result=original(port,uri,data,token)
            if uri=="/auth/login" and result[1].get("ok") and isinstance(data,dict) and not auth:
                values.append(data.get("password",""))
                bad={**data,"password":secrets.token_hex(12)}
                values.append(bad["password"])
                mod.expect(not original(5052,"/auth/login",bad)[1].get("ok"),"wrong-password-rejected")
                mod.expect(not original(5052,"/auth/register",data)[1].get("ok"),"duplicate-registration-rejected")
                auth=True
            if uri=="/api/call" and token and isinstance(data,dict) and data.get("operation")=="status" and not tested:
                values.append(token)
                for key,label in ((token,"superadmin"),(operator,"operator")):
                    code,obj=original(5051,"/api/unlock",token=key)
                    mod.expect(code==200 and obj.get("role")==label,"gm-role-"+label)
                    code,obj=original(5051,"/api/v4/dashboard",token=key)
                    data=obj.get("data") or {}; storage=data.get("storage") or {}; live=data.get("live") or {}
                    mod.expect(code==200 and obj.get("success") and obj.get("role")==label and
                               obj.get("state") in ("READY","PARTIAL") and data.get("schema")=="freshroot-gm-aggregate-dashboard-v1" and
                               storage.get("state")=="AVAILABLE" and storage.get("backend")=="postgres" and storage.get("accounts")==1 and
                               storage.get("characters")==0 and live.get("state")=="AVAILABLE" and live.get("selectedOnline")==0 and
                               data.get("playerActivityHistoryState")=="UNAVAILABLE_NO_PERSISTENT_SESSION_TELEMETRY" and
                               (isinstance(data.get("admin"),dict) if label=="superadmin" else data.get("admin") is None) and
                               all(k not in obj for k in ("online","onlineCount","accounts","characters")),"gm-dashboard-"+label)
                    roles+=1
                mod.expect(original(5051,"/api/v4/dashboard")[0]==401,"gm-anonymous-401-rejection")
                mod.expect(original(5051,"/api/config",token=operator)[0]==403,"operator-no-admin-config")
                mod.expect(original(5051,"/api/call",{"operation":"status","payload":{}},operator)[0]==403,"operator-no-generic-admin")
                tested=True
            return result
        mod.request=request;oldargv=sys.argv
        rc=0
        try:
            with log.open("w",encoding="utf8") as f,contextlib.redirect_stdout(f),contextlib.redirect_stderr(f),overlay({**self.env,"ELF_GM_OPERATOR_TOKEN_FILE":str(keyfile),"ELF_GM_PORT":"5051"}):
                sys.argv=["verify-local-v4.py","--dotnet",str(self.dotnet),"--pg-bin",str(self.pg),"--work-dir",str(folder)]
                try:mod.main()
                except Exception as e:
                    print("FAIL",type(e).__name__,str(e));rc=1
        finally:
            sys.argv=oldargv;keyfile.unlink(missing_ok=True)
            # These names belong to verify-local-v4's unique owned test root, never touch other files.
            for child in folder.glob("local-e2e-*"):
                for n in ("db.pass","admin.token","config.json"):
                    p=child/n
                    if p.exists():p.unlink()
            scrub(log,values)
        occupied=self.fixed_listeners(ports)
        return {"exitCode":rc,"httpAuth":auth,"roles":roles,"persisted":"PASS credential-persists-through-server-and-db-restart" in output(log),
                "pgStopped":not any(folder.rglob("postmaster.pid")),"fixedListenersReleased":not occupied,
                "remainingFixedListeners":occupied,"logs":[self.rel(log)]}
    def report(self):
        result={"schema":"qa100-run/1","runId":self.run.name,"observedAt":dt.datetime.now(dt.timezone.utc).isoformat(),
                "target":self.spec["target"],"build":{"commit":self.commit,"tree":getattr(self,"source_tree",None),
                "sdk":getattr(self,"sdk",None),"projects":self.builds,"fingerprints":self.fingerprints},
                 "evidenceLogs":[{"path":self.rel(p),"sha256":digest(p),"bytes":p.stat().st_size} for p in sorted(self.logs.glob("*.log"))],
                "scenarios":self.scenes,"status":outcome(self.scenes),
                 "serverAutomationStatus":outcome([s for s in self.scenes if s["id"]!="client.real_scene"]),
                "selectedAutomationStatus":outcome([s for s in self.scenes if self.selected(s["id"])]),
                "scope":self.args.scope,"realClientVerified":False,"reusedWorktree":bool(getattr(self.args,"reuse_worktree",None) or getattr(self.args,"use_current_linked_worktree",False))}
        tmp=self.run/"result.tmp";tmp.write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf8");tmp.replace(self.run/"result.json")
        return result
    def execute(self):
        try:self.setup()
        except Blocked as e:
            self.scenes=[{"id":s["id"],"status":"BLOCKED","reason":str(e)} for s in self.spec["steps"]]
            return self.report()
        except Exception as e:
            self.scenes=[{"id":s["id"],"status":"FAIL" if i==0 else "BLOCKED","reason":"Setup failed: "+type(e).__name__} for i,s in enumerate(self.spec["steps"])]
            return self.report()
        for step in self.spec["steps"]:
            row={"id":step["id"],"method":step["method"],"capability":step["capability"]}
            try:
                actual=self.observe(step["method"]);checks=compare(actual,step["expectation"])
                row.update(observed=actual,expectations=checks,status=outcome(checks))
            except Blocked as e:row.update(status="BLOCKED",reason=str(e))
            except Exception as e:row.update(status="FAIL",reason=type(e).__name__+": "+str(e))
            self.scenes.append(row);print(row["status"],row["id"],flush=True)
            self.report()
        return self.report()
def main():
    spec=get_json(MANIFEST);validate(spec)
    p=argparse.ArgumentParser(description=__doc__)
    m=p.add_mutually_exclusive_group(required=True);m.add_argument("--self-check",action="store_true");m.add_argument("--describe",action="store_true");m.add_argument("--run",action="store_true")
    p.add_argument("--commit",default="HEAD",help="local immutable commit/ref (no worktree changes included)")
    p.add_argument("--reuse-worktree",help="Explicit existing clean independent worktree already at the exact commit, under private verify")
    p.add_argument("--use-current-linked-worktree",action="store_true",help="Explicitly use this clean linked checkout at the requested exact commit; dynamic/offline only")
    p.add_argument("--evidence-root",help="New absolute external evidence directory on the same worktree drive; linked mode only")
    p.add_argument("--dotnet",default=r"F:\dotnet-sdk10\dotnet.exe")
    p.add_argument("--nuget",default=str(Path.home()/".nuget/packages"))
    p.add_argument("--pg-bin",default=r"E:\ServerCN100\PostgreSQL\bin")
    p.add_argument("--scope",choices=("full","offline-dynamic","password","integrity","storage-v4"),default="full",
                   help="offline-dynamic selects launcher, dynamic server and GM plan/permissions; password selects three password scenes; integrity selects the resource audit; storage-v4 selects batch inventory and backup preflight; nonselected scenarios are BLOCKED")
    p.add_argument("--allow-fixed-loopback",action="store_true",help="separate explicit coordination required for 5051/5052/7001/10019/20181")
    a=p.parse_args()
    if a.self_check:self_check(spec);return 0
    if a.describe:print(json.dumps(spec,ensure_ascii=False,indent=2));return 0
    if a.scope=="offline-dynamic" and a.allow_fixed_loopback:p.error("offline-dynamic never requests fixed ports")
    if a.commit.startswith("-") or not re.fullmatch(r"[A-Za-z0-9_./-]+",a.commit):p.error("Invalid local ref")
    if a.use_current_linked_worktree:
        if a.reuse_worktree or a.allow_fixed_loopback or not a.evidence_root or a.scope!="offline-dynamic":p.error("Linked mode requires --scope offline-dynamic and new --evidence-root; disallows reuse, fixed ports and scopes needing shared Git metadata")
        # Require an immutable 40-hex ID, not a moving branch/HEAD, before
        # creating the evidence directory or building.
        if not re.fullmatch(r"[0-9a-f]{40}",a.commit):p.error("Linked mode requires the exact 40-character commit ID")
        try:
            checkout,common=clean_current_linked_checkout(ROOT,a.commit)
            run=new_linked_evidence_root(checkout,common,a.evidence_root)
        except (Blocked,OSError,ValueError,sp.CalledProcessError) as exc:p.error(str(exc))
        run.mkdir(exist_ok=False)
    else:
        if a.evidence_root:p.error("--evidence-root requires explicit --use-current-linked-worktree")
        if not (ROOT/".git").is_dir():raise SystemExit("Run only in the independent 100 Git checkout; linked worktrees require explicit mode")
        parent=ROOT/".git/verify"
        parent.mkdir(exist_ok=True)
        run=parent/("qa-automation100-"+dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S")+"-"+uuid.uuid4().hex[:8]);run.mkdir()
    result=Runner(a,spec,run).execute()
    print("REPORT",run/"result.json",flush=True);print("OVERALL",result["status"],"SERVER",result["serverAutomationStatus"],"SELECTED",result["selectedAutomationStatus"],flush=True)
    return {"PASS":0,"FAIL":1,"BLOCKED":2}[result["status"]]
if __name__=="__main__":sys.exit(main())
