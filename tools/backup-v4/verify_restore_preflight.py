"""Real pg_dump + offline preflight regression with ONE newly created cluster and synthetic data."""
from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import zlib

import pg_backup as pg
import restore_preflight as pre

NOWINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
FIXTURE_SECRET = "SYNTHETIC_ONLY_NO_ROWS_IN_REPORT"
RECEIPT_SECRET = "SYNTHETIC_RECEIPT_ONLY_NO_ROWS_IN_REPORT"


def insist(condition, message):
    if not condition:
        raise AssertionError(message)


def private_temp_root(root):
    os.umask(0o077)
    if os.name == "nt":
        # This exact fresh TemporaryDirectory only; never alter existing backup/target permissions.
        sid = next(csv.reader([subprocess.check_output(
            ["whoami.exe", "/user", "/fo", "csv", "/nh"], creationflags=NOWINDOW
        ).decode("utf-8", "replace").strip()]))[1]
        subprocess.run(["icacls.exe", str(root), "/inheritance:r", "/grant:r",
                        f"*{sid}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=NOWINDOW)
    pre.private_dir(root)


def snapshot(root):
    # Only synthetic fixture contents, never a user backup.
    result = {}
    for p in root.rglob("*"):
        if p.is_file():
            result[str(p.relative_to(root))] = (p.stat().st_size, pg.digest(p))
        elif p.is_dir():
            result[str(p.relative_to(root)) + "/"] = None
    return result


def fixture_dump(pg_bin, root, name, user, port, e, *options):
    b = pg.private_new(root / name)
    path = b / pg.ARCHIVE
    pg.run([pg.executable(pg_bin, "pg_dump"), *pg.conn(user, port), "--dbname=postgres", "--format=c",
            "--no-owner", "--no-acl", *options, "--file=" + str(path)], e=e)
    m = dict(format=pg.FORMAT, file=pg.ARCHIVE, bytes=path.stat().st_size, sha256=pg.digest(path),
             utc=datetime.now(timezone.utc).isoformat(),
             pg_dump=pg.run([pg.executable(pg_bin, "pg_dump"), "--version"], output=True))
    (b / "manifest.json").write_text(json.dumps(m) + "\n", encoding="utf-8")
    return b


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pg-bin", required=True)
    args = parser.parse_args()
    pg_bin = Path(args.pg_bin).absolute()
    project = Path(__file__).resolve().parents[2]
    # Source DDL, not a running/existing player DB or copied save of any kind.
    src = (project / "src/FreshRoot/CharStore.cs").read_text(encoding="utf-8-sig")
    match = re.search(r'public const string SchemaSql = "(.*)";', src)
    insist(match is not None, "current project DDL unavailable")
    schema = json.loads('"' + match.group(1) + '"')
    count = 0

    def check(ok, label):
        nonlocal count
        insist(ok, label)
        count += 1
        print("PASS", label, flush=True)

    with tempfile.TemporaryDirectory(prefix="elf-restore-preflight-fixture-") as tmp:
        d = Path(tmp)
        private_temp_root(d)
        target = pg.private_new(d / "empty-drill-parent")
        fixtures = pg.private_new(d / "fixtures")
        with pg.fresh_cluster(pg_bin, d / "source-cluster") as (user, port, pf, e):
            pg.query(pg_bin, user, port, "postgres", schema, e)
            pg.query(pg_bin, user, port, "postgres",
                     f"INSERT INTO accounts(id,created,password_hash) VALUES('fixture-only',1,'{FIXTURE_SECRET}');"
                     "INSERT INTO characters(account_id,slot,name,state_json,revision) "
                     "VALUES('fixture-only',1,'fixture-only','{}',1);"
                     "INSERT INTO settings(account_id,kind,body) VALUES('fixture-only',1,decode('001122','hex'));"
                     "INSERT INTO gm_batch_item_receipts(request_id,fingerprint,result_json,created_ms) "
                     "VALUES('11111111-1111-4111-8111-111111111111',repeat('A',64),"
                     f"'{RECEIPT_SECRET}',123456789);", e)
            # Valid actual backup command, not a forged byte fixture; ledger row
            # is deliberately synthetic, not a real grant or a claim of history.
            good = pg.backup(pg_bin, user, port, "postgres", pf, fixtures / "valid-v4")
            missing_receipt_data = fixture_dump(pg_bin, fixtures, "missing-receipt-data", user, port, e,
                                               "--exclude-table-data=public.gm_batch_item_receipts")
            pg.query(pg_bin, user, port, "postgres",
                     "ALTER TABLE gm_batch_item_receipts DROP CONSTRAINT gm_batch_item_receipts_pkey;"
                     "ALTER TABLE gm_batch_item_receipts ADD CONSTRAINT gm_batch_item_receipts_pkey PRIMARY KEY(fingerprint);", e)
            wrong_receipt_key = fixture_dump(pg_bin, fixtures, "wrong-receipt-key", user, port, e)
            pg.query(pg_bin, user, port, "postgres",
                     "ALTER TABLE gm_batch_item_receipts DROP CONSTRAINT gm_batch_item_receipts_pkey;"
                     "ALTER TABLE gm_batch_item_receipts ADD CONSTRAINT gm_batch_item_receipts_pkey PRIMARY KEY(request_id);"
                     "ALTER TABLE gm_batch_item_receipts ALTER COLUMN created_ms TYPE text USING created_ms::text;", e)
            wrong_receipt_shape = fixture_dump(pg_bin, fixtures, "wrong-receipt-shape", user, port, e)
            pg.query(pg_bin, user, port, "postgres", "DROP TABLE gm_batch_item_receipts;", e)
            missing_receipt = fixture_dump(pg_bin, fixtures, "pre-batch-ledger-schema", user, port, e)
            pg.query(pg_bin, user, port, "postgres", schema, e)
            pg.query(pg_bin, user, port, "postgres", "UPDATE schema_metadata SET version=2;", e)
            wrong_marker = fixture_dump(pg_bin, fixtures, "wrong-baseline", user, port, e)
            pg.query(pg_bin, user, port, "postgres",
                     "UPDATE schema_metadata SET version=1; ALTER TABLE accounts DROP COLUMN moderation_reason;", e)
            wrong_columns = fixture_dump(pg_bin, fixtures, "old-account-shape", user, port, e)
            pg.query(pg_bin, user, port, "postgres", "DROP TABLE account_credential_audit;", e)
            wrong_toc = fixture_dump(pg_bin, fixtures, "missing-audit", user, port, e)
        # From now on every preflight is fully offline: the ONLY temporary server is stopped.
        check(not (d / "source-cluster" / "cluster" / "postmaster.pid").exists(), "source test PG stopped before preflight")
        with socket.socket() as s:
            s.settimeout(1)
            check(s.connect_ex(("127.0.0.1", port)) != 0, "temporary dynamic loopback port closed")

        defaults = dict(store="postgres", bundle=good, pg_bin=pg_bin, target_root=target, new_name="NewDrill")

        def call(**kw):
            return pre.preflight(**{**defaults, **kw})

        def reject(label, code, **kw):
            try:
                call(**kw)
            except pre.Blocked as exc:
                check(exc.code in ((code,) if isinstance(code, str) else code),
                      f"{label}: {exc.code}")
                return
            except OSError:
                check(code == "LOCAL_ACCESS_OR_TOOL_ERROR", label)
                return
            raise AssertionError("unsafe acceptance: " + label)

        baseline_snapshot = snapshot(fixtures)
        report = call()
        check(report["status"] == "offline-candidate"
              and report["archiveChecksumVerified"] and report["archiveFullyDecoded"]
              and report["requiredV4CoreShapeVerified"] and report["baselineVersion"] == 1
              and report["batchReceiptTableShapeVerified"] and not report["batchReceiptHistoryCompletenessVerified"],
              "real custom archive hash + current V4 ledger table/PK + marker + full decoding, not history completeness")
        check(not any(report[k] for k in ("targetCreated", "databaseConnected", "restoreExecuted",
                                         "capacityVerified", "businessDataVerified", "authenticityVerified")),
              "no false restore/recovery/capacity/authenticity claims")
        check(not list(target.iterdir()) and snapshot(fixtures) == baseline_snapshot,
              "successful preflight leaves source bundles and target unchanged")

        reject("valid archive with wrong metadata version", "FRESHROOT_BASELINE_UNSUPPORTED", bundle=wrong_marker)
        reject("valid archive with old credential column shape", "FRESHROOT_SCHEMA_MISMATCH", bundle=wrong_columns)
        reject("valid archive missing current V4 audit TOC", "FRESHROOT_TOC_MISSING", bundle=wrong_toc)
        reject("pre-batch v1 archive missing durable receipt table", "FRESHROOT_TOC_MISSING", bundle=missing_receipt)
        reject("archive with ledger schema but omitted TABLE DATA", "FRESHROOT_TOC_MISSING",bundle=missing_receipt_data)
        reject("archive has same named receipt key on wrong column", "BATCH_RECEIPT_KEY_MISMATCH",bundle=wrong_receipt_key)
        reject("archive has incompatible receipt schema", "FRESHROOT_SCHEMA_MISMATCH",bundle=wrong_receipt_shape)
        reject("file store explicitly unsupported", "STORE_UNSUPPORTED", store="file")
        reject("relative bundle", "PATH_UNSAFE", bundle="relative")
        reject("bundle traversal", "PATH_UNSAFE", bundle=str(fixtures) + os.sep + ".." + os.sep + "fixtures")
        reject("target root overlaps backup", "TARGET_OVERLAP", target_root=good)
        reject("target root ancestor of backup", "TARGET_OVERLAP", target_root=d)
        reject("target name traversal", "TARGET_NAME_UNSAFE", new_name="../bad")
        reject("target name reserved device", "TARGET_NAME_UNSAFE", new_name="NUL")
        reject("target name absolute", "TARGET_NAME_UNSAFE", new_name=str(d / "escape"))
        reject("target name embedded separator", "TARGET_NAME_UNSAFE", new_name="other/child")
        reject("uncreated target parent rejected", "LOCAL_ACCESS_OR_TOOL_ERROR", target_root=d / "absent")
        if os.name == "nt":
            reject("UNC input rejected before access", "PATH_UNSAFE", bundle=r"\\localhost\never-read")
            reject("device path rejected before access", "PATH_UNSAFE", bundle=r"\\?\C:\never-read")
        occupied = pg.private_new(d / "occupied-parent")
        (occupied / "NewDrill").mkdir()
        reject("existing target directory refused", "TARGET_EXISTS", target_root=occupied)
        (occupied / "NewDrill").rmdir()
        (occupied / "NewDrill").write_text("fixture", encoding="ascii")
        reject("existing target file refused", "TARGET_EXISTS", target_root=occupied)
        (occupied / "NewDrill").unlink()
        (occupied / "PG_VERSION").write_text("17\n", encoding="ascii")
        reject("nonempty possible existing cluster refused", "TARGET_NOT_EMPTY", target_root=occupied)

        m = json.loads((good / "manifest.json").read_text(encoding="utf-8"))
        source_bytes = (good / pg.ARCHIVE).read_bytes()

        def synthetic(name, manifest=m, data=source_bytes, raw=None, include_archive=True):
            b = pg.private_new(fixtures / name)
            (b / "manifest.json").write_text(raw if raw is not None else json.dumps(manifest), encoding="utf-8")
            if include_archive:
                (b / pg.ARCHIVE).write_bytes(data)
            return b

        bad = bytearray(source_bytes)
        bad[-1] ^= 1
        reject("single-byte mutation rejected", "CHECKSUM_MISMATCH", bundle=synthetic("bad-hash", data=bad))
        reject("declared size wrong", "CHECKSUM_MISMATCH",
               bundle=synthetic("wrong-bytes", {**m, "bytes": m["bytes"] + 1}))
        forged = b"not a PostgreSQL custom archive"
        reject("forged manifest hash not accepted", "BUNDLE_FORMAT_UNSUPPORTED",
               bundle=synthetic("forged-text", {**m, "bytes": len(forged),
                                               "sha256": hashlib.sha256(forged).hexdigest()}, forged))
        truncated = source_bytes[:len(source_bytes) // 2]
        reject("truncated archive despite recomputed hash", ("ARCHIVE_TOOL_FAILED", "ARCHIVE_HEADER_INVALID"),
               bundle=synthetic("forged-truncated", {**m, "bytes": len(truncated),
                                                    "sha256": hashlib.sha256(truncated).hexdigest()}, truncated))
        # Corrupt only the account/receipt data stream, with a recomputed SHA.
        # TOC, entire schema (including actual receipt PK) and marker all still
        # decode: the full archive stream is indispensable.
        for marker, label in ((FIXTURE_SECRET,"account"),(RECEIPT_SECRET,"receipt-ledger")):
            damaged = None
            for i in range(len(source_bytes) - 2):
                if source_bytes[i] != 0x78 or (source_bytes[i] * 256 + source_bytes[i + 1]) % 31:
                    continue
                try:
                    dec = zlib.decompressobj()
                    decoded = dec.decompress(source_bytes[i:], 262144)
                except zlib.error:
                    continue
                if dec.eof and marker.encode("ascii") in decoded:
                    used = len(source_bytes[i:]) - len(dec.unused_data)
                    damaged = bytearray(source_bytes)
                    damaged[i + used - 1] ^= 1
                    break
            insist(damaged is not None,"could not locate only our synthetic compressed fixture data stream")
            bad_data = synthetic("corrupt-data-stream-"+label,{**m,"sha256":hashlib.sha256(damaged).hexdigest()},damaged)
            restore = pg.executable(pg_bin,"pg_restore")
            bad_path = str(bad_data / pg.ARCHIVE)
            toc = pre.run_tool([restore,"--list",bad_path],cap=pre.MAX_TOC)
            common=[restore,"--no-owner","--no-acl","--schema=public","--file=-"]
            pre.validate_toc(toc,pre.version_line(m["pg_dump"],"pg_dump"),
                             (report["sourceMajor"],999999),(report["targetToolMajor"],999999))
            pre.validate_schema(pre.run_tool([*common,"--schema-only",bad_path],cap=pre.MAX_SCHEMA))
            pre.validate_marker(pre.run_tool([*common,"--data-only","--table=schema_metadata",bad_path],cap=pre.MAX_MARKER))
            check(True,"tampered "+label+" stream still passes recomputed hash, TOC, schema and marker")
            reject("full stream decoder catches damaged synthetic "+label+" data stream","ARCHIVE_TOOL_FAILED",bundle=bad_data)
        reject("manifest wrong database format", "BUNDLE_FORMAT_UNSUPPORTED",
               bundle=synthetic("wrong-format", {**m, "format": "freshroot-file-v1"}))
        reject("manifest path cannot escape", "BUNDLE_FORMAT_UNSUPPORTED",
               bundle=synthetic("wrong-file", {**m, "file": "../outside"}))
        reject("manifest duplicate field rejected", "MANIFEST_INVALID",
               bundle=synthetic("dupe-key", raw=json.dumps(m)[:-1] + ',"bytes":' + str(m["bytes"]) + "}"))
        reject("manifest unknown field rejected", "MANIFEST_INVALID",
               bundle=synthetic("extra-key", {**m, "unexpected": "private"}))
        reject("manifest bytes boolean rejected", "MANIFEST_INVALID",
               bundle=synthetic("bool-bytes", {**m, "bytes": True}))
        reject("manifest UTC required", "MANIFEST_INVALID",
               bundle=synthetic("bad-utc", {**m, "utc": "2026-12-25T01:00:00+08:00"}))
        reject("manifest over limit", "MANIFEST_INVALID",
               bundle=synthetic("huge-manifest", raw=" " * (pre.MAX_MANIFEST + 1)))
        reject("manifest dump version not archive version", "VERSION_MISMATCH",
               bundle=synthetic("wrong-tool-major", {**m, "pg_dump": "pg_dump (PostgreSQL) 99.9"}))
        reject("incomplete backup refused", "BUNDLE_INCOMPLETE",
               bundle=synthetic("incomplete", include_archive=False))
        extra = synthetic("partially-published")
        (extra / "manifest.partial").write_text("fixture", encoding="ascii")
        reject("ambiguous partial backup refused", "BUNDLE_INCOMPLETE", bundle=extra)

        linked = synthetic("hardlinked", include_archive=False)
        outside = d / "synthetic-outside-archive"
        outside.write_bytes(source_bytes)
        os.link(outside, linked / pg.ARCHIVE)
        reject("hardlinked archive refused", "FILE_UNSAFE", bundle=linked)
        # No real file permissions changed. Both linked names are synthetic.
        (linked / pg.ARCHIVE).unlink()
        linkdir = fixtures / "linked-directory"
        try:
            if os.name == "nt":
                subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(linkdir), str(good)],
                               check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               creationflags=NOWINDOW)
            else:
                linkdir.symlink_to(good, target_is_directory=True)
            reject("linked bundle directory refused", "DIRECTORY_UNSAFE", bundle=linkdir)
        finally:
            if os.path.lexists(linkdir):
                if os.name == "nt":
                    linkdir.rmdir()
                else:
                    linkdir.unlink()
        shared = pg.private_new(d / "shared-synthetic-target")
        if os.name == "nt":
            subprocess.run(["icacls.exe", str(shared), "/grant:r", "*S-1-5-11:(OI)(CI)RX"],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           creationflags=NOWINDOW)
        else:
            shared.chmod(0o755)
        reject("nonprivate target ACL/mode refused", "ACL_UNSAFE", target_root=shared)
        shared_bundle = synthetic("shared-bundle")
        if os.name == "nt":
            subprocess.run(["icacls.exe", str(shared_bundle), "/grant:r", "*S-1-5-11:(OI)(CI)RX"],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           creationflags=NOWINDOW)
        else:
            shared_bundle.chmod(0o755)
        reject("nonprivate bundle ACL/mode refused", "ACL_UNSAFE", bundle=shared_bundle)
        shared_file = synthetic("shared-file")
        if os.name == "nt":
            subprocess.run(["icacls.exe", str(shared_file / pg.ARCHIVE), "/grant:r", "*S-1-5-11:R"],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           creationflags=NOWINDOW)
        else:
            (shared_file / pg.ARCHIVE).chmod(0o644)
        reject("nonprivate archive ACL/mode refused", "ACL_UNSAFE", bundle=shared_file)

        cmd = [sys.executable, "-I", "-B", str(Path(pre.__file__)), "--store", "postgres",
               "--pg-bin", str(pg_bin), "--target-root", str(target), "--new-name", "NewDrill"]
        cli = subprocess.run([*cmd, "--bundle", str(good)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             creationflags=NOWINDOW, timeout=30)
        denied = subprocess.run([*cmd, "--bundle", str(wrong_marker)], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, creationflags=NOWINDOW, timeout=30)
        check(cli.returncode == 0 and json.loads(cli.stdout)["status"] == "offline-candidate",
              "CLI exit 0 JSON on actual candidate")
        check(denied.returncode == 1 and json.loads(denied.stdout)["status"] == "blocked",
              "CLI exit 1 JSON on invalid schema version")
        for result in (cli, denied):
            output = (result.stdout + result.stderr).decode("utf-8", "replace")
            check(FIXTURE_SECRET not in output and RECEIPT_SECRET not in output and "fixture-only" not in output
                  and str(d) not in output and "COPY " not in output and m["sha256"] not in output,
                  "CLI report no SQL, rows, credential fixture, hash, or absolute data path")
        check(not list(target.iterdir()), "all attempts leave target parent empty")
        check(all(snapshot(fixtures)[k] == v for k, v in baseline_snapshot.items()),
              "all original generated archives and manifests retained byte-for-byte")
        check(outside.read_bytes() == source_bytes, "linked synthetic outside data untouched")
    check(not Path(tmp).exists(), "private temporary PG, credentials, test archives and target cleaned")
    print(f"PASS {count} checks; no real dataset accessed, no restore executed.")


if __name__ == "__main__":
    main()
