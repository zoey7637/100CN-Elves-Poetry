from __future__ import annotations

"""Offline FreshRoot V4 restore preflight. Never connects to PostgreSQL or executes SQL."""
import argparse
import contextlib
import hashlib
from itertools import islice
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import threading
from datetime import datetime, timedelta

FORMAT = "freshroot-pg-backup-v1"
BASELINE = "serve100-postgresql-v1"
MANIFEST = "manifest.json"
ARCHIVE = "save.pgdump"
MAX_MANIFEST = 16384
MAX_TOC = 1024 * 1024
MAX_SCHEMA = 256 * 1024
MAX_MARKER = 16384
MAX_TOOL_TIME = 900
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
EXPECTED = {
    "schema_metadata": {"baseline": ("text", True), "version": ("integer", True)},
    "accounts": {
        "id": ("text", True), "created": ("bigint", True), "password_hash": ("text", False),
        "credential_revision": ("bigint", True), "banned": ("boolean", True),
        "moderation_reason": ("text", False), "moderation_changed_ms": ("bigint", False),
    },
    "characters": {
        "id": ("integer", True), "account_id": ("text", True), "slot": ("integer", True),
        "name": ("text", True), "state_json": ("text", True), "revision": ("bigint", True),
    },
    "settings": {"account_id": ("text", True), "kind": ("integer", True), "body": ("bytea", True)},
    "account_credential_audit": {
        "account_id": ("text", True), "revision": ("bigint", True), "banned": ("boolean", True),
        "reason": ("text", True), "changed_ms": ("bigint", True),
    },
    # Durable idempotency ledger MUST accompany the same inventory snapshot.
    # The historic baseline marker stays v1, so its presence alone cannot
    # differentiate a pre-batch archive.
    "gm_batch_item_receipts": {
        "request_id": ("uuid", True), "fingerprint": ("text", True),
        "result_json": ("text", True), "created_ms": ("bigint", True),
    },
}
TOC_REQUIRED = [
    *(f"{kind} public {table}" for table in EXPECTED for kind in ("TABLE", "TABLE DATA")),
    "SEQUENCE public characters_id_seq", "SEQUENCE SET public characters_id_seq",
    "CONSTRAINT public schema_metadata schema_metadata_pkey",
    "CONSTRAINT public accounts accounts_pkey",
    "CONSTRAINT public characters characters_pkey",
    "CONSTRAINT public characters characters_account_slot_key",
    "CONSTRAINT public settings settings_pkey",
    "CONSTRAINT public account_credential_audit account_credential_audit_pkey",
    "CONSTRAINT public gm_batch_item_receipts gm_batch_item_receipts_pkey",
    "INDEX public characters_name_key",
    "FK CONSTRAINT public characters characters_account_id_fkey",
    "FK CONSTRAINT public settings settings_account_id_fkey",
    "FK CONSTRAINT public account_credential_audit account_credential_audit_account_id_fkey",
]
WINDOWS_RESERVED = re.compile(r"(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?\Z")
NEW_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")
VERSION = re.compile(r"([1-9][0-9]{1,2})\.([0-9]{1,6})(?: \([^\r\n]{1,120}\))?\Z")


class Blocked(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def require(condition, code):
    if not condition:
        raise Blocked(code)


def version(value):
    require(isinstance(value, str), "VERSION_UNSUPPORTED")
    match = VERSION.fullmatch(value)
    require(match is not None, "VERSION_UNSUPPORTED")
    result = tuple(map(int, match.groups()[:2]))
    require(result[0] >= 10, "VERSION_UNSUPPORTED")
    return result


def version_line(value, name):
    prefix = f"{name} (PostgreSQL) "
    require(isinstance(value, str) and value.startswith(prefix), "VERSION_UNSUPPORTED")
    return version(value[len(prefix):])


def path_local(raw):
    raw = os.fspath(raw)
    # Explicit absolute local path; reject syntax which pathlib would normalize away.
    pieces = re.split(r"[\\/]" if os.name == "nt" else r"/", raw)
    p = Path(raw)
    require(p.is_absolute() and p.parent != p and not any(x in (".", "..") for x in pieces), "PATH_UNSAFE")
    if os.name == "nt":
        require(not raw.startswith(("\\\\", "//")) and re.fullmatch(r"[A-Za-z]:", p.drive) is not None,
                "PATH_UNSAFE")
        require(not any(":" in x or x.endswith((" ", ".")) or WINDOWS_RESERVED.fullmatch(x)
                        for x in pieces[1:] if x), "PATH_UNSAFE")
        import ctypes
        require(ctypes.windll.kernel32.GetDriveTypeW(str(p.anchor)) == 3, "PATH_NOT_LOCAL")
    elif sys.platform.startswith("linux"):
        # Ubuntu local filesystems only; do not infer safety for remote/FUSE mounts.
        def unescape(s):
            return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)
        mounts = []
        for line in Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines():
            left, right = line.split(" - ", 1)
            mount = Path(unescape(left.split()[4]))
            if p == mount or mount in p.parents:
                mounts.append((len(mount.parts), right.split()[0]))
        require(bool(mounts), "PATH_NOT_LOCAL")
        require(max(mounts)[1] in {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "tmpfs",
                                  "ramfs", "overlay"}, "PATH_NOT_LOCAL")
    else:
        raise Blocked("PLATFORM_UNSUPPORTED")
    return p


def no_link(info):
    return (not stat.S_ISLNK(info.st_mode)
            and not getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def directory(path):
    for p in (*reversed(path.parents), path):
        s = p.lstat()
        require(no_link(s) and stat.S_ISDIR(s.st_mode), "DIRECTORY_UNSAFE")
        if os.name != "nt":
            # Reject writable ancestors controlled by another user; root-owned sticky
            # temporary parents are acceptable because they cannot rename our entries.
            require(s.st_uid in (0, os.geteuid()) and
                    (not s.st_mode & 0o022 or (s.st_mode & stat.S_ISVTX and s.st_uid == 0)),
                    "DIRECTORY_UNSAFE")
    return path.lstat()


def identity(s):
    return s.st_dev, s.st_ino


def stamp(s):
    return identity(s), s.st_size, s.st_mtime_ns, s.st_nlink


def windows_private(path):
    """Allow only current SID, SYSTEM and local Administrators (including inherited grants).
    Allow OWNER RIGHTS only after the owner is verified.
    Fail closed on NULL DACL, other owner or unknown ACE variants. No ACL changes.
    """
    import ctypes as c
    from ctypes import wintypes as w
    adv = c.WinDLL("advapi32", use_last_error=True)
    k = c.WinDLL("kernel32", use_last_error=True)
    ptr = c.c_void_p

    def bind(dll, name, restype, *args):
        f = getattr(dll, name)
        f.restype = restype
        f.argtypes = list(args)
        return f

    local_free = bind(k, "LocalFree", ptr, ptr)
    close = bind(k, "CloseHandle", w.BOOL, w.HANDLE)
    current_process = bind(k, "GetCurrentProcess", w.HANDLE)
    open_token = bind(adv, "OpenProcessToken", w.BOOL, w.HANDLE, w.DWORD, c.POINTER(w.HANDLE))
    token_info = bind(adv, "GetTokenInformation", w.BOOL, w.HANDLE, c.c_int, ptr, w.DWORD, c.POINTER(w.DWORD))
    sid_string = bind(adv, "ConvertSidToStringSidW", w.BOOL, ptr, c.POINTER(ptr))
    get_security = bind(adv, "GetNamedSecurityInfoW", w.DWORD, w.LPWSTR, c.c_int, w.DWORD,
                        c.POINTER(ptr), c.POINTER(ptr), c.POINTER(ptr), c.POINTER(ptr), c.POINTER(ptr))
    acl_info = bind(adv, "GetAclInformation", w.BOOL, ptr, ptr, w.DWORD, c.c_int)
    get_ace = bind(adv, "GetAce", w.BOOL, ptr, w.DWORD, c.POINTER(ptr))

    def sid(address):
        out = ptr()
        require(address and sid_string(address, c.byref(out)), "ACL_UNSAFE")
        try:
            return c.wstring_at(out)
        finally:
            local_free(out)

    token = w.HANDLE()
    require(open_token(current_process(), 0x0008, c.byref(token)), "ACL_UNSAFE")
    try:
        needed = w.DWORD()
        token_info(token, 1, None, 0, c.byref(needed))
        require(0 < needed.value <= 65536, "ACL_UNSAFE")
        buf = c.create_string_buffer(needed.value)
        require(token_info(token, 1, buf, len(buf), c.byref(needed)), "ACL_UNSAFE")
        allowed = {sid(c.cast(buf, c.POINTER(ptr))[0]), "S-1-5-18", "S-1-5-32-544"}
    finally:
        close(token)

    owner, dacl, sd = ptr(), ptr(), ptr()
    require(get_security(str(path), 1, 0x0001 | 0x0004, c.byref(owner), None,
                         c.byref(dacl), None, c.byref(sd)) == 0, "ACL_UNSAFE")
    try:
        require(sid(owner) in allowed and bool(dacl), "ACL_UNSAFE")
        info = (w.DWORD * 3)()
        require(acl_info(dacl, info, c.sizeof(info), 2) and info[0] <= 4096, "ACL_UNSAFE")
        for i in range(info[0]):
            ace = ptr()
            require(get_ace(dacl, i, c.byref(ace)), "ACL_UNSAFE")
            typ, flags, size = struct.unpack("<BBH", c.string_at(ace, 4))
            # Simple allow/deny ACE only; inherited allow applies to future children too.
            require(typ in (0, 1) and size >= 16, "ACL_UNSAFE")
            if typ == 0:
                account = sid(ace.value + 8)
                require(account in allowed or account == "S-1-3-4" or (account == "S-1-3-0" and flags & 0x08), "ACL_UNSAFE")
    finally:
        local_free(sd)


def private(path, s):
    if os.name == "nt":
        windows_private(path)
    else:
        require(s.st_uid == os.geteuid() and not s.st_mode & 0o077, "ACL_UNSAFE")


def private_dir(path):
    s = directory(path)
    private(path, s)
    return s


def checked_file(path):
    s = path.lstat()
    require(no_link(s) and stat.S_ISREG(s.st_mode) and s.st_nlink == 1, "FILE_UNSAFE")
    private(path, s)
    return s


@contextlib.contextmanager
def reader(path):
    before = checked_file(path)
    if os.name == "nt":
        import ctypes as c
        from ctypes import wintypes as w
        import msvcrt
        k = c.WinDLL("kernel32", use_last_error=True)
        create = k.CreateFileW
        create.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, c.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
        create.restype = w.HANDLE
        close = k.CloseHandle
        close.argtypes = [w.HANDLE]
        close.restype = w.BOOL
        final_name = k.GetFinalPathNameByHandleW
        final_name.argtypes = [w.HANDLE, w.LPWSTR, w.DWORD, w.DWORD]
        final_name.restype = w.DWORD
        # Hold read-only handle with FILE_SHARE_READ only, deny new writers/deletes.
        handle = create(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
        require(handle not in (None, c.c_void_p(-1).value), "FILE_UNSAFE")
        try:
            name = c.create_unicode_buffer(32768)
            length = final_name(handle, name, len(name), 0)
            require(0 < length < len(name), "FILE_UNSAFE")
            actual = name.value
            if actual.startswith("\\\\?\\"):
                actual = actual[4:]
            require(os.path.normcase(actual) == os.path.normcase(str(path)), "FILE_UNSAFE")
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except Exception:
            close(handle)
            raise
    else:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        require(no_link(s) and stat.S_ISREG(s.st_mode) and stamp(s) == stamp(before), "FILE_CHANGED")
        yield f, s
        require(stamp(os.fstat(f.fileno())) == stamp(s) and stamp(checked_file(path)) == stamp(s),
                "FILE_CHANGED")


def strict_object(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, "MANIFEST_INVALID")
        obj[key] = value
    return obj


def manifest(raw):
    try:
        m = json.loads(raw.decode("utf-8"), object_pairs_hook=strict_object)
        require(isinstance(m, dict) and set(m) == {"format", "file", "bytes", "sha256", "utc", "pg_dump"},
                "MANIFEST_INVALID")
        require(m["format"] == FORMAT and m["file"] == ARCHIVE, "BUNDLE_FORMAT_UNSUPPORTED")
        require(type(m["bytes"]) is int and 0 < m["bytes"] < 2**63
                and isinstance(m["sha256"], str) and re.fullmatch("[0-9a-f]{64}", m["sha256"]) is not None,
                "MANIFEST_INVALID")
        require(isinstance(m["utc"], str) and re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)",
            m["utc"]) is not None, "MANIFEST_INVALID")
        dt = datetime.fromisoformat(m["utc"].replace("Z", "+00:00"))
        require(dt.utcoffset() == timedelta(0), "MANIFEST_INVALID")
        ver = version_line(m["pg_dump"], "pg_dump")
        return m, ver
    except Blocked:
        raise
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise Blocked("MANIFEST_INVALID") from None


def checksum(f):
    f.seek(0)
    h = hashlib.sha256()
    for chunk in iter(lambda: f.read(1024 * 1024), b""):
        h.update(chunk)
    return h.hexdigest()


def tool(pg, name):
    p = pg / (name + (".exe" if os.name == "nt" else ""))
    # The installer directory/tools are explicit trusted local inputs, not taken from a manifest.
    s = p.lstat()
    require(no_link(s) and stat.S_ISREG(s.st_mode), "TOOL_UNSAFE")
    return str(p)


def run_tool(args, *, cap=0, timeout=MAX_TOOL_TIME):
    # No live connection, no credentials, no stderr/stdout rows in the output report.
    environment = {k: v for k, v in os.environ.items() if not k.upper().startswith("PG")}
    environment.update(LC_ALL="C", LANG="C")
    with subprocess.Popen(args, env=environment, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE if cap else subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW) as p:
        data = bytearray()
        over = []
        worker = None
        if cap:
            def read():
                while True:
                    chunk = p.stdout.read(16384)
                    if not chunk:
                        break
                    if len(data) + len(chunk) > cap:
                        over.append(True)
                        try:
                            p.kill()
                        except ProcessLookupError:
                            pass
                        break
                    data.extend(chunk)
            worker = threading.Thread(target=read, daemon=True)
            worker.start()
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            if worker:
                worker.join()
            raise Blocked("TOOL_TIMEOUT") from None
        if worker:
            worker.join()
        require(not over, "TOOL_OUTPUT_LIMIT")
        require(p.returncode == 0, "ARCHIVE_TOOL_FAILED")
        try:
            return bytes(data).decode("utf-8").replace("\r\n", "\n")
        except UnicodeError:
            raise Blocked("TOOL_OUTPUT_INVALID") from None


def header(toc, name):
    matches = re.findall(r"^;\s+" + re.escape(name) + r": ([^\n]+)$", toc, re.MULTILINE)
    require(len(matches) == 1, "ARCHIVE_HEADER_INVALID")
    return matches[0]


def validate_toc(toc, dump_ver, restore_ver, target_ver):
    require(header(toc, "Format") == "CUSTOM", "BUNDLE_FORMAT_UNSUPPORTED")
    source = version(header(toc, "Dumped from database version"))
    archived = version(header(toc, "Dumped by pg_dump version"))
    require(archived == dump_ver and source[0] == archived[0] == restore_ver[0] == target_ver[0]
            and restore_ver >= archived and target_ver >= source, "VERSION_MISMATCH")
    entries = re.findall(r"^\d+; \d+ \d+ (.+)$", toc, re.MULTILINE)
    for entry in TOC_REQUIRED:
        # Owner may differ; verify object declaration and type, not account/owner names.
        require(sum(x.startswith(entry + " ") for x in entries) == 1, "FRESHROOT_TOC_MISSING")
    return source


def validate_schema(sql):
    for table, required in EXPECTED.items():
        found = re.findall(r"^CREATE TABLE public\." + re.escape(table) + r" \(\n(.*?)^\);$",
                           sql, re.MULTILINE | re.DOTALL)
        require(len(found) == 1, "FRESHROOT_SCHEMA_MISMATCH")
        lines = found[0].splitlines()
        for column, (typ, not_null) in required.items():
            matches = [line.strip().rstrip(",") for line in lines
                       if re.match(r"^\s*" + re.escape(column) + r"\s+", line)]
            require(len(matches) == 1 and re.match(r"^" + column + " " + typ + r"(?:\s|$)", matches[0])
                    is not None and (" NOT NULL" in matches[0]) == not_null, "FRESHROOT_SCHEMA_MISMATCH")
    # Current V4 credential revision default and check, and banned default ensure old
    # pre-credential archives are not silently reported as current V4 candidates.
    accounts = re.search(r"^CREATE TABLE public\.accounts \(\n(.*?)^\);$", sql,
                         re.MULTILINE | re.DOTALL).group(1)
    require("credential_revision bigint DEFAULT 1 NOT NULL" in accounts
            and "banned boolean DEFAULT false NOT NULL" in accounts
            and re.search(r"CHECK\s*\(\s*\(\s*credential_revision\s*>\s*0\s*\)\s*\)", accounts),
            "FRESHROOT_SCHEMA_MISMATCH")
    # A TOC constraint name by itself could point at the wrong column. Verify
    # the actual primary-key definition, not just presence of table or name.
    receipt_key=re.findall(
        r"^ALTER TABLE ONLY public\.gm_batch_item_receipts\s*\n?\s*ADD CONSTRAINT "
        r"gm_batch_item_receipts_pkey PRIMARY KEY \(request_id\);$",
        sql,re.MULTILINE)
    require(len(receipt_key)==1,"BATCH_RECEIPT_KEY_MISMATCH")


def validate_marker(sql):
    blocks = re.findall(r"^COPY public\.schema_metadata \(baseline, version\) FROM stdin;\n"
                        r"(.*?)^\\\.$", sql, re.MULTILINE | re.DOTALL)
    require(blocks == [BASELINE + "\t1\n"], "FRESHROOT_BASELINE_UNSUPPORTED")


def disjoint(a, b):
    try:
        both = os.path.normcase(os.path.commonpath((a, b)))
    except ValueError:  # different fixed volumes
        return True
    return both not in (os.path.normcase(str(a)), os.path.normcase(str(b)))


def destination(root, name, bundle, pg):
    require(isinstance(name, str) and NEW_NAME.fullmatch(name) is not None
            and not WINDOWS_RESERVED.fullmatch(name), "TARGET_NAME_UNSAFE")
    require(disjoint(root, bundle) and disjoint(root, pg), "TARGET_OVERLAP")
    s = private_dir(root)
    try:
        (root / name).lstat()
    except FileNotFoundError:
        pass
    else:
        raise Blocked("TARGET_EXISTS")
    # A dedicated empty drill parent, no existing game save/cluster/previous restore.
    with os.scandir(root) as items:
        require(next(items, None) is None, "TARGET_NOT_EMPTY")
    return identity(s)


def preflight(*, store, bundle, pg_bin, target_root, new_name):
    require(store == "postgres", "STORE_UNSUPPORTED")
    bundle = path_local(bundle)
    pg = path_local(pg_bin)
    root = path_local(target_root)
    before_target = destination(root, new_name, bundle, pg)
    directory(pg)
    before_bundle = private_dir(bundle)
    with os.scandir(bundle) as entries:
        names = {x.name for x in islice(entries, 3)}
    require(names == {ARCHIVE, MANIFEST}, "BUNDLE_INCOMPLETE")
    restore = tool(pg, "pg_restore")
    postgres = tool(pg, "postgres")
    restore_ver = version_line(run_tool([restore, "--version"], cap=1024, timeout=15).strip(), "pg_restore")
    target_ver = version_line(run_tool([postgres, "--version"], cap=1024, timeout=15).strip(), "postgres")
    require(restore_ver[0] == target_ver[0], "VERSION_MISMATCH")
    for name in ("initdb", "createdb", "pg_ctl", "psql"):
        local = version_line(run_tool([tool(pg, name), "--version"], cap=1024, timeout=15).strip(), name)
        require(local[0] == target_ver[0], "VERSION_MISMATCH")
    path = bundle / ARCHIVE
    with reader(bundle / MANIFEST) as (mf, ms), reader(path) as (archive, ars):
        require(0 < ms.st_size <= MAX_MANIFEST, "MANIFEST_INVALID")
        raw = mf.read(MAX_MANIFEST + 1)
        require(len(raw) == ms.st_size, "FILE_CHANGED")
        m, dump_ver = manifest(raw)
        require(ars.st_size == m["bytes"] and checksum(archive) == m["sha256"], "CHECKSUM_MISMATCH")
        archive.seek(0)
        require(archive.read(5) == b"PGDMP", "BUNDLE_FORMAT_UNSUPPORTED")
        # Commands generate only text or discard it. No --dbname, host, service, SQL
        # execution, output to any user path, target creation or real restore.
        toc = run_tool([restore, "--list", str(path)], cap=MAX_TOC)
        source_ver = validate_toc(toc, dump_ver, restore_ver, target_ver)
        common = [restore, "--no-owner", "--no-acl", "--schema=public", "--file=-"]
        # Full public schema text (no table data) is required so post-data
        # constraint definitions, including the actual receipt PK, are present.
        schema = run_tool([*common, "--schema-only", str(path)], cap=MAX_SCHEMA)
        validate_schema(schema)
        marker = run_tool([*common, "--data-only", "--table=schema_metadata", str(path)], cap=MAX_MARKER)
        validate_marker(marker)
        run_tool([restore, "--no-owner", "--no-acl", "--file=" + os.devnull, str(path)])
        require(checksum(archive) == m["sha256"], "FILE_CHANGED")
        mf.seek(0)
        require(mf.read(MAX_MANIFEST + 1) == raw, "FILE_CHANGED")
        require(identity(private_dir(bundle)) == identity(before_bundle), "DIRECTORY_CHANGED")
        require(destination(root, new_name, bundle, pg) == before_target, "DIRECTORY_CHANGED")
    return {
        "status": "offline-candidate", "store": "postgres", "archiveChecksumVerified": True,
        "archiveFullyDecoded": True, "requiredV4CoreShapeVerified": True, "baselineVersion": 1,
        "batchReceiptTableShapeVerified": True, "batchReceiptHistoryCompletenessVerified": False,
        "sourceMajor": source_ver[0], "targetToolMajor": target_ver[0],
        "targetAppearedEmptyAndIsolated": True, "targetCreated": False,
        "databaseConnected": False, "restoreExecuted": False, "capacityVerified": False,
        "businessDataVerified": False, "authenticityVerified": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", choices=("postgres", "file"), required=True)
    parser.add_argument("--pg-bin", required=True, help="explicit trusted local PostgreSQL bin")
    parser.add_argument("--bundle", required=True, help="explicit local completed backup directory")
    parser.add_argument("--target-root", required=True, help="existing private EMPTY dedicated drill parent")
    parser.add_argument("--new-name", required=True, help="one unused literal child name, never created here")
    args = parser.parse_args()
    try:
        result = preflight(store=args.store, bundle=args.bundle, pg_bin=args.pg_bin,
                           target_root=args.target_root, new_name=args.new_name)
    except Blocked as exc:
        print(json.dumps({"status": "blocked", "reason": exc.code, "targetCreated": False,
                          "databaseConnected": False, "restoreExecuted": False}, separators=(",", ":")))
        return 1
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        # No absolute paths, SQL, credentials, dump rows or raw utility diagnostics.
        print('{"status":"blocked","reason":"LOCAL_ACCESS_OR_TOOL_ERROR","targetCreated":false,'
              '"databaseConnected":false,"restoreExecuted":false}')
        return 1
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
