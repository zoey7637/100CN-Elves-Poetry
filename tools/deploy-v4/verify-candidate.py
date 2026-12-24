#!/usr/bin/env python3
"""Read-only release archive verification and optional Linux host preflight (no services started)."""
import argparse,hashlib,json,os,platform,re,stat,struct,subprocess,tarfile
from pathlib import Path,PurePosixPath
def valid(n):
    p=PurePosixPath(n)
    return bool(n) and not p.is_absolute() and "\\" not in n and ":" not in n and all(x not in ("",".","..") for x in n.split("/")) and p.as_posix()==n
def hash_stream(f):
    h=hashlib.sha256();count=0
    for b in iter(lambda:f.read(1024*1024),b""):h.update(b);count+=len(b)
    return h.hexdigest(),count
def verify(p):
    with tarfile.open(p,"r:gz") as t:
        members=t.getmembers();names=[x.name for x in members]
        if len(names)!=len(set(names)) or any(not valid(x.name) or not x.isfile() or x.mode&(stat.S_IWGRP|stat.S_IWOTH) for x in members):
            raise ValueError("Unexpected archive path/member/mode")
        if "CANDIDATE-MANIFEST.json" not in names:raise ValueError("Missing package manifest")
        manifest_member=t.getmember("CANDIDATE-MANIFEST.json")
        if manifest_member.size>2_000_000:raise ValueError("Oversized manifest")
        with t.extractfile(manifest_member) as f:m=json.load(f)
        files=m["files"];allow={x["path"] for x in files}
        if m["schema"]!="elf100-ubuntu-candidate/1" or len(allow)!=len(files) or allow|{"CANDIDATE-MANIFEST.json"}!=set(names):raise ValueError("Manifest coverage mismatch")
        if any(not valid(x) for x in allow):raise ValueError("Invalid path in manifest")
        for x in files:
            with t.extractfile(x["path"]) as f:digest,size=hash_stream(f)
            if (digest,size)!=(x["sha256"],x["bytes"]):raise ValueError("Content mismatch "+x["path"])
        required={"game/FreshRoot.dll","game/FreshRoot.runtimeconfig.json","game/FreshRoot.deps.json","game/Npgsql.dll",
                  "gm/GmWeb.dll","gm/GmWeb.runtimeconfig.json","gm/GmWeb.deps.json","gm/index.html","gm/PvfLib.dll",
                  "gm/Microsoft.Data.Sqlite.dll","gm/SQLitePCLRaw.core.dll",
                  "root-data/channel_info.etc","root-data/config.loopback.example.json","tools/backup-v4/pg_backup.py"}
        if not required<=allow:raise ValueError("Missing core runtime/deployment data")
        backup_scope=m["validation"].get("backupPreflight")
        if backup_scope=="receipt-aware-v4-static-tooling":
            added={"tools/backup-v4/restore_preflight.py","tools/backup-v4/RESTORE-PREFLIGHT.md",
                   "tools/backup-v4/verify_restore_preflight.py","GM-V4-OPERATIONS.md"}
            if not added<=allow:raise ValueError("Missing receipt-aware preflight/deployment tooling")
            with t.extractfile("tools/backup-v4/restore_preflight.py") as f:pre=f.read().decode("utf-8-sig")
            if not all(x in pre for x in ("gm_batch_item_receipts","BATCH_RECEIPT_KEY_MISMATCH","batchReceiptTableShapeVerified")):
                raise ValueError("Receipt-aware preflight tool is not the claimed version")
        elif backup_scope not in (None,"legacy-or-unavailable"):raise ValueError("Unknown backup preflight packaging scope")
        mode=m["publish"]["mode"]
        if mode not in ("linux-x64","portable"):raise ValueError("Unknown publish mode")
        target=".NETCoreApp,Version=v10.0"+("/linux-x64" if mode=="linux-x64" else "")
        for role,entry in (("game","FreshRoot"),("gm","GmWeb")):
            with t.extractfile(f"{role}/{entry}.deps.json") as f:d=json.load(f)
            if d["runtimeTarget"]["name"]!=target:raise ValueError("Wrong dependency target")
            with t.extractfile(f"{role}/{entry}.runtimeconfig.json") as f:r=json.load(f)["runtimeOptions"]["framework"]
            if r["name"]!="Microsoft.NETCore.App" or not r["version"].startswith("10."):raise ValueError("Wrong shared runtime")
        linux="gm/"+("libe_sqlite3.so" if mode=="linux-x64" else "runtimes/linux-x64/native/libe_sqlite3.so")
        with t.extractfile(linux) as f:e=f.read(64)
        if e[:6]!=b"\x7fELF\x02\x01" or struct.unpack_from("<H",e,18)[0]!=62:raise ValueError("Wrong SQLite ELF")
        with t.extractfile("root-data/config.loopback.example.json") as f:cfg=json.load(f)
        if cfg["publicAddress"]!="127.0.0.1" or cfg["database"]["host"]!="127.0.0.1" or cfg["database"]["password"]!="REPLACE_IN_PRIVATE_CONFIG":
            raise ValueError("Unsafe configuration template")
        if m["validation"]["ubuntuExecution"]!="BLOCKED" or m["validation"]["publicNetworkEnabled"] is not False:
            raise ValueError("Unproven or unsafe deployment claim")
    print("PASS",len(files),"artifact hashes, regular paths, framework target, x64 ELF, loopback template; source",m["sourceCommit"])
    return m
def private(p,uid,directory=False):
    p=Path(p)
    if not p.is_absolute() or p.is_symlink():raise ValueError("Use an absolute non-link private path")
    # Ensure existing ancestors from selected path up to root are not links; private leaf owner/mode is enforced.
    for x in [p,*p.parents]:
        if x.is_symlink():raise ValueError("Unexpected symlink ancestor")
        if x!=p:
            ancestor=x.stat()
            if ancestor.st_uid not in (uid,0) or ancestor.st_mode&(stat.S_IWGRP|stat.S_IWOTH):
                raise ValueError("Untrusted writable ancestor; choose a dedicated private path")

    s=p.stat()
    if s.st_uid!=uid or s.st_mode&0o077 or (not stat.S_ISDIR(s.st_mode) if directory else not stat.S_ISREG(s.st_mode)):
        raise ValueError("Wrong UID / non-private "+p.name)
    return p
def host_check(a):
    if platform.system()!="Linux" or platform.machine().lower() not in ("x86_64","amd64"):
        print("BLOCKED Ubuntu x64 runtime: current system is not Linux x64");return 2
    release=Path("/etc/os-release").read_text(encoding="utf8",errors="replace")
    if not re.search(r'^ID="?ubuntu"?$',release,re.M) or not re.search(r'^VERSION_ID="?24\.04"?$',release,re.M):
        print("BLOCKED requested Ubuntu 24.04 host not verified");return 2
    cp=subprocess.run([a.dotnet,"--list-runtimes"],capture_output=True,text=True,timeout=30)
    if cp.returncode or not re.search(r"^Microsoft\.NETCore\.App 10\.\d+\.\d+\s",cp.stdout,re.M):
        print("BLOCKED trusted local .NET 10 runtime not found");return 2
    if not all((a.server_root,a.ipc_dir,a.gm_key)):
        print("PASS Ubuntu x64 and shared runtime inventory; private UID/paths not checked");return 2
    uid=os.geteuid()
    if uid==0:raise ValueError("Run preflight as dedicated non-root service user")
    root=private(a.server_root,uid,True);ipc=private(a.ipc_dir,uid,True)
    if root==ipc:raise ValueError("Use a separate private IPC directory")
    for n in ("state","log"):private(root/n,uid,True)
    cfg=private(root/"config.json",uid);db=json.loads(cfg.read_text(encoding="utf8"))
    if db.get("publicAddress")!="127.0.0.1" or db.get("channelPort")!=7001 or db.get("gamePort")!=10019 or db.get("database",{}).get("host")!="127.0.0.1":
        raise ValueError("Use isolated loopback game and PG config")
    password=db.get("database",{}).get("password")
    if not isinstance(password,str) or not password or password=="REPLACE_IN_PRIVATE_CONFIG":raise ValueError("Private PG test config was not prepared")
    def token(p):
        value=private(p,uid).read_text(encoding="ascii").strip()
        if not re.fullmatch(r"[a-fA-F0-9]{64}",value):raise ValueError("Bad GM key format")
        return hashlib.sha256(bytes.fromhex(value)).digest()
    admin=token(a.gm_key)
    if a.operator_key and token(a.operator_key)==admin:raise ValueError("Admin and operator keys must differ")
    # These are preflight inputs. Two actual process UIDs, full socket mode, health and database restore still require live verification.
    print("PASS offline Ubuntu preflight runtime/UID/private dirs/loopback config/key format; not live UID/socket/PG or gameplay acceptance")
    return 0
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--archive",type=Path);p.add_argument("--check-host",action="store_true")
    p.add_argument("--dotnet",default="dotnet");p.add_argument("--server-root");p.add_argument("--ipc-dir");p.add_argument("--gm-key");p.add_argument("--operator-key")
    a=p.parse_args()
    if not(a.archive or a.check_host):p.error("Explicit archive or host check required")
    if a.archive:verify(a.archive)
    return host_check(a) if a.check_host else 0
if __name__=="__main__":raise SystemExit(main())
