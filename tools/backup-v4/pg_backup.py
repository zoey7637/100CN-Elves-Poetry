"""Local-only FreshRoot PostgreSQL backup and recovery drill. Python 3.10+."""
import argparse, contextlib, hashlib, json, os, re, secrets, socket, stat, subprocess, sys, uuid
from datetime import datetime, timezone
from pathlib import Path

FORMAT = "freshroot-pg-backup-v1"
IDENT = re.compile(r"[A-Za-z_][A-Za-z_0-9]{0,62}\Z")
ARCHIVE = "save.pgdump"
EMPTY = getattr(subprocess, "CREATE_NO_WINDOW", 0)

def fail(msg):
    raise ValueError(msg)

def private_new(path):
    path = Path(path).absolute()
    path.mkdir(mode=0o700, parents=False, exist_ok=False)
    return path

def executable(pg_bin, name):
    p = Path(pg_bin).resolve(strict=True) / (name + (".exe" if os.name == "nt" else ""))
    if not p.is_file(): fail("Missing PostgreSQL utility: "+name)
    return str(p)

def env(passfile=None):
    v = {k: val for k, val in os.environ.items() if not k.upper().startswith("PG")}
    v.update(PGCONNECT_TIMEOUT="8",PGAPPNAME="freshroot_backup_v4", PGCLIENTENCODING="UTF8")
    if passfile:
        p=Path(passfile).resolve(strict=True)
        if not p.is_file(): fail("Passfile must be a regular file")
        if os.name!="nt" and p.stat().st_mode & 0o077: fail("Passfile permissions must be 0600")
        v["PGPASSFILE"]=str(p)
    return v

def run(args, *, e=None, stdin=None, output=False, timeout=900):
    # Capture only in memory. Never report passwords, raw rows or SQL on failure.
    cp=subprocess.run(list(map(str,args)),input=stdin,env=e or env(),stdout=subprocess.PIPE if output else subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                      timeout=timeout,creationflags=EMPTY)
    if cp.returncode: raise RuntimeError(f"{Path(args[0]).stem} failed (exit {cp.returncode}); check local permissions, tool versions and configuration")
    return cp.stdout.decode("utf-8","replace").strip() if output else None

def ident(s):
    if not IDENT.fullmatch(s): fail("Use a plain PostgreSQL identifier (not a DSN)")
    return s

def port(n):
    n=int(n)
    if not 1<=n<=65535: fail("Invalid port")
    return n

def conn(user, n):
    return ["--host=127.0.0.1",f"--port={port(n)}","--username="+ident(user),"--no-password"]

def query(pg, user, n, db, sql, e):
    return run([executable(pg,"psql"),*conn(user,n),"--dbname="+ident(db),"-X","-qAt","-v","ON_ERROR_STOP=1"],
               e=e,stdin=sql.encode("utf-8"),output=True)

def check_schema(pg,user,n,db,e):
    v=query(pg,user,n,db,"SELECT version FROM public.schema_metadata WHERE baseline='serve100-postgresql-v1';",e)
    if v!="1": fail("Not a recognized FreshRoot v1 save: no data changed")
    v=query(pg,user,n,db,"SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE' AND table_name IN ('accounts','characters','settings');",e)
    if v!="3": fail("Missing required FreshRoot save tables")

def digest(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""):h.update(block)
    return h.hexdigest()

def verify(pg,bundle,manifest_name="manifest.json"):
    b=Path(bundle).resolve(strict=True)
    path=b/ARCHIVE; mf=b/manifest_name
    if path.is_symlink() or mf.is_symlink() or not path.is_file() or not mf.is_file():fail("Incomplete or linked backup")
    if mf.stat().st_size>16384: fail("Invalid manifest length")
    m=json.loads(mf.read_text(encoding="utf-8"))
    if m.get("format")!=FORMAT or m.get("file")!=ARCHIVE:fail("Unsupported backup format")
    if path.stat().st_size != m.get("bytes") or digest(path)!=m.get("sha256"): fail("Archive length or SHA-256 mismatch")
    # Parse archived contents and decompress the full (data and schema) stream, without executing it.
    run([executable(pg,"pg_restore"),"--list",path])
    run([executable(pg,"pg_restore"),"--no-owner","--no-acl","--file="+os.devnull,path])
    return path

def backup(pg, user, n, db, passfile, dest):
    # No implicit database, endpoint or password. Always one loopback database and a new directory.
    e=env(passfile)
    check_schema(pg,user,n,db,e)
    dest=private_new(dest)
    tmp=dest/(ARCHIVE+".incomplete")
    run([executable(pg,"pg_dump"),*conn(user,n),"--dbname="+ident(db),"--format=c","--no-owner","--no-acl",
         "--lock-wait-timeout=15s","--file="+str(tmp)],e=e)
    archive=dest/ARCHIVE;tmp.rename(archive)
    m=dict(format=FORMAT,file=ARCHIVE,bytes=archive.stat().st_size,sha256=digest(archive),
           utc=datetime.now(timezone.utc).isoformat(),pg_dump=run([executable(pg,"pg_dump"),"--version"],output=True))
    # Creating the final manifest marks the artifact complete. Partial runs stay separate from all earlier bundles.
    mf=dest/"manifest.partial";mf.write_text(json.dumps(m,indent=2)+"\n",encoding="utf-8")
    verify(pg,dest,"manifest.partial")
    mf.rename(dest/"manifest.json")
    print("PASS logical backup and full archive verification:",dest)
    return dest

def new_port():
    with socket.socket() as s: s.bind(("127.0.0.1",0)); return s.getsockname()[1]

@contextlib.contextmanager
def fresh_cluster(pg,root):
    root=private_new(root)
    # Both the database and credentials are test-private; never start, stop or connect to an unrelated cluster.
    cluster=root/"cluster"; user="elfdrill"; n=new_port(); pwd=secrets.token_hex(24)
    init_pw=root/"init.pass";pf=root/"drill.pgpass"
    init_pw.write_text(pwd+"\n",encoding="ascii");pf.write_text(f"127.0.0.1:{n}:*:{user}:{pwd}\n",encoding="ascii")
    if os.name!="nt":
        os.chmod(init_pw,0o600);os.chmod(pf,0o600)
    e=env(pf)
    try:
        run([executable(pg,"initdb"),"-D",cluster,"-U",user,"--pwfile",init_pw,
             "--auth=scram-sha-256","--encoding=UTF8","--no-locale"],e=e)
    finally:init_pw.unlink(missing_ok=True)
    ctl=[executable(pg,"pg_ctl"),"-D",cluster,"-w","-t","45"]
    tag="elf_backup_"+uuid.uuid4().hex
    options=f"-h 127.0.0.1 -p {n} -c cluster_name={tag}"
    if os.name!="nt":
        # Keep Unix sockets inside this fresh private directory as well.
        if "'" in str(root): fail("Choose a drill directory without single quotes")
        options+=f" -k '{root}'"
    try:
        run(ctl+["-l",root/"postgres.log","-o",options,"start"],e=e,timeout=60)
        # Match random cluster identity and port before issuing SQL. Even a port collision cannot target an old server.
        got=query(pg,user,n,"postgres","SHOW cluster_name;",e)
        if got!=tag:fail("Cluster identity mismatch")
        yield user,n,pf,e
    finally:
        if (cluster/"postmaster.pid").exists():
            run(ctl+["-m","fast","stop"],e=e,timeout=60)

def restore_drill(pg,bundle,dest,extra_check=None):
    archive=verify(pg,bundle)  # Fail before creating a database or starting a service on invalid input.
    with fresh_cluster(pg,dest) as (user,n,pf,e):
        db="elf_restored"
        run([executable(pg,"createdb"),*conn(user,n),"--template=template0",db],e=e)
        run([executable(pg,"pg_restore"),*conn(user,n),"--dbname="+db,"--no-owner","--no-acl",
             "--single-transaction","--exit-on-error",archive],e=e)
        check_schema(pg,user,n,db,e)
        counts=query(pg,user,n,db,"SELECT (SELECT count(*) FROM public.accounts),(SELECT count(*) FROM public.characters),(SELECT count(*) FROM public.settings);",e)
        orphans=query(pg,user,n,db,"SELECT count(*) FROM public.characters c LEFT JOIN public.accounts a ON a.id=c.account_id WHERE a.id IS NULL;",e)
        if orphans!="0":fail("Restored orphaned character references found")
        if extra_check: extra_check(pg,user,n,db,e)
    print("PASS restored into a new private cluster, then stopped; accounts|characters|settings:",counts)
    print("Retained drill directory (contains private data and credentials):",Path(dest).absolute())

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--pg-bin",required=True,help="trusted installed PostgreSQL bin directory")
    sp=p.add_subparsers(dest="action",required=True)
    a=sp.add_parser("backup");a.add_argument("--port",type=int,required=True);a.add_argument("--database",required=True)
    a.add_argument("--user",required=True);a.add_argument("--passfile",required=True)
    m=a.add_mutually_exclusive_group(required=True);m.add_argument("--out",help="must not exist");m.add_argument("--out-root",help="existing private parent; create a unique timestamped bundle")
    a=sp.add_parser("verify");a.add_argument("--bundle",required=True)
    a=sp.add_parser("restore-drill");a.add_argument("--bundle",required=True);a.add_argument("--new-dir",required=True,help="must not exist; creates and stops a new local PostgreSQL cluster")
    a=p.parse_args()
    if a.action=="backup":
        dest=a.out or (Path(a.out_root).resolve(strict=True)/("elf-"+datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+uuid.uuid4().hex[:8]))
        backup(a.pg_bin,a.user,a.port,a.database,a.passfile,dest)
    elif a.action=="verify": verify(a.pg_bin,a.bundle); print("PASS local checksum and full archive read")
    else: restore_drill(a.pg_bin,a.bundle,a.new_dir)

if __name__=="__main__":
    try:main()
    except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired) as e:
        print("ERROR:",e,file=sys.stderr);sys.exit(1)
