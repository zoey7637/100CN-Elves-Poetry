from pathlib import Path
import argparse,os,secrets,socket,subprocess as sp,tempfile
parser=argparse.ArgumentParser(description="100 Party/Relay Boundary V4: freshly initialized local PostgreSQL; never attach to an existing database")
parser.add_argument("--dotnet",required=True,type=Path)
parser.add_argument("--pg-bin",required=True,type=Path)
parser.add_argument("--work-dir",required=True,type=Path)
args=parser.parse_args()
work=Path(__file__).resolve().parents[2]
pg=args.pg_bin.resolve(strict=True);dot=args.dotnet.resolve(strict=True)
log=args.work_dir.resolve()
if any(log==p or log.is_relative_to(p) for p in (work/"src",work/"Launcher",work/"GmWeb",work/"tools")):
    raise SystemExit("Choose a separate verification directory, not a source directory")
dll=work/"tools"/"verify-party-relay-boundary-v4.tests"/"bin"/"Release"/"net10.0"/"VerifyPartyRelayBoundaryV4.dll"
if not dll.is_file():raise SystemExit("Build VerifyPartyRelayBoundaryV4 Release first.")
log.mkdir(parents=True,exist_ok=True)
d=Path(tempfile.mkdtemp(prefix="party-relay-boundary-pg-run-",dir=log))
cluster=d/"pg"; pw=d/"pg.pass"; password=secrets.token_hex(24)
pw.write_text(password+chr(10),encoding="ascii")
with socket.socket() as s:
    s.bind(("127.0.0.1",0));port=s.getsockname()[1]
if port in (5051,5052,5432,7001,10019,10068,20181) or 20000<=port<=20017:raise RuntimeError("reserved port")
env={**os.environ,"PATH":str(pg)+os.pathsep+str(dot.parent)+os.pathsep+os.environ["PATH"],"DOTNET_ROOT":str(dot.parent),
     "TEMP":str(d),"TMP":str(d),"TMPDIR":str(d),"ELF_STORE":"file",
     "FRESHROOT_CREDENTIAL_TEST_PG_PORT":str(port),"FRESHROOT_CREDENTIAL_TEST_PG_USER":"credcheck","FRESHROOT_CREDENTIAL_TEST_PG_PASSWORD":password,
     "FRESHROOT_TEST_DB_HOST":"127.0.0.1","FRESHROOT_TEST_DB_PORT":str(port),"FRESHROOT_TEST_DB_USER":"credcheck",
     "FRESHROOT_TEST_DB_PASSWORD":password,"FRESHROOT_TEST_DB_MAINTENANCE":"postgres"}
for k in ("PVF_PATH","THIRD_SNAPSHOT","FOURTH_SNAPSHOT","FIFTH_SNAPSHOT","SIX_SNAPSHOT","NINE_SNAPSHOT","TEN_SNAPSHOT",
          "CREDENTIALS_DIRECTORY","ELF_TLS_DIR"):env.pop(k,None)
def run(cmd,label,timeout=180):
    with (d/(label+".stdout")).open("wb") as f:
        return sp.run(list(map(str,cmd)),env=env,cwd=work,stdout=f,stderr=sp.STDOUT,
             timeout=timeout,creationflags=sp.CREATE_NO_WINDOW).returncode
def require(cmd,label,timeout=180):
    rc=run(cmd,label,timeout)
    if rc:raise RuntimeError(f"{label} failed ({rc}); see {d/(label+'.stdout')}")
    print("PASS",label,flush=True)
ctl=[pg/"pg_ctl.exe","-D",cluster,"-w","-t","45"]
try:
    require([pg/"initdb.exe","-D",cluster,"-U","credcheck","--pwfile",pw,"--auth=scram-sha-256","--no-locale","--encoding=UTF8","--no-sync"],"initdb")
    pw.unlink()
    require(ctl+["-l",d/"pg.stdout","-o",f"-p {port} -h 127.0.0.1","start"],"start-pg")
    require([dot,work/"tools"/"verify-party-relay-boundary-v4.tests"/"bin"/"Release"/"net10.0"/"VerifyPartyRelayBoundaryV4.dll","--pg"],"party-relay-file-and-pg",240)
finally:
    pw.unlink(missing_ok=True)
    if cluster.exists() and run([pg/"pg_ctl.exe","-D",cluster,"status"],"pg-status-before-stop")==0:
        require(ctl+["-m","fast","stop"],"stop-owned-pg",65)
    if cluster.exists() and run([pg/"pg_ctl.exe","-D",cluster,"status"],"pg-status-after-stop")==0:
        raise RuntimeError("owned test pg still active")
    print("Evidence:",d,flush=True)
