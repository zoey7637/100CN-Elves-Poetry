from pathlib import Path
import argparse,os,secrets,socket,subprocess as sp,tempfile
p=argparse.ArgumentParser(description="Private real shutdown drain fixture; fresh loopback PostgreSQL only")
p.add_argument("--dotnet",required=True,type=Path);p.add_argument("--pg-bin",required=True,type=Path);p.add_argument("--work-dir",required=True,type=Path)
a=p.parse_args();test_dir=Path(__file__).resolve().parent;work=test_dir.parents[1];pg=a.pg_bin.resolve(strict=True);dot=a.dotnet.resolve(strict=True)
out=a.work_dir.resolve()
if any(out==x or out.is_relative_to(x) for x in (work/"src",work/"Launcher",work/"GmWeb",work/"tools")):raise SystemExit("Select a separate evidence directory outside source")
out.mkdir(parents=True,exist_ok=True)
d=Path(tempfile.mkdtemp(prefix="shutdown-pg-run-",dir=out));cluster=d/"pg";pw=d/"pg.pass";password=secrets.token_hex(24)
pw.write_text(password+"\n",encoding="ascii")
with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
if port in (5051,5052,5054,5432,7001,10019,10068,20181) or 20000<=port<=20025:raise RuntimeError("reserved port")
env={**os.environ,"PATH":str(pg)+os.pathsep+str(dot.parent)+os.pathsep+os.environ["PATH"],"DOTNET_ROOT":str(dot.parent),
     "TEMP":str(d),"TMP":str(d),"TMPDIR":str(d),"ELF_STORE":"file",
     "SHUTDOWN_FIXTURE_PG_PORT":str(port),"SHUTDOWN_FIXTURE_PG_USER":"shutdowncheck","SHUTDOWN_FIXTURE_PG_PASSWORD":password}
for k in ("PVF_PATH","CREDENTIALS_DIRECTORY","ELF_TLS_DIR"):env.pop(k,None)
dll=test_dir/"bin"/"Release"/"net10.0"/"VerifyShutdownV4.dll"
def run(cmd,label,timeout=150):
    with (d/(label+".stdout")).open("wb") as f:
        return sp.run(list(map(str,cmd)),env=env,cwd=work,stdout=f,stderr=sp.STDOUT,timeout=timeout,creationflags=sp.CREATE_NO_WINDOW).returncode
def check(cmd,label,timeout=150):
    rc=run(cmd,label,timeout)
    if rc:raise RuntimeError(f"{label} failed exit {rc}; see {d/(label+'.stdout')}")
    print("PASS",label,flush=True)
ctl=[pg/"pg_ctl.exe","-D",cluster,"-w","-t","45"]
try:
    check([pg/"initdb.exe","-D",cluster,"-U","shutdowncheck","--pwfile",pw,"--auth=scram-sha-256","--no-locale","--encoding=UTF8","--no-sync"],"initdb")
    pw.unlink()
    check(ctl+["-l",d/"pg.stdout","-o",f"-p {port} -h 127.0.0.1","start"],"start-pg")
    check([dot,dll,"--pg"],"shutdown-file-and-pg",150)
finally:
    pw.unlink(missing_ok=True)
    if cluster.exists() and run([pg/"pg_ctl.exe","-D",cluster,"status"],"pg-status-before-stop")==0:
        check(ctl+["-m","fast","stop"],"stop-owned-pg",65)
    if cluster.exists() and run([pg/"pg_ctl.exe","-D",cluster,"status"],"pg-status-after-stop")==0:
        raise RuntimeError("owned isolation PostgreSQL still running")
    print("Evidence:",d,flush=True)
