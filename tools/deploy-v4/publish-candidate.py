#!/usr/bin/env python3
"""Offline framework-dependent Ubuntu 24.04 x64 candidate publisher; never install or start anything."""
from __future__ import annotations
import argparse,hashlib,json,os,re,shutil,struct,subprocess as sp,tarfile,uuid
from pathlib import Path,PurePosixPath

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
PROJECTS={"game":("src/FreshRoot/FreshRoot.csproj","FreshRoot"),"gm":("GmWeb/GmWeb.csproj","GmWeb")}
REQUIRED={"game":("FreshRoot.dll","FreshRoot.deps.json","FreshRoot.runtimeconfig.json","Npgsql.dll",
                  "Microsoft.Extensions.Logging.Abstractions.dll","Microsoft.Extensions.DependencyInjection.Abstractions.dll"),
          "gm":("GmWeb.dll","GmWeb.deps.json","GmWeb.runtimeconfig.json","index.html","Microsoft.Data.Sqlite.dll","PvfLib.dll",
                "SQLitePCLRaw.core.dll","SQLitePCLRaw.batteries_v2.dll","SQLitePCLRaw.provider.e_sqlite3.dll")}
def h(p):
    x=hashlib.sha256()
    with Path(p).open("rb") as f:
        for b in iter(lambda:f.read(1024*1024),b""):x.update(b)
    return x.hexdigest()
def jsonfile(p):return json.loads(Path(p).read_text(encoding="utf-8-sig"))
def write_json(p,x):p.write_text(json.dumps(x,ensure_ascii=False,indent=2)+"\n",encoding="utf8",newline="\n")
def new(path):
    path.mkdir(parents=False,exist_ok=False);return path
def plain(p):return p.is_file() and not p.is_symlink()
def git(repo,*args):
    return sp.check_output(["git","-C",str(repo),*args],text=True,stderr=sp.DEVNULL).strip()
def runtime_check(pub,mode):
    for role,(_,entry) in PROJECTS.items():
        d=pub/role
        if any(not plain(d/n) for n in REQUIRED[role]):raise RuntimeError("Missing "+role+" runtime file")
        dep=jsonfile(d/(entry+".deps.json"))["runtimeTarget"]["name"]
        expected=".NETCoreApp,Version=v10.0"+("/linux-x64" if mode=="linux-x64" else "")
        if dep!=expected:raise RuntimeError("Wrong runtimeTarget for "+role+": "+dep)
        framework=jsonfile(d/(entry+".runtimeconfig.json"))["runtimeOptions"]["framework"]
        if framework["name"]!="Microsoft.NETCore.App" or not framework["version"].startswith("10."):raise RuntimeError("Not framework-dependent .NET10")
        if any((d/f).exists() for f in (entry,entry+".exe","coreclr.dll","libcoreclr.so","hostfxr.dll","libhostfxr.so")):
            raise RuntimeError("Unexpected apphost/self-contained runtime")
    n=pub/"gm"/("libe_sqlite3.so" if mode=="linux-x64" else "runtimes/linux-x64/native/libe_sqlite3.so")
    if not plain(n):raise RuntimeError("Linux x64 SQLite native library not present")
    with n.open("rb") as stream:head=stream.read(64)
    if head[:6]!=b"\x7fELF\x02\x01" or struct.unpack_from("<H",head,18)[0]!=62:raise RuntimeError("Wrong SQLite native ELF architecture")
    return {"linuxSQLiteElf64X86_64":True,"runtimeTarget":expected,"framework":"Microsoft.NETCore.App 10.0","frameworkDependent":True,"apphost":False}
def promote(src,out):
    # Both are on the same independent workspace volume. Hard-link the checked archive
    # atomically; never replace a previous package. No post-confirmation write to src.
    os.link(src,out)
def pack(work,commit,mode,repo=None):
    repo=repo or work/"snapshot"; pub=work/mode
    if git(repo,"rev-parse","HEAD")!=commit or git(repo,"status","--porcelain","--untracked-files=normal"):raise RuntimeError("Frozen checkout dirty or wrong commit")
    runtime=runtime_check(pub,mode)
    receipt=jsonfile(work/"publish-exits.json")
    if receipt.get("commit")!=commit or receipt.get("mode")!=mode or receipt.get("exitCodes")!={"game":0,"gm":0}:
        raise RuntimeError("Both actual publish exits required")
    logs=[]
    for role in PROJECTS:
        log=work/f"{role}-{mode}-publish.log"
        if not plain(log):raise RuntimeError("Missing publish log")
        if re.search(r": error (?:CS|NU|NETSDK|MSB)\d+",log.read_text(encoding="utf-8-sig",errors="replace"),re.I):raise RuntimeError("Publish log contains error")
        logs.append({"file":log.name,"sha256":h(log),"bytes":log.stat().st_size})
    stage=new(work/("package-"+uuid.uuid4().hex[:9]))
    for role in PROJECTS:
        out=stage/role;out.mkdir()
        # No PDBs, user configs, secrets or local source-path debug information are distributed.
        for file in (pub/role).rglob("*"):
            if file.is_dir():continue
            if not plain(file):raise RuntimeError("Unexpected linked publish file")
            if file.suffix.lower()==".pdb":continue
            rel=file.relative_to(pub/role)
            if any(part in ("config.json","admin.token","gm-config.txt","state","logs") for part in rel.parts):raise RuntimeError("Unexpected mutable/private publish input")
            dst=out/rel;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(file,dst)
    runtime_check(stage,mode)
    data=stage/"root-data";data.mkdir()
    for n in ("channel_info.etc","channel_info_s4.etc","channel_info_s100.etc"):
        shutil.copyfile(repo/n,data/n)
    config={"publicAddress":"127.0.0.1","channelPort":7001,"gamePort":10019,"gmPort":18081,"relayPort":20181,
            "newAccountCera":0,"channelScriptPath":"channel_info.etc","maxCharactersPerAccount":32,"logPath":"log/server.log",
            "LauncherMaintenance":False,"LauncherNotice":"Local isolated acceptance candidate",
            "database":{"host":"127.0.0.1","port":5432,"database":"elf100_isolated","username":"elf100_service","password":"REPLACE_IN_PRIVATE_CONFIG"}}
    write_json(data/"config.loopback.example.json",config)
    activity=stage/"成长活动保留";activity.mkdir()
    for n in ("profiles.json","speed.bin","blade.bin"):shutil.copyfile(repo/"成长活动保留"/n,activity/n)
    backup=stage/"tools/backup-v4";backup.mkdir(parents=True)
    for n in ("pg_backup.py","README.md","elf-backup-v4.service.example","elf-backup-v4.timer.example"):
        shutil.copyfile(repo/"tools/backup-v4"/n,backup/n)
    required_preflight=("restore_preflight.py","RESTORE-PREFLIGHT.md","verify_restore_preflight.py")
    sources=[repo/"tools/backup-v4"/n for n in required_preflight]
    receipt_preflight=False
    if any(x.exists() for x in sources):
        if not all(plain(x) for x in sources):raise RuntimeError("Incomplete frozen restore preflight tooling")
        core=sources[0].read_text(encoding="utf-8-sig")
        receipt_preflight=all(x in core for x in ("gm_batch_item_receipts","BATCH_RECEIPT_KEY_MISMATCH","batchReceiptTableShapeVerified"))
        for n,x in zip(required_preflight,sources):shutil.copyfile(x,backup/n)
    ops=repo/"GmWeb/GM-V4-OPERATIONS.md"
    if ops.is_file():shutil.copyfile(ops,stage/"GM-V4-OPERATIONS.md")
    if receipt_preflight and not (stage/"GM-V4-OPERATIONS.md").is_file():raise RuntimeError("Receipt-aware release missing GM operations boundary documentation")
    # Build controls and this runbook are independently hashed; they may be authored after the frozen server commit.
    shutil.copyfile(HERE/"UBUNTU-CANDIDATE.md",stage/"UBUNTU-CANDIDATE.md")
    shutil.copyfile(HERE/"verify-candidate.py",stage/"verify-candidate.py")
    shutil.copyfile(repo/"tools/deploy-v4/GM-DEPLOY-CHECKLIST.md",stage/"GM-DEPLOY-CHECKLIST.md")
    files=[]
    for path in sorted(stage.rglob("*")):
        if path.is_file():files.append({"path":path.relative_to(stage).as_posix(),"bytes":path.stat().st_size,"sha256":h(path)})
    manifest={"schema":"elf100-ubuntu-candidate/1","sourceCommit":commit,"sourceTree":git(repo,"rev-parse","HEAD^{tree}"),
              "publish":{"mode":mode,"sdk":receipt["sdk"],"exitCodes":receipt["exitCodes"],"logs":logs,**runtime},
              "packagerSha256":h(Path(__file__)),"target":"Ubuntu 24.04 x64 candidate; .NET 10 shared runtime required",
              "validation":{"offlinePublish":"PASS","staticArtifactValidation":"PASS","ubuntuExecution":"BLOCKED",
                            "unixUidAndSocketRuntime":"BLOCKED","ubuntuPgRestore":"BLOCKED","realClient":"BLOCKED","publicNetworkEnabled":False,
                            "backupPreflight":"receipt-aware-v4-static-tooling" if receipt_preflight else "legacy-or-unavailable"},
              "files":files}
    write_json(stage/"CANDIDATE-MANIFEST.json",manifest)
    archive=work/f"ElfPoem-100-Ubuntu24-x64-candidate-{commit[:7]}-{mode}.tar.gz"
    if archive.exists():raise RuntimeError("Refusing to overwrite staged archive")
    with tarfile.open(archive,"x:gz",compresslevel=5,format=tarfile.PAX_FORMAT) as tar:
        for path in sorted(stage.rglob("*")):
            if not path.is_file():continue
            name=path.relative_to(stage).as_posix()
            info=tar.gettarinfo(str(path),arcname=name)
            info.uid=info.gid=0;info.uname=info.gname="";info.mode=0o600;info.mtime=0
            with path.open("rb") as f:tar.addfile(info,f)
    # Run the independent archive verifier, checking content paths, hashes and manifest.
    sp.run([os.sys.executable,"-B",str(HERE/"verify-candidate.py"),"--archive",str(archive)],check=True)
    target=ROOT/"artifacts"/archive.name
    target.parent.mkdir(exist_ok=True)
    promote(archive,target)
    evidence={"sourceCommit":commit,"archive":target.relative_to(ROOT).as_posix(),"bytes":target.stat().st_size,"sha256":h(target),
              "files":len(files),"validation":manifest["validation"],"publish":manifest["publish"]}
    write_json(work/"candidate-result.json",evidence)
    print(json.dumps(evidence,ensure_ascii=False,indent=2));return 0
def publish(work,repo,dotnet,nuget,commit):
    env={k:v for k,v in os.environ.items() if not k.upper().startswith(("ELF_","FRESHROOT_","PG","DOTNET_","NUGET_","GIT_")) and k.upper() not in {"HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","NO_PROXY"}}
    home=new(work/"dotnet-home")
    env.update(DOTNET_CLI_HOME=str(home),DOTNET_NOLOGO="1",DOTNET_CLI_TELEMETRY_OPTOUT="1",DOTNET_CLI_UI_LANGUAGE="en",
               NUGET_PACKAGES=str(nuget),NUGET_CERT_REVOCATION_MODE="offline",GIT_TERMINAL_PROMPT="0")
    sdk=sp.check_output([str(dotnet),"--version"],env=env,cwd=work,text=True).strip()
    if not sdk.startswith("10."):raise RuntimeError("Local SDK 10 required")
    def run(mode):
        codes={}
        for role,(path,_) in PROJECTS.items():
            out=work/mode/role
            log=work/f"{role}-{mode}-publish.log"
            cmd=[str(dotnet),"publish",str(repo/path),"-c","Release","--self-contained","false","-p:UseAppHost=false",
                 "--source",str(nuget),"-p:NuGetAudit=false","-p:UseSharedCompilation=false","-m:1","-v:q","-o",str(out)]
            if mode=="linux-x64":cmd[5:5]=["-r","linux-x64"]
            with log.open("wb") as f:codes[role]=sp.run(cmd,cwd=repo,env=env,stdout=f,stderr=sp.STDOUT,timeout=420).returncode
        return codes
    mode="linux-x64";codes=run(mode)
    if any(codes.values()):
        # A compiler failure or package unrelated to the Linux apphost/runtime is not a reason to hide the failure.
        for role,c in codes.items():
            if c==0:continue
            txt=(work/f"{role}-{mode}-publish.log").read_text(encoding="utf-8-sig",errors="replace")
            if not re.search(r"(?:NU1101|NU1102|NETSDK1112|NETSDK1082).*(?:linux-x64|runtime pack)",txt,re.I):
                raise RuntimeError("RID publish failed for non-pack reason: "+role)
        mode="portable";codes=run(mode)
    if any(codes.values()):raise RuntimeError("Both framework-dependent publishes must exit 0")
    write_json(work/"publish-exits.json",{"commit":commit,"mode":mode,"sdk":sdk,"exitCodes":codes})
    return mode
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--commit",required=True)
    p.add_argument("--dotnet",default=r"F:\dotnet-sdk10\dotnet.exe");p.add_argument("--nuget",default=str(Path.home()/".nuget/packages"))
    p.add_argument("--reuse-verified-run",type=Path,help="Reuse original local publish exits/logs/output; direct child of .git/verify only")
    p.add_argument("--reuse-source-worktree",type=Path,help="Reuse existing clean exact frozen checkout under independent integration private verify; no clone")
    a=p.parse_args()
    if a.commit.startswith("-") or not re.fullmatch(r"[A-Za-z0-9_./-]+",a.commit):p.error("Invalid local git ref")
    commit=git(ROOT,"rev-parse","--verify",a.commit+"^{commit}")
    verify=ROOT/".git/verify";verify.mkdir(exist_ok=True)
    repo=None
    if a.reuse_source_worktree:
        repo=a.reuse_source_worktree.resolve(strict=True)
        if repo==verify.resolve() or not repo.is_relative_to(verify.resolve()) or repo==ROOT:
            raise RuntimeError("Only an existing isolated checkout inside private verify can be used")
        if Path(git(repo,"rev-parse","--show-toplevel")).resolve(strict=True)!=repo or git(repo,"rev-parse","HEAD")!=commit or git(repo,"status","--porcelain"):
            raise RuntimeError("Reuse source is not the clean exact frozen commit")
    if a.reuse_verified_run:
        work=a.reuse_verified_run.resolve(strict=True)
        if work.parent!=verify.resolve() or work.is_symlink():raise RuntimeError("Only owned direct verification run accepted")
        mode=jsonfile(work/"publish-exits.json")["mode"]
        if mode not in ("linux-x64","portable"):raise RuntimeError("Bad recorded mode")
    else:
        dotnet=Path(a.dotnet).resolve(strict=True);nuget=Path(a.nuget).resolve(strict=True)
        if not dotnet.is_file() or not nuget.is_dir():raise RuntimeError("Existing trusted SDK/cache required")
        work=new(verify/("ubuntu-publish-"+commit[:7]+"-"+uuid.uuid4().hex[:9]))
        if repo is None:
            repo=work/"snapshot"
            sp.run(["git","clone","--local","--no-hardlinks","--no-checkout","--",str(ROOT),str(repo)],check=True)
            sp.run(["git","-C",str(repo),"checkout","--detach",commit],check=True)
        mode=publish(work,repo,dotnet,nuget,commit)
    return pack(work,commit,mode,repo)
if __name__=="__main__":raise SystemExit(main())
