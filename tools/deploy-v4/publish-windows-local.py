#!/usr/bin/env python3
"""Build a private Windows local candidate only from a passing frozen QA report.
No services start, no external client files are read, and no player stores or tokens are copied.
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, shutil, stat, struct, subprocess as sp, uuid, zipfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
SERVER=("FreshRoot.exe","FreshRoot.dll","FreshRoot.deps.json","FreshRoot.runtimeconfig.json",
        "Npgsql.dll","Microsoft.Extensions.DependencyInjection.Abstractions.dll","Microsoft.Extensions.Logging.Abstractions.dll","blade2021.json")
GM=("GmWeb.exe","GmWeb.dll","GmWeb.deps.json","GmWeb.runtimeconfig.json","index.html","PvfLib.dll",
    "Microsoft.Data.Sqlite.dll","SQLitePCLRaw.core.dll","SQLitePCLRaw.batteries_v2.dll","SQLitePCLRaw.provider.e_sqlite3.dll",
    "runtimes/win-x64/native/e_sqlite3.dll")
LAUNCHER=("DnfBridge.exe","DnfBridge.dll","DnfBridge.deps.json","DnfBridge.runtimeconfig.json","launcher-v4.json")
BACKUP=("pg_backup.py","README.md","restore_preflight.py","RESTORE-PREFLIGHT.md","verify_restore_preflight.py")
def digest(p):
    h=hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda:f.read(1024*1024),b""):h.update(b)
    return h.hexdigest()
def git(repo,*args):
    return sp.check_output(["git","-C",str(repo),*args],encoding="utf-8").strip()
def jsonfile(p):return json.loads(p.read_text(encoding="utf-8-sig"))
def plain(p):
    info=p.lstat()
    return stat.S_ISREG(info.st_mode) and not getattr(info,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0)
def copy(src,dst):
    if not plain(src):raise RuntimeError("Unsafe or missing candidate source "+src.name)
    dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(src,dst)
    if digest(src)!=digest(dst):raise RuntimeError("Candidate byte mismatch "+dst.name)
def write(p,text):
    p.write_text(text,encoding="utf-8",newline="\n")
def emit(p,obj):write(p,json.dumps(obj,ensure_ascii=False,indent=2)+"\n")

SERVER_SCRIPT=r'''param([string]$Dotnet='dotnet')
$ErrorActionPreference='Stop'
$root=Join-Path $PSScriptRoot 'server-data'
$dll=Join-Path $PSScriptRoot 'server\FreshRoot.dll'
$c=Get-Content -Raw -LiteralPath (Join-Path $root 'config.json') | ConvertFrom-Json
if($c.publicAddress -ne '127.0.0.1' -or $c.channelPort -ne 7001 -or $c.gamePort -ne 10019 -or $c.relayPort -ne 20181){throw 'This script permits the isolated loopback configuration only.'}
$ports=@(5052,7001,10019,10068,20181)+@(20000..20025)
$occupied=@(Get-NetTCPConnection -State Listen | Where-Object {$_.LocalPort -in $ports -and $_.LocalAddress -in @('127.0.0.1','0.0.0.0','::','::ffff:127.0.0.1')})
if($occupied.Count){$occupied|Select-Object LocalAddress,LocalPort;throw 'Loopback port occupied. No existing process stopped.'}
$env:ELF_BIND='127.0.0.1'
$env:ELF_STORE='file'
$env:ELF_TLS='0'
$env:ELF_REGISTER='0'
foreach($name in @('ELF_TLS_DIR','CREDENTIALS_DIRECTORY','PVF_PATH')){Remove-Item "Env:$name" -ErrorAction SilentlyContinue}
Push-Location -LiteralPath $root
try{& $Dotnet $dll run --root $root;exit $LASTEXITCODE}finally{Pop-Location}
'''
LAUNCH_SCRIPT=r'''param([string]$Dotnet='dotnet')
$ErrorActionPreference='Stop'
$env:ELF_LOCAL_SERVER_ROOT=Join-Path $PSScriptRoot 'server-data'
$env:ELF_LAUNCHER_PROFILE_DIR=Join-Path $PSScriptRoot 'local-test-profile'
$hostExe=(Get-Command $Dotnet -CommandType Application -ErrorAction Stop).Source
$env:DOTNET_ROOT=Split-Path -Parent $hostExe
$env:DOTNET_ROOT_X64=$env:DOTNET_ROOT
$app=Join-Path $PSScriptRoot 'launcher\DnfBridge.exe'
# Real apphost identity is required for normal local DNF parent-session binding.
# No automatic elevation, UAC changes, game launch, or credentials here.
& $app
exit $LASTEXITCODE
'''
def guide(commit):
    return f"""精灵之诗 100 Windows 本机候选 · {commit}
这是已通过冻结非图形自动化的本机候选；未验证实机角色/副本，未部署公网。
不含真实客户端、不含任何真实账号、口令、GM token、玩家存档或现成数据库。只在新目录内产生本次测试状态。

正常本机试玩（等待总指挥/本人确认后操作，勿与另一版占同一端口）
1. 关闭本人以前启动的同端口测试服务，或者等待它正常退出。不要杀其他程序；脚本若发现127.0.0.1/通配端口重叠立即停止。
2. PowerShell 在本候选目录中运行 .\\Start-Local-Server.ps1 -Dotnet F:\\dotnet-sdk10\\dotnet.exe 。这是仅回环且明确 FILE 模式的全新空测试根，前台运行；Ctrl+C 停止这个本人启动的实例。等待 server-data/state/ready 与正常日志。独立文件测试不等于云端 PostgreSQL 实机验收。
3. 另一个正常 PowerShell 在本目录运行 .\\Start-Local-Launcher.ps1 -Dotnet F:\\dotnet-sdk10\\dotnet.exe 。使用同一候选 DnfBridge.exe 正常 apphost（不是 dotnet DnfBridge.dll），以及本候选独立 profile 和本地 server-data 根。
4. 选本机 127.0.0.1，选择已存在的匹配客户端 E:\\DNF100-V34.1.6.0-clean-20261225（或本人持有的对应新目录）。本候选不解压、不修复、不写入实际客户端，不因 Script.pvf/sk.dat 的校验结果阻止启动。只使用新注册的本地一次性测试账号和自行选择的密码。确认正常登录、选/建角色、进城、正常普通副本、通关回城、退出重登。
5. 如出现 Win32 740，表示认证已通过而 Windows 要求管理员权限，游戏未启动。不要绕过保护或改 manifest/策略。如果本人明确同意正常系统权限提升，关闭当前登录器，由本人在资源管理器/正常 Windows UAC 流程中启动同一可信登录器；如使用本脚本，应在本人明确授权打开的管理员 PowerShell 中重新设置同一本地根与隔离 profile 并运行同一脚本。不要自动提权、不要把任何口令写入配置。

手动正常启动的等价命令：在本候选目录内设置 ELF_BIND=127.0.0.1、ELF_STORE=file、ELF_TLS=0，运行 dotnet server/FreshRoot.dll run --root <本候选/server-data绝对目录>；另一个正常PowerShell设置 DOTNET_ROOT=F:\\dotnet-sdk10、DOTNET_ROOT_X64=同路径、ELF_LOCAL_SERVER_ROOT=<同一绝对目录> 和 ELF_LAUNCHER_PROFILE_DIR=<本候选/隔离profile>，正常启动 launcher/DnfBridge.exe（不要以 dotnet DnfBridge.dll 替代实际 apphost）。无需更改系统执行策略。

GM：独立 gm/ 本身包含真实 Web 原生依赖与 index.html。仅在本人明确准备独立、私密 64位十六进制 GM token 文件及同一服务根时才启动；可另开正常PowerShell，在确认5051回环无冲突后设置 ELF_GM_PORT=5051、ELF_GM_TOKEN_FILE=<私密token文件>（可选独立普通GM私密token：ELF_GM_OPERATOR_TOKEN_FILE）、ELF_STORE_PATH=<本候选/server-data/state/store.json绝对路径>，在gm目录执行 dotnet GmWeb.dll，只访问 http://127.0.0.1:5051/（非localhost）。关闭自己启动的前台进程，不对外发布、不使用旧一键启动/强杀所有进程脚本。GM Web 权威批次只读预览，未开放 Web 发放。PG-only 新根旧账号/角色下拉可能返回400；可通过超管在线监控确定角色ID或旧页明确手工填CID，不得伪造 store.json 或切换存储绕过。详细功能边界见 GM-V4-OPERATIONS.md，旧说明中历史陈述不当作本版事实。

正式隔离 PG 联调：server-data/config.json 只有明确的占位凭证，不是生产账号。先由操作者准备独立 PG、真实私有凭证、备份，并验证目标；使用 ELF_STORE=postgres 对指定隔离库执行 initialize-db 和 validate-db 后才能正常启动。绝不连现有未授权库，绝不开放公网。新的永久回执备份预检工具在 tools/backup-v4；它只验证归档安全候选，不执行恢复。开发 verifier 需匹配完整源码检出。Ubuntu候选另行静态校验，非本包Linux实测。
"""
def check_runtime(folder):
    for rel in ("server/FreshRoot.exe","gm/GmWeb.exe","launcher/DnfBridge.exe","gm/runtimes/win-x64/native/e_sqlite3.dll"):
        path=folder/rel
        with path.open("rb") as f:
            dos=f.read(64)
            if len(dos)!=64 or dos[:2]!=b"MZ":raise RuntimeError("Invalid apphost/native PE "+rel)
            offset=struct.unpack_from("<I",dos,60)[0]
            if not 64<=offset<path.stat().st_size-6:raise RuntimeError("Invalid PE offset "+rel)
            f.seek(offset);header=f.read(6)
        if header[:4]!=b"PE\0\0" or struct.unpack_from("<H",header,4)[0]!=0x8664:
            raise RuntimeError("Not a Windows x64 apphost/native dependency "+rel)
    for role,entry in (("server","FreshRoot"),("gm","GmWeb"),("launcher","DnfBridge")):
        r=jsonfile(folder/role/(entry+".runtimeconfig.json"))["runtimeOptions"]
        frameworks=r.get("frameworks",[r.get("framework")])
        expected={"Microsoft.NETCore.App","Microsoft.WindowsDesktop.App"} if role=="launcher" else {"Microsoft.NETCore.App"}
        if {f["name"] for f in frameworks}!=expected or not all(f["version"].startswith("10.") for f in frameworks):
            raise RuntimeError("Unexpected runtime requirement "+entry)
def verify_folder(folder,manifest):
    expected={x["path"]:x for x in manifest["files"]}
    actual={p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file() and p.name!="CANDIDATE-MANIFEST.json"}
    if set(expected)!=actual:raise RuntimeError("Candidate manifest coverage mismatch")
    for rel,row in expected.items():
        p=folder/rel
        if not plain(p) or p.stat().st_size!=row["bytes"] or digest(p)!=row["sha256"]:raise RuntimeError("Candidate digest mismatch "+rel)
    if any((folder/"server-data"/n).exists() for n in ("state","log","admin.token","operator.token")):raise RuntimeError("Unexpected pre-existing player/test state")
    check_runtime(folder)
    print("PASS",len(expected),"Windows candidate content hashes, x64 PE/native, .NET10 runtimes and no existing player/test state")
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--worktree",type=Path,required=True);ap.add_argument("--report",type=Path,required=True)
    a=ap.parse_args()
    repo=a.worktree.resolve(strict=True);report=a.report.resolve(strict=True)
    private=(ROOT/".git/verify").resolve(strict=True)
    if repo==private or not repo.is_relative_to(private) or not report.is_relative_to(private):raise RuntimeError("Use the authorized independent verified worktree and private evidence")
    result=jsonfile(report);commit=result["build"]["commit"]
    if not re.fullmatch(r"[0-9a-f]{40}",commit) or git(repo,"rev-parse","HEAD")!=commit:raise RuntimeError("Frozen commit mismatch")
    if git(repo,"status","--porcelain"):raise RuntimeError("Frozen checkout not clean")
    if result["serverAutomationStatus"]!="PASS" or result["selectedAutomationStatus"]!="PASS" or result["realClientVerified"] is not False:
        raise RuntimeError("Full non-graphical QA has not passed; refuse ready candidate packaging")
    if any(s["status"]!="PASS" for s in result["scenarios"] if s["id"]!="client.real_scene"):raise RuntimeError("Non-GUI scene not passed")
    if not any(s["id"]=="client.real_scene" and s["status"]=="BLOCKED" for s in result["scenarios"]):raise RuntimeError("Real GUI boundary missing")
    build=result["build"]["fingerprints"]
    scopes={"server":repo/"src/FreshRoot/bin/Release/net10.0","gm":repo/"GmWeb/bin/Release/net10.0",
            "launcher":repo/"Launcher/bin/Release/net10.0-windows"}
    for key,entry in (("server","FreshRoot.dll"),("gm","GmWeb.dll"),("launcher","DnfBridge.dll")):
        if digest(scopes[key]/entry)!=build[key]["sha256"]:raise RuntimeError("Candidate DLL differs from QA fingerprint "+key)
    if digest(scopes["gm"]/"index.html")!=digest(repo/"GmWeb/index.html"):raise RuntimeError("GM compiled output UI not exact frozen source")
    art=ROOT/"artifacts";art.mkdir(exist_ok=True)
    destination=art/("ElfPoem-100-Windows-local-"+commit[:7])
    archive=art/("ElfPoem-100-Launcher-V4-preview-"+commit[:7]+".zip")
    if destination.exists() or archive.exists():raise RuntimeError("Version candidate exists; not overwritten")
    stage=art/("windows-stage-"+uuid.uuid4().hex[:10]);stage.mkdir()
    for role,files in (("server",SERVER),("gm",GM),("launcher",LAUNCHER)):
        for name in files:copy(scopes[role]/name,stage/role/name)
    copy(repo/"Launcher/使用说明.txt",stage/"launcher/使用说明.txt")
    copy(repo/"GmWeb/GM-V4-OPERATIONS.md",stage/"GM-V4-OPERATIONS.md")
    data=stage/"server-data";data.mkdir()
    for name in ("channel_info.etc","channel_info_s4.etc","channel_info_s100.etc"):copy(repo/name,data/name)
    for name in ("profiles.json","speed.bin","blade.bin"):copy(repo/"成长活动保留"/name,data/"成长活动保留"/name)
    config={"publicAddress":"127.0.0.1","channelPort":7001,"gamePort":10019,"relayPort":20181,"gmPort":18081,
       "newAccountCera":0,"channelScriptPath":"channel_info.etc","maxCharactersPerAccount":32,
       "PvfPath":"","LauncherMaintenance":False,"LauncherNotice":"本机隔离候选测试",
       "database":{"host":"127.0.0.1","port":5432,"database":"elf100_isolated","username":"elf100_service","password":"REPLACE_ONLY_FOR_PRIVATE_PG"}}
    emit(data/"config.json",config)
    for name in BACKUP:copy(repo/"tools/backup-v4"/name,stage/"tools/backup-v4"/name)
    write(stage/"Start-Local-Server.ps1",SERVER_SCRIPT);write(stage/"Start-Local-Launcher.ps1",LAUNCH_SCRIPT)
    write(stage/"README-LOCAL-TEST.txt",guide(commit))
    files=[{"path":p.relative_to(stage).as_posix(),"bytes":p.stat().st_size,"sha256":digest(p)} for p in sorted(stage.rglob("*")) if p.is_file()]
    manifest={"schema":"elf100-windows-local-candidate/1","sourceCommit":commit,"qaReportSha256":digest(report),"packagerSha256":digest(Path(__file__)),
       "validation":{"nonGuiAutomation":"PASS","realGui":"BLOCKED","windowsX64PeNativeVerified":True,"framework":"Microsoft.NETCore.App 10 and WindowsDesktop.App 10 for launcher","localFileModeOnlyByDefault":True,"publicNetworkEnabled":False,
        "massGrantWebEnabled":False,"realClientIncluded":False,"existingPlayerStateIncluded":False},"files":files}
    emit(stage/"CANDIDATE-MANIFEST.json",manifest);verify_folder(stage,manifest)
    stage.rename(destination);verify_folder(destination,manifest)
    with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for name in (*LAUNCHER,"使用说明.txt"):z.write(destination/"launcher"/name,name)
    with zipfile.ZipFile(archive) as z:
        if z.testzip() is not None or set(z.namelist())!=set((*LAUNCHER,"使用说明.txt")):raise RuntimeError("Launcher archive CRC/path failed")
        for name in z.namelist():
            if hashlib.sha256(z.read(name)).hexdigest()!=digest(destination/"launcher"/name):raise RuntimeError("Launcher archive hash mismatch")
    print("WINDOWS_CANDIDATE",destination)
    print("MANIFEST_SHA256",digest(destination/"CANDIDATE-MANIFEST.json"))
    print("LAUNCHER_ZIP",archive,"SHA256",digest(archive),"BYTES",archive.stat().st_size)
    return 0
if __name__=="__main__":raise SystemExit(main())
