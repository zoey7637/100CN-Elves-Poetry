"""Actual production GmWeb→owner IPC→isolated PostgreSQL read-only batch E2E.
Builds a small harness against explicitly SHA-pinned prebuilt artifacts (not src).
No fixed ports, original roots, Web writes, real account, or service deployment.
"""
from pathlib import Path
import argparse
import hashlib
import http.client
import os
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
sys.path.insert(0,str(ROOT/"tools/qa-automation100"))
from git_private_verify import private_verify_root
sys.path.insert(0,str(ROOT/'tools/backup-v4'))
import pg_backup as pg
from verify_restore_preflight import private_temp_root

NOWINDOW=getattr(sp,'CREATE_NO_WINDOW',0)
RESERVED={5432,5051,5052,7001,10019,10068,18081,20181,*range(20000,20101)}

def require(ok,label):
    if not ok:raise RuntimeError(label)

def hash_file(p):
    h=hashlib.sha256()
    with Path(p).open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest().upper()

def checked_hash(p,expected):
    require(len(expected)==64 and all(c in '0123456789abcdefABCDEF' for c in expected),'Expected exact SHA-256')
    require(hash_file(p)==expected.upper(),'Artifact SHA mismatch; abort without starting services')

def dynamic_port(exclude):
    with socket.socket() as s:
        if hasattr(socket,'SO_EXCLUSIVEADDRUSE'):s.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        s.bind(('127.0.0.1',0));p=s.getsockname()[1]
    require(p>1024 and p not in RESERVED and p not in exclude,'Unexpected reserved or duplicate dynamic port')
    return p

def closed(p):
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(('127.0.0.1',p))!=0

def stop_owned(process):
    if process and process.poll() is None:
        process.terminate()
        try:process.wait(10)
        except sp.TimeoutExpired:process.kill();process.wait(5)

def build(dot,d,backend,source_env):
    project=d/'harness';project.mkdir()
    shutil.copyfile(HERE/'Program.cs',project/'Program.cs')
    shutil.copyfile(ROOT/'GmWeb/BatchGrantPlan.cs',project/'Canonical.cs')
    # Pin the exact known artifact and only its documented local dependencies.
    source=d/'back-artifact';source.mkdir()
    names=['FreshRoot.dll','Npgsql.dll','Microsoft.Extensions.DependencyInjection.Abstractions.dll',
           'Microsoft.Extensions.Logging.Abstractions.dll']
    for n in names:shutil.copyfile(backend.parent/n,source/n)
    checked_hash(source/'FreshRoot.dll',hash_file(backend))
    root=ET.Element('Project',{'Sdk':'Microsoft.NET.Sdk'})
    props=ET.SubElement(root,'PropertyGroup')
    for k,v in [('TargetFramework','net10.0'),('OutputType','Exe'),('ImplicitUsings','enable'),
                ('Nullable','enable'),('UseSharedCompilation','false')]:ET.SubElement(props,k).text=v
    refs=ET.SubElement(root,'ItemGroup')
    for name in names:
        q=ET.SubElement(refs,'Reference',{'Include':Path(name).stem});ET.SubElement(q,'HintPath').text=str(source/name)
        ET.SubElement(q,'Private').text='true'
    ET.ElementTree(root).write(project/'Harness.csproj',encoding='utf-8')
    nuget=project/'NuGet.Config';nuget.write_text('<configuration><packageSources><clear/></packageSources></configuration>',encoding='utf-8')
    with (d/'build.stdout').open('wb') as log:
        r=sp.run([str(dot),'build',str(project/'Harness.csproj'),'-c','Release','--configfile',str(nuget),
                  '-p:NuGetAudit=false','-m:1','-nr:false','-v:q'],cwd=project,env=source_env,
                 stdout=log,stderr=sp.STDOUT,timeout=90,creationflags=NOWINDOW)
    if r.returncode:
        # Compiler messages reference only this synthetic test source, retain a short
        # sanitized failure indication; real service will not start.
        print((d/'build.stdout').read_text(encoding='utf-8',errors='replace')[-3500:],flush=True)
        raise RuntimeError('Offline harness compilation failed')
    dll=project/'bin/Release/net10.0/Harness.dll'
    checked_hash(dll.parent/'FreshRoot.dll',hash_file(backend))
    return dll

def web_copy(d,gm):
    out=d/'web-artifact';out.mkdir()
    for name in ['GmWeb.dll','GmWeb.deps.json','GmWeb.runtimeconfig.json','PvfLib.dll','Microsoft.Data.Sqlite.dll',
                 'SQLitePCLRaw.batteries_v2.dll','SQLitePCLRaw.core.dll','SQLitePCLRaw.provider.e_sqlite3.dll','index.html']:
        shutil.copyfile(gm.parent/name,out/name)
    native=gm.parent/'runtimes/win-x64/native'
    if native.is_dir():shutil.copytree(native,out/'runtimes/win-x64/native')
    checked_hash(out/'GmWeb.dll',hash_file(gm))
    return out/'GmWeb.dll'

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for key in ('dotnet','pg-bin','backend-dll','gm-dll','work-dir'):ap.add_argument('--'+key,type=Path,required=True)
    for key in ('backend-sha','gm-sha'):ap.add_argument('--'+key,required=True)
    a=ap.parse_args()
    require(os.name=='nt','Windows owner-only pipe fixture; Ubuntu not tested')
    dot=a.dotnet.resolve(strict=True);pg_bin=a.pg_bin.resolve(strict=True)
    backend=a.backend_dll.resolve(strict=True);gm=a.gm_dll.resolve(strict=True)
    require(backend.name=='FreshRoot.dll' and gm.name=='GmWeb.dll','Explicit production DLLs required')
    checked_hash(backend,a.backend_sha);checked_hash(gm,a.gm_sha)
    parent=a.work_dir.resolve(strict=True);allowed=private_verify_root(ROOT)
    require(parent.is_relative_to(allowed),'Evidence must be inside new candidate private .git/verify')
    evidence=Path(tempfile.mkdtemp(prefix='gm-real-batch-read-e2e-',dir=parent))
    private_temp_root(evidence)
    result=evidence/'result.txt'
    def log(line):
        print(line,flush=True)
        with result.open('a',encoding='utf-8') as f:f.write(line+'\n')
    log('FreshRoot production SHA256='+a.backend_sha.upper())
    log('GmWeb production SHA256='+a.gm_sha.upper())
    log('Harness uses production CharStore, GameServer, AuthHttpHost, GmPipeHost and compiled GM Web; no full server run or fixed listener.')
    temp_path=None;pgport=gmport=None
    with tempfile.TemporaryDirectory(prefix='private-fixture-',dir=evidence) as tmp:
        d=Path(tmp);temp_path=d;private_temp_root(d)
        scratch=d/'scratch';scratch.mkdir()
        env={k:v for k,v in os.environ.items() if not k.upper().startswith(('PG','ELF_','FRESHROOT_','GM_E2E_'))
             and k.upper() not in ('PVF_PATH','CREDENTIALS_DIRECTORY','THIRD_SNAPSHOT','FOURTH_SNAPSHOT',
                                   'FIFTH_SNAPSHOT','SIX_SNAPSHOT','NINE_SNAPSHOT','TEN_SNAPSHOT')}
        env.update(DOTNET_ROOT=str(dot.parent),TEMP=str(scratch),TMP=str(scratch),TMPDIR=str(scratch))
        harness=build(dot,d,backend,env)
        checked_hash(harness.parent/'FreshRoot.dll',a.backend_sha)
        gm_copy=web_copy(d,gm);checked_hash(gm_copy,a.gm_sha)
        log('PASS offline harness build; copied DLL hash identical to explicitly pinned original and no shared project rebuilt')
        game=d/'game';game.mkdir()
        admin_file=d/'admin.token';operator_file=d/'operator.token'
        import secrets
        admin=secrets.token_hex(32);operator=secrets.token_hex(32)
        admin_file.write_text(admin,encoding='ascii');operator_file.write_text(operator,encoding='ascii')
        # Reuse the approved private-cluster helper, overriding only its
        # ephemeral-port allocator in THIS process so reserved ports are
        # refused before PG starts rather than after initialization.
        pg.new_port=lambda:dynamic_port(set())
        with pg.fresh_cluster(pg_bin,d/'pg-fixture') as (user,pgport,pf,pe):
            require(pgport not in RESERVED and pgport>1024,'Fixture PostgreSQL reserved port rejected')
            gmport=dynamic_port({pgport})
            tag=pg.query(pg_bin,user,pgport,'postgres','SHOW cluster_name;',pe)
            require(tag.startswith('elf_backup_') and len(tag)==43,'Fresh private cluster identity required')
            pwd=pf.read_text(encoding='ascii').strip().split(':')[-1]
            log(f'PASS fresh independent PostgreSQL and unique dynamic loopback GM={gmport}, PostgreSQL={pgport}')
            gm_env={**env,'ELF_GM_PORT':str(gmport),'ELF_GM_TOKEN_FILE':str(admin_file),
                    'ELF_GM_OPERATOR_TOKEN_FILE':str(operator_file),'ELF_STORE_PATH':str(game/'state/store.json')}
            h_env={**env,'GM_E2E_GAME_ROOT':str(game),'GM_E2E_ADMIN_FILE':str(admin_file),
                   'GM_E2E_OPERATOR_FILE':str(operator_file),'GM_E2E_WEB_PORT':str(gmport),'GM_E2E_PG_PORT':str(pgport),
                   'GM_E2E_PG_USER':user,'GM_E2E_PG_PASSWORD':pwd,'GM_E2E_PG_TAG':tag,
                   'GM_E2E_BACKEND_SHA':a.backend_sha.upper()}
            p=None
            try:
                with (d/'gm.stdout').open('wb') as gl:
                    p=sp.Popen([str(dot),str(gm_copy)],cwd=d,env=gm_env,stdout=gl,stderr=sp.STDOUT,creationflags=NOWINDOW)
                    for _ in range(120):
                        if p.poll() is not None:raise RuntimeError('Private GM Web stopped before ready')
                        c=http.client.HTTPConnection('127.0.0.1',gmport,timeout=1)
                        try:
                            c.request('GET','/api/unlock');r=c.getresponse();r.read()
                            if r.status==401:break
                        except OSError:pass
                        finally:c.close()
                        time.sleep(.1)
                    else:raise RuntimeError('Private GM Web did not become ready')
                    log('PASS actual GM Web ready on its unique dynamic loopback')
                    with (d/'harness.stdout').open('wb') as hl:
                        rc=sp.run([str(dot),str(harness)],cwd=d,env=h_env,stdout=hl,stderr=sp.STDOUT,
                                  timeout=240,creationflags=NOWINDOW).returncode
                    raw=(d/'harness.stdout').read_text(encoding='utf-8',errors='replace')
                    safe=[x for x in raw.splitlines() if x.startswith(('PASS ','CHECK_FAIL ','Fixture failed:'))]
                    for line in safe:log(line)
                    require(rc==0 and any('Web grants=0.' in x for x in safe),'Real harness failed; no production dataset touched')
            finally:
                stop_owned(p)
            require(p and p.poll() is not None and closed(gmport),'Owned GM process or dynamic listener still active')
            audit=(d/'gm.stdout').read_text(encoding='utf-8',errors='replace')
            require(all(s not in audit for s in (admin,operator,pwd,'web-e2e-fixture','合成离线预检')),
                    'Web audit leaked synthetic credential, account, reason or PG password')
            require('pipe:batch-item-grant' not in audit.lower() and 'pipe:batch-item-preview' in audit
                    and 'pipe:batch-item-catalog' in audit,'Web audit does not prove exact read-only path')
            log('PASS Web audit only fixed catalog/preview reads; no grant forwarding, no token/account/reason/password')
            log('PASS owned GM process stopped; dynamic GM listener closed')
        require(not (d/'pg-fixture/cluster/postmaster.pid').exists() and closed(pgport),'Owned fixture PG not stopped')
        log('PASS owned temporary PG stopped and its dynamic loopback listener closed')
        checked_hash(backend,a.backend_sha);checked_hash(gm,a.gm_sha)
        log('PASS source artifacts unchanged byte-for-byte')
    require(temp_path is not None and not temp_path.exists(),'Temporary test data or tokens were not removed')
    log('PASS temporary PostgreSQL data, isolated backend/Web copies, test credentials, and scratch cleaned')
    log('PASS E2E complete: 0 Web grants, 1 explicitly authorized owner-only synthetic receipt, no real account or fixed port')
    print('Evidence:',evidence,flush=True)

if __name__=='__main__':main()
