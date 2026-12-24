"""Isolated loopback metadata inventory tests; never touches a real backup or database."""
from pathlib import Path
import argparse, hashlib, http.client, json, os, secrets, socket, subprocess as sp, tempfile, time

ROOT=Path(__file__).resolve().parents[1]
NOWINDOW=getattr(sp,'CREATE_NO_WINDOW',0)
def free_port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def req(port,path='/api/v4/backup-status',key=None,method='GET'):
    con=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
    headers={'X-GM-Key':key} if key else {}
    try:
        con.request(method,path,body=b'' if method=='POST' else None,headers=headers)
        r=con.getresponse();b=r.read()
        try:return r.status,json.loads(b) if b else {}
        except ValueError:
            if r.status==404:return r.status,{}
            raise RuntimeError('non-JSON fixture response '+str(r.status)+': '+b.decode('utf-8',errors='replace')[:500])
    finally:con.close()
def stop(p):
    if p.poll() is None:
        p.terminate()
        try:p.wait(5)
        except sp.TimeoutExpired:p.kill();p.wait(5)
def private_directory(path):
    path.mkdir(mode=0o700)
    if os.name=='nt':
        # Explicit fresh DACL for only our new fixture root/subdirectories.
        # Never modify permissions on an existing user's backup.
        command=("$ErrorActionPreference='Stop';$target=$env:GM_FAKE_ACL_DIR;"
                 "$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;"
                 "$acl=New-Object Security.AccessControl.DirectorySecurity;"
                 "$acl.SetAccessRuleProtection($true,$false);$acl.SetOwner($sid);"
                 "foreach($x in @($sid,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))){"
                 "$rule=[Security.AccessControl.FileSystemAccessRule]::new($x,'FullControl','ContainerInherit,ObjectInherit','None','Allow');$acl.AddAccessRule($rule)};"
                 "[IO.Directory]::SetAccessControl($target,$acl);exit 0")
        cp=sp.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',command],
            env={**os.environ,'GM_FAKE_ACL_DIR':str(path)},stdout=sp.PIPE,stderr=sp.STDOUT,creationflags=NOWINDOW)
        if cp.returncode:raise RuntimeError('cannot make synthetic fixture private: '+cp.stdout.decode('utf-8',errors='replace'))
    return path

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--dotnet',required=True,type=Path);ap.add_argument('--pg-bin',required=True,type=Path)
    args=ap.parse_args()
    if os.name!='nt':raise SystemExit('This Windows fixture checks ACL and junction behavior; Ubuntu separately required.')
    gm=ROOT/'GmWeb/bin/Release/net10.0/GmWeb.dll'
    parent=ROOT/'artifacts'/'gm-backup-status-tests';parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent) as d0:
        d=Path(d0);admin=secrets.token_hex(32);operator=secrets.token_hex(32)
        af=d/'admin';of=d/'operator';af.write_text(admin);of.write_text(operator)
        checks=0
        def check(ok,label):
            nonlocal checks
            if not ok:raise RuntimeError(label)
            checks+=1;print('PASS',label,flush=True)
        def start(root):
            port=free_port()
            env={**os.environ,'ELF_GM_PORT':str(port),'ELF_GM_TOKEN_FILE':str(af),'ELF_GM_OPERATOR_TOKEN_FILE':str(of),
                 'ELF_STORE_PATH':str(d/'unused-store.json')}
            if root is None:env.pop('ELF_GM_BACKUP_ROOT',None)
            else:env['ELF_GM_BACKUP_ROOT']=str(root)
            log=d/('gm-'+str(port)+'.stdout')
            with log.open('wb') as out:p=sp.Popen([str(args.dotnet),str(gm)],cwd=d,env=env,stdout=out,stderr=sp.STDOUT,creationflags=NOWINDOW)
            for _ in range(100):
                if p.poll() is not None:raise RuntimeError('candidate GM stopped before ready')
                try:
                    if req(port)[0]==401:return p,port,log
                except OSError:pass
                time.sleep(.08)
            stop(p);raise RuntimeError('isolated GM not ready')
        archive=b'FAKE NON-DATABASE ARCHIVE'
        declared_hash=hashlib.sha256(archive).hexdigest()
        data=dict(format='freshroot-pg-backup-v1',file='save.pgdump',bytes=len(archive),
                  sha256=declared_hash,utc='2026-12-25T01:01:01+00:00',pg_dump='pg_dump (PostgreSQL) 16.4')
        root=private_directory(d/'private-backup-root')
        def bundle(name,manifest=None,content=archive):
            b=private_directory(root/name)
            if manifest is not None:(b/'manifest.json').write_text(json.dumps(manifest),encoding='utf-8')
            if content is not None:(b/'save.pgdump').write_bytes(content)
            return b
        good=bundle('SYNTHETIC_PRIVATE_GOOD',data)
        bundle('SYNTHETIC_LENGTH_MISMATCH',{**data,'bytes':len(archive)+1})
        bundle('SYNTHETIC_MISSING_ARCHIVE',data,None)
        bundle('SYNTHETIC_TRAVERSAL',{**data,'file':'../outside.pg'},archive)
        bundle('SYNTHETIC_EXTRA_FIELD',{**data,'username':'SYNTHETIC_SECRET'},archive)
        b=bundle('SYNTHETIC_OVERSIZE',None,archive);(b/'manifest.json').write_bytes(b' '*16385)
        bundle('SYNTHETIC_PARTIAL',None,None)
        b=bundle('SYNTHETIC_HARDLINK_MANIFEST',None,archive)
        # Synthetic external content ONLY. The service must reject linked files.
        outside=d/'fake-external-manifest';outside.write_text(json.dumps(data),encoding='utf-8')
        os.link(outside,b/'manifest.json')
        b=bundle('SYNTHETIC_HARDLINK_ARCHIVE',data,None)
        outside_archive=d/'fake-external-archive';outside_archive.write_bytes(archive)
        os.link(outside_archive,b/'save.pgdump')
        external_dir=private_directory(d/'not-in-root')
        (external_dir/'manifest.json').write_text(json.dumps(data));(external_dir/'save.pgdump').write_bytes(archive)
        junction=root/'SYNTHETIC_JUNCTION'
        cp=sp.run(['cmd.exe','/d','/c','mklink','/J',str(junction),str(external_dir)],
            stdout=sp.DEVNULL,stderr=sp.DEVNULL,creationflags=NOWINDOW)
        if cp.returncode:raise RuntimeError('cannot create isolated junction test fixture')
        logs=[]
        try:
            p,port,log=start(root);logs.append(log)
            try:
                check(req(port)[0]==401,'anonymous denied')
                check(req(port,key=operator)[0]==403,'ordinary GM denied')
                check(req(port,key=admin,method='POST')[0]==405,'mutation method refused')
                check(req(port,'/api/v4/backup-status?path=..',admin)[0]==400,'arbitrary path parameter rejected')
                code,res=req(port,key=admin);x=res.get('data',{})
                if not x.get('available'):print('Fixture status:',code,x,flush=True)
                check(code==200 and res.get('success') and x.get('configured') and x.get('available'),'admin local private metadata inventory')
                print('inventory counts',x.get('inspected'),x.get('invalidOrIncomplete'),len(x.get('records',[])),flush=True)
                states=[y['state'] for y in x['records']]
                check(states.count('metadata-length-match')==1,'only normal unlinked metadata has matching length')
                check(states.count('length-mismatch')==1,'length mismatch shown')
                check(states.count('archive-missing-or-unsafe')==2,'missing archive and linked archive refused')
                check(x['invalidOrIncomplete']==9 and x['inspected']==10,'oversize/traversal/extra/partial and linked directory/files counted invalid')
                check(x['archiveShaVerified'] is False and x['restoreVerified'] is False and x['verificationLevel']=='manifest-and-length-only','no archive hash or restore claim')
                serialized=json.dumps(res)
                for secret in (str(root),declared_hash,'SYNTHETIC_','SYNTHETIC_SECRET','pg_dump','save.pgdump'):
                    check(secret.lower() not in serialized.lower(),'no extra/path/hash metadata leaked')
                check(req(port,'/api/v4/backup-status/download',admin)[0]==404,'no archive download route')
            finally:stop(p)
            # Real existing verification CLI confirms the matching fake manifest is
            # not a restorable/archive-integrity result. It validates only fake bytes.
            verify=sp.run([os.sys.executable,'-I','-X','utf8',str(ROOT/'tools/backup-v4/pg_backup.py'),
                '--pg-bin',str(args.pg_bin),'verify','--bundle',str(good)],cwd=d,
                stdout=sp.PIPE,stderr=sp.STDOUT,creationflags=NOWINDOW,timeout=30)
            check(verify.returncode!=0 and b'pg_restore' in verify.stdout,'real pg_backup verifier rejects fake archive despite matching metadata')
            for cfg,configured in [(None,False),('relative/path',True),(str(root/'..'/'private-backup-root'),True),
                                   (str(junction),True),(r'\\localhost\never-read',True)]:
                p,port,log=start(cfg);logs.append(log)
                try:
                    code,r=req(port,key=admin)
                    check(code==200 and r['data']['configured']==configured and not r['data']['available'] and r['data']['records']==[],
                          'unconfigured/unsafe root unavailable without content')
                finally:stop(p)
            shared=private_directory(d/'shared-fixture')
            cp=sp.run(['icacls.exe',str(shared),'/grant:r','*S-1-5-11:(OI)(CI)RX'],stdout=sp.DEVNULL,stderr=sp.DEVNULL,creationflags=NOWINDOW)
            if cp.returncode:raise RuntimeError('cannot make synthetic shared root')
            p,port,log=start(shared);logs.append(log)
            try:check(not req(port,key=admin)[1]['data']['available'],'non-private ACL rejected')
            finally:stop(p)
            bounded=private_directory(d/'bounded-fixtures')
            for n in range(130):(bounded/('dir'+str(n))).mkdir()
            p,port,log=start(bounded);logs.append(log)
            try:
                x=req(port,key=admin)[1]['data']
                check(x['available'] and x['truncated'] and x['inspected']==128,'bounded scan reports partial inventory')
            finally:stop(p)
        finally:
            # Explicitly unlink only the created junction, not its target.
            if junction.exists():os.rmdir(junction)
        check(external_dir.is_dir() and outside.is_file() and outside_archive.is_file(),'outside synthetic data not altered')
        for log in logs:
            text=log.read_text(encoding='utf-8',errors='replace')
            check(admin not in text and operator not in text and str(root) not in text and 'SYNTHETIC_SECRET' not in text,'audit excludes keys and metadata paths')
        print(f'PASS {checks} isolated backup metadata/authorization checks; no actual archive contents, data service or real backup touched.')
if __name__=='__main__':main()
