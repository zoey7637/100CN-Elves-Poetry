"""Offline, loopback-only acceptance checks. Uses an isolated PostgreSQL cluster (never the machine's DB)."""
from pathlib import Path
import argparse, json, http.client, os, secrets, shutil, socket, subprocess as sp, tempfile, time, sys
def expect(flag, label):
    if not flag: raise RuntimeError(label)
    print('PASS',label,flush=True)
def free_port():
    with socket.socket() as s: s.bind(('127.0.0.1',0)); return s.getsockname()[1]
def request(port,uri,data=None,token=None):
    c=http.client.HTTPConnection('127.0.0.1',port,timeout=12); headers={'Content-Type':'application/json'}
    if token: headers['X-GM-Key']=token
    try:
        c.request('POST' if data is not None else 'GET',uri,None if data is None else json.dumps(data),headers)
        r=c.getresponse(); b=r.read(); return r.status,json.loads(b) if b else {}
    finally:c.close()
def main():
    arg=argparse.ArgumentParser();arg.add_argument('--multiplayer',action='store_true',help='also run prebuilt isolated two-player regression suites');arg.add_argument('--dotnet',required=True);arg.add_argument('--pg-bin',required=True);arg.add_argument('--work-dir',required=True);a=arg.parse_args()
    w=Path(__file__).resolve().parents[1];pg=Path(a.pg_bin).resolve();v=Path(a.work_dir).resolve()
    if any(v==p or v.is_relative_to(p) for p in [w/'src',w/'GmWeb',w/'Launcher']): raise RuntimeError('test directory must be separate')
    v.mkdir(parents=True,exist_ok=True); d=Path(tempfile.mkdtemp(prefix='local-e2e-',dir=v));cluster=d/'pg';pw=d/'db.pass';gt=d/'gm.token';cfg=d/'config.json'
    pgpwd=secrets.token_hex(18);token=secrets.token_hex(32);password=secrets.token_hex(14);pgport=free_port()
    pw.write_text(pgpwd+'\n',encoding='utf-8');gt.write_text(token,encoding='ascii')
    env={**os.environ,'ELF_BIND':'127.0.0.1','ELF_STORE':'postgres','ELF_GM_TOKEN_FILE':str(gt),'ELF_STORE_PATH':str(d/'state/store.json'),'ELF_TLS':'0','ELF_REGISTER':'0','DNF100_AUTH_BIND':'127.0.0.1','PATH':str(Path(a.dotnet).parent)+os.pathsep+os.environ['PATH'],'DOTNET_ROOT':str(Path(a.dotnet).parent)}
    for key in ['CREDENTIALS_DIRECTORY','ELF_TLS_DIR']:env.pop(key,None)
    env['PATH']=str(pg)+os.pathsep+env['PATH']
    processes=[]; files=[];pgup=False
    def run(command,label,timeout=75):
        with (d/(label+'.stdout')).open('ab') as f: result=sp.run(list(map(str,command)),env=env,cwd=d,stdout=f,stderr=sp.STDOUT,timeout=timeout,creationflags=getattr(sp,'CREATE_NO_WINDOW',0))
        expect(result.returncode==0,label)
    def start(cmd,label):
        f=(d/(label+'.stdout')).open('ab'); files.append(f);p=sp.Popen(list(map(str,cmd)),env=env,cwd=d,stdout=f,stderr=sp.STDOUT,creationflags=getattr(sp,'CREATE_NO_WINDOW',0));processes.append(p);return p
    def stop(p):
        if p.poll() is None:
            p.terminate()
            try:p.wait(timeout=15)
            except sp.TimeoutExpired:p.kill();p.wait()
    dll=w/'src/FreshRoot/bin/Release/net10.0/FreshRoot.dll'; gm=w/'GmWeb/bin/Release/net10.0/GmWeb.dll';elf=w/'Launcher/bin/Release/net10.0-windows/DnfBridge.dll'
    try:
        # Never stop other processes on occupied ports. Never attach to a preexisting service.
        for port in [5051,5052,7001,10019]:
            with socket.socket() as s:s.bind(('127.0.0.1',port))
        run([a.dotnet,elf,'--check'],'launcher-window-and-profile')
        run([pg/'initdb.exe','-D',cluster,'-U','dotcheck','--pwfile',pw,'--auth=scram-sha-256','--no-locale','--encoding=UTF8','--no-sync'],'fresh-local-pg')
        pw.unlink()
        ctl=[pg/'pg_ctl.exe','-D',cluster,'-w','-t','45']
        run(ctl+['-l',d/'pg.stdout','-o',f'-p {pgport} -h 127.0.0.1','start'],'start-isolated-pg');pgup=True
        data=json.loads((w/'config.json').read_text(encoding='utf-8-sig')); data.update(publicAddress='127.0.0.1',relayPort=20181,database={'host':'127.0.0.1','port':pgport,'database':'postgres','username':'dotcheck','password':pgpwd});cfg.write_text(json.dumps(data),encoding='utf-8');shutil.copyfile(w/'channel_info.etc',d/'channel_info.etc')
        run([a.dotnet,dll,'initialize-db','--root',d],'create-pg-schema'); run([a.dotnet,dll,'validate-db','--root',d],'validate-pg-schema')
        if a.multiplayer:
            # Never let baseline tests reach the local default DB. Each child inherits only our fresh cluster and a disposable temp dir.
            extra={'FRESHROOT_TEST_DB_HOST':'127.0.0.1','FRESHROOT_TEST_DB_PORT':str(pgport),'FRESHROOT_TEST_DB_USER':'dotcheck','FRESHROOT_TEST_DB_PASSWORD':pgpwd,'FRESHROOT_TEST_DB_MAINTENANCE':'postgres','ELF_STORE':'file','TEMP':str(d),'TMP':str(d),'TMPDIR':str(d)}
            me={**env,**extra}; me.pop('PVF_PATH',None)
            suite_names=['TownHandoffChecks','MultiplayerThirdChecks','MultiplayerFourthChecks','MultiplayerFifthChecks','MultiplayerSixChecks','MultiplayerNineChecks','MultiplayerTenChecks']
            failures=[]
            for suite in suite_names:
                test=w/'tools'/suite/'bin/Release/net10.0'/(suite+'.dll')
                if not test.is_file(): raise RuntimeError('Build this test before running: '+suite)
                with (d/(suite+'.stdout')).open('wb') as f:
                    rc=sp.run([a.dotnet,str(test)],cwd=w,env=me,stdout=f,stderr=sp.STDOUT,timeout=400,creationflags=getattr(sp,'CREATE_NO_WINDOW',0)).returncode
                if rc: failures.append(suite);print('FAIL',suite,flush=True)
                else:print('PASS',suite,flush=True)
            expect(not failures,'isolated multiplayer suites: '+','.join(failures))
        def game(label):
            ready=d/'state/ready'; ready.unlink(missing_ok=True)
            p=start([a.dotnet,dll,'run','--root',d],label)
            for i in range(180):
                if ready.exists() or p.poll() is not None:break
                time.sleep(.12)
            expect(p.poll() is None and ready.exists(),label+'-ready');return p
        g=game('auth-first')
        expect(request(5052,'/health')[1].get('ok'), 'launcher-health')
        profile={'account':'dotcheck1','password':password,'mac':'020000000001'}
        expect(request(5052,'/auth/register',profile)[1].get('ok'),'register-isolated-test-account')
        expect(request(5052,'/auth/login',profile)[1].get('ok'),'login-with-valid-credentials')
        m=start([a.dotnet,gm],'gm')
        for i in range(50):
            try:
                r=request(5051,'/api/config');break
            except OSError:
                if m.poll() is not None:raise RuntimeError('gm stopped')
                time.sleep(.15)
        expect(r[0]==401,'gm-requires-authentication')
        expect(request(5051,'/api/unlock',token=token)[0]==200,'gm-admin-authorized')
        st,result=request(5051,'/api/call',{'operation':'status','payload':{}},token)
        expect(st==200 and result.get('success') and result['data']['accounts']==1,'gm-reports-one-db-account')
        stop(m);stop(g);run(ctl+['-m','fast','stop'],'stop-pg-1');pgup=False
        run(ctl+['-l',d/'pg.stdout','-o',f'-p {pgport} -h 127.0.0.1','start'],'restart-postgres');pgup=True
        g=game('auth-after-restart');expect(request(5052,'/auth/login',profile)[1].get('ok'),'credential-persists-through-server-and-db-restart')
    finally:
        for p in reversed(processes):stop(p)
        if pgup:sp.run([str(pg/'pg_ctl.exe'),'-D',str(cluster),'-w','-t','40','-m','fast','stop'],cwd=d,env=env,capture_output=True,timeout=45,creationflags=getattr(sp,'CREATE_NO_WINDOW',0))
        for f in files:f.close()
        pw.unlink(missing_ok=True);gt.unlink(missing_ok=True);cfg.unlink(missing_ok=True)
    print('Validated local paths only; real DNF GUI, multiplayer and public connectivity are separate checks.')
if __name__=='__main__':main()

