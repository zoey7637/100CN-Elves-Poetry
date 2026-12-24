"""Real GM Web -> FreshRoot -> independent PG credential acceptance (Windows loopback only)."""
from pathlib import Path
import argparse, hashlib, http.client, json, os, re, secrets, socket, struct
import subprocess as sp, tempfile, time, sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools/qa-automation100"))
from git_private_verify import private_verify_root
NOWINDOW=getattr(sp,'CREATE_NO_WINDOW',0)
def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));return sock.getsockname()[1]
def probe_all(ports):
    held=[]
    try:
        for port in sorted(set(ports)):
            s=socket.socket()
            try:
                if hasattr(socket,'SO_EXCLUSIVEADDRUSE'):s.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
                s.bind(('127.0.0.1',port));held.append(s)
            except OSError as e:s.close();raise RuntimeError(f'port {port} not free; abort, no other process stopped') from e
    finally:
        for s in held:s.close()
def request(port,path,data=None,key=None):
    c=http.client.HTTPConnection('127.0.0.1',port,timeout=20);headers={'Content-Type':'application/json'}
    if key:headers['X-GM-Key']=key
    try:
        c.request('POST' if data is not None else 'GET',path,None if data is None else json.dumps(data),headers)
        r=c.getresponse();b=r.read();return r.status,json.loads(b) if b else {}
    finally:c.close()
def crc_table():
    table=[0]*256;n=1;step=128
    while step:
        n=(0x4DB89129^(n>>1)) if n&1 else n>>1
        for i in range(0,256,step*2):
            for j in range(step):table[i+step+j]=table[i+j]^n
        step>>=1
    return table
TABLE=crc_table()
def packet(op,body):
    b=bytearray(13+len(body));b[0]=1;struct.pack_into('<HI',b,1,op,len(b));b[13:]=body
    crc=0xFFFFFFFF
    for x in b[11:]:crc=TABLE[(crc^x)&255]^(crc>>8)
    struct.pack_into('<I',b,7,(~crc)&0xFFFFFFFF);return b
def exactly(s,count):
    b=bytearray()
    while len(b)<count:
        x=s.recv(count-len(b))
        if not x:raise EOFError()
        b.extend(x)
    return bytes(b)
def frame(s):
    h=exactly(s,16);size=struct.unpack_from('<I',h,3)[0]
    if not 16<=size<=1048576:raise RuntimeError('unexpected frame size')
    return h[0],struct.unpack_from('<H',h,1)[0],exactly(s,size-16)
def peer(mac):
    s=socket.create_connection(('127.0.0.1',10019),timeout=8)
    try:
        if frame(s)[:2]!=(1,1):raise RuntimeError('unexpected game initial frame')
        body=bytearray(20);body[8:20]=mac.encode('ascii');s.sendall(packet(585,body));return s
    except BaseException:s.close();raise
def closed(s):
    s.settimeout(8)
    try:
        while s.recv(65536):pass
        return True
    except (ConnectionResetError,ConnectionAbortedError):return True

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--dotnet',required=True,type=Path);ap.add_argument('--pg-bin',required=True,type=Path)
    ap.add_argument('--work-dir',required=True,type=Path);a=ap.parse_args()
    if os.name!='nt':raise SystemExit('Windows acceptance; Ubuntu not exercised.')
    dot=a.dotnet.resolve(strict=True);pg=a.pg_bin.resolve(strict=True)
    fresh=(ROOT/'src/FreshRoot/bin/Release/net10.0/FreshRoot.dll').resolve(strict=True)
    gm=(ROOT/'GmWeb/bin/Release/net10.0/GmWeb.dll').resolve(strict=True)
    parent=a.work_dir.resolve(strict=True);allowed=private_verify_root(ROOT)
    if not parent.is_relative_to(allowed):raise RuntimeError('Evidence parent must be under this candidate .git/verify')
    evidence=Path(tempfile.mkdtemp(prefix='gm-credential-web-e2e-',dir=parent))
    report=evidence/'result.txt'
    def log(line):
        print(line,flush=True)
        with report.open('a',encoding='utf-8') as f:f.write(line+'\n')
    checks=0
    def expect(ok,label):
        nonlocal checks
        if not ok:raise RuntimeError(label)
        checks+=1;log('PASS '+label)
    for dll in (fresh,gm):log(dll.name+' SHA256='+hashlib.sha256(dll.read_bytes()).hexdigest())
    script=(ROOT/'channel_info.etc').read_bytes()
    # All source channel rows plus spare injected endpoints. ChannelTable assigns
    # successive game ports from 20000, along with 10019 and possible 10068.
    rows=len(re.findall(rb'(?m)^\s*\d+\s+\x60[^\x60]+\x60\s+\d+\s+',script))
    fixed={5052,7001,10019,10068,20181,*range(20000,20000+rows+8)}
    probe_all(fixed);log('PASS fixed ports preflight '+','.join(map(str,sorted(fixed))))
    tmp=tempfile.TemporaryDirectory(prefix='private-fixture-',dir=evidence);d=Path(tmp.name)
    cluster=d/'pg';pw=d/'db.pass';admin_file=d/'admin.token';op_file=d/'operator.token';cfg=d/'config.json'
    dbpw=secrets.token_hex(24);admin=secrets.token_hex(32);operator=secrets.token_hex(32)
    user='gm-fixture-'+secrets.token_hex(5);password=secrets.token_hex(18)
    for path,value in ((pw,dbpw),(admin_file,admin),(op_file,operator)):path.write_text(value+'\n',encoding='ascii')
    pgport=free_port()
    while pgport in fixed:pgport=free_port()
    gmport=free_port()
    while gmport in fixed or gmport==pgport:gmport=free_port()
    log(f'dynamic test ports: GM={gmport} PostgreSQL={pgport}')
    env={**os.environ,'ELF_BIND':'127.0.0.1','ELF_STORE':'postgres','ELF_GM_PORT':str(gmport),
        'ELF_GM_TOKEN_FILE':str(admin_file),'ELF_GM_OPERATOR_TOKEN_FILE':str(op_file),'ELF_STORE_PATH':str(d/'state/store.json'),
        'ELF_TLS':'0','ELF_REGISTER':'0','DOTNET_ROOT':str(dot.parent),
        'PATH':str(pg)+os.pathsep+str(dot.parent)+os.pathsep+os.environ.get('PATH','')}
    for item in ('CREDENTIALS_DIRECTORY','ELF_TLS_DIR','PVF_PATH'):env.pop(item,None)
    exe=lambda n:pg/(n+'.exe');ctl=[exe('pg_ctl'),'-D',cluster]
    processes=[];handles=[];peers=[];pgup=False
    def run(cmd,label,timeout=90,verify=True):
        with (d/(label+'.stdout')).open('ab') as f:
            rc=sp.run(list(map(str,cmd)),cwd=d,env=env,stdout=f,stderr=sp.STDOUT,timeout=timeout,creationflags=NOWINDOW).returncode
        if verify:expect(rc==0,label)
        return rc
    def start(cmd,label):
        f=(d/(label+'.stdout')).open('ab');handles.append(f)
        p=sp.Popen(list(map(str,cmd)),cwd=d,env=env,stdout=f,stderr=sp.STDOUT,creationflags=NOWINDOW);processes.append(p);return p
    def stop(p):
        if p.poll() is None:
            p.terminate()
            try:p.wait(15)
            except sp.TimeoutExpired:p.kill();p.wait(5)
    def pg_start(label):
        nonlocal pgup
        pgup=True
        run(ctl+['-w','-t','45','-l',d/'postgres.stdout','-o',f'-h 127.0.0.1 -p {pgport}','start'],label)
    def pg_stop(label):
        nonlocal pgup
        run(ctl+['-w','-t','45','-m','fast','stop'],label)
        expect(run(ctl+['status'],label+'-status',verify=False)==3,label+' confirmed stopped')
        pgup=False
    def services(label):
        ready=d/'state/ready';ready.unlink(missing_ok=True)
        game=start([dot,fresh,'run','--root',d],label+'-freshroot')
        for _ in range(500):
            if game.poll() is not None:raise RuntimeError('isolated FreshRoot stopped before ready')
            if ready.exists():
                try:
                    if request(5052,'/health')[1].get('ok'):break
                except OSError:pass
            time.sleep(.1)
        else:raise RuntimeError('isolated FreshRoot never ready')
        expect(True,label+' FreshRoot ready with own root')
        web=start([dot,gm],label+'-gmweb')
        for _ in range(100):
            if web.poll() is not None:raise RuntimeError('isolated GmWeb stopped before ready')
            try:
                if request(gmport,'/api/unlock')[0]==401:break
            except OSError:pass
            time.sleep(.08)
        else:raise RuntimeError('isolated GmWeb never ready')
        expect(True,label+' GmWeb loopback authentication boundary');return game,web
    def call(op,payload,key=admin):
        return request(gmport,'/api/call',{'operation':op,'payload':payload},key)
    def observe():
        code,r=call('moderation-account',{'accountId':user})
        if code!=200 or not r.get('success') or r['data']['accountId']!=user:raise RuntimeError('exact isolated account observation failed')
        return r['data']
    def transition(op,old,expected):
        code,r=call(op,{'accountId':user,'revision':str(old),'reason':'isolated web acceptance'});x=r.get('data',{})
        expect(code==200 and r.get('success') and x.get('confirmed') and x.get('revision')==str(old+1)
            and x.get('accountId')==user and x.get('banned') is expected,op+' exact Web->IPC->PG readback')
        return x
    def auth(mac,path='/auth/login'):
        return request(5052,path,{'account':user,'password':password,'mac':mac})
    def wait_sessions(count,label):
        for _ in range(60):
            if observe()['activeSessions']==count:expect(True,label);return
            time.sleep(.1)
        raise RuntimeError(label)
    failure=None
    try:
        run([exe('initdb'),'-D',cluster,'-U','dotcheck','--pwfile',pw,'--auth=scram-sha-256','--no-locale','--encoding=UTF8','--no-sync'],'fresh isolated PG')
        pw.unlink();pg_start('start independent PG')
        data=json.loads((ROOT/'config.json').read_text(encoding='utf-8-sig'))
        data.update(publicAddress='127.0.0.1',channelPort=7001,gamePort=10019,relayPort=20181,
                    database={'host':'127.0.0.1','port':pgport,'database':'postgres','username':'dotcheck','password':dbpw})
        cfg.write_text(json.dumps(data),encoding='utf-8');(d/'channel_info.etc').write_bytes(script)
        run([dot,fresh,'initialize-db','--root',d],'initialize new credential schema')
        run([dot,fresh,'validate-db','--root',d],'validate new credential schema')
        game,web=services('first')
        expect(auth('020000000061','/auth/register')[1].get('ok'),'disposable test account registered')
        before=observe();expect(before['revision']=='1' and not before['banned'],'initial PG revision 1 and unbanned')
        expect(request(gmport,'/api/unlock',key=operator)[1].get('role')=='operator','operator credential separate')
        expect(request(gmport,'/api/unlock',key=admin)[1].get('role')=='superadmin','superadmin credential separate')
        for op,payload in [('moderation-account',{'accountId':user}),
            ('moderation-ban',{'accountId':user,'revision':'1','reason':'fixture'}),
            ('moderation-unban',{'accountId':user,'revision':'1','reason':'fixture'})]:
            expect(call(op,payload,key=operator)[0]==403,'ordinary GM rejected '+op)
            expect(call(op,payload,key=None)[0]==401,'anonymous rejected '+op)
        expect(auth('020000000061')[1].get('ok'),'fresh legitimate login ticket')
        active=peer('020000000061');peers.append(active)
        wait_sessions(1,'real C585 authenticates isolated preselection session')
        expect(auth('020000000062')[1].get('ok'),'unconsumed old login ticket')
        ban=transition('moderation-ban',1,True)
        expect(ban['disconnectRequested']>=1,'ban requested exact authenticated stream closure')
        expect(closed(active),'actual banned game TCP stream closed');active.close()
        wait_sessions(0,'game handler removed old authenticated session')
        expect(auth('020000000061')[0]==401,'banned password login rejected')
        code,wrong=call('moderation-unban',{'accountId':user,'revision':'1','reason':'old confirmation'})
        old=observe();expect(code==409 and wrong.get('unknown') and old['revision']=='2' and old['banned'],'old account revision rejected with state unchanged')
        transition('moderation-unban',2,False)
        stale=peer('020000000062');peers.append(stale)
        try:
            stale.sendall(packet(8,b'\x00\x00\x00'))
            stale.settimeout(6);denied=False
            for _ in range(32):
                cls,op,body=frame(stale)
                if (cls,op)==(1,8):denied=body==b'\x00\x01\x00';break
            expect(denied,'old unredeemed ticket fails roster after same-process unban')
        except (EOFError,ConnectionResetError,ConnectionAbortedError):
            expect(True,'old unredeemed ticket connection closed after same-process unban')
        finally:stale.close()
        wait_sessions(0,'old ticket never entered authenticated sessions')
        expect(auth('020000000063')[1].get('ok'),'new password login after unban')
        new=peer('020000000063');peers.append(new)
        wait_sessions(1,'fresh ticket really authenticates after unban')
        new.close();wait_sessions(0,'fresh fixture session cleanup')
        transition('moderation-ban',3,True)
        stop(web);stop(game);pg_stop('stop own PG before banned restart')
        pg_start('restart isolated PG for banned persistence')
        game,web=services('banned-restart');state=observe()
        expect(state['banned'] and state['revision']=='4' and auth('020000000064')[0]==401,'ban persists across service plus PG restart')
        transition('moderation-unban',4,False)
        stop(web);stop(game);pg_stop('stop own PG before unbanned restart')
        pg_start('restart isolated PG for unbanned persistence')
        game,web=services('unbanned-restart');state=observe()
        expect(not state['banned'] and state['revision']=='5' and auth('020000000065')[1].get('ok'),'unban and original password persist across service plus PG restart')
        stop(web);stop(game);pg_stop('final own PG stop')
    except BaseException as e:
        failure=e;log('FAIL '+type(e).__name__+': '+str(e))
    finally:
        for s in peers:s.close()
        for p in reversed(processes):stop(p)
        if pgup:
            run(ctl+['-w','-t','45','-m','fast','stop'],'cleanup own cluster',verify=False)
            if run(ctl+['status'],'cleanup cluster status',verify=False)!=3:
                log('FAIL own cluster stop unverified; preserving private fixture')
                tmp._finalizer.detach()
                raise RuntimeError('own PG stop could not be verified')
        for h in handles:h.close()
        expect(all(p.poll() is not None for p in processes),'captured test child processes stopped')
        # Keep only sanitized test report, not raw logs with disposable credentials.
        for f in d.glob('*.stdout'):
            body=f.read_text(encoding='utf-8',errors='replace')
            if any(k in body for k in (dbpw,admin,operator,password)):
                log('FAIL secret appeared in isolated output: '+f.name);failure=failure or RuntimeError('secret in child output')
        for f in (pw,admin_file,op_file,cfg):f.unlink(missing_ok=True)
        expect(not any(f.exists() for f in (pw,admin_file,op_file,cfg)),'temporary token and plaintext configuration files removed')
        if d.parent!=evidence or not d.name.startswith('private-fixture-'):raise RuntimeError('unexpected cleanup target')
        tmp.cleanup();expect(not d.exists(),'isolated temporary cluster and fixture removed')
        # TIME_WAIT may block rebinding after a connection, so check actual listeners.
        ports=','.join(map(str,sorted(fixed|{pgport,gmport})))
        cmd=("$ProgressPreference='SilentlyContinue';$ErrorActionPreference='Stop';"
             "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
             f"$wanted=@({ports});$onPorts=@(Get-NetTCPConnection -State Listen | Where-Object {{$_.LocalPort -in $wanted}});"
             "$hits=@($onPorts | Where-Object {$_.LocalAddress -in @('127.0.0.1','0.0.0.0','::','::ffff:127.0.0.1')});"
             "$other=@($onPorts | Where-Object {$_.LocalAddress -notin @('127.0.0.1','0.0.0.0','::','::ffff:127.0.0.1')} | ForEach-Object { $_.LocalAddress+':'+$_.LocalPort });"
             "Write-Output ('GM_LISTENERS='+($hits.LocalPort -join ','));Write-Output ('OTHER_ADDRESSES_PRESERVED='+($other -join ','));exit 0")
        # Only our exact IPv4 loopback bindings or overlapping wildcards are
        # relevant. A separate 127.0.0.2 listener belongs to another address
        # and must be preserved. Never stop any external process.
        for _ in range(6):
            listen=sp.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',cmd],capture_output=True,encoding='utf-8',errors='replace',creationflags=NOWINDOW,timeout=20)
            observations=[line.strip() for line in listen.stdout.splitlines() if line.strip().startswith('GM_LISTENERS=')]
            others=[line.strip() for line in listen.stdout.splitlines() if line.strip().startswith('OTHER_ADDRESSES_PRESERVED=')]
            log('cleanup listener probe: exit='+str(listen.returncode)+' result='+','.join(observations or ['missing']))
            if others:log('separate-address listeners not touched: '+','.join(others))
            if listen.returncode==0 and observations==['GM_LISTENERS=']:break
            time.sleep(1)
        expect(listen.returncode==0 and observations==['GM_LISTENERS='],'no 127.0.0.1 or wildcard listener at any test port after cleanup')
    if failure:raise RuntimeError('isolated acceptance failed; see '+str(report))
    log(f'PASS {checks} real local Web/IPC/PG credential and cleanup checks; no production data or GUI.')
    print('Evidence:',report)
if __name__=='__main__':main()
