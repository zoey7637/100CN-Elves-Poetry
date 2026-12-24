"""Offline Windows RBAC smoke test; uses only an isolated local IPC fixture and disposable tokens."""
from pathlib import Path
from urllib.request import Request, ProxyHandler, build_opener
from urllib.error import HTTPError, URLError
import argparse, hashlib, json, os, secrets, shutil, socket, subprocess, tempfile, time

ROOT = Path(__file__).resolve().parents[1]
opener = build_opener(ProxyHandler({}))
CS_FIXTURE = r'''
#nullable enable
using System;
using System.Linq;
using System.Buffers.Binary;
using System.IO.Pipes;
using System.IO;
using System.Text;
using System.Text.Json;
int step=0;
foreach(var expected in new[]{"dashboard-aggregate","dashboard-aggregate","status","moderation-session","moderation-kick","moderation-kick","moderation-kick","moderation-kick","moderation-session",
    "moderation-account","moderation-ban","moderation-ban","moderation-account",
    "moderation-unban","moderation-account","moderation-ban","moderation-ban","moderation-account","moderation-account"}){
    using var pipe=new NamedPipeServerStream(args[0],PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.CurrentUserOnly);
    pipe.WaitForConnection();byte[] h=new byte[4];pipe.ReadExactly(h);
    int len=BinaryPrimitives.ReadInt32LittleEndian(h);
    if(len<1 || len>512)throw new InvalidDataException("Unexpected request length");
    byte[] b=new byte[len];pipe.ReadExactly(b);
    using var req=JsonDocument.Parse(b);
    if(req.RootElement.GetProperty("operation").GetString()!=expected)throw new InvalidDataException("Unexpected operation");
    var payload=req.RootElement.GetProperty("payload");
    string reply;
    if(expected=="status")reply="""{"success":true,"data":{"accounts":7,"characters":2}}""";
    else if(expected=="dashboard-aggregate"){
        bool includeAdmin=payload.GetProperty("includeAdmin").GetBoolean();
        if(includeAdmin!=(step==1)||payload.EnumerateObject().Count()!=1)throw new InvalidDataException("Incorrect aggregate role");
        var utc=DateTimeOffset.UtcNow;
        reply=JsonSerializer.Serialize(new{success=true,error=(string?)null,data=new{schema="freshroot-gm-aggregate-dashboard-v1",
            storage=new{state="AVAILABLE",backend="file",code="ok",observedUtc=utc,accounts=7,characters=2,createdHistoryState="UNAVAILABLE",createdDays=(object?)null},
            live=new{state="AVAILABLE",code="ok",observedUtc=utc,selectedOnline=1,partitionState="UNAVAILABLE",groups=(object?)null,unmappedOnline=(int?)null},
            activity=new{state="UNAVAILABLE",code="activity-not-observed",observedUtc=(object?)null,revision=(string?)null,masterEnabled=(bool?)null,
                         configured=(int?)null,active=(int?)null,scheduled=(int?)null,ended=(int?)null,disabled=(int?)null,masterSuppressed=(int?)null},
            admin=includeAdmin?new{state="UNAVAILABLE",code="ledger-unavailable",observedUtc=(object?)null,
                                  credentialLedgerRecords7UtcDays=(long?)null,directItemReceiptRecords7UtcDays=(long?)null}:null,
            playerActivityHistoryState="UNAVAILABLE_NO_PERSISTENT_SESSION_TELEMETRY"}});
    }
    else if(expected is "moderation-account" or "moderation-ban" or "moderation-unban"){
        string? account=payload.GetProperty("accountId").GetString();
        if(account!=(step==18?"MISSING_FIXTURE_ACCOUNT":"PRIVATE_ACCOUNT_FIXTURE"))throw new InvalidDataException("Account fixture target mismatch");
        if(expected=="moderation-account"){
            reply=step switch{
                9=>"""{"success":true,"data":{"accountId":"PRIVATE_ACCOUNT_FIXTURE","exists":true,"banned":false,"revision":"7","reason":null,"changedUtc":null,"activeSessions":2,"extra":"PRIVATE_EXTRA"}}""",
                12=>"""{"success":true,"data":{"accountId":"PRIVATE_ACCOUNT_FIXTURE","exists":true,"banned":true,"revision":"8","reason":"fixture account reason","changedUtc":"2026-12-25T01:00:00Z","activeSessions":1}}""",
                14=>"""{"success":true,"data":{"accountId":"PRIVATE_ACCOUNT_FIXTURE","exists":true,"banned":false,"revision":"9","reason":"fixture account reason","changedUtc":"2026-12-25T01:01:00Z","activeSessions":0}}""",
                17=>"""{"success":true,"data":{"accountId":"PRIVATE_ACCOUNT_FIXTURE","exists":true,"banned":false,"revision":"11","reason":"different transition","changedUtc":"2026-12-25T01:02:00Z","activeSessions":0}}""",
                _=>"""{"success":true,"data":{"accountId":"MISSING_FIXTURE_ACCOUNT","exists":false,"banned":false,"revision":null,"reason":null,"changedUtc":null,"activeSessions":null}}"""
            };
        }else{
            string revision=step switch{10=>"6",11=>"7",13=>"8",_=>"9"};
            if(payload.GetProperty("revision").GetString()!=revision ||
               payload.GetProperty("reason").GetString()!="fixture account reason")
                throw new InvalidDataException("Account fixture confirmation mismatch");
            reply=step switch{
                10=>"""{"success":false,"error":"stale PRIVATE_ACCOUNT_FIXTURE"}""",
                11=>"""{"success":true,"data":{"accountId":"PRIVATE_ACCOUNT_FIXTURE","banned":true,"revision":"8","changedUtc":"2026-12-25T01:00:00Z","disconnectRequested":2,"disconnectPending":true}}""",
                13=>"""{"success":true,"data":{"accountId":"PRIVATE_ACCOUNT_FIXTURE","banned":false,"revision":"9","changedUtc":"2026-12-25T01:01:00Z","disconnectRequested":0,"disconnectPending":false}}""",
                15=>"""{"success":true,"data":{"accountId":"WRONG_ACCOUNT_FIXTURE","banned":true,"revision":"10","changedUtc":"2026-12-25T01:02:00Z","disconnectRequested":1,"disconnectPending":true}}""",
                _=>"""{"success":true,"data":{"accountId":"PRIVATE_ACCOUNT_FIXTURE","banned":true,"revision":"10","changedUtc":"2026-12-25T01:02:00Z","disconnectRequested":1,"disconnectPending":true}}"""
            };
        }
    }
    else{
        if(payload.GetProperty("characterId").GetInt32()!=101)throw new InvalidDataException("Fixture target mismatch");
        if(expected=="moderation-session"){
            reply=step==3?"""{"success":true,"data":{"characterId":101,"online":true,"accountId":"PRIVATE_FIXTURE","revision":"FIXTURE_CURRENT_REVISION","disconnectRequested":false,"extra":"SECRET_FIXTURE"}}""":
                """{"success":true,"data":{"characterId":101,"online":false,"accountId":"PRIVATE_OFF","revision":"unused","disconnectRequested":false}}""";
        }else{
            if(payload.GetProperty("accountId").GetString()!="PRIVATE_FIXTURE" ||
               payload.GetProperty("reason").GetString()!="fixture-only reason" ||
               payload.GetProperty("revision").GetString()!=(step==4?"STALE_FIXTURE_REVISION":"FIXTURE_CURRENT_REVISION"))
                throw new InvalidDataException("Fixture moderation confirmation mismatch");
            reply=step switch{
                4=>"""{"success":false,"error":"stale PRIVATE_FIXTURE"}""",
                5=>"""{"success":true,"data":{"characterId":101,"accountId":"PRIVATE_FIXTURE","revision":"FIXTURE_CURRENT_REVISION","disconnectRequested":true,"alreadyRequested":false,"extra":"SECRET_FIXTURE"}}""",
                6=>"""{"success":true,"data":{"characterId":101,"accountId":"PRIVATE_FIXTURE","revision":"FIXTURE_CURRENT_REVISION","disconnectRequested":true,"alreadyRequested":true}}""",
                _=>"""{"success":true,"data":{"characterId":999,"accountId":"PRIVATE_FIXTURE","revision":"FIXTURE_CURRENT_REVISION","disconnectRequested":true,"alreadyRequested":false}}"""
            };
        }
    }
    step++;
    b=Encoding.UTF8.GetBytes(reply);BinaryPrimitives.WriteInt32LittleEndian(h,b.Length);
    pipe.Write(h);pipe.Write(b);pipe.Flush();pipe.WaitForPipeDrain();
}
'''

def api(base, path, key=None, body=None):
    headers = {'X-GM-Key': key} if key else {}
    data = None if body is None else json.dumps(body).encode()
    if data is not None:
        headers['Content-Type'] = 'application/json'
    try:
        with opener.open(Request(base + path, data=data, headers=headers), timeout=10) as r:
            return r.status, json.load(r)
    except HTTPError as e:
        with e:
            return e.code, json.loads(e.read() or b'{}')

def check(truth, label):
    if not truth:
        raise RuntimeError(label)
    print('PASS', label, flush=True)

def stop(p):
    if p and p.poll() is None:
        p.terminate()
        try: p.wait(5)
        except subprocess.TimeoutExpired: p.kill(); p.wait(5)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--dotnet',default=shutil.which('dotnet') or r'F:\dotnet-sdk10\dotnet.exe')
    ap.add_argument('--gm-dll',type=Path,default=ROOT/'GmWeb/bin/Release/net10.0/GmWeb.dll')
    args=ap.parse_args()
    if os.name!='nt': raise SystemExit('This fixture uses Windows named pipes; no external database or port is touched.')
    dll=args.gm_dll.resolve(strict=True)
    outdir=ROOT/'artifacts'/'gm-v4-tests';outdir.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=outdir) as tmp:
        d=Path(tmp)
        admin, operator=secrets.token_hex(32),secrets.token_hex(32)
        for n,k in [('admin',admin),('operator',operator)]: (d/n).write_text(k,encoding='ascii')
        with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
        store=d/'mock-store.json'
        name='DNF100-GM-'+hashlib.sha256(str(store).upper().encode()).hexdigest().upper()[:24]
        project=d/'Fixture.csproj';project.write_text('<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework><OutputType>Exe</OutputType></PropertyGroup></Project>',encoding='utf-8')
        (d/'Program.cs').write_text(CS_FIXTURE,encoding='utf-8')
        # Offline NuGet configuration: this fixture has no third-party dependencies.
        config=d/'NuGet.Config';config.write_text('<configuration><packageSources><clear /></packageSources></configuration>',encoding='utf-8')
        subprocess.run([args.dotnet,'build',str(project),'-c','Release','--configfile',str(config),'-nr:false',
                        '-p:UseSharedCompilation=false','-p:NuGetAudit=false','-v:q'],check=True,cwd=d,timeout=90)
        fixture_dll=d/'bin/Release/net10.0/Fixture.dll'
        env={**os.environ,'ELF_GM_TOKEN_FILE':str(d/'admin'),'ELF_GM_OPERATOR_TOKEN_FILE':str(d/'operator'),
             'ELF_STORE_PATH':str(store),'ELF_GM_PORT':str(port)}
        base=f'http://127.0.0.1:{port}'
        log=d/'gm.log'; fixturelog=d/'fixture.log'
        server=fixture=None
        try:
            with log.open('wb') as g, fixturelog.open('wb') as b:
                fixture=subprocess.Popen([args.dotnet,str(fixture_dll),name],
                    stdout=b,stderr=subprocess.STDOUT,cwd=d,creationflags=subprocess.CREATE_NO_WINDOW)
                server=subprocess.Popen([args.dotnet,str(dll)],env=env,cwd=d,stdout=g,stderr=subprocess.STDOUT,
                    creationflags=subprocess.CREATE_NO_WINDOW)
                for _ in range(80):
                    if server.poll() is not None: raise RuntimeError('isolated GM did not start')
                    try:
                        if api(base,'/api/unlock')[0]==401: break
                    except (URLError,OSError): pass
                    time.sleep(.1)
                else: raise RuntimeError('isolated GM did not become ready')
                check(api(base,'/api/v4/dashboard')[0]==401,'dashboard rejects anonymous requests')
                check(api(base,'/api/unlock',secrets.token_hex(32))[0]==401,'invalid credential rejected')
                check(api(base,'/api/unlock',operator)==(200,{'success':True,'role':'operator'}),'operator identity')
                check(api(base,'/api/unlock',admin)==(200,{'success':True,'role':'superadmin'}),'administrator identity')
                for path,body in [('/api/config',{'dbPath':'unused'}),('/api/browse',None),('/api/accounts',None),
                                  ('/api/not-implemented',None),('/api/growth-mode/switch',{'mode':'blade'}),
                                  ('/api/call',{'operation':'mail','payload':{}}),('/api/call',{'operation':'status'}),
                                  ('/api/call',{'operation':'privilege-update'}),('/api/v4/dashboard',{})]:
                    check(api(base,path,operator,body)[0]==403,'operator denied '+path+(' '+str(body.get('operation','')) if body else ''))
                for key,label in [(operator,'operator'),(admin,'superadmin')]:
                    code,data=api(base,'/api/v4/dashboard',key)
                    check(code==200 and data['success'] and data['role']==label and data['state']=='PARTIAL','aggregate partial snapshot via local fixture '+label)
                    agg=data['data']
                    check(agg['schema']=='freshroot-gm-aggregate-dashboard-v1' and
                          (agg['storage']['accounts'],agg['storage']['characters'],agg['live']['selectedOnline'])==(7,2,1),'aggregate counts via local fixture '+label)
                    check(agg['storage']['createdDays'] is None and agg['activity']['configured'] is None and
                          agg['playerActivityHistoryState']=='UNAVAILABLE_NO_PERSISTENT_SESSION_TELEMETRY' and
                          (agg['admin'] is None if label=='operator' else agg['admin']['credentialLedgerRecords7UtcDays'] is None) and
                          not any(x in data for x in ('online','onlineCount','accounts','characters')) and
                          'PRIVATE_' not in str(data),'no player identity or invented unavailable metrics '+label)
                check(api(base,'/api/v4/audit-page',operator,{'source':'credential'})[0]==403,'operator cannot inspect audit')
                for operation in ('dashboard-aggregate','audit-redacted-sample','batch-item-grant'):
                    check(api(base,'/api/call',admin,{'operation':operation,'payload':{}})[0]==403,'generic reserved operation denied '+operation)
                check(api(base,'/api/call',admin,{'operation':'status','payload':{}})[1]['success'],'original admin API remains compatible')
                observe={'operation':'moderation-session','payload':{'characterId':101}}
                kick={'operation':'moderation-kick','payload':{'characterId':101,'accountId':'PRIVATE_FIXTURE',
                       'revision':'FIXTURE_CURRENT_REVISION','reason':'fixture-only reason'}}
                check(api(base,'/api/call',None,kick)[0]==401,'anonymous moderation rejected')
                check(api(base,'/api/call',operator,observe)[0]==403,'operator cannot inspect precise session')
                check(api(base,'/api/call',operator,kick)[0]==403,'operator cannot request disconnect')
                for invalid in [{'characterId':0},{'characterId':101,'other':'not needed'}]:
                    check(api(base,'/api/call',admin,{'operation':'moderation-session','payload':invalid})[0]==400,
                          'invalid moderation lookup not forwarded')
                for invalid in [{**kick['payload'],'reason':' '},{**kick['payload'],'reason':'a'*121},
                                {**kick['payload'],'reason':'line\nbreak'},{**kick['payload'],'revision':''},
                                {**kick['payload'],'unknown':'ignored?'}]:
                    check(api(base,'/api/call',admin,{'operation':'moderation-kick','payload':invalid})[0]==400,
                          'invalid moderation write not forwarded')
                code,observed=api(base,'/api/call',admin,observe)
                check(code==200 and observed['data']=={'characterId':101,'online':True,'accountId':'PRIVATE_FIXTURE',
                      'revision':'FIXTURE_CURRENT_REVISION','disconnectRequested':False},'superadmin receives precise session and no extra fields')
                stale={**kick,'payload':{**kick['payload'],'revision':'STALE_FIXTURE_REVISION'}}
                code,rejected=api(base,'/api/call',admin,stale)
                check(code==409 and not rejected['success'] and 'PRIVATE_FIXTURE' not in str(rejected),'stale session refusal sanitized')
                code,requested=api(base,'/api/call',admin,kick)
                check(code==200 and requested['data']['disconnectRequested'] and not requested['data']['alreadyRequested']
                      and 'SECRET_FIXTURE' not in str(requested) and 'offline' not in str(requested),'accepted request remains pending')
                code,replayed=api(base,'/api/call',admin,kick)
                check(code==200 and replayed['data']['alreadyRequested'],'backend prior request remains pending')
                code,mismatch=api(base,'/api/call',admin,kick)
                check(code==503 and mismatch['unknown'],'mismatched reply is unknown, not success')
                code,offline=api(base,'/api/call',admin,observe)
                check(code==200 and not offline['data']['online'] and offline['data']['accountId'] is None
                      and offline['data']['revision'] is None,'offline observations do not expose target metadata')
                account='PRIVATE_ACCOUNT_FIXTURE'
                lookup={'operation':'moderation-account','payload':{'accountId':account}}
                def change(action, revision):
                    return {'operation':action,'payload':{'accountId':account,'revision':revision,'reason':'fixture account reason'}}
                for action in [lookup,change('moderation-ban','7'),change('moderation-unban','8')]:
                    check(api(base,'/api/call',None,action)[0]==401,'anonymous account moderation rejected')
                    check(api(base,'/api/call',operator,action)[0]==403,'operator account moderation rejected')
                for value in ['', ' fixture', 'abc def','a'*31,'中文']:
                    check(api(base,'/api/call',admin,{'operation':'moderation-account','payload':{'accountId':value}})[0]==400,
                          'invalid exact account not forwarded')
                for value in ['0','07','-7','9223372036854775808','fixture-guid']:
                    check(api(base,'/api/call',admin,change('moderation-ban',value))[0]==400,'noncanonical revision not forwarded')
                for payload in [{**change('moderation-ban','7')['payload'],'reason':'\n'},
                                {**change('moderation-ban','7')['payload'],'reason':'x'*121},
                                {**change('moderation-ban','7')['payload'],'extra':'not permitted'}]:
                    check(api(base,'/api/call',admin,{'operation':'moderation-ban','payload':payload})[0]==400,'invalid account mutation not forwarded')
                code,before=api(base,'/api/call',admin,lookup)
                check(code==200 and before['data']['accountId']==account and before['data']['revision']=='7' and not before['data']['banned']
                      and 'PRIVATE_EXTRA' not in str(before),'account lookup is exact and filters extra fields')
                code,stale=api(base,'/api/call',admin,change('moderation-ban','6'))
                check(code==409 and stale['unknown'] and account not in str(stale),'stale rejection conservatively requires lookup')
                code,banned=api(base,'/api/call',admin,change('moderation-ban','7'))
                check(code==200 and banned['data']['confirmed'] and banned['data']['banned'] and banned['data']['revision']=='8'
                      and banned['data']['activeSessions']==1 and banned['data']['disconnectPending'],
                      'ban confirmed only after independent exact readback; session cleanup separate')
                code,unbanned=api(base,'/api/call',admin,change('moderation-unban','8'))
                check(code==200 and unbanned['data']['confirmed'] and not unbanned['data']['banned'] and unbanned['data']['revision']=='9',
                      'unban confirmed only after independent exact readback')
                code,wrong=api(base,'/api/call',admin,change('moderation-ban','9'))
                check(code==503 and wrong['unknown'] and 'WRONG_ACCOUNT' not in str(wrong),'cross-target write receipt never reported success')
                code,mismatch=api(base,'/api/call',admin,change('moderation-ban','9'))
                check(code==503 and mismatch['unknown'],'mismatched persisted readback is unknown')
                code,missing=api(base,'/api/call',admin,{'operation':'moderation-account','payload':{'accountId':'MISSING_FIXTURE_ACCOUNT'}})
                check(code==200 and not missing['data']['exists'] and missing['data']['revision'] is None,
                      'unknown account has no actionable revision')
                if fixture.wait(10): raise RuntimeError('isolated named pipe fixture failed')
                check(api(base,'/api/v4/dashboard',operator)[0]==503,'unavailable backend fails closed, no invented statistics')
                code,lost=api(base,'/api/call',admin,kick)
                check(code==503 and lost['unknown'],'lost reply is unknown, no optimistic success')
                code,lost=api(base,'/api/call',admin,change('moderation-ban','9'))
                check(code==503 and lost['unknown'],'account mutation lost reply is unknown, no retry')
        finally:
            stop(server);stop(fixture)
        lines=log.read_text(encoding='utf-8',errors='replace')
        check(admin not in lines and operator not in lines and 'PRIVATE_' not in lines and 'FIXTURE_REVISION' not in lines and 'FIXTURE_CURRENT_REVISION' not in lines and 'fixture-only reason' not in lines and 'fixture account reason' not in lines and 'MISSING_FIXTURE_ACCOUNT' not in lines,'audit contains no credential or private data')
        events=[json.loads(line) for line in lines.splitlines() if line.startswith('{')]
        check(any(x.get('role')=='operator' and x.get('action')=='http:call' and x.get('code')==403 for x in events),
              'server-side role and denied operation audited')
        check(any(x.get('role')=='operator' and x.get('action')=='http:dashboard' and x.get('code')==200 for x in events),
              'successful dashboard audited')
        check(any(x.get('role')=='superadmin' and x.get('action')=='pipe:status' and x.get('code')==200 for x in events),
              'successful administrative IPC operation audited')
        check(any(x.get('role')=='superadmin' and x.get('action')=='pipe:moderation-kick' and x.get('code')==200 for x in events),
              'moderation operation acknowledged in web audit without target metadata')
        check(any(x.get('role')=='superadmin' and x.get('action')=='pipe:moderation-ban' and x.get('code')==200 for x in events),
              'account moderation audited without account/reason')
        print('PASS GM V4 authorization suite; no original backend or player data was used.')
if __name__=='__main__': main()
