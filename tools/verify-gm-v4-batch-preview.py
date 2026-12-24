"""Real loopback GmWeb + owner-only mock IPC matching aef83a9 read contracts. No grant."""
from pathlib import Path
import argparse, hashlib, http.client, json, os, re, secrets, socket, subprocess as sp, tempfile, time, uuid

ROOT=Path(__file__).resolve().parents[1]
NOWINDOW=getattr(sp,'CREATE_NO_WINDOW',0)
FIXTURE=r'''
using System;
using System.Buffers.Binary;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using var schedule=JsonDocument.Parse(File.ReadAllText(args[1]));
int seen=0;
foreach(var step in schedule.RootElement.EnumerateArray()){
    using var pipe=new NamedPipeServerStream(args[0],PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.CurrentUserOnly);
    pipe.WaitForConnection();byte[] h=new byte[4];pipe.ReadExactly(h);
    int len=BinaryPrimitives.ReadInt32LittleEndian(h);
    if(len<1||len>16384)throw new InvalidDataException();
    byte[] b=new byte[len];pipe.ReadExactly(b);
    using var doc=JsonDocument.Parse(b);
    string op=doc.RootElement.GetProperty("operation").GetString()??"";
    if(op is not ("batch-item-catalog" or "batch-item-preview")||
       op!=step.GetProperty("operation").GetString()||
       !JsonElement.DeepEquals(doc.RootElement.GetProperty("payload"),step.GetProperty("payload")))
        throw new InvalidDataException("Unexpected IPC kind, fields or canonical payload");
    b=Encoding.UTF8.GetBytes(step.GetProperty("reply").GetString()??"");
    BinaryPrimitives.WriteInt32LittleEndian(h,b.Length);
    pipe.Write(h);pipe.Write(b);pipe.Flush();pipe.WaitForPipeDrain();seen++;
}
Console.WriteLine($"PASS {seen} exact scheduled owner-only reads. No write.");
'''
IDS=[1106,1107,1108,1112,1113,1114]
def success(data):return {'success':True,'data':data,'error':None}
def failure(message):return {'success':False,'data':None,'error':message}
def catalog(**kw):return success({'delivery':'offline-inventory','itemIds':IDS,'maxRecipients':20,
    'maxCountPerRecipient':1000,'maxTotalCount':20000,'stackLimit':1000,**kw})
def digest_plan(data):
    targets=sorted(data['recipients'],key=lambda x:x['characterId'])
    body={'schema':'gm-batch-plan-v1','itemId':data['itemId'],'countPerRecipient':data['countPerRecipient'],
          'reason':data['reason'].strip(),'recipients':targets}
    # This synthetic input includes ASCII identifiers and a Chinese reason. .NET's
    # default encoder uses uppercase hex in non-ASCII escapes.
    canonical=re.sub(r'\\u[0-9a-f]{4}',lambda m:m.group().upper().replace('\\U','\\u'),
                     json.dumps(body,ensure_ascii=True,separators=(',',':')))
    return {'requestId':data['requestId'],'fingerprint':hashlib.sha256(canonical.encode()).hexdigest().upper(),
            **{k:v for k,v in body.items() if k!='schema'}}
def receipt(data,historical=False):
    payload=digest_plan(data)
    rows=[]
    for i,r in enumerate(payload['recipients']):
        before=0 if i==0 else 10
        rows.append({**r,'itemId':data['itemId'],'count':data['countPerRecipient'],'slot':65 if i==0 else 3,
                     'before':before,'after':before+data['countPerRecipient']})
    return success({**payload,'totalCount':len(rows)*data['countPerRecipient'],'recipients':rows,
                    'createdUtc':'2026-12-25T01:01:01+00:00' if historical else None,
                    'committed':historical,'replayed':historical,'delivery':'offline-inventory',
                    'authority':'local-owner-management'})
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def req(p,path,key=None,data=None,raw=None,method=None):
    headers={};body=None
    if key:headers['X-GM-Key']=key
    if data is not None:headers['Content-Type']='application/json';body=json.dumps(data)
    if raw is not None:headers['Content-Type']='application/json';body=raw
    c=http.client.HTTPConnection('127.0.0.1',p,timeout=15)
    try:
        c.request(method or ('POST' if body is not None else 'GET'),path,body,headers)
        r=c.getresponse();b=r.read()
        try:return r.status,json.loads(b) if b else {}
        except ValueError:
            if r.status==404:return r.status,{}
            raise
    finally:c.close()
def stop(p):
    if p and p.poll() is None:
        p.terminate()
        try:p.wait(5)
        except sp.TimeoutExpired:p.kill();p.wait(5)
def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--dotnet',required=True,type=Path);a=ap.parse_args()
    if os.name!='nt':raise SystemExit('Windows isolated named-pipe fixture; no external data needed.')
    out=ROOT/'artifacts'/'gm-batch-preview-tests';out.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        d=Path(tmp);admin=secrets.token_hex(32);operator=secrets.token_hex(32)
        af=d/'admin';of=d/'operator';af.write_text(admin);of.write_text(operator)
        store=d/'fake-store.json';name='DNF100-GM-'+hashlib.sha256(str(store).upper().encode()).hexdigest().upper()[:24]
        request_id=str(uuid.uuid4())
        first={'characterId':101,'accountId':'fixture-a'};second={'characterId':202,'accountId':'fixture-b'}
        data={'requestId':request_id,'itemId':1106,'countPerRecipient':3,'reason':' 测试原因 ','recipients':[second,first]}
        ordered={**data,'reason':'测试原因','recipients':[first,second]}
        changed={**data,'countPerRecipient':4}
        wire=digest_plan(data)
        schedule=[]
        actions=[]
        def add(operation,payload,reply):
            schedule.append({'operation':operation,'payload':payload,'reply':reply if isinstance(reply,str) else json.dumps(reply,ensure_ascii=True)})
        def add_catalog(label,reply,status,available,ids=None):
            add('batch-item-catalog',{},reply)
            actions.append(('catalog',label,{},status,{'available':available,'itemIds':ids if ids is not None else []}))
        def add_preview(label,plan,reply,status,state,code=None,cat=None,skip=False,item_verified=True):
            add('batch-item-catalog',{},cat if cat is not None else catalog())
            if not skip:add('batch-item-preview',digest_plan(plan),reply)
            actions.append(('preview',label,plan,status,{'state':state,'reasonCode':code,'itemVerified':item_verified}))
        add_catalog('authoritative exact approved catalog',catalog(),200,True,IDS)
        add_catalog('authority may narrow whitelist',catalog(itemIds=[1114,1106]),200,True,[1106,1114])
        add_catalog('unknown item rejects catalog',catalog(itemIds=[1106,999]),503,False)
        add_catalog('duplicate item rejects catalog',catalog(itemIds=[1106,1106]),503,False)
        add_catalog('unreviewed limit rejects catalog',catalog(stackLimit=1001),503,False)
        add_catalog('wrong delivery rejects catalog',catalog(delivery='mail'),503,False)
        add_catalog('authority failure sanitized',failure('PRIVATE_BACKEND_FAILURE'),503,False)
        add_catalog('empty reviewed list safe',catalog(itemIds=[]),200,True,[])
        add_preview('two exact offline targets and main/quickbar forecast',data,receipt(data),200,'PREVIEW_VERIFIED')
        add_preview('reorder + normalized reason same digest',ordered,receipt(ordered),200,'PREVIEW_VERIFIED')
        add_preview('changed quantity different digest',changed,receipt(changed),200,'PREVIEW_VERIFIED')
        add_preview('history is not a fresh observation or this send',data,receipt(data,True),200,'HISTORICAL_RECEIPT')
        add_preview('unknown item blocked before inventory read',{**data,'itemId':99},None,409,'BLOCKED',
                    'item-not-whitelisted',skip=True,item_verified=False)
        add_preview('selected item removed from live catalog',data,None,409,'BLOCKED','item-not-whitelisted',
                    cat=catalog(itemIds=[1107]),skip=True,item_verified=False)
        add_preview('bad live catalog does not preview',data,None,503,'BLOCKED','catalog-unavailable',
                    cat=catalog(itemIds=[999]),skip=True,item_verified=False)
        for msg,code in [('Batch requires all recipient accounts fully offline.','accounts-not-fully-offline'),
            ('Recipient account unavailable.','account-unavailable'),('Recipient ownership mismatch.','owner-mismatch'),
            ('Recipient ordinary inventory full.','inventory-full'),('Recipient stack capacity insufficient.','stack-capacity'),
            ('Ambiguous existing item stack.','inventory-invalid'),('Item not in verified ordinary stackable whitelist.','item-not-whitelisted'),
            ('Batch request ID already has different content.','request-id-conflict'),
            ('Server busy; no batch action started.','server-busy'),('PRIVATE_BACKEND_FAILURE OTHER_ACTUAL_OWNER','backend-unavailable')]:
            add_preview('true backend rejection '+code,data,failure(msg),503 if code in ('server-busy','backend-unavailable') else 409,
                        'BLOCKED',code,item_verified=code!='item-not-whitelisted')
        # Malformed/mismatched successes MUST NOT be treated as eligible or historical.
        changes=[('wrong request',{'requestId':str(uuid.uuid4())}),('wrong fingerprint',{'fingerprint':'A'*64}),
                 ('wrong item',{'itemId':1107}),('wrong count',{'countPerRecipient':4}),('wrong total',{'totalCount':99}),
                 ('wrong reason',{'reason':'PRIVATE_OTHER_REASON'}),('wrong delivery',{'delivery':'mail'}),
                 ('wrong authority',{'authority':'remote'}),('unexpected commit',{'committed':True}),
                 ('unexpected replay',{'replayed':True}),('unexpected timestamp',{'createdUtc':'2026-12-25T01:01:01+00:00'}),
                 ('extra field',{'secret':'PRIVATE_BACKEND_FIELD'})]
        for label,mut in changes:
            response=receipt(data);response['data'].update(mut)
            add_preview(label,data,response,503,'BLOCKED','invalid-authority-response')
        for label,mut in [('cross account',{'accountId':'OTHER_ACTUAL_OWNER'}),('cross character',{'characterId':999}),
                          ('cross item',{'itemId':1107}),('cross count',{'count':4}),('special slot',{'slot':121}),
                          ('new quickbar',{'slot':3}),('wrong after',{'after':4}),('negative before',{'before':-1}),
                          ('over stack',{'before':1000,'after':1003})]:
            response=receipt(data);response['data']['recipients'][0].update(mut)
            add_preview(label,data,response,503,'BLOCKED','invalid-authority-response')
        response=receipt(data);response['data']['recipients'].reverse()
        add_preview('reordered authority rows',data,response,503,'BLOCKED','invalid-authority-response')
        response=receipt(data);response['data']['recipients'][1]=response['data']['recipients'][0]
        add_preview('duplicate authority rows',data,response,503,'BLOCKED','invalid-authority-response')
        response=receipt(data,True);response['data']['createdUtc']=None
        add_preview('historic receipt missing time',data,response,503,'BLOCKED','invalid-authority-response')
        response=receipt(data);raw=json.dumps(response)[:-1]+',"success":true}'
        add_preview('duplicate authority field',data,raw,503,'BLOCKED','invalid-authority-response')
        # Last catalog available, then pipe exits before preview. No automatic retry.
        add('batch-item-catalog',{},catalog())

        (d/'schedule.json').write_text(json.dumps(schedule),encoding='utf-8')
        (d/'Fixture.csproj').write_text('<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework><OutputType>Exe</OutputType></PropertyGroup></Project>')
        (d/'NuGet.Config').write_text('<configuration><packageSources><clear/></packageSources></configuration>')
        (d/'Program.cs').write_text(FIXTURE)
        sp.run([str(a.dotnet),'build',str(d/'Fixture.csproj'),'-c','Release','--configfile',str(d/'NuGet.Config'),
                '-nr:false','-p:NuGetAudit=false','-p:UseSharedCompilation=false','-v:q'],cwd=d,check=True,timeout=60)
        checks=0
        def check(ok,label):
            nonlocal checks
            if not ok:raise RuntimeError(label)
            checks+=1;print('PASS',label,flush=True)
        p=port();env={**os.environ,'ELF_GM_PORT':str(p),'ELF_GM_TOKEN_FILE':str(af),'ELF_GM_OPERATOR_TOKEN_FILE':str(of),'ELF_STORE_PATH':str(store)}
        path='/api/v4/batch-preview';catpath='/api/v4/batch-catalog';fx=gm=None
        log=d/'gm.stdout';fxlog=d/'fixture.stdout'
        try:
            with log.open('wb') as l,fxlog.open('wb') as h:
                fx=sp.Popen([str(a.dotnet),str(d/'bin/Release/net10.0/Fixture.dll'),name,str(d/'schedule.json')],
                            cwd=d,stdout=h,stderr=sp.STDOUT,creationflags=NOWINDOW)
                gm=sp.Popen([str(a.dotnet),str(ROOT/'GmWeb/bin/Release/net10.0/GmWeb.dll')],cwd=d,env=env,
                            stdout=l,stderr=sp.STDOUT,creationflags=NOWINDOW)
                for _ in range(100):
                    if gm.poll() is not None or fx.poll() is not None:raise RuntimeError('fixture stopped')
                    try:
                        if req(p,path)[0]==401:break
                    except OSError:pass
                    time.sleep(.08)
                else:raise RuntimeError('GM not ready')
                for route,body in [(path,data),(catpath,None)]:
                    check(req(p,route,None,body)[0]==401,'anonymous denied '+route)
                    check(req(p,route,operator,body)[0]==403,'ordinary GM denied '+route)
                check(req(p,path,admin)[0]==405,'GET cannot perform preview')
                check(req(p,catpath,admin,data)[0]==405,'POST cannot read catalog')
                check(req(p,catpath,admin,data,method='GET')[0]==400,'catalog disallows GET entity')
                check(req(p,catpath+'?operation=batch-item-grant',admin)[0]==400,'catalog no operation selector')
                check(req(p,path+'?operation=batch-item-grant',admin,data)[0]==400,'preview no query selector')
                for invalid in [{**data,'itemId':0},{**data,'countPerRecipient':1001},{**data,'requestId':'bad'},
                    {**data,'reason':'\n'},{**data,'reason':'r'*121},{**data,'recipients':[]},
                    {**data,'recipients':[first,first]},{**data,'recipients':[{'characterId':101,'accountId':'fixture a'}]},
                    {**data,'recipients':[{'characterId':x,'accountId':'fixture'} for x in range(1,22)]},
                    {**data,'operation':'batch-item-grant'},{**data,'fingerprint':wire['fingerprint']},
                    {**data,'preview':False},{**data,'unknown':'not allowed'}]:
                    check(req(p,path,admin,invalid)[0]==400,'invalid plan/mode/selector refused before IPC')
                check(req(p,path,admin,{**data,'reason':'x'*16500})[0]==413,'oversize refused before IPC')
                generic='/api/call';message={'operation':'batch-item-grant','payload':data}
                check(req(p,generic,None,message)[0]==401,'generic batch anonymous denied')
                check(req(p,generic,operator,message)[0]==403,'generic batch ordinary GM denied')
                for op in ['batch-item-grant','batch-item-preview','batch-item-catalog','batch-item-future','BATCH-ITEM-GRANT',
                           '  batch-item-grant\t','batch_item_grant','batchItemGrant','batch--item--grant','batch grant',
                           'batch-grant','item-batch-grant','ＢＡＴＣＨ－ＩＴＥＭ－ＧＲＡＮＴ','batch\u200b-item-grant','batch%2Ditem%2Dgrant']:
                    code,denied=req(p,generic,admin,{'operation':op,'payload':data})
                    check(code==403 and denied.get('success') is False,'generic reserved operation refused: '+repr(op))
                check(req(p,generic,admin,{'Operation':'batch-item-grant','payload':data})[0]==400,'selector alias refused')
                check(req(p,generic,admin,{'operation':'characters','Operation':'batch-item-grant','payload':data})[0]==400,'ambiguous selector refused')
                for raw in ['{"operation":"characters","operation":"batch-item-grant","payload":{}}',
                            '{"operation":"batch-item-grant","operation":"characters","payload":{}}']:
                    check(req(p,generic,admin,raw=raw)[0]==400,'duplicate selector refused')
                check(req(p,path+'/commit',admin,data)[0]==404,'no commit route')
                check(req(p,'/api/v4/batch-grant',admin,data)[0]==404,'no grant route')
                check(fx.poll() is None,'forbidden requests reached no IPC')
                for route,label,plan,status,expected in actions:
                    code,r=req(p,catpath if route=='catalog' else path,admin,None if route=='catalog' else plan)
                    x=r.get('data',{})
                    check(code==status and x.get('previewOnly') is True and x.get('sent') is False and
                          x.get('sendAvailable') is False and x.get('delivery')=='offline-inventory',label+' no sends')
                    if route=='catalog':
                        check(x.get('available')==expected['available'] and x.get('itemIds')==expected['itemIds'],label+' catalog validation')
                    else:
                        check(x.get('state')==expected['state'] and x.get('itemVerified')==expected['itemVerified'] and
                              x.get('fingerprint')==digest_plan(plan)['fingerprint'] and x.get('requestId')==plan['requestId'],
                              label+' exact plan outcome')
                        if expected['state']=='PREVIEW_VERIFIED':
                            check(r['success'] and all(x.get(k) is True for k in ['receiveEligibilityVerified','recipientOwnershipVerified',
                                  'accountEligibilityVerified','offlineVerified','capacityVerified']) and
                                  x['historicalCommitted'] is False and x['createdUtc'] is None and
                                  x['recipients']==receipt(plan)['data']['recipients'],label+' exact read prediction')
                        elif expected['state']=='HISTORICAL_RECEIPT':
                            check(r['success'] and x['historicalCommitted'] is True and x['createdUtc'] and
                                  all(x.get(k) is False for k in ['receiveEligibilityVerified','recipientOwnershipVerified',
                                  'accountEligibilityVerified','offlineVerified','capacityVerified']) and
                                  x['recipients']==receipt(plan,True)['data']['recipients'],label+' exact historic receipt only')
                        else:
                            check(not r['success'] and x.get('reasonCode')==expected['reasonCode'] and
                                  all(x.get(k) is False for k in ['receiveEligibilityVerified','recipientOwnershipVerified',
                                  'accountEligibilityVerified','offlineVerified','capacityVerified','historicalCommitted']) and
                                  all(set(t)=={'characterId','accountId'} for t in x['recipients']),
                                  label+' no fabricated eligibility or slots')
                    check('PRIVATE_' not in json.dumps(r) and 'OTHER_ACTUAL_OWNER' not in json.dumps(r),label+' sanitized')
                code,lost=req(p,path,admin,data)
                check(code==503 and lost['data']['reasonCode']=='backend-unavailable' and not lost['data']['sendAvailable'],
                      'preview transport lost after valid catalog fails closed')
                check(fx.wait(10)==0,'exact expected read-only IPC calls; ZERO grant or character-write calls')
                code,lost=req(p,catpath,admin)
                check(code==503 and not lost['data']['available'] and not lost['data']['sendAvailable'],'missing catalog stays blocked')
        finally:stop(gm);stop(fx)
        logdata=log.read_text(encoding='utf-8',errors='replace')
        check(all(s not in logdata for s in [admin,operator,request_id,wire['fingerprint'],'测试原因','fixture-a','fixture-b','PRIVATE_','OTHER_ACTUAL_OWNER']),
              'audit excludes credentials, request ID, digest, reason and accounts')
        check('batch-operation-denied' in logdata and 'pipe:batch-item-grant' not in logdata.lower() and
              'pipe:batch-item-catalog' in logdata and 'pipe:batch-item-preview' in logdata,'only two fixed batch read audit operations')
        check(gm.poll() is not None and fx.poll() is not None,'fixture processes stopped')
        check(not store.exists(),'no store or database created')
        print(f'PASS {checks} isolated authoritative read-only checks; {len(schedule)} exact IPC reads; no grant.')
if __name__=='__main__':main()
