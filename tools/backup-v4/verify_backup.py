"""Functional offline regression. Starts only new disposable PostgreSQL clusters on random loopback ports."""
import argparse, json, os, secrets, shutil, sys, tempfile
from pathlib import Path
import pg_backup as pg

SELECT="SELECT a.id,c.slot,c.name,c.state_json,c.revision,encode(s.body,'hex') FROM public.accounts a JOIN public.characters c ON c.account_id=a.id JOIN public.settings s ON s.account_id=a.id WHERE a.id='backupfixture';"
EXPECTED='backupfixture|1|勇士甲|{"level":9}|7|00ff21'

def reject(fn, reason):
    try:fn()
    except (ValueError, OSError, RuntimeError): print("PASS rejected:",reason);return
    raise RuntimeError("Unsafe acceptance: "+reason)

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--pg-bin',required=True);p.add_argument('--dotnet',required=True);p.add_argument('--work-dir',required=True);a=p.parse_args()
    root=Path(__file__).resolve().parents[2];dll=root/'src/FreshRoot/bin/Release/net10.0/FreshRoot.dll'
    if not dll.is_file():pg.fail("Build FreshRoot Release first")
    parent=Path(a.work_dir).resolve(strict=True);d=Path(tempfile.mkdtemp(prefix='backup-v4-',dir=parent))
    print("Evidence directory:",d,flush=True)
    with pg.fresh_cluster(a.pg_bin,d/'source') as (u,n,pf,e):
        db='postgres'
        # Mirror the project initialization entry point, only pointed at this isolated data directory.
        fixture=pg.private_new(d/'game')
        config=fixture/'config.json'
        pwd=pf.read_text(encoding='ascii').strip().split(':')[-1]
        config.write_text(json.dumps(dict(publicAddress='127.0.0.1',relayPort=20181,
            database=dict(host="127.0.0.1",port=n,database=db,username=u,password=pwd))),encoding='utf-8')
        shutil.copyfile(root/'channel_info.etc',fixture/'channel_info.etc')
        try:pg.run([a.dotnet,dll,'initialize-db','--root',fixture],e={**e,'ELF_STORE':'postgres','ELF_BIND':'127.0.0.1'})
        finally:config.unlink(missing_ok=True)
        pg.query(a.pg_bin,u,n,db,"INSERT INTO public.accounts(id,created,password_hash) VALUES('backupfixture',101,NULL); INSERT INTO public.characters(account_id,slot,name,state_json,revision) VALUES('backupfixture',1,'勇士甲','{\"level\":9}',7); INSERT INTO public.settings(account_id,kind,body) VALUES('backupfixture',1,decode('00ff21','hex'));",e)
        got=pg.query(a.pg_bin,u,n,db,SELECT,e)
        if got!=EXPECTED: pg.fail('Source fixture mismatch')
        # Exercise exactly the CLI invocation used by the timer, not just imported helpers.
        bundles=pg.private_new(d/'bundles')
        cmd=[sys.executable,'-B',str(Path(__file__).with_name('pg_backup.py')),'--pg-bin',a.pg_bin]
        pg.run(cmd+['backup','--port',str(n),'--database',db,'--user',u,'--passfile',pf,'--out-root',bundles],e=e)
        bundle,=bundles.iterdir()
        pg.run(cmd+['verify','--bundle',bundle],e=e)
        print('PASS timer-style CLI backup --out-root and verify (fresh unique bundle)')
        reject(lambda:pg.backup(a.pg_bin,u,n,db,pf,bundle),"existing backup destination")
        reject(lambda:pg.restore_drill(a.pg_bin,bundle,d/'source'),"existing source cluster as restore destination")
        bad=pg.private_new(d/'corrupt-copy')
        shutil.copyfile(bundle/'manifest.json',bad/'manifest.json');shutil.copyfile(bundle/pg.ARCHIVE,bad/pg.ARCHIVE)
        with (bad/pg.ARCHIVE).open('r+b') as h:
            h.seek(-1,2);b=h.read(1);h.seek(-1,2);h.write(bytes([b[0]^1]))
        reject(lambda:pg.restore_drill(a.pg_bin,bad,d/'should-not-exist'),"corrupt dump before restore")
        if (d/'should-not-exist').exists():pg.fail("corrupt archive created restore output")
        def check(pgdir,user,port,db2,e2):
            if pg.query(pgdir,user,port,db2,SELECT,e2)!=EXPECTED: pg.fail("Restored account, unicode character, revision or binary settings mismatch")
            print("PASS restored game fixture matches source account, unicode, slot, revision, JSON, bytes")
        pg.restore_drill(a.pg_bin,bundle,d/'restored',extra_check=check)
        if pg.query(a.pg_bin,u,n,db,SELECT,e)!=EXPECTED:pg.fail("Source changed")
        print("PASS source preserved")
    for c in [d/'source',d/'restored']:
        if (c/'cluster/postmaster.pid').exists():pg.fail("Drill process still running")
    print("PASS both new clusters stopped; no existing database accessed.")

if __name__=='__main__':
    try:main()
    except Exception as e: print("FAIL",e,file=sys.stderr);sys.exit(1)
