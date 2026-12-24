"""Prepare a unique local GUI-test profile only (no process is started, no player data is read)."""
from pathlib import Path
import argparse, json, shutil, tempfile
def main():
    a=argparse.ArgumentParser();a.add_argument('--client',required=True);a.add_argument('--work-dir',required=True);opt=a.parse_args()
    w=Path(__file__).resolve().parents[1];client=Path(opt.client).resolve();target=Path(opt.work_dir).resolve()
    if not (client/'DNF.exe').is_file():raise SystemExit('Client not extracted: no DNF.exe')
    if not (w/'.git').is_dir():raise SystemExit('Use this only inside the independent checkout')
    # Produce an isolated profile; expectations are explicit. Never edit the user's normal launcher settings.
    target.mkdir(parents=True,exist_ok=True);d=Path(tempfile.mkdtemp(dir=target,prefix='real-client-'))
    profiles=d/'launcher-profile';profiles.mkdir();server=d/'FreshRoot';server.mkdir()
    cfg=json.loads((w/'config.json').read_text(encoding='utf-8-sig'))
    cfg.update(publicAddress='127.0.0.1',channelPort=7001,gamePort=10019,relayPort=20181,
               database={'host':'127.0.0.1','port':1,'username':'unused','password':'','database':'unused'})
    (server/'config.json').write_text(json.dumps(cfg,indent=2),encoding='utf-8')
    shutil.copyfile(w/'channel_info.etc',server/'channel_info.etc')
    (profiles/'launcher3.json').write_text(json.dumps({'Server':'127.0.0.1','Folder':str(client),'User':'localplay1'},ensure_ascii=False),encoding='utf-8')
    print(str(d))
if __name__=='__main__':main()

