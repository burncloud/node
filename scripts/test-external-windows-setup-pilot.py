#!/usr/bin/env python3
"""Actual unsigned Windows setup + official external CPU engine first start/reuse.
Run only in the disposable native Windows ordinary-user fixture, not on a user's PC.
"""
import argparse
import csv
import ctypes
import json
import math
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import time

H = runpy.run_path(str(Path(__file__).resolve().with_name('test-native-setup-pilot.py')))
BASE = H['BASE']
need, sha, plain_dir, plain_file, run, snapshot = (H[k] for k in
    ('need','sha','plain_dir','plain_file','run','snapshot'))
FILES = H['FILES']
PIN = H['PIN']
BINARY = 'a5307b0c00ecd1d8fae3bc1c7d551a47fd0bce82be291ef0055750d156fac13c'
ENGINE = '3505b00b7efecec68f0141e8e0714ee5ed2343e57d59edd15c69028454c958d6'
ARCHIVE = 'llama-b13799-bin-win-cpu-x64.zip'
ARCHIVE_SHA = '39fec3843d82ad1c0ee7adbcadd5e784af62a380630e02a61325ba42fe9a13f5'
MODEL = 'external-setup-embed:latest'
ARGS = ['engine','serve','--backend','cpu']


def verify_setup(path,p):
    plain_file(path)
    need(path.name == p['setup_file'] and path.stat().st_size == p['setup_bytes']
         and sha(path) == p['setup_sha256'] and p['binary_sha256'] == BINARY
         and p['candidate_id'] == BINARY[:12] and set(p['payload_sha256']) == FILES
         and p['payload_sha256']['burncloud.exe'] == BINARY
         and p['pe'] == {'machine':'x64','execution_level':'asInvoker','ui_access':False,'signed':False}
         and p['installer_runtime_verified'] is False, 'wrong exact unsigned external setup bytes')


def metadata(p):
    import winreg
    key = 'Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\BurnCloud-Node-External-Pilot-'+p['candidate_id']
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,key,0,winreg.KEY_READ|winreg.KEY_WOW64_64KEY) as k:
            return {name:winreg.QueryValueEx(k,name)[0] for name in
                    ('DisplayName','DisplayVersion','InstallLocation','UninstallString','Publisher','NoModify','NoRepair')}
    except FileNotFoundError:
        return None


def shortcut(p):
    return Path(os.environ['APPDATA'])/'Microsoft'/'Windows'/'Start Menu'/'Programs'/('BurnCloud Node External Engine Pilot '+p['candidate_id']+'.lnk')


def verify_install(path,p):
    plain_dir(path)
    need({x.name for x in path.iterdir()} == FILES|{'Uninstall.exe'},'unexpected or embedded engine payload')
    for name in FILES:
        plain_file(path/name)
        need(sha(path/name)==p['payload_sha256'][name], 'installed bytes mismatch')
    plain_file(path/'Uninstall.exe')
    r=metadata(p)
    need(r and r['InstallLocation'].lower()==str(path).lower()
         and r['UninstallString']=='"'+str(path/'Uninstall.exe')+'"'
         and r['Publisher']=='BurnCloud' and r['NoModify']==r['NoRepair']==1,'wrong per-user installation')
    link=shortcut(p);plain_file(link)
    env={**os.environ,'BC_PILOT_LNK':str(link)}
    cmd="$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:BC_PILOT_LNK); @{Target=$s.TargetPath;Args=$s.Arguments}|ConvertTo-Json -Compress"
    raw=subprocess.check_output(['powershell.exe','-NoProfile','-NonInteractive','-Command',cmd],env=env,timeout=15)
    r=json.loads(raw.decode('utf-8-sig'))
    need(r['Target'].lower()==str(path/'burncloud.exe').lower() and r['Args']==' '.join(ARGS),
         'shortcut must launch exact external engine command; no auto start at install')
    return sha(path/'Uninstall.exe')


class ExternalServer(BASE['Server']):
    def start_combined(self, extra):
        self.generation += 1
        log=self.root/f'combined-{self.generation}.log'
        with log.open('wb') as out:
            self.proc=subprocess.Popen([str(self.binary),*ARGS,*extra],env=self.env,cwd=self.root,
                                       stdin=subprocess.DEVNULL,stdout=out,stderr=out)
        deadline=time.monotonic()+90
        while time.monotonic()<deadline:
            need(self.proc.poll() is None,'external combined command exited before listening')
            match=re.search(r'http://127\.0\.0\.1:[0-9]+',log.read_text(errors='replace'))
            if match:
                self.base=match.group()
                runtime=self.checked('/api/runtime')
                engine=runtime.get('engine',{})
                need(runtime['inference'] is True and runtime['gpu_offload_supported'] is False
                     and engine=={'kind':'official-llama.cpp','tag':'b13799','backend':'cpu',
                                  'bundle_verified':True,'gpu_device_enumerated':False},
                     'runtime is not the verified external CPU engine')
                return engine
            time.sleep(.1)
        raise ValueError('external setup failed to listen')


def infer(server, bundle, fixture, extra, install):
    try:
        engine=server.start_combined(extra)
        plain_file(bundle/'llama-server.exe')
        need(sha(bundle/'llama-server.exe')==ENGINE,'official executable bytes differ')
        if install:
            server.install(MODEL,fixture,PIN)
        else:
            server.verify(MODEL,PIN)
        r=server.checked('/v1/embeddings',{'model':MODEL,'input':['hello world'],'encoding_format':'float'})
        v=r['data'][0]['embedding']
        need(len(v)==384 and all(math.isfinite(x) for x in v) and any(v)
             and r['usage']['total_tokens']==r['usage']['prompt_tokens']>0,'invalid real CPU vector')
        return {'binary_sha256':sha(server.binary),'dimensions':len(v),
                'input_tokens':r['usage']['prompt_tokens'],'engine':engine,'official_exe_sha256':ENGINE}
    finally:
        server.stop()


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for flag in ('builds','fixture','archives','work','report'):
        ap.add_argument('--'+flag,type=Path,required=True)
    ap.add_argument('--expected-sid',required=True)
    a=ap.parse_args()
    need(sys.platform=='win32' and not ctypes.windll.shell32.IsUserAnAdmin(),'native Windows standard user required')
    row=list(csv.reader(subprocess.check_output(['whoami','/user','/fo','csv','/nh'],text=True).splitlines()))
    need(len(row)==1 and row[0][-1]==a.expected_sid,'unexpected Windows account')
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\'+a.expected_sid,
                        0,winreg.KEY_READ|winreg.KEY_WOW64_64KEY) as key:
        profile=Path(os.path.expandvars(winreg.QueryValueEx(key,'ProfileImagePath')[0]))
    for p in (profile,profile/'AppData',profile/'AppData'/'Local',profile/'AppData'/'Roaming'):
        plain_dir(p)
    for name,path in [('USERPROFILE',profile),('LOCALAPPDATA',profile/'AppData'/'Local'),('APPDATA',profile/'AppData'/'Roaming')]:
        existing=os.environ.get(name)
        need(not existing or Path(existing)==path,'foreign profile environment')
        os.environ[name]=str(path)
    root=profile/'AppData'/'Local'/'BurnCloud-Node-External-Setup-Pilot'
    bundle=profile/'.burncloud'/'engines'/'b13799'/'windows-x86_64-cpu'
    need(not root.exists() and not bundle.exists() and not a.report.exists(),'fresh disposable profile required')
    plain_dir(a.work);plain_file(a.fixture);plain_dir(a.archives)
    plain_file(a.archives/ARCHIVE)
    need(sha(a.fixture)==PIN and sha(a.archives/ARCHIVE)==ARCHIVE_SHA,'wrong public fixtures')
    build=json.loads((a.builds/'setup-build-report.json').read_text())
    need(build['result']=='unsigned-external-engine-setup-pilot-built-and-payload-verified'
         and len(build['candidates'])==1 and build['external_engine']['executable_sha256']==ENGINE
         and build['external_engine']['archive_sha256']==ARCHIVE_SHA,'wrong build report')
    p=build['candidates'][0];setup=a.builds/p['setup_file'];verify_setup(setup,p)
    badroot=a.work/'corrupt-setup';badroot.mkdir();bad=badroot/setup.name
    raw=bytearray(setup.read_bytes());raw[-1]^=1;bad.write_bytes(raw)
    try:
        verify_setup(bad,p)
    except ValueError:
        pass
    else:
        raise ValueError('tampered unsigned setup accepted')
    path=root/p['candidate_id']
    need(metadata(p) is None and not shortcut(p).exists(),'existing pilot metadata')
    forbidden=a.work/'forbidden-setup'
    need(' ' not in str(forbidden) and not forbidden.exists(),'unsafe override fixture')
    run(setup,'/S',f'/D={forbidden}',expect=10)
    need(not forbidden.exists() and not root.exists(),'override wrote files')
    target=a.work/'junction-target';target.mkdir();(target/'sentinel').write_text('synthetic')
    before=snapshot(target)
    H['junction'](root,target)
    try:
        run(setup,'/S',expect=11)
        need(snapshot(target)==before and metadata(p) is None and not shortcut(p).exists(),'junction corrupted target')
    finally:
        H['remove_junction'](root,target)
    root.mkdir()
    H['junction'](path,target)
    try:
        run(setup,'/S',expect=11)
        need(snapshot(target)==before and metadata(p) is None and not shortcut(p).exists(),'candidate junction corrupted target')
    finally:
        H['remove_junction'](path,target)
    root.rmdir()
    run(setup,'/S');unsha=verify_install(path,p)
    # Exercise exact uninstaller against reparse points at both owned directory levels.
    probe=a.work/'exact-uninstaller-negative.exe';probe.write_bytes((path/'Uninstall.exe').read_bytes())
    need(sha(probe)==unsha,'negative uninstaller copy differs')
    initial=snapshot(path);registered=metadata(p);link_sha=sha(shortcut(p))
    for victim in (root,path):
        stash=victim.with_name(victim.name+'-junction-control-stash')
        need(not os.path.lexists(stash),'junction stash exists')
        victim.rename(stash)
        expected=stash/path.name if victim==root else stash
        try:
            H['junction'](victim,stash)
            try:
                run(probe,'/S',f'_?={path}',expect=13)
                need(snapshot(expected)==initial and metadata(p)==registered and sha(shortcut(p))==link_sha,
                     'uninstaller changed junction target')
            finally:
                H['remove_junction'](victim,stash)
        finally:
            need(not os.path.lexists(victim),'refusing to overwrite unexpected changed fixture')
            stash.rename(victim)
        need(snapshot(path)==initial and metadata(p)==registered and sha(shortcut(p))==link_sha,
             'junction fixture restore changed state')
    need(not bundle.exists(),'setup silently installed the inference engine')
    before_install=snapshot(path);run(setup,'/S',expect=11)
    need(snapshot(path)==before_install,'duplicate setup changed bytes')
    store=a.work/'model-root';store.mkdir()
    server=ExternalServer(path/'burncloud.exe',store,2)
    need(not server.env.get('BURNCLOUD_LLAMA_ENGINE_DIR'),'unexpected inherited engine directory')
    # First launch uses the separately transferred official archive. The setup payload itself never contains it.
    first=infer(server,bundle,a.fixture,['--archive-dir',str(a.archives)],True)
    model_bytes=snapshot(store/'models')
    engine_bytes=snapshot(bundle)
    need(model_bytes and engine_bytes,'model or external engine not persisted')
    available=a.archives/ARCHIVE;unavailable=a.archives/(ARCHIVE+'.withheld')
    available.rename(unavailable)
    try:
        # Exact shortcut command, no archive argument. Poisoned proxy makes an unexpected outbound fetch fail.
        server.env.update(HTTPS_PROXY='http://127.0.0.1:9',HTTP_PROXY='http://127.0.0.1:9',ALL_PROXY='http://127.0.0.1:9',NO_PROXY='127.0.0.1')
        second=infer(server,bundle,a.fixture,[],False)
        need(snapshot(store/'models')==model_bytes and snapshot(bundle)==engine_bytes,'reuse changed verified engine/model bytes')
    finally:
        unavailable.rename(available)
    sentinel=path/'user-owned-sentinel.txt';sentinel.write_text('unrelated synthetic user file')
    run(path/'Uninstall.exe','/S')
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        if metadata(p) is None and not shortcut(p).exists() and not (path/'Uninstall.exe').exists() and not (path/'burncloud.exe').exists():
            break
        time.sleep(.2)
    else:
        raise ValueError('native uninstall did not finish')
    need(sentinel.read_text()=='unrelated synthetic user file' and snapshot(store/'models')==model_bytes
         and snapshot(bundle)==engine_bytes,'uninstall changed user model, engine or unrelated file')
    report={'result':'unsigned-external-engine-native-standard-user-setup-pass',
            'scope':'one same-semver exact unsigned CPU candidate; offline official package first launch and exact shortcut reuse, not signed release/GPU/upgrade',
            'actual_ordinary_user_sid':a.expected_sid,'setup_sha256':p['setup_sha256'],'uninstaller_sha256':unsha,
            'actual_inference':[first,second],'separate_official_engine':True,'same_model_engine_bytes':True,
            'tampered_setup_refused':True,'override_refused':True,'duplicate_refused':True,
            'root_junction_refused':True,'candidate_junction_refused':True,
            'uninstall_root_candidate_junctions_refused':True,'per_user_uninstalled':True,'user_file_preserved':True}
    a.report.write_text(json.dumps(report,indent=2)+'\n')
    print(report['result'])


if __name__=='__main__':
    main()
