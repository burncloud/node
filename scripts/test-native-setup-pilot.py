#!/usr/bin/env python3
"""Actual historical setup proof, only in a disposable native Windows standard user.

No signature, production, GPU, real update service or cross-version release claim.
The two bundled historical CPU payloads have the same semantic version.
"""
import argparse
import csv
import ctypes
import hashlib
import json
import math
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
BASE = runpy.run_path(str(ROOT/'test-runtime-resilience.py'))
PIN = BASE['EMBED_SHA']
BINARY_PINS = ('eb09a7df97cb026fef76c28ad52e3bf2c2a1db2ff030c2b65a58a139bf93b40a',
               'b5d601d1f5b376fc174ff30b573a3a5a85b3263d703f3836683b9202cfb7d38c')
FILES = {'burncloud.exe','README.txt','THIRD-PARTY-NOTICES.txt','WINDOWS-THIRD-PARTY-NOTICES.txt',
         'runtime-manifest.json','SHA256SUMS','NSIS-NOTICES.txt'}
MODEL = 'setup-pilot-embed:latest'
ENGINE_ARCHIVE = 'llama-b13799-bin-win-cpu-x64.zip'
ENGINE_PIN = '39fec3843d82ad1c0ee7adbcadd5e784af62a380630e02a61325ba42fe9a13f5'


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def plain_dir(path):
    s = path.lstat()
    need(stat.S_ISDIR(s.st_mode) and not getattr(s,'st_file_attributes',0)&0x400, 'unexpected or reparse directory')


def plain_file(path):
    s = path.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and not getattr(s,'st_file_attributes',0)&0x400,
         'unexpected, linked or reparse file')


def verify_setup(path, pin):
    plain_file(path)
    need(path.stat().st_size == pin['setup_bytes'] and sha(path)==pin['setup_sha256'],'setup bytes mismatch')
    need(pin['binary_sha256'] in BINARY_PINS and pin['candidate_id']==pin['binary_sha256'][:12]
         and pin['setup_file']==path.name and set(pin['payload_sha256'])==FILES
         and pin['payload_sha256']['burncloud.exe']==pin['binary_sha256']
         and pin['pe']=={'machine':'x64','execution_level':'asInvoker','ui_access':False,'signed':False}
         and pin['installer_runtime_verified'] is False, 'invalid unsigned historical pilot metadata')


def run(exe, *args, expect=0):
    p = subprocess.run([str(exe),*args],capture_output=True,timeout=90)
    need(p.returncode==expect, f'unexpected native setup exit: {p.returncode}, expected {expect}')


def snapshot(path):
    files={}
    for p in sorted(path.rglob('*')):
        rel=str(p.relative_to(path)).replace('\\','/')
        if p.is_dir():
            plain_dir(p)
        else:
            plain_file(p)
            files[rel]=sha(p)
    return files


def regpath(p):
    return 'Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\BurnCloud-Node-Pilot-'+p['candidate_id']


def loadreg(p):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,regpath(p),0,winreg.KEY_READ|winreg.KEY_WOW64_64KEY) as k:
            return {name:winreg.QueryValueEx(k,name)[0] for name in ('DisplayName','DisplayVersion','InstallLocation','UninstallString','Publisher','NoModify','NoRepair')}
    except FileNotFoundError:
        return None


def shortcut(p):
    return Path(os.environ['APPDATA'])/'Microsoft'/'Windows'/'Start Menu'/'Programs'/('BurnCloud Node CPU Pilot '+p['candidate_id']+'.lnk')


def verify_install(path,p):
    plain_dir(path)
    expected=FILES|{'Uninstall.exe'}
    need({x.name for x in path.iterdir()}==expected,'unexpected installed payload')
    for name in FILES:
        plain_file(path/name)
        need(sha(path/name)==p['payload_sha256'][name],'installed payload mismatch')
    plain_file(path/'Uninstall.exe')
    values=loadreg(p)
    need(values and values['InstallLocation'].lower()==str(path).lower()
         and values['UninstallString']=='"'+str(path/'Uninstall.exe')+'"'
         and values['Publisher']=='BurnCloud' and values['NoModify']==values['NoRepair']==1,'wrong per-user uninstall entry')
    link=shortcut(p);plain_file(link)
    env={**os.environ,'BC_PILOT_LNK':str(link)}
    # Inspect the actual shell link with the OS, never launch an arbitrary link.
    cmd="$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:BC_PILOT_LNK); @{Target=$s.TargetPath;Args=$s.Arguments}|ConvertTo-Json -Compress"
    # Fresh standard-user profiles on hosted Windows may initialize WScript.Shell
    # slowly. Use a bounded retry only for an OS inspection timeout, never for
    # a mismatched shortcut or invalid output. Preserve the exact target gate.
    powershell=Path(os.environ['SystemRoot'])/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    need(powershell.is_file(),'native Windows PowerShell unavailable')
    link_sha=sha(link)
    for attempt in range(2):
        try:
            out=subprocess.check_output([str(powershell),'-NoProfile','-NonInteractive','-STA','-Command',cmd],
                                        env=env,timeout=45)
            break
        except subprocess.TimeoutExpired:
            if attempt:
                raise
            print('Shell link inspection timed out once; retrying unchanged shortcut',flush=True)
            time.sleep(2)
    need(sha(link)==link_sha,'shortcut changed during inspection')
    record=json.loads(out.decode('utf-8-sig'))
    need(record['Target'].lower()==str(path/'burncloud.exe').lower() and record['Args']=='serve','wrong shortcut target')
    return sha(path/'Uninstall.exe')


def verify_engine_archive(archive):
    plain_file(archive)
    need(archive.name == ENGINE_ARCHIVE and sha(archive) == ENGINE_PIN,
         'wrong original official CPU engine archive')


def setup_engine(exe, archive, directory, install=False):
    verify_engine_archive(archive)
    env = {k:v for k,v in os.environ.items() if not k.lower().startswith(('burncloud_', 'olama_', 'ollama_'))}
    if install:
        need(not directory.exists(), 'fresh external engine target required')
        out=subprocess.check_output([str(exe),'engine','install','--backend','cpu',
                                      '--archive-dir',str(archive.parent),'--directory',str(directory)],
                                     env=env,timeout=90)
        first=json.loads(out)
        need(first['verified'] is True and first['tag']=='b13799' and first['already_verified'] is False,
             'first-run external engine installation failed')
    out=subprocess.check_output([str(exe),'engine','verify','--backend','cpu','--directory',str(directory)],
                                 env=env,timeout=60)
    proof=json.loads(out)
    need(proof['verified'] is True and proof['tag']=='b13799' and proof['backend']=='cpu',
         'external engine identity verification failed')
    os.environ['BURNCLOUD_TEST_OFFICIAL_BUNDLE']=str(directory)
    return {'backend':'cpu','tag':'b13799','archive_sha256':ENGINE_PIN,'verified':True,
            'exe_sha256':sha(directory/'llama-server.exe')}


def infer(exe, modelroot, fixture, install=False):
    s=BASE['Server'](exe,modelroot,2)
    try:
        runtime=s.start()
        need(runtime['gpu_offload_supported'] is False,'actual native CPU required')
        if install:
            s.install(MODEL,fixture,PIN)
        else:
            s.verify(MODEL,PIN)
        r=s.checked('/v1/embeddings',{'model':MODEL,'input':['hello world'],'encoding_format':'float'})
        v=r['data'][0]['embedding']
        need(len(v)==384 and all(math.isfinite(x) for x in v) and any(v)
             and r['usage']['total_tokens']==r['usage']['prompt_tokens']>0,'invalid real CPU vector')
        return {'binary_sha256':sha(exe),'dimensions':len(v),'input_tokens':r['usage']['prompt_tokens']}
    finally:
        s.stop()


def uninstall(path,p):
    # NSIS may launch its copied uninstaller and return before that process exits.
    run(path/'Uninstall.exe','/S')
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        if loadreg(p) is None and not (path/'burncloud.exe').exists() and not (path/'Uninstall.exe').exists() and not shortcut(p).exists():
            return
        time.sleep(.2)
    raise ValueError('native uninstallation did not complete')


def junction(link, target):
    """Create a controlled, ordinary-user directory junction in the disposable profile."""
    plain_dir(target)
    need(not os.path.lexists(link), 'junction path already exists')
    need(all(' ' not in str(x) and '"' not in str(x) for x in (link,target)),
         'unexpected synthetic junction fixture path')
    subprocess.run(['cmd.exe','/d','/c','mklink','/J',str(link),str(target)],
                   check=True,capture_output=True,timeout=15)
    info=link.lstat()
    need(getattr(info,'st_file_attributes',0)&0x400 and os.path.samefile(link,target),
         'junction fixture not the expected reparse target')


def remove_junction(link,target):
    # Never recurse or remove a real directory. This path belongs only to the
    # disposable standard-user fixture, and its target is independently bound.
    info=link.lstat()
    need(getattr(info,'st_file_attributes',0)&0x400 and os.path.samefile(link,target),
         'refusing to remove a changed junction fixture')
    os.rmdir(link)
    need(not os.path.lexists(link) and target.is_dir(),'junction cleanup affected target')


def rejected_installer_junctions(setup,p,root,path,work):
    target=work/'installer-junction-target'
    target.mkdir()
    (target/'unrelated-sentinel.txt').write_text('synthetic protected junction target\n')
    before=snapshot(target)
    # Reject a preexisting junction to an unrelated directory even when target
    # contents are a valid writable directory.
    junction(root,target)
    try:
        run(setup,'/S',expect=11)
        need(snapshot(target)==before and loadreg(p) is None and not shortcut(p).exists(),
             'root junction rejection affected target or metadata')
    finally:
        remove_junction(root,target)
    root.mkdir()
    junction(path,target)
    try:
        run(setup,'/S',expect=11)
        need(snapshot(target)==before and loadreg(p) is None and not shortcut(p).exists(),
             'candidate junction rejection affected target or metadata')
    finally:
        remove_junction(path,target)
    # Restore the original first-install test: the installer must still create
    # its own root in the fresh standard-user profile.
    root.rmdir()
    need(not os.path.lexists(root),'installer fixture root was not restored')


def rejected_uninstaller_junctions(root,path,p,work):
    # Use a byte-identical copy of the installed unsigned test uninstaller.
    # NSIS _?= is last and prevents its detached temp child, allowing the
    # actual errorlevel to be observed. Never execute an altered unsigned file.
    probe=work/'exact-uninstaller-negative.exe'
    need(not probe.exists(),'uninstaller fixture already exists')
    probe.write_bytes((path/'Uninstall.exe').read_bytes())
    need(sha(probe)==sha(path/'Uninstall.exe'),'uninstaller copy mismatch')
    before=snapshot(path); reg=loadreg(p); shortcut_sha=sha(shortcut(p))
    for victim in (root,path):
        stash=victim.with_name(victim.name+'-junction-control-stash')
        need(not os.path.lexists(stash),'junction stash already exists')
        victim.rename(stash)
        expected=stash/path.name if victim==root else stash
        try:
            junction(victim,stash)
            try:
                run(probe,'/S',f'_?={path}',expect=13)
                need(snapshot(expected)==before and loadreg(p)==reg and sha(shortcut(p))==shortcut_sha,
                     'junction uninstaller altered owned payload or metadata')
            finally:
                remove_junction(victim,stash)
        finally:
            # Do not overwrite any unexpectedly changed path or recurse.
            need(not os.path.lexists(victim),'refusing to overwrite a changed fixture')
            stash.rename(victim)
        need(snapshot(path)==before and loadreg(p)==reg and sha(shortcut(p))==shortcut_sha,
             'fixture restore changed installed bytes or metadata')


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--builds',type=Path,required=True)
    ap.add_argument('--fixture',type=Path,required=True)
    ap.add_argument('--engine-archive',type=Path,required=True)
    ap.add_argument('--work',type=Path,required=True)
    ap.add_argument('--report',type=Path,required=True)
    ap.add_argument('--expected-sid',required=True)
    a=ap.parse_args()
    need(sys.platform=='win32' and not ctypes.windll.shell32.IsUserAnAdmin(), 'native Windows standard user required')
    row=list(csv.reader(subprocess.check_output(['whoami','/user','/fo','csv','/nh'],text=True).splitlines()))
    need(len(row)==1 and row[0][-1]==a.expected_sid,'unexpected Windows account')
    # Independently bind the per-user destinations to the actual synthetic SID.
    # A runner's inherited environment must never redirect installation into another profile.
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                        'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\'+a.expected_sid,
                        0,winreg.KEY_READ|winreg.KEY_WOW64_64KEY) as key:
        profile_path=Path(os.path.expandvars(winreg.QueryValueEx(key,'ProfileImagePath')[0]))
    expected_local=profile_path/'AppData'/'Local'
    expected_roaming=profile_path/'AppData'/'Roaming'
    for p in (profile_path,profile_path/'AppData',expected_local,expected_roaming):plain_dir(p)
    for name,path in [('LOCALAPPDATA',expected_local),('APPDATA',expected_roaming)]:
        existing=os.environ.get(name)
        need(not existing or Path(existing)==path,'foreign per-user application directory')
        os.environ[name]=str(path)
    root=expected_local/'BurnCloud-Node-Installer-Pilot'
    need(not root.exists() and not a.report.exists(),'requires fresh disposable profile')
    plain_dir(a.work);plain_file(a.fixture);need(sha(a.fixture)==PIN,'wrong real GGUF fixture')
    build=json.loads((a.builds/'setup-build-report.json').read_text())
    pins=build['candidates'];need(build['result']=='unsigned-native-setup-pilot-built-and-payload-verified'
         and [p['binary_sha256'] for p in pins]==list(BINARY_PINS),'wrong historical build report')
    setups=[a.builds/p['setup_file'] for p in pins]
    for exe,p in zip(setups,pins):verify_setup(exe,p)
    # A mutated candidate is rejected by exact bytes before any execution.
    bad=a.work/'corrupt-setup.exe';raw=bytearray(setups[0].read_bytes());raw[-1]^=1;bad.write_bytes(raw)
    try:
        verify_setup(bad,pins[0])
    except ValueError:
        pass
    else:
        raise ValueError('tampered setup admitted')
    paths=[root/p['candidate_id'] for p in pins]
    for p in pins:need(loadreg(p) is None and not shortcut(p).exists(),'existing pilot metadata')
    # NSIS /D is a last unquoted override; this deliberate unsupported target must be refused.
    forbidden=Path(os.environ['LOCALAPPDATA'])/'BurnCloud-Forbidden-Setup-Pilot'
    need(' ' not in str(forbidden) and not forbidden.exists(),'unsafe negative fixture path')
    run(setups[0],'/S',f'/D={forbidden}',expect=10)
    need(not forbidden.exists() and not paths[0].exists(),'override wrote files')
    rejected_installer_junctions(setups[0],pins[0],root,paths[0],a.work)
    run(setups[0],'/S');a_un=verify_install(paths[0],pins[0])
    rejected_uninstaller_junctions(root,paths[0],pins[0],a.work)
    # Exact same ID must not overwrite installed files, even though the version is unchanged.
    before_a=snapshot(paths[0])
    run(setups[0],'/S',expect=11);need(snapshot(paths[0])==before_a,'candidate collision changed bytes')
    modelroot=a.work/'isolated-model-root';modelroot.mkdir()
    engine_dir=a.work/'official-engine-b13799'
    first_engine=setup_engine(paths[0]/'burncloud.exe',a.engine_archive,engine_dir,install=True)
    before_engine=snapshot(engine_dir)
    first=infer(paths[0]/'burncloud.exe',modelroot,a.fixture,install=True)
    models=modelroot/'models';before_models=snapshot(models);need(before_models,'model bytes missing')
    run(setups[1],'/S');b_un=verify_install(paths[1],pins[1])
    need(snapshot(paths[0])==before_a,'side-by-side install changed earlier candidate')
    second_engine=setup_engine(paths[1]/'burncloud.exe',a.engine_archive,engine_dir)
    need(snapshot(engine_dir)==before_engine and second_engine==first_engine,'side-by-side changed official engine')
    second=infer(paths[1]/'burncloud.exe',modelroot,a.fixture)
    need(snapshot(models)==before_models,'new candidate changed model bytes')
    sentinel=paths[1]/'user-owned-sentinel.txt';sentinel.write_text('unrelated synthetic user file\n')
    uninstall(paths[1],pins[1])
    need(sentinel.read_text()=='unrelated synthetic user file\n' and snapshot(paths[0])==before_a
         and snapshot(models)==before_models,'uninstall altered unrelated data or prior candidate')
    rolled_engine=setup_engine(paths[0]/'burncloud.exe',a.engine_archive,engine_dir)
    need(snapshot(engine_dir)==before_engine and rolled_engine==first_engine,'rollback changed official engine')
    rolled=infer(paths[0]/'burncloud.exe',modelroot,a.fixture)
    need(snapshot(models)==before_models,'rollback changed model bytes')
    uninstall(paths[0],pins[0])
    need(sentinel.exists() and snapshot(models)==before_models
         and loadreg(pins[0]) is None and loadreg(pins[1]) is None,'uninstall removed data or left registration')
    report={'result':'historical-unsigned-native-cpu-setup-side-by-side-pass',
            'scope':'two historical same-semver unsigned CPU installers, native Windows standard user, manual rollback; not signed production release or GPU',
            'actual_ordinary_user_sid':a.expected_sid,'setup_sha256':[p['setup_sha256'] for p in pins],
            'uninstaller_sha256':[a_un,b_un],'actual_inference':[first,second,rolled],
            'official_engine':first_engine,'same_engine_bytes':snapshot(engine_dir)==before_engine,
            'same_model_bytes':True,'tampered_candidate_rejected_before_execution':True,
            'override_target_rejected':True,'same_candidate_refused':True,'user_file_preserved':True,
            'both_registrations_removed':True,
            'preexisting_install_root_junction_rejected':True,'preexisting_install_candidate_junction_rejected':True,
            'preexisting_uninstall_root_junction_rejected':True,'preexisting_uninstall_candidate_junction_rejected':True}
    a.report.write_text(json.dumps(report,indent=2)+'\n')
    print(report['result'])


if __name__=='__main__':
    main()
