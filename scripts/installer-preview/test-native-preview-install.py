#!/usr/bin/env python3
"""Disposable hosted-Windows MSI experiment, never a production install.
The native wrapper must establish a fresh ordinary-user SID and verified MSI
bytes; this program refuses to run elsewhere.
"""
import argparse, ctypes, hashlib, json, os, re, runpy, subprocess, sys, uuid
from pathlib import Path

def need(ok,msg):
    if not ok: raise ValueError(msg)
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def parse_pin(p):
    d=json.loads(p.read_text())
    keys=('source_sha','binary_sha256','msi_sha256')
    need(all(re.fullmatch('[0-9a-f]{64}' if k!='source_sha' else '[0-9a-f]{40}',d[k]) for k in keys),'invalid pin')
    need(re.fullmatch('[0-9A-F-]{36}',d['product_code']) and d['actual_node_version']=='0.3.2','not test-only product identity')
    need(re.fullmatch(r'0\.3\.20[0-9]',d['msi_preview_version']),'not test preview MSI version')
    return d
def check_package(p,d):
    need(p.is_file() and not p.is_symlink() and sha(p)==d['msi_sha256'],'MSI exact hash mismatch')
def installed_bytes(root,d):
    need(root.is_dir() and not root.is_symlink(),'missing exact installed directory')
    need({p.name for p in root.iterdir()}==set(d['payload_sha256']),'installed unexpected file layout')
    for name,digest in d['payload_sha256'].items():
        p=root/name
        need(p.is_file() and not p.is_symlink() and sha(p)==digest,'installed bytes mismatch: '+name)
def known_folder(value):
    # Native known-folder API uses the real current user token, not a potentially
    # inherited USERPROFILE/LOCALAPPDATA environment.
    guid=(ctypes.c_ubyte*16).from_buffer_copy(uuid.UUID(value).bytes_le)
    ptr=ctypes.c_void_p()
    query=ctypes.windll.shell32.SHGetKnownFolderPath
    query.argtypes=[ctypes.c_void_p,ctypes.c_uint32,ctypes.c_void_p,ctypes.POINTER(ctypes.c_void_p)]
    query.restype=ctypes.c_long
    free=ctypes.windll.ole32.CoTaskMemFree
    free.argtypes=[ctypes.c_void_p];free.restype=None
    result=query(ctypes.byref(guid),0,None,ctypes.byref(ptr))
    need(result==0 and ptr.value,'native user folder unavailable')
    try:return Path(ctypes.wstring_at(ptr.value))
    finally:free(ptr)
def path_identity(sid,home,local,roaming,user):
    need(re.fullmatch(r'S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}',sid) and
         home.is_absolute() and local.is_absolute() and local.resolve()==(home/'AppData'/'Local').resolve() and
         roaming.resolve()==(home/'AppData'/'Roaming').resolve() and re.fullmatch(r'bcm[0-9a-f]{12}',user) and home.name.casefold()==user.casefold(),
         'not a scoped fresh Windows profile')

def test(args):
    helpers=runpy.run_path(str(args.helpers))
    helpers['native_ordinary_user']()
    helpers['verify_expected_sid'](args.sid)
    # Only a separate fresh test user, never a household or self-hosted machine.
    need(args.explicit_disposable_runner,'explicit disposable runner required')
    need(helpers['BASE']['file_sha'](args.embed)==helpers['PIN'],'wrong fixed embedding fixture')
    root=args.work.resolve();need(root.is_dir() and not any(root.iterdir()),'work root not fresh')
    home=known_folder('5E6C858F-0E22-4760-9AFE-EA3317B67173')
    local=known_folder('F1B32785-6FBA-4FCF-9D55-7B8E7F157091')
    roaming=known_folder('3EB685DB-65F9-4CF6-A03A-E3EF65729F3D')
    path_identity(args.sid,home,local,roaming,args.synthetic_user)
    folder=local/'BurnCloud Node Installer Preview'
    menu=roaming/'Microsoft'/'Windows'/'Start Menu'/'Programs'/'BurnCloud Node Installer Preview'
    need(not folder.exists() and not menu.exists(),'test product directory already exists')
    a,b,failed=map(parse_pin,(args.a_pin,args.b_pin,args.failed_pin))
    need(a['binary_sha256']!=b['binary_sha256'] and a['msi_preview_version']=='0.3.200' and b['msi_preview_version']=='0.3.201','wrong dual-build test')
    need(failed['product_code']==b['product_code'] and failed['binary_sha256']==b['binary_sha256'] and failed['msi_sha256']!=b['msi_sha256'],'wrong intentional-failure package')
    for p,d in ((args.a,a),(args.b,b),(args.failed,failed)):check_package(p,d)
    state=ctypes.windll.msi.MsiQueryProductStateW
    state.argtypes=[ctypes.c_wchar_p];state.restype=ctypes.c_int
    def product(d):return '{'+d['product_code']+'}'
    def installed(d):return state(product(d))==5
    need(not installed(a) and not installed(b),'test product already registered')
    win=Path(os.environ['SystemRoot']);msiexec=win/'System32'/'msiexec.exe'
    need(msiexec.is_file(),'msiexec unavailable')
    results=[]
    def invoke(label,op,target,expected):
        log=root/(label+'.log')
        p=subprocess.run([str(msiexec),op,str(target),'/qn','/norestart','/l*v',str(log)],
                         stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
        need(p.returncode in expected and log.is_file(),label+' unexpected exit '+str(p.returncode))
        results.append({'step':label,'exit_code':p.returncode})
        return log.read_bytes()
    env=helpers['test_env'](root/'isolated-runtime')
    model=Path(env['BURNCLOUD_MODELS'])
    sentinels={}
    for kind in ('.burncloud','.olama'):
        p=home/kind/'models'/'MSI-PREVIEW-SENTINEL.txt'
        need(not p.parent.exists(),'non-fresh user model directory')
        p.parent.mkdir(parents=True);p.write_bytes(('preview-'+kind).encode());sentinels[p]=sha(p)
    stages=[]
    def stage(label,d,embed=None,browser=None):
        installed_bytes(folder,d)
        need(menu.is_dir() and len(list(menu.glob('*.lnk')))==1,'start menu shortcut missing')
        e=helpers['run_stage'](folder,label,root,env,embed,browser)
        need(e['binary_sha256']==d['binary_sha256'] and e['embedding_dimensions']==384 and e['ui_http'],'bad actual installed inference')
        stages.append(e)
    def preserved(before):
        need(helpers['safe_tree'](model)==before and all(sha(p)==s for p,s in sentinels.items()),'model bytes modified')
    try:
        invoke('fresh-install-A','/i',args.a,{0});need(installed(a) and not installed(b),'A registration invalid')
        stage('A-installed',a,args.embed);before=helpers['safe_tree'](model)
        need(bool(before),'no real preserved model')
        log=invoke('intentional-failed-update','/i',args.failed,{1603})
        # A real failure must happen after the previous package removal action
        # inside the installer transaction, not merely before InstallInitialize.
        text=log.decode('utf-16' if log[:2] in (b'\xff\xfe',b'\xfe\xff') else 'utf-8','replace')
        need('PREVIEW_INTENTIONAL_FAILURE' in text and re.search(r'Action ended .*RemoveExistingProducts\. Return value 1',text),'failure was not proven inside upgrade transaction')
        need(installed(a) and not installed(b),'failed upgrade did not restore registration')
        stage('A-after-failed-B',a,browser=args.browser);preserved(before)
        invoke('successful-update-B','/i',args.b,{0});need(installed(b) and not installed(a),'B registration invalid')
        stage('B-installed',b);preserved(before)
        invoke('reject-downgrade-A','/i',args.a,{1603,1638});need(installed(b) and not installed(a),'downgrade changed registration')
        installed_bytes(folder,b);preserved(before)
        invoke('uninstall-B','/x',product(b),{0});need(not installed(b) and not installed(a) and not folder.exists() and not menu.exists(),'owned package uninstall incomplete')
        preserved(before)
        report={'result':'native-ordinary-user-test-msi-transaction-pass','ordinary_user_sid':args.sid,
                'scope':'two real 0.3.2 builds, preview MSI versions only; no production signing, actual cross-version product or GPU claim',
                'A':a,'B':b,'intentional_failed_msi_sha256':failed['msi_sha256'],
                'steps':results,'actual_inference_stages':stages,'same_model_bytes':True,'same_default_legacy_sentinels':True,
                'preview_install_removed':True}
        args.report.write_text(json.dumps(report,indent=2))
    finally:
        # On failure clean only our known installed test-product identities.
        for d in (b,a):
            if installed(d):
                subprocess.run([str(msiexec),'/x',product(d),'/qn','/norestart'],timeout=120,
                               stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for opt in ('helpers','work','a','b','failed','a-pin','b-pin','failed-pin','embed','browser','report'):
        p.add_argument('--'+opt,type=Path,required=True)
    p.add_argument('--sid',required=True);p.add_argument('--synthetic-user',required=True);p.add_argument('--explicit-disposable-runner',action='store_true')
    a=p.parse_args()
    # Fixed fixture-relative CLI arguments are resolved before invoking msiexec.
    for opt in ('helpers','work','a','b','failed','a_pin','b_pin','failed_pin','embed','browser','report'):
        setattr(a,opt,getattr(a,opt).resolve())
    need(not a.report.exists(),'report already exists');test(a)
