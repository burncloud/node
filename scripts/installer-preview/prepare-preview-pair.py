#!/usr/bin/env python3
"""Prepare two test-only MSI packages from four pinned original CI artifacts.
Linux offline package generation and verification; never runs the Windows EXE.
"""
import argparse, importlib.util, json, os, runpy, shutil, subprocess, tempfile
from pathlib import Path

def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
HERE=Path(__file__).resolve().parent
GEN=load('generator',HERE/'make-preview-wxs.py')
VER=load('verifier',HERE/'verify-preview-msi.py')
NEW={'artifact_id':18036793701,'run_id':'52263946679',
     'outer_sha256':'b2f0014208bcaefab8ce145edb79c66416f8ec8463a0ecacc06d1820042c8672',
     'outer_bytes':9786692,'source_sha':'951462fc1cb320092b0141a996600ca5b46960b5',
     'binary_sha256':'e7ad8fda114b8b882f97e31e2977b66e42b4f9058ef15d2c46e5e60ddc588859',
     'pilot_report_sha256':'ea38cf5981176652cb40d2f4d6de5423626b38b00d0c537832626fb19d1b48b6'}
NEW_RUNTIME={'artifact_id':18037433591,'outer_sha256':'804113c31ca9888d7f7af56054a165ce6b44783094fe7fa123cfc9ca192a3cd2',
             'outer_bytes':9419504,'archive_sha256':'dc63503183e1edcc6719011ca65e6bc3b0329e577c1c2d54e9e39294f9a2639f',
             'archive_bytes':9444001}
def need(ok,msg):
    if not ok:raise ValueError(msg)
def originals(scripts):
    prior=runpy.run_path(str(scripts/'test-native-windows-transition.py'))
    return prior,[(prior['B'],prior['B_RUNTIME']),(NEW,NEW_RUNTIME)]
def build(inputs,scripts,tools,work,out):
    need(inputs.is_dir() and not inputs.is_symlink() and not work.exists() and not out.exists(),'invalid fresh package paths')
    prior,pins=originals(scripts);pkg=prior['PACKAGE'];arc=prior['ARCHIVE']
    work.mkdir();out.mkdir()
    os.chdir(work)
    for label,version,(pin,runtime) in zip(('A','B'),('0.3.200','0.3.201'),pins,strict=True):
        pilot=prior['pilot'](inputs/f"{pin['artifact_id']}.zip",pin)
        member=prior['exact_zip'](inputs/f"{runtime['artifact_id']}.zip",runtime,
            {arc:runtime['archive_bytes'],arc+'.sha256':4096,'runtime-receipt.json':16384})
        inner=member[arc]
        need(len(inner)==runtime['archive_bytes'] and prior['sha'](inner)==runtime['archive_sha256'],'wrong original inner archive')
        need(member[arc+'.sha256'].decode('ascii').split()==[runtime['archive_sha256'],arc],'wrong original archive checksum')
        archive=Path(label+'-runtime.zip');pkg['write_new'](archive,inner)
        payload=Path(label+'-payload')
        v=pkg['verify'](archive,runtime['archive_sha256'],pin['source_sha'],pin['run_id'],prior['VERSION'],pin['binary_sha256'],payload)
        bound=pkg['bind_pilot'](pkg['encode'](v),pilot['report.json'],pin['source_sha'],pin['run_id'],prior['VERSION'],pin['binary_sha256'],runtime['archive_sha256'])
        need(pkg['encode'](bound)==member['runtime-receipt.json'],'wrong original receipt')
        for n in ('burncloud.exe','THIRD-PARTY-NOTICES.txt','WINDOWS-THIRD-PARTY-NOTICES.txt'):
            need((payload/n).read_bytes()==pilot[n],'pilot differs from runtime')
        receipt=Path(label+'-receipt.json');pkg['write_new'](receipt,pkg['encode'](bound))
        wx=Path(label+'-preview.wxs');expected=GEN.generate(payload,receipt,archive,runtime['archive_sha256'],pin['source_sha'],pin['binary_sha256'],version,wx)
        msi=out/(label+'-preview.msi')
        result=subprocess.run([str(tools/'wixl'),'-a','x64','-o',str(msi),str(wx)],capture_output=True,check=True)
        need(not result.stderr.strip(),'packaging compiler warning')
        verified=VER.verify(tools,msi,expected)
        expected.update(msi_sha256=verified['msi_sha256'])
        (out/(label+'-pin.json')).write_text(json.dumps(expected,indent=2))
        (out/(label+'-verification.json')).write_text(json.dumps(verified,indent=2))
    b=out/'B-preview.msi';f=out/'B-preview-intentional-failure.msi';shutil.copyfile(b,f)
    # Test-only synthetic failure. Type 19 displays an error, runs no program.
    subprocess.run([str(tools/'msibuild'),str(f),'-q',
      "INSERT INTO `CustomAction` (`Action`,`Type`,`Target`) VALUES ('PreviewIntentionalFailure',19,'PREVIEW_INTENTIONAL_FAILURE')",
      '-q',"INSERT INTO `InstallExecuteSequence` (`Action`,`Condition`,`Sequence`) VALUES ('PreviewIntentionalFailure','PREVIEW_OLD AND NOT Installed',4001)"],check=True)
    tables=lambda p:set(subprocess.check_output([str(tools/'msiinfo'),'tables',str(p)],text=True).splitlines())
    need(tables(b)==tables(f),'failure specimen tables differ')
    for t in tables(b)-{'CustomAction','InstallExecuteSequence','_SummaryInformation','_ForceCodepage'}:
        need(sorted(VER.rows(tools,b,t),key=str)==sorted(VER.rows(tools,f,t),key=str),'unrelated table mutation: '+t)
    custom=VER.rows(tools,f,'CustomAction')
    need(len(custom)==1 and custom[0]['Action']=='PreviewIntentionalFailure' and custom[0]['Type']=='19'
         and not custom[0]['Source'] and custom[0]['Target']=='PREVIEW_INTENTIONAL_FAILURE','invalid synthetic error')
    seq=VER.rows(tools,f,'InstallExecuteSequence');old=VER.rows(tools,b,'InstallExecuteSequence')
    added=[x for x in seq if x['Action']=='PreviewIntentionalFailure']
    need(len(added)==1 and added[0]['Condition']=='PREVIEW_OLD AND NOT Installed' and added[0]['Sequence']=='4001' and
         sorted([x for x in seq if x['Action']!='PreviewIntentionalFailure'],key=str)==sorted(old,key=str),'incorrect intentional failure sequence')
    pin=json.loads((out/'B-pin.json').read_text());pin['msi_sha256']=VER.sha(f)
    with tempfile.TemporaryDirectory(prefix='intentional-failure-audit-') as td:
        subprocess.run([str(tools/'msiextract'),'-C',td,str(f)],check=True,stdout=subprocess.DEVNULL)
        base=Path(td)/'BurnCloud Node Installer Preview'
        need({p.name for p in base.iterdir()}==set(pin['payload_sha256']) and all(VER.sha(base/n)==s for n,s in pin['payload_sha256'].items()),'failure specimen payload differs')
    try:VER.verify(tools,f,pin)
    except ValueError as e:need('CustomAction' in str(e),'unexpected negative verifier rejection')
    else:raise AssertionError('intentional failure specimen incorrectly passes normal verifier')
    (out/'B-failed-pin.json').write_text(json.dumps(pin,indent=2))
    summary={'result':'offline-preview-pair-pass','scope':'test-only MSI packages; no native installation, release or signing approval',
        'files':{p.name:VER.sha(p) for p in out.iterdir()}}
    (out/'pair-verification.json').write_text(json.dumps(summary,indent=2))
    print(json.dumps(summary,indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('inputs','scripts','tools','work','out'):p.add_argument('--'+arg,type=Path,required=True)
    a=p.parse_args();build(*(getattr(a,n).resolve() for n in ('inputs','scripts','tools','work','out')))
