#!/usr/bin/env python3
"""Test-only exact artifact transfer for the preview MSI experiment."""
import argparse, hashlib, json, os, re, runpy, stat, zipfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
REPO='burncloud/node'
PAIR_FILES={'A-preview.msi','B-preview.msi','B-preview-intentional-failure.msi',
            'A-pin.json','B-pin.json','B-failed-pin.json','A-verification.json','B-verification.json','pair-verification.json'}
def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def unpack_pair(archive,dest,source):
    need(not dest.exists(),'pair output exists')
    need(re.fullmatch('[0-9a-f]{40}',source),'wrong workflow source')
    with zipfile.ZipFile(archive) as z:
        need(len(z.infolist())==len(PAIR_FILES) and {i.filename for i in z.infolist()}==PAIR_FILES,'unexpected pair original set')
        for i in z.infolist():
            mode=stat.S_IFMT(i.external_attr>>16)
            need(not i.is_dir() and mode in (0,stat.S_IFREG) and not i.flag_bits&1 and 0<i.file_size<=(32*1024*1024 if i.filename.endswith('.msi') else 65536),'unsafe pair member')
        manifest=json.loads(z.read('pair-verification.json'))
        need(manifest['result']=='offline-preview-pair-pass' and set(manifest['files'])==PAIR_FILES-{'pair-verification.json'},'bad pair receipt')
        for i in z.infolist():
            data=z.read(i)
            if i.filename!='pair-verification.json':
                need(hashlib.sha256(data).hexdigest()==manifest['files'][i.filename],'pair member hash mismatch')
        # Independent exact original source/executable pins and pair proof.
        for label,pin_source,pin_binary,run in [
            ('A','c67f3bedbd4535f5b7e480086435b5ed509b195d','15456f64336d94e8b3a627e4748de645ab52d885726146ae5cc2de0c79419b1d','52235228241'),
            ('B','951462fc1cb320092b0141a996600ca5b46960b5','e7ad8fda114b8b882f97e31e2977b66e42b4f9058ef15d2c46e5e60ddc588859','52263946679')]:
            pin=json.loads(z.read(label+'-pin.json'));receipt=json.loads(z.read(label+'-verification.json'))
            need(pin['source_sha']==receipt['source_sha']==pin_source and pin['binary_sha256']==receipt['binary_sha256']==pin_binary and pin['source_run_id']==run and
                 pin['actual_node_version']=='0.3.2' and pin['msi_preview_version']==('0.3.200' if label=='A' else '0.3.201') and
                 pin['msi_sha256']==receipt['msi_sha256']==manifest['files'][label+'-preview.msi'] and receipt['result']=='offline-msi-layout-pass','wrong expected preview candidate')
        a=json.loads(z.read('A-pin.json'));b=json.loads(z.read('B-pin.json'));f=json.loads(z.read('B-failed-pin.json'))
        need(a['product_code']!=b['product_code'] and a['upgrade_code']==b['upgrade_code'] and f['msi_sha256']==manifest['files']['B-preview-intentional-failure.msi'] and
             {k:v for k,v in f.items() if k!='msi_sha256'}=={k:v for k,v in b.items() if k!='msi_sha256'} and f['msi_sha256']!=b['msi_sha256'],'wrong intentional-failure pin')
        dest.mkdir()
        for n in sorted(PAIR_FILES):
            (dest/n).write_bytes(z.read(n))
    return {'result':'pair-handoff-verified','workflow_source':source,'pair_outer_sha256':sha(archive),'files':{p.name:sha(p) for p in dest.iterdir()}}
def fetch(args):
    need(os.environ.get('GITHUB_REPOSITORY')==REPO and os.environ.get('GITHUB_EVENT_NAME')=='push' and os.environ.get('GITHUB_REF')=='refs/heads/test/native-msi-preview-20261228','not exact isolated test workflow')
    token=os.environ['GITHUB_TOKEN']
    get=runpy.run_path(str(HERE.parent/'verify-uploaded-candidate.py'))['fetch_exact']
    if args.action=='originals':
        m=runpy.run_path(str(HERE/'prepare-preview-pair.py'))
        prior,pins=m['originals'](HERE.parent)
        args.output.mkdir()
        for pin,runtime in pins:
            for p,name in [(pin,'burncloud-node-native-windows-cpu-pilot'),(runtime,'burncloud-node-native-windows-x86_64-runtime')]:
                artifact=p['artifact_id'];dest=args.output/f'{artifact}.zip'
                get(f'https://api.github.com/repos/{REPO}/actions/artifacts/{artifact}',token,str(artifact),pin['run_id'],p['outer_sha256'],dest,artifact_name=name)
                need(dest.stat().st_size==p['outer_bytes'],'wrong frozen size')
    else:
        i=os.environ['PREVIEW_ARTIFACT_ID'];dg=os.environ['PREVIEW_ARTIFACT_DIGEST'];run=os.environ['GITHUB_RUN_ID']
        need(re.fullmatch('[1-9][0-9]*',i) and re.fullmatch('[1-9][0-9]*',run) and re.fullmatch('[0-9a-f]{64}',dg),'invalid same-run input')
        path=args.output.parent/'preview-pair-original.zip'
        need(not path.exists(),'pair raw artifact already exists')
        get(f'https://api.github.com/repos/{REPO}/actions/artifacts/{i}',token,i,run,dg,path,artifact_name='TEST-ONLY-unsigned-msi-preview-pair')
        result=unpack_pair(path,args.output,os.environ['GITHUB_SHA'])
        print(json.dumps(result,indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('originals','pair'));p.add_argument('--output',type=Path,required=True);a=p.parse_args();fetch(a)
