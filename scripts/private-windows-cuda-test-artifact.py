#!/usr/bin/env python3
"""Explicit main-dispatch encrypted native Windows CUDA test candidate only."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile
import zipfile

ROOT=Path(__file__).resolve().parent.parent
PRIVATE=runpy.run_path(str(ROOT/'scripts/private-cuda-test-artifact.py'))
PARTS=PRIVATE['PARTS']
STATIC=runpy.run_path(str(ROOT/'scripts/verify-windows-cuda-link.py'))
require=PRIVATE['require']
sha=PRIVATE['sha']
MAX_WINDOWS_CIPHER=128*1024**2
NAMES={'burncloud.exe','BUILD-INFO.json','THIRD-PARTY-NOTICES.txt','WINDOWS-THIRD-PARTY-NOTICES.txt',
       'INTERNAL-TEST.txt','SHA256SUMS'}


def authorize(env, source, tree):
    require(env.get('GITHUB_EVENT_NAME')=='workflow_dispatch' and env.get('GITHUB_REF')=='refs/heads/main'
            and env.get('GITHUB_SHA')==source and re.fullmatch(r'[0-9a-f]{40}',source)
            and re.fullmatch(r'[0-9a-f]{40}',tree)
            and re.fullmatch(r'[1-9][0-9]*',env.get('GITHUB_RUN_ID','')),
            'only explicit exact main manual test dispatch permitted')
    encoded=env.get('RECIPIENT_CERT_B64','')
    fingerprint=env.get('RECIPIENT_CERT_SHA256','')
    require(0<len(encoded)<=20000 and re.fullmatch(r'[0-9a-f]{64}',fingerprint),'explicit recipient cert and SHA required')
    return encoded,fingerprint


def check_build(record, source, tree, run, linkage, count):
    require(record.get('result')=='native-windows-cuda-static-pass'
            and record.get('source_sha')==source and record.get('source_tree')==tree
            and record.get('ci_run_id')==run and record.get('architecture')=='86-real'
            and record.get('cuda_manifest_sha256')==PRIVATE['MANIFEST_SHA'],
            'final build evidence identity differs')
    require(type(count) is int and count>0 and type(record.get('native_cubin_count')) is int
            and record['native_cubin_count']==count and linkage.get('result')=='static-evidence-pass'
            and record.get('static_linkage')==linkage,
            'actual native cubin or final PE/MAP identity differs')
    require(record.get('cublas_direct','').lower()=='cublas64_13.dll'
            and record.get('cublaslt_direct_or_transitive','').lower()=='cublaslt64_13.dll',
            'verified cuBLAS dependency evidence missing')


def inner_archive(stage, archive, record, binary, notices):
    require(not stage.exists() and not archive.exists(),'candidate staging must be new')
    stage.mkdir(mode=0o700)
    shutil.copyfile(binary,stage/'burncloud.exe')
    require(sha(stage/'burncloud.exe')==record['binary_sha256'],'candidate copy hash differs')
    for name in ('THIRD-PARTY-NOTICES.txt','WINDOWS-THIRD-PARTY-NOTICES.txt'):
        src=notices/name
        require(src.is_file() and not src.is_symlink() and 0<src.stat().st_size<4*1024**2,
                'required notice missing or too large')
        shutil.copyfile(src,stage/name)
    (stage/'BUILD-INFO.json').write_text(json.dumps(record,indent=2)+'\n',encoding='utf-8')
    (stage/'INTERNAL-TEST.txt').write_text('Authorized isolated native Windows CUDA test only. No physical GPU inference or public release proof. No DLLs, drivers, SDK, private key or credentials distributed. Preserve notices.\n',encoding='utf-8')
    (stage/'SHA256SUMS').write_text(''.join(f'{sha(f)}  {f.name}\n' for f in sorted(stage.iterdir())),encoding='ascii')
    require({f.name for f in stage.iterdir()}==NAMES,'unexpected plaintext layout')
    with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for f in sorted(stage.iterdir()):
            z.write(f,f.name)
    require(0<archive.stat().st_size<MAX_WINDOWS_CIPHER,'bounded archive too large')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--validate-recipient-only',action='store_true')
    for name in ('binary','linker-map','toolkit','build-evidence','out'):
        p.add_argument('--'+name,type=Path)
    a=p.parse_args()
    source=PRIVATE['command']('git','-C',str(ROOT),'rev-parse','HEAD')
    tree=PRIVATE['command']('git','-C',str(ROOT),'rev-parse','HEAD^{tree}')
    encoded,fingerprint=authorize(os.environ,source,tree)
    run=os.environ['GITHUB_RUN_ID']
    if a.validate_recipient_only:
        require(all(getattr(a,k) is None for k in ('binary','linker_map','toolkit','build_evidence','out')),
                'recipient-only validation must not include package paths')
        with tempfile.TemporaryDirectory(prefix='win-cuda-recipient-') as tmp:
            require(PRIVATE['certificate'](encoded,Path(tmp)/'recipient.pem')==fingerprint,
                    'recipient certificate fingerprint mismatch')
        print('Confirmed explicit main-dispatch public recipient fingerprint:',fingerprint)
        return
    require(all(getattr(a,k) is not None for k in ('binary','linker_map','toolkit','build_evidence','out')),
            'complete candidate paths required')
    require(not PRIVATE['command']('git','-C',str(ROOT),'status','--porcelain','--untracked-files=normal'),'dirty source')
    require(a.binary.name=='burncloud.exe' and a.binary.is_file() and not a.binary.is_symlink()
            and 0<a.binary.stat().st_size<MAX_WINDOWS_CIPHER,'unexpected native PE candidate')
    require(not a.out.exists(),'output must be new')
    require(sha(a.toolkit/'redistrib_13.0.2.json')==PRIVATE['MANIFEST_SHA'],'wrong toolkit manifest')
    require(a.build_evidence.is_file() and not a.build_evidence.is_symlink()
            and a.build_evidence.stat().st_size<=64*1024,'missing/oversized final build evidence')
    evidence=PARTS['parse'](a.build_evidence.read_bytes())
    linkage=STATIC['verify'](a.binary,a.linker_map,a.toolkit)
    codes=subprocess.check_output([str(a.toolkit/'bin/cuobjdump.exe'),'--list-elf',str(a.binary)],
                                  text=True,timeout=60)
    count=sum('sm_86.cubin' in line for line in codes.splitlines())
    check_build(evidence,source,tree,run,linkage,count)
    a.out.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='windows-cuda-private-',dir=a.out.parent) as tmp:
        root=Path(tmp); cert=root/'recipient.pem'; archive=root/'candidate.zip'
        require(PRIVATE['certificate'](encoded,cert)==fingerprint,'recipient certificate fingerprint mismatch')
        record={**evidence,'binary_sha256':linkage['binary_sha256'],
                'recipient_certificate_sha256':fingerprint,'os':'windows','arch':'x86_64',
                'scope':'internal isolated native Windows CUDA build only, GPU runtime NOT TESTED',
                'build_evidence_sha256':sha(a.build_evidence)}
        inner_archive(root/'stage',archive,record,a.binary,ROOT)
        encrypted=root/'candidate.cms'
        PRIVATE['encrypt'](archive,cert,encrypted)
        require(0<encrypted.stat().st_size<=MAX_WINDOWS_CIPHER,'Windows ciphertext too large')
        publish=root/'publish'
        meta=PARTS['stage'](encrypted,{**record,'inner_archive_sha256':sha(archive)},publish)
        require(len(meta['parts'])==1 and PARTS['verify_local'](publish,source,run)==meta,
                'unexpected Windows ciphertext staging')
        shutil.move(publish,a.out)
        print(json.dumps(meta,indent=2))

if __name__=='__main__':
    main()
