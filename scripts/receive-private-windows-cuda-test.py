#!/usr/bin/env python3
"""Decrypt a digest-pinned authorized Windows CUDA test ZIP locally, never execute."""
import argparse
import json
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import tempfile
import zipfile

ROOT=Path(__file__).resolve().parent
W=runpy.run_path(str(ROOT/'private-windows-cuda-test-artifact.py'))
P=W['PARTS']
require=W['require']
sha=W['sha']
LIMIT=W['MAX_WINDOWS_CIPHER']
META=64*1024


def exact_entries(z,names):
    items=z.infolist()
    require(len(items)==len(names) and {i.filename for i in items}==names,'unexpected ZIP layout')
    for i in items:
        require(i.orig_filename==i.filename and not i.is_dir() and not i.flag_bits&1
                and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),
                'unexpected ZIP entry encoding or type')
    return {i.filename:i for i in items}


def extract_one(z, info, path, limit):
    require(0<info.file_size<=limit,'unexpected ZIP entry size')
    total=0
    with z.open(info) as src,path.open('xb') as dst:
        for block in iter(lambda:src.read(1024*1024),b''):
            total+=len(block)
            require(total<=info.file_size,'ZIP entry exceeds declared size')
            dst.write(block)
    require(total==info.file_size,'ZIP entry length changed')


def outer_zip(artifact, zip_sha, source, run, cert_sha, binary_sha, cipher):
    require(re.fullmatch(r'[0-9a-f]{64}',zip_sha) and artifact.is_file() and not artifact.is_symlink()
            and 0<artifact.stat().st_size<=LIMIT+META+1024**2 and sha(artifact)==zip_sha,
            'original artifact ZIP digest or size differs')
    with zipfile.ZipFile(artifact) as z:
        part='candidate.cms.part-01'
        files=exact_entries(z,{part,'transport.json'})
        require(0<files['transport.json'].file_size<=META,'transport metadata exceeds bound')
        meta=P['parse'](z.read('transport.json'))
        parts=P['validate'](meta,source,run)
        require(len(parts)==1 and meta['encrypted_bytes']<=LIMIT
                and meta.get('recipient_certificate_sha256')==cert_sha
                and meta.get('binary_sha256')==binary_sha
                and meta.get('os')=='windows' and meta.get('arch')=='x86_64'
                and meta.get('architecture')=='86-real','wrong recipient, candidate or platform')
        require(meta.get('inner_archive_sha256') and re.fullmatch(r'[0-9a-f]{64}',meta['inner_archive_sha256']),
                'missing inner archive digest')
        extract_one(z,files[part],cipher,LIMIT)
        require(cipher.stat().st_size==meta['encrypted_bytes'] and sha(cipher)==meta['encrypted_sha256']
                and sha(cipher)==parts[0]['encrypted_sha256'],'ciphertext changed')
    return meta


def extract_inner(archive,meta,stage):
    require(0<archive.stat().st_size<LIMIT and sha(archive)==meta['inner_archive_sha256'],
            'authenticated inner archive digest differs')
    require(not stage.exists(),'stage must be new')
    stage.mkdir(mode=0o700)
    with zipfile.ZipFile(archive) as z:
        files=exact_entries(z,W['NAMES'])
        require(sum(x.file_size for x in files.values())<=LIMIT+8*1024**2,'inner uncompressed size too large')
        for name,info in files.items():
            limit=LIMIT if name=='burncloud.exe' else 4*1024**2 if name.endswith('NOTICES.txt') else META
            extract_one(z,info,stage/name,limit)
    record=P['parse']((stage/'BUILD-INFO.json').read_bytes())
    for key in ('source_sha','source_tree','ci_run_id','architecture','binary_sha256','recipient_certificate_sha256',
                'os','arch','static_linkage','native_cubin_count','build_evidence_sha256'):
        require(record.get(key)==meta.get(key),'inner build evidence differs: '+key)
    require(record.get('result')=='native-windows-cuda-static-pass'
            and record['native_cubin_count']>0 and record['static_linkage']['result']=='static-evidence-pass'
            and record['static_linkage']['binary_sha256']==meta['binary_sha256'],'missing static build result')
    expected={}
    for line in (stage/'SHA256SUMS').read_text(encoding='ascii').splitlines():
        match=re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9._-]+)',line)
        require(match is not None and match[2] not in expected,'invalid or duplicate checksum row')
        expected[match[2]]=match[1]
    require(set(expected)==W['NAMES']-{'SHA256SUMS'},'inner checksum layout differs')
    require(all(sha(stage/name)==hexsha for name,hexsha in expected.items())
            and expected['burncloud.exe']==meta['binary_sha256'],'inner file digest mismatch')
    W['STATIC']['verify_pe']((stage/'burncloud.exe').read_bytes())
    return record


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('artifact','certificate','private-key','openssl','out'):
        p.add_argument('--'+name,type=Path,required=True)
    for name in ('zip-sha256','source-sha','tree-sha','run-id','recipient-sha256','binary-sha256'):
        p.add_argument('--'+name,required=True)
    a=p.parse_args()
    require(re.fullmatch(r'[0-9a-f]{40}',a.source_sha) and re.fullmatch(r'[0-9a-f]{40}',a.tree_sha)
            and re.fullmatch(r'[1-9][0-9]*',a.run_id) and re.fullmatch(r'[0-9a-f]{64}',a.recipient_sha256)
            and re.fullmatch(r'[0-9a-f]{64}',a.binary_sha256),'expected exact trusted source, run, recipient and binary')
    require(not a.out.exists() and a.out.parent.is_dir(),'new output under an existing owned directory required')
    for path in (a.certificate,a.private_key,a.openssl):
        require(path.is_file() and not path.is_symlink(),'explicit local certificate, key or tool unavailable')
    tool=str(a.openssl.resolve(strict=True))
    import hashlib
    der=subprocess.check_output([tool,'x509','-in',str(a.certificate),'-outform','DER'],timeout=30)
    require(hashlib.sha256(der).hexdigest()==a.recipient_sha256,'local recipient certificate differs')
    with tempfile.TemporaryDirectory(prefix='windows-cuda-receive-',dir=a.out.parent) as tmp:
        root=Path(tmp); cipher=root/'candidate.cms'; archive=root/'candidate.zip'
        meta=outer_zip(a.artifact,a.zip_sha256,a.source_sha,a.run_id,a.recipient_sha256,a.binary_sha256,cipher)
        require(meta.get('source_tree')==a.tree_sha,'wrong exact source tree')
        subprocess.run([tool,'cms','-decrypt','-binary','-inform','DER','-in',str(cipher),
                        '-recip',str(a.certificate),'-inkey',str(a.private_key),'-out',str(archive)],
                       check=True,timeout=300)
        record=extract_inner(archive,meta,root/'extracted')
        require(not a.out.exists(),'output appeared during validation')
        shutil.move(root/'extracted',a.out)
    print(json.dumps({'result':'authenticated-bytes-verified','source_sha':record['source_sha'],
                      'ci_run_id':record['ci_run_id'],'binary_sha256':record['binary_sha256'],
                      'scope':'nonproduction static candidate, no execution or runtime proof'},indent=2))

if __name__=='__main__':
    main()
