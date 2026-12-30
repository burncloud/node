#!/usr/bin/env python3
"""Verify original native CI artifacts for the test-only packaged shortcut lane."""
import argparse
import json
import os
from pathlib import Path
import runpy

ROOT = Path(__file__).resolve().parent
PKG = runpy.run_path(str(ROOT / 'windows-runtime-package.py'))
OLD = runpy.run_path(str(ROOT / 'test-native-windows-transition.py'))
FETCH = runpy.run_path(str(ROOT / 'verify-uploaded-candidate.py'))['fetch_exact']
need, sha = PKG['need'], PKG['digest']
ARCHIVE = OLD['ARCHIVE']


def verify_originals(pin, origins, payload):
    pp, rr = pin['pilot'], pin['runtime']
    source, run, version, binary = pp['source_sha'], pp['run_id'], pin['version'], pp['binary_sha256']
    PKG['identity'](source, run, version, binary)
    pilot = OLD['pilot'](origins / f"{pp['artifact_id']}.zip", pp)
    outer = OLD['exact_zip'](origins / f"{rr['artifact_id']}.zip", rr,
                           {ARCHIVE:rr['archive_bytes'], ARCHIVE+'.sha256':4096, 'runtime-receipt.json':16384})
    raw = outer[ARCHIVE]
    need(len(raw)==rr['archive_bytes'] and sha(raw)==rr['archive_sha256'], 'wrong original nested archive')
    need(outer[ARCHIVE+'.sha256'].decode('ascii').split()==[rr['archive_sha256'],ARCHIVE], 'wrong original archive checksum')
    inner = origins / ARCHIVE
    need(not inner.exists(), 'nested archive output already exists')
    inner.write_bytes(raw)
    verification = PKG['verify'](inner,rr['archive_sha256'],source,run,version,binary,payload)
    bound=PKG['bind_pilot'](json.dumps(verification).encode(),pilot['report.json'],source,run,version,binary,rr['archive_sha256'])
    need(bound==PKG['parse_unique'](outer['runtime-receipt.json']), 'wrong original bound runtime receipt')
    need((payload/'burncloud.exe').read_bytes()==pilot['burncloud.exe'], 'pilot/runtime EXE mismatch')
    return {'result':'original-native-runtime-verified-no-rebuild','source_sha':source,'ci_run_id':run,
            'binary_sha256':binary,'scope':'test-only portable candidate, not signed setup or release'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('pins','originals','payload'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--local-originals', action='store_true',help='Reverify independent existing originals without network')
    a=p.parse_args()
    pin=PKG['parse_unique'](PKG['read_bounded'](a.pins,16384))
    if not a.local_originals:
        a.originals.mkdir(exist_ok=False)
        pp,rr=pin['pilot'],pin['runtime']
        for x,name in ((pp,'burncloud-node-native-windows-cpu-pilot'),(rr,'burncloud-node-native-windows-x86_64-runtime')):
            artifact=x['artifact_id']
            dest=a.originals/f'{artifact}.zip'
            FETCH(f'https://api.github.com/repos/burncloud/node/actions/artifacts/{artifact}',os.environ['GH_TOKEN'],
                  str(artifact),pp['run_id'],x['outer_sha256'],dest,artifact_name=name)
            need(dest.stat().st_size==x['outer_bytes'],'original artifact size mismatch')
    print(json.dumps(verify_originals(pin,a.originals,a.payload),indent=2))


if __name__=='__main__':
    main()
