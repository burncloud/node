#!/usr/bin/env python3
"""Re-use the exact independently verified earlier test-only MSI pair."""
import argparse, json, os, runpy
from pathlib import Path
HERE=Path(__file__).resolve().parent
REPO='burncloud/node'
SOURCE='b052019c018e0ab59f14c2223e6971e420f4400c'
RUN='52271886841'
ARTIFACT='18040371362'
SHA='70ccc35c64cc16eeffebaa027b6c49a94114d73ba9df89729ac5fc7686175acc'
SIZE=29945213
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    m=runpy.run_path(str(HERE/'fetch_and_verify.py'));need=m['need']
    need(os.environ.get('GITHUB_REPOSITORY')==REPO and os.environ.get('GITHUB_EVENT_NAME')=='push' and os.environ.get('GITHUB_REF')=='refs/heads/test/msi-policy-diagnostic-20261228','not exact policy diagnostic workflow')
    archive=a.output.parent/'frozen-preview-pair.zip'
    need(not archive.exists() and not a.output.exists(),'frozen pair path already exists')
    get=runpy.run_path(str(HERE.parent/'verify-uploaded-candidate.py'))['fetch_exact']
    get(f'https://api.github.com/repos/{REPO}/actions/artifacts/{ARTIFACT}',os.environ['GITHUB_TOKEN'],ARTIFACT,RUN,SHA,archive,artifact_name='TEST-ONLY-unsigned-msi-preview-pair')
    need(archive.stat().st_size==SIZE and m['sha'](archive)==SHA,'wrong original preview pair')
    print(json.dumps(m['unpack_pair'](archive,a.output,SOURCE),indent=2))
