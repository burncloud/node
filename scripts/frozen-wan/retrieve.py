#!/usr/bin/env python3
"""Explicit test-only frozen main CI candidate, no source rebuild or marker change."""
import argparse,hashlib,json,os,re,runpy,subprocess,sys,tempfile
from pathlib import Path
SOURCE='9fa3b8631ab045066d0e863976976b0c1f511207'
TREE='791bbdd03a41f38b7337d4cf087cebf7a8aa852b'
RUN=52266414319
ARTIFACT=18037712781
OUTER='55299a79280204d36551f7fe07cdc89dcd55bf1b14172b99c302c1439d3d74db'
SIZE=12432387
ARCHIVE='8f4e61b8e72daba99d212d3fc911743b90105c97aafc5d56f1605c6fdd024ba2'
ELF='34f39e0af6696915af4ec7c51365947d1c550c43d3ec889662dcd08f2fef3ede'
BRANCH='refs/heads/test/frozen-node71-three-host-relay-assisted-20261228'
REPO='burncloud/node'
REPO_ID=1509643078
MODE='receive-relay'
def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def verify_source(source):
    def git(*args):return subprocess.check_output(['git','-C',str(source),*args],text=True,timeout=30).strip()
    need(source.is_dir() and not source.is_symlink() and git('rev-parse','HEAD')==SOURCE and git('rev-parse','HEAD^{tree}')==TREE and not git('status','--porcelain','--untracked-files=all'),'wrong or dirty frozen main checkout')
    return source/'scripts'
def verify_frozen(raw,source,out,context,workflow_run,attempt):
    scripts=verify_source(source)
    need(raw.stat().st_size==SIZE and sha(raw)==OUTER,'wrong exact original candidate ZIP')
    sys.path.insert(0,str(scripts))
    m=runpy.run_path(str(scripts/'wan_candidate.py'))
    ctx=m['verify_candidate_zip'](raw,OUTER,SOURCE,RUN,ARTIFACT,out,scripts,REPO_ID,workflow_run,attempt,MODE,'unrestricted')
    need(ctx['candidate_archive_sha256']==ARCHIVE and ctx['binary_sha256']==ELF and ctx['mode']==MODE,'wrong independently pinned archive/ELF or receiver mode')
    m['w'].write_new(context,m['w'].encode(ctx))
    return ctx
def fetch(args):
    source=args.source.resolve(strict=True);scripts=verify_source(source)
    need(os.environ.get('GITHUB_REPOSITORY')==REPO and os.environ.get('GITHUB_REPOSITORY_ID')==str(REPO_ID) and
         os.environ.get('GITHUB_EVENT_NAME')=='push' and os.environ.get('GITHUB_REF')==BRANCH and
         os.environ.get('GITHUB_RUN_ATTEMPT')=='1' and re.fullmatch('[1-9][0-9]*',os.environ.get('GITHUB_RUN_ID','')),
         'not exact intended no-build test workflow')
    token=os.environ['GITHUB_TOKEN']
    get=runpy.run_path(str(scripts/'verify-uploaded-candidate.py'))['fetch_exact']
    with tempfile.TemporaryDirectory(prefix='frozen-node71-wan-') as td:
        raw=Path(td)/'original.zip'
        get(f'https://api.github.com/repos/{REPO}/actions/artifacts/{ARTIFACT}',token,str(ARTIFACT),str(RUN),OUTER,raw)
        context=verify_frozen(raw,source,args.out,args.context,int(os.environ['GITHUB_RUN_ID']),1)
    print('Frozen verified main source/archive/ELF and exact unrestricted receive-relay context; no Rust rebuild.')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--context',type=Path,required=True)
    fetch(p.parse_args())
