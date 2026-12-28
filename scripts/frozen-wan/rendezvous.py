#!/usr/bin/env python3
"""Separate scoped branch rendezvous. The main-only rendezvous gate is unchanged."""
import argparse,os,re,runpy,subprocess,sys,tempfile,time,urllib.parse,urllib.request
from pathlib import Path
from retrieve import SOURCE,RUN,ARTIFACT,OUTER,ARCHIVE,ELF,BRANCH,REPO,REPO_ID,MODE,need,verify_source
BRANCH_NAME=BRANCH.removeprefix('refs/heads/')
def context_check(ctx,run):
    need(ctx['repo']==REPO and ctx['repository_id']==REPO_ID and ctx['run']==run and ctx['attempt']==1 and
         ctx['candidate_source']==SOURCE and ctx['candidate_run']==RUN and ctx['candidate_artifact']==ARTIFACT and
         ctx['candidate_zip_sha256']==OUTER and ctx['candidate_archive_sha256']==ARCHIVE and ctx['binary_sha256']==ELF and
         ctx['weight_sha256']=='797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662' and ctx['weight_size']==45949216 and
         ctx['mode']==MODE and 'network_profile' not in ctx and 'owned_relay_config_sha256' not in ctx,'wrong frozen test context')
def select(meta,ctx,kind,slot,head,original):
    # Distinct workflow head and candidate_source: never substitute one for another.
    need(re.fullmatch('[0-9a-f]{40}',head) and head!=SOURCE,'invalid isolated workflow head')
    w=original['w'];ctx=w.context(ctx);context_check(ctx,ctx['run'])
    name=original['artifact_name'](kind,ctx['attempt'],slot)
    need(isinstance(meta,dict) and type(meta.get('total_count')) is int and 0<=meta['total_count']<=100 and
         isinstance(meta.get('artifacts'),list) and len(meta['artifacts'])==meta['total_count'],'incomplete listing')
    records=[x for x in meta['artifacts'] if isinstance(x,dict) and x.get('name')==name]
    need(len(records)<=1,'ambiguous immutable artifact')
    if not records:return None
    a=records[0];r=a.get('workflow_run')
    need(type(a.get('id')) is int and a['id']>0 and a.get('expired') is False and isinstance(r,dict),'invalid artifact record')
    need(type(r.get('id')) is int and r['id']==ctx['run'] and r.get('repository_id')==r.get('head_repository_id')==REPO_ID and
         r.get('head_branch')==BRANCH_NAME and r.get('head_sha')==head,'wrong test branch/head/run/repository')
    size=a.get('size_in_bytes');digest=a.get('digest')
    need(type(size) is int and 0<=size<=original['MAX_SMALL'],'invalid small artifact size')
    if size==0 or digest is None:return None
    need(isinstance(digest,str) and re.fullmatch(r'sha256:[0-9a-f]{64}',digest),'invalid artifact digest')
    return {'id':a['id'],'name':name,'sha256':digest.removeprefix('sha256:'),'size':size,'run':ctx['run']}
def wait(args):
    scripts=verify_source(args.source.resolve(strict=True));sys.path.insert(0,str(scripts))
    original=runpy.run_path(str(scripts/'wan_artifact.py'));w=original['w']
    head=os.environ.get('GITHUB_SHA','');run=os.environ.get('GITHUB_RUN_ID','')
    need(os.environ.get('GITHUB_REPOSITORY')==REPO and os.environ.get('GITHUB_REPOSITORY_ID')==str(REPO_ID) and
         os.environ.get('GITHUB_EVENT_NAME')=='push' and os.environ.get('GITHUB_REF')==BRANCH and
         os.environ.get('GITHUB_RUN_ATTEMPT')=='1' and re.fullmatch('[1-9][0-9]*',run) and
         subprocess.check_output(['git','rev-parse','HEAD'],text=True,timeout=15).strip()==head,'not exact isolated workflow checkout')
    ctx=w.context(w.parse(w.read_file(args.context,w.MAX_JSON)));context_check(ctx,int(run))
    need(1<=args.timeout<=600 and not args.out.exists() and not args.out.is_symlink() and
         not args.receipt.exists() and args.receipt.resolve().parent!=args.out.resolve(),'invalid bounded wait or output')
    token=os.environ['GITHUB_TOKEN'];need(bool(token),'actions read token required')
    rb=runpy.run_path(str(scripts/'verify-uploaded-candidate.py'))
    opener=urllib.request.build_opener(rb['NoRedirect']());headers=rb['api_headers'](token)
    name=original['artifact_name'](args.kind,ctx['attempt'],args.slot)
    query=urllib.parse.urlencode({'name':name,'per_page':100})
    endpoint=f"https://api.github.com/repos/{REPO}/actions/runs/{ctx['run']}/artifacts?{query}"
    deadline=time.monotonic()+args.timeout;delay=2
    while time.monotonic()<deadline:
        try:
            with rb['open_response'](opener,urllib.request.Request(endpoint,headers=headers)) as response:
                selected=select(w.parse(rb['read_bounded'](response,128*1024)),ctx,args.kind,args.slot,head,original)
        except rb['ReadbackUnavailable']:selected=None
        if selected:
            with tempfile.TemporaryDirectory(prefix='frozen-node71-small-') as td:
                raw=Path(td)/'original.zip'
                rb['fetch_exact'](f"https://api.github.com/repos/{REPO}/actions/artifacts/{selected['id']}",token,str(selected['id']),str(ctx['run']),selected['sha256'],raw,selected['name'])
                original['extract_small'](raw,selected,args.kind,args.out)
            if args.kind=='result':
                original['validate_terminal_report'](ctx,w.parse(w.read_file(args.out/'receiver-report.json',96*1024)))
            w.write_new(args.receipt,w.encode(selected))
            print(f"Exact bounded test rendezvous artifact {selected['id']} verified, no private capability logged.")
            return
        time.sleep(min(delay,max(0,deadline-time.monotonic())));delay=min(delay*2,15)
    raise ValueError('frozen test rendezvous not available before deadline')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('source','context','out','receipt'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--kind',choices=('recipient','ticket','result','source-report'),required=True)
    p.add_argument('--slot',type=int);p.add_argument('--timeout',type=int,default=480)
    try:wait(p.parse_args())
    except (ValueError,OSError):raise SystemExit('Frozen test rendezvous rejected; no private capability logged.') from None
