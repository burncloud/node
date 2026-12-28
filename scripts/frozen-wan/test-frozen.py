#!/usr/bin/env python3
"""Actual original package readback and synthetic test-branch rendezvous controls."""
import argparse,copy,hashlib,json,runpy,sys,tempfile,zipfile
from pathlib import Path
from retrieve import verify_frozen,verify_source,SOURCE,TREE,RUN,ARTIFACT,OUTER,ARCHIVE,ELF,REPO_ID,MODE
from rendezvous import select,BRANCH_NAME

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--archive',type=Path,required=True);a=p.parse_args()
    scripts=verify_source(a.source.resolve())
    with tempfile.TemporaryDirectory(prefix='frozen-direct-local-control-') as td:
        d=Path(td);ctx=verify_frozen(a.archive,a.source.resolve(),d/'candidate',d/'context.json',123456,1)
        assert ctx['candidate_source']==SOURCE and ctx['candidate_run']==RUN and ctx['candidate_artifact']==ARTIFACT and ctx['mode']==MODE
        assert ctx['candidate_zip_sha256']==OUTER and ctx['candidate_archive_sha256']==ARCHIVE and ctx['binary_sha256']==ELF
        original=runpy.run_path(str(scripts/'wan_artifact.py'));head='b'*40
        record={'id':777,'name':'wan-ticket-1-attempt-1','expired':False,'size_in_bytes':1000,'digest':'sha256:'+'c'*64,
                'workflow_run':{'id':ctx['run'],'repository_id':REPO_ID,'head_repository_id':REPO_ID,'head_branch':BRANCH_NAME,'head_sha':head}}
        def meta(*r):return {'total_count':len(r),'artifacts':list(r)}
        assert select(meta(record),ctx,'ticket',1,head,original)['id']==777
        assert select(meta({**record,'name':'wan-ticket-2-attempt-1'}),ctx,'ticket',1,head,original) is None
        assert select(meta({**record,'size_in_bytes':0,'digest':None}),ctx,'ticket',1,head,original) is None
        # The original main-only selector remains strict and must reject branch metadata.
        try:original['select_small'](meta(record),ctx,'ticket',1)
        except ValueError:pass
        else:raise AssertionError('original main-only guard weakened')
        cases=0
        for key,val in [('id',999),('repository_id',1),('head_repository_id',1),('head_branch','main'),('head_sha',SOURCE)]:
            wrong=copy.deepcopy(record);wrong['workflow_run'][key]=val
            try:select(meta(wrong),ctx,'ticket',1,head,original)
            except ValueError:cases+=1
            else:raise AssertionError(key)
        for key,val in [('expired',True),('size_in_bytes',99999999),('digest','sha1:wrong')]:
            try:select(meta({**record,key:val}),ctx,'ticket',1,head,original)
            except ValueError:cases+=1
            else:raise AssertionError(key)
        for bad in [meta(record,record),{'total_count':2,'artifacts':[record]}]:
            try:select(bad,ctx,'ticket',1,head,original)
            except ValueError:cases+=1
            else:raise AssertionError('duplicate or incomplete')
        for key,val in [('candidate_source','1'*40),('candidate_run',99),('binary_sha256','2'*64),('mode','receive-direct'),('weight_sha256','3'*64),('attempt',2)]:
            try:select(meta(record),{**ctx,key:val},'ticket',1,head,original)
            except ValueError:cases+=1
            else:raise AssertionError(key)
        try:select(meta(record),ctx,'ticket',1,SOURCE,original)
        except ValueError:cases+=1
        else:raise AssertionError('candidate disguised as workflow head')
        # Reject a modified exact original before extraction.
        bad=d/'bad.zip';bad.write_bytes(a.archive.read_bytes()+b'bad')
        try:verify_frozen(bad,a.source.resolve(),d/'bad-out',d/'bad-ctx',123456,1)
        except ValueError:cases+=1
        else:raise AssertionError('modified original')
        assert cases==18,cases
        print(json.dumps({'result':'offline-frozen-source-and-rendezvous-pass','original_artifact':ARTIFACT,'candidate_source':SOURCE,'binary_sha256':ELF,
                          'negative_controls':cases,'scope':'exact original package readback and synthetic metadata; not cross-host execution or WAN proof'},indent=2))
if __name__=='__main__':main()
