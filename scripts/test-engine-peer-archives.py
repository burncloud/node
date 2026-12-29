#!/usr/bin/env python3
"""Actual same-host official Vulkan archive P2P interruption/resume evidence.

Test only. No GPU, WAN or native Windows claim. No model manifests, registry
credentials or public capability artifact. Original official archive is pinned
by the Rust catalog AND independently by this acceptance harness.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import subprocess
import tempfile
import time

NAME = 'llama-b13799-bin-win-vulkan-x64.zip'
PIN = 'beb10e8a3fc3319606796edf76b3d0798a97619b5e78a48014bd33037d1eec5b'
SIZE = 31_226_193
PIECE = 4 * 1024 * 1024

def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def check(ok, msg):
    if not ok:
        raise AssertionError(msg)

def run(binary, archive, manifest, report):
    identity=json.loads(manifest.read_text())
    check(sha(binary)==identity['binary_sha256'],'candidate binary digest differs')
    check(archive.stat().st_size==SIZE and sha(archive)==PIN,'official raw archive differs')
    check(not report.exists(),'report already exists')
    with tempfile.TemporaryDirectory(prefix='burncloud-engine-peer-') as tmp:
        root=Path(tmp)
        # No credentials, saved model config, registry or proxy configuration.
        env={'PATH':os.environ['PATH'],'HOME':str(root),
             'BURNCLOUD_P2P_UPLOAD_BPS':str(2*PIECE//4),
             'BURNCLOUD_P2P_PARALLELISM':'4','BURNCLOUD_P2P_PORT':'44123','TOKIO_WORKER_THREADS':'2'}
        seeds=[]
        try:
            for i in range(2):
                log=(root/f'seed-{i}.log').open('w')
                p=subprocess.Popen([str(binary),'engine','peer-seed','--backend','vulkan',
                                    '--target-os','windows','--archive-dir',str(archive.parent),
                                    '--work-dir',str(root)],env=env,stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE,stderr=log,text=True)
                seeds.append((p,log))
            tickets=[]
            for p,_ in seeds:
                check(select.select([p.stdout],[],[],45)[0],'seed did not provide a ticket')
                ticket=p.stdout.readline().strip()
                check(ticket.startswith('burncloud1_'),'seed failed')
                tickets.append(ticket)
            check(len(set(tickets))==2,'duplicate source grant')
            file=root/'tickets'
            fd=os.open(file,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as f:
                f.write('\n'.join(tickets)+'\n')
            cache=root/'receiver'
            wrong=root/'wrong'
            negative=subprocess.run([str(binary),'engine','peer-fetch','--target-os','linux',
                                     '--backend','cpu','--ticket-file',str(file),'--cache-dir',str(wrong)],
                                    env=env,capture_output=True,timeout=10)
            check(negative.returncode!=0 and not wrong.exists(),'wrong pin was not rejected before cache')
            args=[str(binary),'engine','peer-fetch','--target-os','windows','--backend','vulkan',
                  '--ticket-file',str(file),'--cache-dir',str(cache)]
            mp=cache/'blobs'/('sha256-'+PIN+'.swarm.map'); bits=0
            with (root/'interrupted.log').open('w') as log:
                first=subprocess.Popen(args,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=log)
                try:
                    deadline=time.monotonic()+60
                    while time.monotonic()<deadline:
                        check(first.poll() is None,'transfer stopped before controlled interruption')
                        if mp.exists():
                            bits=mp.read_bytes().count(b'\x01')
                            if 2<=bits<8:
                                break
                        time.sleep(.025)
                    else:
                        raise AssertionError('no partial verified pieces in time')
                finally:
                    first.terminate()
                    first.wait(timeout=10)
            check(not (cache/'archives'/NAME).exists(),'interrupted file exported')
            second=subprocess.run(args,env=env,text=True,capture_output=True,timeout=120)
            check(second.returncode==0,'actual peer resume failed')
            result=json.loads(second.stdout)
            check(result['verified'],'peer archive not verified')
            progress=result['transfers'][0]
            check(progress['origin_bytes']==0 and progress['peer_bytes']>0 and progress['reused_bytes']>=bits*PIECE
                  and progress['completed']==SIZE,'invalid resume receipt')
            check(len(progress['sources'])>=2 and all(x['bytes']>0 for x in progress['sources']),'not two genuine sources')
            exported=cache/'archives'/NAME
            check(exported.stat().st_size==SIZE and sha(exported)==PIN,'final archive pin mismatch')
            check(not (cache/'manifests').exists() and not (cache/'p2p/state.json').exists(),'model/capability state persisted')
            for p,_ in seeds:
                p.terminate()
                p.wait(timeout=10)
                check(p.returncode==0,'owner-initiated seed shutdown was not clean')
            check(not list(root.glob('burncloud-engine-seed-*')),'ephemeral seed copy persisted after graceful shutdown')
            third=subprocess.run(args,env=env,text=True,capture_output=True,timeout=20)
            check(third.returncode==0,'offline cache reuse failed')
            reuse=json.loads(third.stdout)['transfers'][0]
            check(reuse['peer_bytes']==0 and reuse['reused_bytes']==SIZE,'unexpected re-download on verified reuse')
            evidence={'result':'pass','scope':'actual same-host independent seed processes direct P2P original Windows Vulkan archive, process interruption and resume; NOT WAN, native Windows or physical GPU',
                      'candidate':{k:identity[k] for k in ('source_sha','binary_sha256','ci_run_id','version','archive_sha256')},
                      'archive_sha256':PIN,'archive_bytes':SIZE,'interrupted_verified_pieces':bits,
                      'transfer':{k:progress[k] for k in ['completed','peer_bytes','origin_bytes','reused_bytes','elapsed_ms','peers']},
                      'source_contributions':[{'bytes':s['bytes'],'route':s['route']} for s in progress['sources']],
                      'offline_reuse':True,'wrong_pin_refused_before_cache':True,'no_saved_capability_or_model_manifest':True}
            report.write_text(json.dumps(evidence,indent=2)+'\n')
            print('Actual official Windows archive P2P resume and independent SHA-256: PASS',flush=True)
        finally:
            for p,log in seeds:
                if p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=10)
                    except subprocess.TimeoutExpired:p.kill();p.wait()
                log.close()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('binary','archive','manifest','report'):
        p.add_argument('--'+k,type=Path,required=True)
    args=p.parse_args()
    run(args.binary.resolve(strict=True),args.archive.resolve(strict=True),args.manifest.resolve(strict=True),args.report.resolve())

if __name__=='__main__':
    main()
