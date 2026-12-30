#!/usr/bin/env python3
"""Native exact original mirror A -> leased B -> leased C (same-host only)."""
import argparse,base64,hashlib,http.server,json,os,re,shutil,subprocess,tempfile,threading,time
from pathlib import Path

NAME='llama-b13799-bin-win-vulkan-x64.zip';PIN='beb10e8a3fc3319606796edf76b3d0798a97619b5e78a48014bd33037d1eec5b';SIZE=31226193

def need(ok,x):
    if not ok:raise ValueError(x)

def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def env(root):
    keys=('SystemRoot','WINDIR','PATH','TEMP','TMP','COMSPEC','PATHEXT','ProgramFiles','ProgramFiles(x86)','OS','SystemDrive','PROGRAMDATA','ALLUSERSPROFILE','USERNAME','USERDOMAIN','COMPUTERNAME','HOMEDRIVE','HOMEPATH')
    e={k:os.environ[k] for k in keys if k in os.environ};e.update(HOME=str(root),USERPROFILE=str(root),APPDATA=str(root/'roaming'),LOCALAPPDATA=str(root/'local'),BURNCLOUD_MODELS=str(root/'models'),BURNCLOUD_REGISTRY='off',BURNCLOUD_LLAMA_ENGINE_DIR='off',BURNCLOUD_P2P='receive-direct',BURNCLOUD_HOST='127.0.0.1:0',BURNCLOUD_P2P_UPLOAD_BPS=str(16*1024**2),TOKIO_WORKER_THREADS='2');return e

def protected_map(binary,root,url,e):
    f=root/'map.json';data=json.dumps([{'name':NAME,'url':url}]).encode('ascii')
    invalid=root.parent/'invalid-map'/'map.json'
    bad=subprocess.run([str(binary),'engine','mirror-map-import','--backend','vulkan','--target-os','windows','--output',str(invalid)],input=b'[]',env=e,cwd=root.parent,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
    need(bad.returncode!=0 and not invalid.parent.exists(),'bad map caused a filesystem side effect')
    cmd=[str(binary),'engine','mirror-map-import','--backend','vulkan','--target-os','windows','--output',str(f)]
    q=subprocess.run(cmd,input=data,env=e,cwd=root.parent,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
    need(q.returncode==0,'native protected mirror-map import failed (exit '+str(q.returncode)+')')
    r=json.loads(q.stdout);need(r.get('imported') is True and r.get('archive_count')==1 and f.exists(),'native map import receipt missing')
    q=subprocess.run(cmd,input=data,env=e,cwd=root.parent,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
    need(q.returncode!=0,'native map import allowed replacement')
    return f

def start(command,root,e,label,work):
    out=root/(label+'.stdout');err=root/(label+'.stderr')
    with out.open('wb') as stdout,err.open('wb') as stderr:
        p=subprocess.Popen(command,env=e,cwd=root,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr)
    try:
        deadline=time.monotonic()+50;ready=None;receipt=None;ticket=work/'ticket.private'
        while time.monotonic()<deadline:
            need(p.poll() is None,'source '+label+' exited before readiness (exit '+str(p.poll())+')')
            try:
                for line in out.read_text().splitlines():
                    r=json.loads(line)
                    if r.get('verified') is True:receipt=r
                    if r.get('seed_ready') is True:ready=r
                if ready is not None and receipt is not None and ticket.exists():break
            except (OSError,json.JSONDecodeError):pass
            time.sleep(.15)
        need(ready and receipt and ticket.exists(),'missing ready/receipt '+label)
        need(ready['ticket_count']==1 and ready['relay_only'] is False and ready['remaining_lease_ms']>=20000 and ready['archives']==[{'digest':'sha256:'+PIN,'bytes':SIZE}],'source scope '+label)
        required=SIZE+((SIZE+4*1024**2-1)//(4*1024**2))*32+16*1024**2;need(ready.get('workspace_required_bytes')==required and ready.get('workspace_available_bytes_at_preflight',0)>=required and ready.get('workspace_space_is_snapshot') is True,'source workspace preflight '+label)
        # Only a synthetic capability minted by a local test fixture.
        raw=ticket.read_text().strip().split('_',1)[1];cap=json.loads(base64.urlsafe_b64decode(raw+'='*(-len(raw)%4)));addr=cap['addr']['addrs'];need(len(addr)==1 and 'Ip' in addr[0] and re.fullmatch(r'127\.0\.0\.1:[1-9][0-9]{0,4}',addr[0]['Ip']),'unexpected route '+label)
        return p,out,err,ticket,receipt,ready
    except BaseException:
        if p.poll() is None:p.terminate();p.wait(timeout=15)
        raise

def stopped(p,out,err,work):
    p.wait(timeout=110);need(p.returncode==0 and json.loads(out.read_text().splitlines()[-1]).get('seed_stopped') is True,'source expiry')
    need(not list(work.glob('seed-scratch-*')) and not list(work.rglob('identity.key')) and not list(work.rglob('identity.port')) and not list(work.rglob('state.json')),'source scratch/identity persisted')
    need('burncloud1_' not in out.read_text()+err.read_text(),'capability in logs')

def check_receipt(r,origin,peer):
    a=r['transfers'][0];need(r.get('verified') is True and a.get('origin_bytes')==origin and a.get('peer_bytes')==peer and a.get('reused_bytes')==0,'unexpected actual archive byte provenance')
    original=Path(r['archive_dir'])/NAME;need(original.stat().st_size==SIZE and sha(original)==PIN,'independent full archive hash')
    space=a.get('receiver_space') or {};need(space.get('mode')=='cold','missing cold archive receiver capacity plan')
    stages=['blob_to_export']
    if origin:
        stages.append('scratch_to_blob');need(space.get('scratch_released_before_export') is True,'mirror scratch was not released before export')
    for name in stages:
        plan=space.get(name) or {};need(type(plan.get('shared_capacity_group')) is bool and plan.get('grouping_basis')==('canonical-local-drive-prefix' if os.name=='nt' else 'filesystem-device-id'),'receiver capacity grouping missing')
        for side in ('first','second'):
            snap=plan.get(side) or {};need(snap.get('space_is_snapshot') is True and snap.get('required_additional_bytes',0)>=SIZE+16*1024**2 and snap.get('available_bytes_at_preflight',0)>=snap['required_additional_bytes'],'invalid receiver space snapshot')

def run(binary,archive,receipt,report):
    m=json.loads(receipt.read_text());need(sha(binary)==m['binary_sha256'],'exact native binary mismatch');need(archive.stat().st_size==SIZE and sha(archive)==PIN,'official original mismatch')
    with tempfile.TemporaryDirectory(prefix='bc-native-engine-one-shot-') as td:
        root=Path(td).resolve();src=root/'originals';src.mkdir();shutil.copyfile(archive,src/NAME);e=env(root)
        # Standalone command must reject wrong full hash or incomplete catalog.
        base=[str(binary),'engine','seed-once','--backend','vulkan','--target-os','windows','--archive-dir',str(src),'--bind-ip','127.0.0.1','--seconds','60','--min-ready-seconds','20']
        badsrc=root/'bad-originals';badsrc.mkdir();bad=badsrc/NAME;shutil.copyfile(archive,bad)
        with bad.open('r+b') as f:b=f.read(1);f.seek(0);f.write(bytes([b[0]^1]))
        wrong=base.copy();wrong[wrong.index('--archive-dir')+1]=str(badsrc)
        q=subprocess.run(wrong+['--work-dir',str(root/'bad-work')],env=e,cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
        need(q.returncode!=0 and not (root/'bad-work'/'ticket.private').exists() and not list((root/'bad-work').glob('seed-scratch-*')),'corrupt original exported')
        missing=base.copy();missing[missing.index('--backend')+1]='cuda13';q=subprocess.run(missing+['--work-dir',str(root/'missing-cuda')],env=e,cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
        need(q.returncode!=0 and not (root/'missing-cuda').exists(),'incomplete catalog accepted')
        served=[]
        class Mirror(http.server.BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_GET(self):
                if self.path!='/'+NAME:self.send_error(404);return
                served.append(self.path);self.send_response(200);self.send_header('Content-Length',str(SIZE));self.end_headers()
                with archive.open('rb') as f:shutil.copyfileobj(f,self.wfile)
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Mirror);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();mirror_stopped=False;procs=[]
        try:
            mapfile=protected_map(binary,root/'map-dir',f'http://127.0.0.1:{server.server_port}/{NAME}',e)
            common=['--backend','vulkan','--target-os','windows']
            # Without work directory an explicit seed flag is refused before
            # creating a cache or doing any HTTP or peer traffic.
            q=subprocess.run([str(binary),'engine','mirror-fetch',*common,'--mirror-map',str(mapfile),'--cache-dir',str(root/'denied-cache'),'--seed-bind-ip','127.0.0.1'],env=e,cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
            need(q.returncode!=0 and not served and not (root/'denied-cache').exists(),'implicit seeding was not refused')
            opts=lambda work,seconds:['--seed-once-work-dir',str(work),'--seed-bind-ip','127.0.0.1','--seed-seconds',str(seconds),'--seed-min-ready-seconds','20']
            wa=root/'source-a';ca=root/'cache-a';a,oa,ea,ta,ra,ready_a=start([str(binary),'engine','mirror-fetch',*common,'--mirror-map',str(mapfile),'--cache-dir',str(ca),*opts(wa,60)],root,e,'a',wa);procs.append(a);check_receipt(ra,SIZE,0);need(len(served)==1,'mirror downloaded more than once')
            server.shutdown();server.server_close();thread.join(timeout=3);mirror_stopped=True
            wb=root/'source-b';cb=root/'cache-b';b,ob,eb,tb,rb,ready_b=start([str(binary),'engine','peer-fetch',*common,'--ticket-file',str(ta),'--cache-dir',str(cb),*opts(wb,100)],root,e,'b',wb);procs.append(b);check_receipt(rb,0,SIZE)
            stopped(a,oa,ea,wa);need(b.poll() is None,'downstream source expired too soon')
            cc=root/'cache-c';q=subprocess.run([str(binary),'engine','peer-fetch',*common,'--ticket-file',str(tb),'--cache-dir',str(cc)],env=e,cwd=root,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=35)
            need(q.returncode==0,'C source from B failed');check_receipt(json.loads(q.stdout),0,SIZE)
            stopped(b,ob,eb,wb)
            expired=root/'after-expiry';q=subprocess.run([str(binary),'engine','peer-fetch',*common,'--ticket-file',str(tb),'--cache-dir',str(expired)],env=e,cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
            need(q.returncode!=0 and not (expired/'archives'/NAME).exists(),'expired source still available');need(sha(src/NAME)==PIN and sha(archive)==PIN,'original changed')
            # Existing native mirror cache still reusable, without HTTP.
            q=subprocess.run([str(binary),'engine','mirror-fetch',*common,'--mirror-map',str(mapfile),'--cache-dir',str(ca)],env=e,cwd=root,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20)
            need(q.returncode==0,'verified mirror cache not reusable');r=json.loads(q.stdout);need(r['verified'] is True and r['transfers'][0]['reused_bytes']==SIZE and r['transfers'][0]['origin_bytes']==0 and r['transfers'][0]['receiver_space']['mode']=='verified-export','mirror cache reuse accounting')
            # Native Windows interrupted export: only our exact protected
            # marker allows offline recovery from the already verified blob.
            # All mutations below are inside this synthetic owned test cache.
            native_export_recovery=None
            if os.name=='nt':
                exported=Path(r['archive_dir'])/NAME;blob=ca/'blobs'/('sha256-'+PIN);marker=blob.with_suffix('.export.state')
                need(sha(blob)==PIN and marker.is_file(),'native export ownership evidence missing');saved_marker=marker.read_bytes()
                with exported.open('r+b') as f:f.truncate(1024)
                partial=exported.read_bytes();marker.write_bytes(b'wrong synthetic marker')
                cmd=[str(binary),'engine','mirror-fetch',*common,'--mirror-map',str(mapfile),'--cache-dir',str(ca)]
                refused=subprocess.run(cmd,env=e,cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
                need(refused.returncode!=0 and exported.read_bytes()==partial and marker.read_bytes()==b'wrong synthetic marker' and sha(blob)==PIN,'wrong export marker not preserved')
                marker.write_bytes(saved_marker)
                recovered=subprocess.run(cmd,env=e,cwd=root,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20)
                need(recovered.returncode==0,'marked partial mirror export did not recover offline');restored=json.loads(recovered.stdout)
                need(restored['verified'] is True and restored['transfers'][0]['reused_bytes']==SIZE and restored['transfers'][0]['origin_bytes']==0 and sha(exported)==PIN and sha(blob)==PIN and restored['transfers'][0]['receiver_space']['mode']=='verified-blob-local-copy','local export recovery identity or provenance mismatch')
                native_export_recovery=True
            # An explicit seed must be able to fail AFTER successful archive
            # acquisition. A second synthetic mirror creates an unrelated
            # work directory once its GET begins (past option preflight).
            # The receiver must retain its verified archive and not overwrite
            # that ambiguous directory. No real relay/auth material is used.
            failwork=root/'source-refused';failcache=root/'cache-refused';sentinel=failwork/'unrelated.txt'
            class ConflictMirror(Mirror):
                def do_GET(self):
                    if self.path=='/'+NAME and not failwork.exists():
                        failwork.mkdir();sentinel.write_bytes(b'unrelated synthetic work directory')
                    super().do_GET()
            failing_mirror=http.server.ThreadingHTTPServer(('127.0.0.1',0),ConflictMirror);failing_thread=threading.Thread(target=failing_mirror.serve_forever,daemon=True);failing_thread.start()
            try:
                failmap=protected_map(binary,root/'failure-map-dir',f'http://127.0.0.1:{failing_mirror.server_port}/{NAME}',e)
                failbase=[str(binary),'engine','mirror-fetch',*common,'--mirror-map',str(failmap),'--cache-dir',str(failcache)]
                q=subprocess.run(failbase+opts(failwork,60),env=e,cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=35)
                lines=[json.loads(line) for line in q.stdout.splitlines()];need(q.returncode!=0 and len(lines)==2,'missing leased failure receipt');acquired,failed=lines
                need(acquired.get('verified') is True and acquired['transfers'][0]['origin_bytes']==SIZE,'completed acquisition confused with denied seed');need(failed.get('archive_verified') is True and failed.get('seed_session')=='failed' and failed.get('archive_dir')==acquired['archive_dir'] and 'engine seed-once' in failed.get('recovery',''),'offline recovery receipt missing')
                need(sentinel.read_bytes()==b'unrelated synthetic work directory' and not (failwork/'ticket.private').exists() and not list(failwork.glob('seed-scratch-*')) and sha(Path(acquired['archive_dir'])/NAME)==PIN,'rejected source changed retained archive or unrelated work or left published grant/scratch');need(b'burncloud1_' not in q.stdout+q.stderr,'capability in failure logs')
            finally:failing_mirror.shutdown();failing_mirror.server_close();failing_thread.join(timeout=3)
            # No source is available now. Recover the exact receipt offline
            # without another download (or changing the unrelated work path).
            q=subprocess.run(failbase,env=e,cwd=root,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20)
            need(q.returncode==0,'retained archive not reusable after source failure');r=json.loads(q.stdout)
            need(r.get('verified') is True and r['transfers'][0]['origin_bytes']==0 and r['transfers'][0]['reused_bytes']==SIZE and sha(Path(r['archive_dir'])/NAME)==PIN,'source failure recovery triggered redownload or changed archive')
            report.write_text(json.dumps({'result':'pass','scope':'actual native loopback original official Vulkan archive; no CUDA or WAN claim','source_sha':m['source_sha'],'binary_sha256':m['binary_sha256'],'archive_sha256':PIN,'archive_bytes':SIZE,'mirror_origin_bytes':SIZE,'b_peer_bytes':SIZE,'c_peer_bytes':SIZE,'b_origin_bytes':0,'c_origin_bytes':0,'independent_full_sha256':True,'a_remaining_lease_ms':ready_a['remaining_lease_ms'],'b_remaining_lease_ms':ready_b['remaining_lease_ms'],'native_protected_map_import':True,'invalid_map_refused_before_files':True,'map_overwrite_refused':True,'wrong_hash_refused':True,'incomplete_catalog_refused':True,'implicit_seed_flag_refused':True,'mirror_stopped_before_b':True,'a_stopped_before_c':True,'expired_ticket_refused':True,'owned_scratch_removed':True,'mirror_offline_reuse':True,'verified_cache_seed_failure_recovery':True,'unrelated_work_directory_preserved':True,'workspace_preflight_a_b':True,'receiver_cold_capacity_a_b_c':True,'mirror_scratch_released_before_export':True,'native_windows_mirror_export_recovered':native_export_recovery,'original_preserved':True,'no_token_in_logs':True},indent=2))
            print('Native official Vulkan mirror -> A -> B -> C: exact original SHA, no downstream origin, expiry, offline reuse and cleanup passed')
        finally:
            if not mirror_stopped:server.shutdown();server.server_close();thread.join(timeout=3)
            for proc in procs:
                if proc.poll() is None:proc.terminate();proc.wait(timeout=15)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('binary','archive','receipt','report'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    try:run(a.binary.resolve(strict=True),a.archive.resolve(strict=True),a.receipt.resolve(strict=True),a.report)
    except Exception as e:
        label=str(e)[:160] if type(e) is ValueError else type(e).__name__
        raise SystemExit('Native archive leased chain failed: '+label) from None
