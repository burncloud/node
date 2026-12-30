#!/usr/bin/env python3
"""Metadata-only exact engine mirror fixture; no archive payload or WAN."""
import argparse,hashlib,http.server,json,os,subprocess,tempfile,threading
from pathlib import Path

ASSETS={
 'llama-b13799-bin-win-cuda-13.5-x64.zip':(230873930,'571974aa30b8930af61d55cbd591d9906daea97d881cbbf9e3c77eb0d9ddab08'),
 'cudart-llama-bin-win-cuda-13.5-x64.zip':(426314199,'c2bf4cc202bfbaaa7a0b75f5082457c3811326947bb216059b72839d844e9cba')}

def need(ok,label):
    if not ok:raise ValueError(label)

def run(binary,manifest,report):
    m=json.loads(manifest.read_text());need(hashlib.file_digest(binary.open('rb'),'sha256').hexdigest()==m['binary_sha256'],'exact candidate')
    with tempfile.TemporaryDirectory(prefix='bc-mirror-head-') as td:
        root=Path(td);maps=root/'maps';maps.mkdir(mode=0o700);requests=[]
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_GET(self):
                requests.append(('GET',self.path));self.send_error(500)
            def do_HEAD(self):
                requests.append(('HEAD',self.path));case,name=self.path.lstrip('/').split('/',1)
                if case=='same':
                    self.send_response(302);self.send_header('Location','/good/'+name);self.end_headers();return
                if case=='cross':
                    self.send_response(302);self.send_header('Location','http://127.0.0.1:1/good/'+name);self.end_headers();return
                if case=='query':
                    self.send_response(302);self.send_header('Location','/good/'+name+'?not-approved=yes');self.end_headers();return
                if case=='bad-status':self.send_error(404);return
                if name not in ASSETS:self.send_error(404);return
                size,_=ASSETS[name];self.send_response(200)
                if case!='missing':self.send_header('Content-Length',str(size-(1 if case=='wrong' else 0)))
                if case=='encoded':self.send_header('Content-Encoding','gzip')
                self.end_headers()
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            cases={};url=f'http://127.0.0.1:{server.server_port}'
            env={'PATH':os.environ['PATH'],'HOME':str(root),'TOKIO_WORKER_THREADS':'2'}
            for case in ('good','same','wrong','missing','cross','query','encoded','bad-status'):
                path=maps/(case+'.json');path.write_text(json.dumps([{'name':name,'url':url+'/'+case+'/'+name} for name in ASSETS]));path.chmod(0o600)
                before=len(requests);proc=subprocess.run([str(binary),'engine','mirror-probe','--target-os','windows','--backend','cuda13','--mirror-map',str(path)],env=env,cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=65)
                data=json.loads(proc.stdout);expected=case in ('good','same')
                need((proc.returncode==0)==expected and data['metadata_eligible'] is expected and data['verified'] is False and data['payload_bytes']==0,'metadata gate '+case)
                need(len(data['archives'])==2 and not any(a['verified'] for a in data['archives']),'identity was falsely verified')
                for a in data['archives']:
                    size,pin=ASSETS[a['archive']];need(a['expected_bytes']==size and a['expected_sha256']==pin,'catalog pin mismatch')
                need(requests[before:] and all(verb=='HEAD' for verb,_ in requests[before:]),'unexpected body retrieval')
                need(url.encode() not in proc.stdout+proc.stderr,'mirror URL leaked')
                cases[case]={'metadata_eligible':expected,'payload_bytes':0,'verified':False,'head_requests':len(requests)-before}
            # Reject map with incomplete selection before any network call.
            path=maps/'incomplete.json';path.write_text(json.dumps([{'name':next(iter(ASSETS)),'url':url+'/good/'+next(iter(ASSETS))}]));path.chmod(0o600)
            before=len(requests);proc=subprocess.run([str(binary),'engine','mirror-probe','--target-os','windows','--backend','cuda13','--mirror-map',str(path)],env=env,cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
            need(proc.returncode!=0 and len(requests)==before,'incomplete map performed network')
            need(set(x.name for x in root.iterdir())=={'maps'},'unexpected cache/installation side effect')
            report.write_text(json.dumps({'result':'pass','scope':'synthetic exact catalog CUDA HEAD metadata only; no archive, hash or WAN claim','source_sha':m['source_sha'],'binary_sha256':m['binary_sha256'],'catalog_bytes':sum(x[0] for x in ASSETS.values()),'payload_bytes':0,'verified':False,'get_requests':sum(x[0]=='GET' for x in requests),'cases':cases,'incomplete_map_refused_before_network':True,'no_cache_or_installation':True},indent=2))
        finally:server.shutdown();server.server_close();thread.join(timeout=3)

if __name__=='__main__':
    os.umask(0o077);p=argparse.ArgumentParser(description=__doc__)
    for name in ('binary','manifest','report'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    try:run(a.binary.resolve(strict=True),a.manifest.resolve(strict=True),a.report)
    except Exception as e:raise SystemExit('Mirror metadata fixture failed: '+str(e)[:100]) from None
