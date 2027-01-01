#!/usr/bin/env python3
"""Real native Linux or Windows loopback shared embedding and volatile recovery contract.

Only an exact verified CPU candidate and fixed public embedding fixture, fresh
owner store and synthetic credential. Not actual Router, WAN, GPU, durable
idempotency or commercial billing. No private attempt IDs or raw vectors saved.
"""
import argparse
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import re
import runpy
import secrets
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent
BASE = runpy.run_path(str(ROOT / 'test-runtime-resilience.py'))
WORKER = runpy.run_path(str(ROOT / 'test-router-worker.py'))
require = BASE['require']
PIN = BASE['EMBED_SHA']
ALIAS = 'worker-embedding-contract:latest'
PATH = '/v1/embeddings'
RECOVER = PATH + '/recovery'
CAP = RECOVER + '/capabilities'
PROFILE = 'sha256:' + hashlib.sha256(
    ('synthetic-exact-worker-profile-v1:' + PIN + ':384:4096').encode()).hexdigest()
PINS = {'X-BurnCloud-Model-SHA256': 'sha256:' + PIN,
        'X-BurnCloud-Serving-Profile-SHA256': PROFILE}
CAP_TOKENS = 4096


def wire(worker, path, key, body=None, headers=(), hold=False):
    host, port = worker.removeprefix('http://').split(':')
    conn = http.client.HTTPConnection(host, int(port), timeout=120)
    keep = False
    try:
        raw = body if isinstance(body, bytes) else (json.dumps(body).encode() if body is not None else None)
        conn.putrequest('POST' if raw is not None else 'GET', path)
        if key is not None:
            conn.putheader('Authorization', 'Bearer ' + key)
        for k, v in headers:
            conn.putheader(k, v)
        if raw is not None:
            conn.putheader('Content-Type', 'application/json')
            conn.putheader('Content-Length', str(len(raw)))
        conn.endheaders(raw)
        if hold:
            keep = True
            return conn
        response = conn.getresponse()
        return response.status, dict((k.lower(), v) for k, v in response.getheaders()), response.read()
    finally:
        if not keep:
            conn.close()


def pins(extra=None):
    return list(PINS.items()) + list((extra or {}).items())


def attempt_headers(attempt):
    return {'X-BurnCloud-Worker-Attempt': attempt, 'X-BurnCloud-Worker-Recovery': 'true'}


def body(inputs=None):
    return {'model': ALIAS, 'input': inputs or ['hello world','the quick brown fox'],
            'dimensions': 384, 'encoding_format': 'float', 'truncate': False}


def actual_vectors(raw, count):
    r = json.loads(raw)
    require(r['model'] == ALIAS and r['object'] == 'list' and len(r['data']) == count,
            'wrong embedding identity or batch length')
    for i, vector in enumerate(r['data']):
        v = vector['embedding']
        require(vector['index'] == i and len(v) == 384 and all(math.isfinite(x) for x in v)
                and abs(sum(x*x for x in v)-1) < .0001, 'invalid actual normalized embedding')
    usage = r['usage']
    require(set(usage) == {'prompt_tokens','total_tokens'}
            and 0 < usage['prompt_tokens'] == usage['total_tokens'] <= CAP_TOKENS,
            'not input-only token accounting')
    return usage['prompt_tokens']


def state(server):
    return server.checked('/api/admission')


def accepted(server):
    return state(server)['state']['accepted']


def ready(worker,key,expected):
    status,_,raw=wire(worker,'/v1/models',key)
    r=json.loads(raw)
    require(status==200 and r['burncloud_readiness_schema']==2 and r.get('burncloud_model_pin_required') is True and r['ready'] is expected,
            'wrong schema 2 readiness')
    if expected:
        require(r['data']==[{'id':ALIAS,'object':'model','burncloud_model_sha256':'sha256:'+PIN,
                            'burncloud_modality':'embedding','burncloud_embedding_dimensions':384,
                            'burncloud_serving_profile_sha256':PROFILE}], 'wrong exact ready mapping')
        observation=r.get('burncloud_readiness_observation')
        require(type(observation) is dict and set(observation)=={'schema','instance_id','consent_epoch',
                    'model_sha256','serving_profile_sha256','gpu_required','full_gpu_offload_observed'}
                and observation['schema']==1 and observation['model_sha256']=='sha256:'+PIN
                and observation['serving_profile_sha256']==r['burncloud_verified_serving_profile_sha256']
                and observation['gpu_required'] is False and observation['full_gpu_offload_observed'] is False,
                'embedding CPU readiness observation is incomplete or wrong')
        require(r.get('burncloud_liveness_observation')=={'schema':1,'state':'dispatchable','binding':observation},
                'embedding liveness does not match ready binding')
    else:
        require(r['data']==[] and 'burncloud_readiness_observation' in r
                and r['burncloud_readiness_observation'] is None
                and r.get('burncloud_verified_serving_profile_sha256') is None
                and 'burncloud_liveness_observation' in r and r['burncloud_liveness_observation'] is None,
                'closed Worker advertised model, profile or heartbeat observation')
    return r


def epoch_headers(observation):
    return {'X-BurnCloud-Worker-Instance':observation['instance_id'],
            'X-BurnCloud-Worker-Consent-Epoch':observation['consent_epoch']}


def capacity(server,worker,key,limit,consumed,expected_ready):
    listing=ready(worker,key,expected_ready)
    value=listing.get('burncloud_embedding_attempt_capacity')
    require(type(value) is dict and value['schema']==1 and value['limit']==limit
            and value['consumed']==consumed and value['remaining']==limit-consumed
            and server.checked('/api/worker/consent').get('embedding_attempt_capacity')==value,
            'embedding attempt capacity does not match authenticated/owner observations')
    return listing


def expect(worker,path,key,status,body_value=None,headers=()):
    code,h,raw=wire(worker,path,key,body_value,headers)
    require(code==status,f'{path}: expected status {status}, got {code}')
    return h,raw


def pin_error(worker,key,status,code,headers):
    _,raw=expect(worker,PATH,key,status,body(),headers)
    require(json.loads(raw)['error']['code']==code, 'incorrect exact pre-admission pin error classification')


def fetch_recovered(worker,key,attempt,seconds=20):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        code,h,raw=wire(worker,RECOVER,key,headers=pins(attempt_headers(attempt)))
        if code==200:
            require(h.get('x-burncloud-worker-replayed')=='true','missing replay indicator')
            return raw
        require(code in (404,409),'unexpected fetch-only state')
        time.sleep(.05)
    raise AssertionError('admitted synthetic request result not recovered')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary',type=Path,required=True)
    identity=p.add_mutually_exclusive_group(required=True)
    identity.add_argument('--manifest',type=Path)
    identity.add_argument('--native-windows-pilot',type=Path)
    p.add_argument('--source-sha')
    p.add_argument('--sha256')
    p.add_argument('--run-id')
    p.add_argument('--embed',type=Path,required=True)
    p.add_argument('--report',type=Path,required=True)
    a=p.parse_args()
    native=a.native_windows_pilot is not None
    require(sys.platform==('win32' if native else 'linux'),'native CPU-only pilot required')
    require(not a.report.exists(),'report already exists')
    exe=a.binary.resolve(strict=True);fixture=a.embed.resolve(strict=True)
    if native:
        m=json.loads(a.native_windows_pilot.read_text())
        require(m['result']=='pass' and m['os']=='windows' and m['source_sha']==a.source_sha
                and m['binary_sha256']==a.sha256 and m['weights_verified'] is True
                and m['cpu_placement'] is True and m['explicit_gpu_rejected'] is True,
                'invalid exact native Windows CPU pilot identity')
        m['ci_run_id']=a.run_id
        extra={'native_pilot_sha256':BASE['file_sha'](a.native_windows_pilot),'os':'windows'}
    else:
        require(a.source_sha is None and a.sha256 is None and a.run_id is None,
                'unexpected native identity flags')
        m=json.loads(a.manifest.read_text())
        require(m.get('packaging_tree')=='clean' and re.fullmatch('[0-9a-f]{64}',m['archive_sha256']),
                'invalid clean Linux candidate archive identity')
        extra={'archive_sha256':m['archive_sha256']}
    require(re.fullmatch('[0-9a-f]{40}',m['source_sha'])
            and re.fullmatch('[0-9a-f]{64}',m['binary_sha256'])
            and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',m['version'])
            and isinstance(m['ci_run_id'],str) and m['ci_run_id'].isdecimal()
            and BASE['file_sha'](exe)==m['binary_sha256'] and BASE['file_sha'](fixture)==PIN,
            'exact candidate or public fixture mismatch')
    report={k:m[k] for k in ('source_sha','binary_sha256','ci_run_id','version')}
    report.update(extra)
    report.update(passed=False,scope='actual same-host '+('native Windows' if native else 'Linux')+' CPU shared embedding and volatile recovery; not Router, WAN, GPU, durable idempotency or production',
                  weight_sha256=PIN,serving_profile_sha256=PROFILE,checks=[])
    checks=report['checks']
    with tempfile.TemporaryDirectory(prefix='burncloud-worker-embed-') as d:
        root=Path(d);s=BASE['Server'](exe,root,4)
        if native:
            key_dir=root/'worker-key-fixture'
            cmd=[str(exe),'worker-key-init','--directory',str(key_dir)]
            result=subprocess.run(cmd,env=s.env,cwd=root,stdin=subprocess.DEVNULL,capture_output=True,timeout=20)
            require(result.returncode==0,'native private Worker key initialization refused')
            key_file=key_dir/'worker.key'
            key_bytes=key_file.read_bytes()
            require(re.fullmatch(b'[0-9a-f]{64}\n',key_bytes) is not None
                    and (key_dir/'worker.key.commit').stat().st_size==40,'invalid private fixture credential')
            key=key_bytes[:-1].decode('ascii')
            require(key.encode() not in result.stdout+result.stderr,'native provisioning leaked synthetic key')
        else:
            key=secrets.token_hex(32);key_file=root/'synthetic-worker.key'
            fd=os.open(key_file,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as f:f.write(key+'\n')
        try:
            runtime=s.start()
            require(runtime['gpu_offload_supported'] is False,'CPU-only candidate required')
            s.install(ALIAS,fixture,PIN);s.stop()
            s.env.update(BURNCLOUD_WORKER_PORT='0',BURNCLOUD_WORKER_MODEL=ALIAS,
                         BURNCLOUD_WORKER_SHA256='sha256:'+PIN,BURNCLOUD_WORKER_KEY_FILE=str(key_file),
                         BURNCLOUD_WORKER_MODE='embedding',BURNCLOUD_WORKER_EMBED_DIMENSIONS='384',
                         BURNCLOUD_WORKER_EMBED_PROFILE_SHA256=PROFILE,BURNCLOUD_WORKER_MAX_TOKENS=str(CAP_TOKENS),
                         BURNCLOUD_WORKER_ATTEMPT_LIMIT='2')
            s.start();w=WORKER['locate_worker'](s);ready(w,key,False)
            expect(w,PATH,key,503,body(),pins())
            expect(w,CAP,key,404,headers=pins())
            expect(w,RECOVER,key,404,headers=pins(attempt_headers(secrets.token_hex(32))))
            s.checked('/api/worker/consent',{'accepting_shared_work':True})
            initial=capacity(s,w,key,2,0,True)
            bound=epoch_headers(initial['burncloud_readiness_observation'])
            trace='12345678-1234-4abc-8abc-123456789aca'
            next_trace='12345678-1234-4abc-8abc-123456789acb'
            if native:
                # No writes: test opening the exact synthetic GGUF for write
                # while the native embedding Worker holds verified residency.
                weight=root/'models'/'blobs'/('sha256-'+PIN)
                try:
                    WORKER['windows_open_for_write'](weight)
                except OSError as exc:
                    require(exc.winerror in (5,32),'unexpected native resident protection error')
                    report['native_weight_write_denied']=exc.winerror
                else:
                    raise AssertionError('native embedding resident allowed a write handle')
                s.verify(ALIAS,PIN)
            before=accepted(s)
            expect(w,PATH,None,401,body(),pins())
            pin_error(w,key,400,'worker_artifact_pin_required',[('X-BurnCloud-Serving-Profile-SHA256',PROFILE)])
            pin_error(w,key,409,'worker_artifact_pin_mismatch',[('X-BurnCloud-Model-SHA256','sha256:'+'0'*64),('X-BurnCloud-Serving-Profile-SHA256',PROFILE)])
            pin_error(w,key,400,'worker_artifact_pin_invalid',pins()+[('X-BurnCloud-Model-SHA256','sha256:'+PIN)])
            pin_error(w,key,400,'worker_serving_profile_pin_required',[('X-BurnCloud-Model-SHA256','sha256:'+PIN)])
            pin_error(w,key,409,'worker_serving_profile_pin_mismatch',[('X-BurnCloud-Model-SHA256','sha256:'+PIN),('X-BurnCloud-Serving-Profile-SHA256','sha256:'+'0'*64)])
            pin_error(w,key,400,'worker_serving_profile_pin_invalid',pins()+[('X-BurnCloud-Serving-Profile-SHA256',PROFILE)])
            expect(w,PATH,key,400,{**body(),'dimensions':128},pins())
            expect(w,PATH,key,400,{**body(),'encoding_format':'base64'},pins())
            expect(w,PATH,key,400,{**body(),'truncate':True},pins())
            expect(w,PATH,key,400,body(['']),pins())
            expect(w,PATH,key,400,body(['x']*97),pins())
            expect(w,PATH,key,400,body(),pins(attempt_headers(secrets.token_hex(32))))
            expect(w,'/v1/chat/completions',key,404,body(),pins())
            for bad,want,error_code in (
                ({**bound,'X-BurnCloud-Worker-Consent-Epoch':str(int(bound['X-BurnCloud-Worker-Consent-Epoch'])+1)},409,'worker_readiness_binding_mismatch'),
                ({**bound,'X-BurnCloud-Worker-Instance':'0'*32},409,'worker_readiness_binding_mismatch'),
                ({**bound,'X-BurnCloud-Worker-Consent-Epoch':'01'},400,'worker_readiness_binding_invalid'),
                ({'X-BurnCloud-Worker-Consent-Epoch':bound['X-BurnCloud-Worker-Consent-Epoch']},400,'worker_readiness_binding_invalid'),
            ):
                pin_error(w,key,want,error_code,pins({**bad,'x-client-request-id':trace}))
            pin_error(w,key,400,'worker_readiness_binding_invalid',
                pins(bound)+[('X-BurnCloud-Worker-Instance',bound['X-BurnCloud-Worker-Instance'])])
            pin_error(w,key,400,'worker_attempt_invalid',pins({**bound,'x-client-request-id':'bad'}))
            pin_error(w,key,400,'worker_attempt_invalid',
                pins(bound)+[('x-client-request-id',trace),('x-client-request-id',trace)])
            duplicate_input=('{"model":'+json.dumps(ALIAS)+',"input":[""],"input":["hello"],"dimensions":384}').encode()
            expect(w,PATH,key,400,duplicate_input,pins({**bound,'x-client-request-id':trace}))
            require(accepted(s)==before,'pre-admission negative or disabled recovery submitted work')
            capacity(s,w,key,2,0,True)
            WORKER['require_zero_shared_usage'](s)
            # Aggregate token limit is checked after queue admission but
            # before any decode/output; no partial vectors or success usage.
            status,_,raw=wire(w,PATH,key,body(['hello '*64]*96),pins())
            rejected=json.loads(raw)
            require(status>=400 and 'data' not in rejected and 'usage' not in rejected,
                    'oversized aggregate input produced vectors or success usage')
            after_limit=accepted(s)
            require(after_limit==before+1,'aggregate cap did not exercise actual admission')
            report['aggregate_cap_http']=status
            ready(w,key,True)
            WORKER['require_zero_shared_usage'](s)
            before=after_limit
            h,raw=expect(w,PATH,key,200,body(),pins({**bound,'x-client-request-id':trace}))
            require(h.get('x-client-request-id')==trace and
                    h.get('x-burncloud-model-sha256')=='sha256:'+PIN and
                    h.get('x-burncloud-serving-profile-sha256')==PROFILE and
                    all(h.get(k.lower())==v for k,v in bound.items()),
                    'embedding response did not bind the actual configured profile and owner epoch')
            report['normal_input_tokens']=actual_vectors(raw,2)
            count=WORKER['shared_usage'](s)
            require(count['embedding']=={'completed_jobs':1,'input_tokens':report['normal_input_tokens']}
                    and all(n==0 for n in count['chat'].values()), 'normal owner embedding usage mismatch')
            report['shared_usage_observation']={'warmup_and_rejected_excluded':True,'normal_terminal':count['embedding']}
            require(accepted(s)==before+1,'normal actual embedding did not admit exactly once')
            checks.append('closed by default; disabled recovery endpoints; exact schema2; auth and pin failures pre-admission; correct batch input-only usage')
            capacity(s,w,key,2,1,True)
            before=accepted(s)
            pin_error(w,key,409,'worker_attempt_replayed',pins({**bound,'x-client-request-id':trace}))
            require(accepted(s)==before and WORKER['shared_usage'](s)==count,
                    'repeated embedding trace re-executed or changed usage')
            s.checked('/api/worker/consent',{'accepting_shared_work':False})
            ready(w,key,False)
            s.checked('/api/worker/consent',{'accepting_shared_work':True})
            fresh=capacity(s,w,key,2,1,True)
            new_bound=epoch_headers(fresh['burncloud_readiness_observation'])
            require(new_bound['X-BurnCloud-Worker-Consent-Epoch']!=bound['X-BurnCloud-Worker-Consent-Epoch'],
                    'explicit owner reactivation did not change epoch')
            before=accepted(s)
            pin_error(w,key,409,'worker_readiness_binding_mismatch',pins({**bound,'x-client-request-id':next_trace}))
            pin_error(w,key,409,'worker_attempt_replayed',pins({**new_bound,'x-client-request-id':trace}))
            require(accepted(s)==before and WORKER['shared_usage'](s)==count,
                    'stale epoch or trace after fresh owner submitted work')
            capacity(s,w,key,2,1,True)
            _,raw=expect(w,PATH,key,200,body(),pins({**new_bound,'x-client-request-id':next_trace}))
            last_tokens=actual_vectors(raw,2)
            count=WORKER['shared_usage'](s)
            require(count['embedding']=={'completed_jobs':2,'input_tokens':report['normal_input_tokens']+last_tokens},
                    'last traced inference not counted exactly once')
            exhausted=capacity(s,w,key,2,2,False)
            require(exhausted['burncloud_embedding_attempt_capacity']['state']=='exhausted',
                    'capacity exhaustion did not withdraw readiness')
            before=accepted(s)
            pin_error(w,key,409,'worker_attempt_replayed',pins({**new_bound,'x-client-request-id':trace}))
            pin_error(w,key,503,'worker_attempt_capacity',pins({'x-client-request-id':'12345678-1234-4abc-8abc-123456789acc'}))
            pin_error(w,key,503,'worker_attempt_capacity',pins())
            require(accepted(s)==before and WORKER['shared_usage'](s)==count,
                    'exhausted embedding worker continued taking work')
            s.checked('/api/worker/consent',{'accepting_shared_work':False})
            status,err=s.request('/api/worker/consent',{'accepting_shared_work':True})
            require(status==503 and err.get('error',{}).get('code')=='worker_attempt_capacity',
                    'same process could reopen exhausted embedding capacity')
            capacity(s,w,key,2,2,False)
            require(accepted(s)==before and WORKER['shared_usage'](s)==count,
                    'exhausted owner reactivation changed admission or usage')
            report['embedding_trace_controls']={'duplicate_json_and_invalid_binding_refused':True,
                'exact_binding_echo':True,'repeated_trace_refused_without_new_admission_or_usage':True,
                'stale_binding_after_owner_reactivation_refused':True,'bounded_capacity_withdraws_readiness':True,
                'uncorrelated_path_cannot_bypass_exhaustion':True}
            checks.append('shared embedding trace and owner epoch checks before admission; bounded process-local replay refusal; last actual request completes then readiness withdrawn')
            s.stop()
            s.env.pop('BURNCLOUD_WORKER_ATTEMPT_LIMIT')
            s.env['BURNCLOUD_WORKER_EMBED_RECOVERY']='true'
            s.start();w=WORKER['locate_worker'](s);ready(w,key,False)
            s.checked('/api/worker/consent',{'accepting_shared_work':True});ready(w,key,True)
            WORKER['require_zero_shared_usage'](s)
            _,raw=expect(w,CAP,key,200,headers=pins())
            c=json.loads(raw)
            require(c['fetch_only'] is True and c['ttl_seconds']==60 and c['artifact_sha256']=='sha256:'+PIN
                    and c['serving_profile_sha256']==PROFILE,'invalid explicit recovery capability')
            attempt=secrets.token_hex(32)
            current=ready(w,key,True)
            bound=epoch_headers(current['burncloud_readiness_observation'])
            recovery_trace='12345678-1234-4abc-8abc-123456789acd'
            before=accepted(s)
            h,raw=expect(w,PATH,key,200,body(),pins({**attempt_headers(attempt),**bound,
                'x-client-request-id':recovery_trace}))
            require(h.get('x-client-request-id')==recovery_trace and h.get('x-burncloud-serving-profile-sha256')==PROFILE,
                    'original recoverable response did not echo its configured binding')
            require(h.get('x-burncloud-worker-recovery-available')=='true','result was not retained')
            report['recoverable_input_tokens']=actual_vectors(raw,2)
            replay=fetch_recovered(w,key,attempt)
            require(replay==raw,'retrieval did not preserve exact original body')
            fetched_headers,fetched=expect(w,RECOVER,key,200,headers=pins(attempt_headers(attempt)))
            require(fetched==raw and 'x-client-request-id' not in fetched_headers and
                    'x-burncloud-worker-consent-epoch' not in fetched_headers,
                    'fetch-only response misrepresented current admission binding')
            expect(w,PATH,key,409,body(),pins(attempt_headers(attempt)))
            second_attempt=secrets.token_hex(32)
            pin_error(w,key,409,'worker_attempt_replayed',
                pins({**attempt_headers(second_attempt),'x-client-request-id':recovery_trace}))
            expect(w,RECOVER,key,404,headers=pins(attempt_headers(second_attempt)))
            expect(w,RECOVER,None,401,headers=pins(attempt_headers(attempt)))
            expect(w,RECOVER,key,400,headers=[('X-BurnCloud-Model-SHA256','sha256:'+PIN)]+list(attempt_headers(attempt).items()))
            require(accepted(s)==before+1,'fetch or duplicate submitted new actual work')
            count=WORKER['shared_usage'](s)
            require(count['embedding']=={'completed_jobs':1,'input_tokens':report['recoverable_input_tokens']}
                    and all(n==0 for n in count['chat'].values()),'replay or refusal counted extra owner embedding usage')
            report['shared_usage_observation']['recoverable_terminal_once']=count['embedding']
            report['embedding_trace_controls']['recovery_fetch_only_and_duplicate_trace_refused']=True
            checks.append('explicit recovery capability; exact byte replay; duplicate and unauthenticated/wrong-profile fetch rejected; one admission')
            # A remote caller closes its socket without reading the output,
            # after the owner admission counter confirms real acceptance.
            lost=secrets.token_hex(32);before=accepted(s)
            conn=wire(w,PATH,key,body(['hello world ' * 24]*16),pins(attempt_headers(lost)),hold=True)
            try:
                WORKER['wait_state'](s,lambda v:v['state']['accepted']==before+1,seconds=10)
            finally:
                conn.close()
            recovered=fetch_recovered(w,key,lost,seconds=30)
            report['disconnected_input_tokens']=actual_vectors(recovered,16)
            expect(w,PATH,key,409,body(),pins(attempt_headers(lost)))
            require(accepted(s)==before+1,'disconnected request or retry was not exactly one admission')
            count=WORKER['shared_usage'](s)
            require(count['embedding']=={'completed_jobs':2,'input_tokens':report['recoverable_input_tokens']+report['disconnected_input_tokens']}
                    and all(n==0 for n in count['chat'].values()),'disconnected recovered terminal was not counted exactly once')
            report['shared_usage_observation']['disconnected_terminal_once']=count['embedding']
            checks.append('actual accepted batch socket closed without reading; exact recoverable result, no duplicate admission')
            s.checked('/api/worker/consent',{'accepting_shared_work':False});ready(w,key,False)
            before=accepted(s)
            expect(w,PATH,key,503,body(),pins())
            require(fetch_recovered(w,key,lost)==recovered and accepted(s)==before,'pause did not drain already retained response without admitting work')
            require(WORKER['shared_usage'](s)==count,'owner pause or retained response fetch altered usage')
            if native:
                # Exact temporary key file only. Grant and remove *synthetic*
                # Everyone read access to prove live native ACL revocation.
                change=subprocess.run(['icacls.exe',str(key_file),'/grant','*S-1-1-0:R'],capture_output=True,timeout=20)
                require(change.returncode==0,'cannot prepare native broad synthetic ACL')
                try:
                    expect(w,RECOVER,key,401,headers=pins(attempt_headers(lost)))
                finally:
                    restore=subprocess.run(['icacls.exe',str(key_file),'/remove:g','*S-1-1-0'],capture_output=True,timeout=20)
                    require(restore.returncode==0,'cannot restore native synthetic ACL')
            else:
                key_file.chmod(0o644)
                try:
                    expect(w,RECOVER,key,401,headers=pins(attempt_headers(lost)))
                finally:
                    key_file.chmod(0o600)
            expect(w,RECOVER,key,404,headers=pins(attempt_headers(lost)))
            ready(w,key,False)
            checks.append('owner pause closes new work; previous response fetch only; credential revocation clears cache and consent, restore cannot reopen')
            s.checked('/api/worker/consent',{'accepting_shared_work':True})
            last=secrets.token_hex(32)
            expect(w,PATH,key,200,body(),pins(attempt_headers(last)))
            s.stop()
            if native:
                # The old process is gone; no stale write denial remains.
                WORKER['windows_open_for_write'](root/'models'/'blobs'/('sha256-'+PIN))
                report['native_weight_write_released_on_process_stop']=True
            s.start();w=WORKER['locate_worker'](s);ready(w,key,False)
            expect(w,RECOVER,key,404,headers=pins(attempt_headers(last)))
            require(accepted(s)==0,'restart replay admitted work')
            WORKER['require_zero_shared_usage'](s)
            report['shared_usage_observation']['restart_reset']=True
            checks.append('actual owner-local embedding terminal token counts; no warmup, rejection or replay double counting; restart clears counts')
            checks.append('process restart clears volatile result and owner consent without inference')
            report['passed']=True
        finally:
            s.stop()
    a.report.write_text(json.dumps(report,indent=2)+'\n')
    print('Actual shared embedding and volatile recovery contract PASS')


if __name__=='__main__':
    main()
