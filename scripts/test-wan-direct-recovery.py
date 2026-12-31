#!/usr/bin/env python3
"""Real 305s direct-only recovery and capacity re-ramp in private loopback.

No external interface or real ticket. Root controls only disposable netem;
Node and synthetic fixture run as the explicit nonroot test owner. This is
not a WAN throughput, GPU or release proof.
"""
import argparse
import json
import os
from pathlib import Path
import pwd
import runpy
import subprocess
import tempfile
import threading
import time

H = runpy.run_path(str(Path(__file__).with_name('test-wan-hostile-matrix.py')))
K = runpy.run_path(str(Path(__file__).with_name('test-wan-kernel-congestion.py')))
Node, need, digest, disk_check = H['Node'], H['need'], H['digest'], H['disk_check']
netem = K['netem']
from hostile_network_profiles import PIECE, gate

DURATION = 305
OUTAGE_AT = 60
RECOVER_AT = 102
UPLOAD_CAP = 2 * 1024 * 1024


def write_new(path, data):
    temp = path.with_suffix('.tmp')
    with temp.open('x') as out:
        json.dump(data, out, indent=2)
    temp.replace(path)


def recovery_proof(rows):
    warm = [r for r in rows if r['elapsed_ms'] < OUTAGE_AT * 1000]
    after = [r for r in rows if r['elapsed_ms'] >= RECOVER_AT * 1000]
    need(warm and after, 'missing warm or recovered observation')
    warm_bytes = warm[-1]['peer_bytes']
    initial_parallel = any(r['active_requests'] >= 2 and r['peer_bytes'] >= PIECE for r in warm)
    serial = next((r for r in after if r['retries'] > warm[-1]['retries'] and r['active_requests'] == 1), None)
    later = None
    if serial:
        later = next((r for r in after if r['elapsed_ms'] > serial['elapsed_ms']
                      and r['peer_bytes'] >= serial['peer_bytes'] + 4 * PIECE
                      and r['active_requests'] >= 2), None)
    return {'initial_parallel_proven': initial_parallel and warm_bytes >= 2 * PIECE,
            'warm_verified_bytes': warm_bytes,
            'post_outage_serial_observed': serial is not None,
            'serial_observation_ms': serial['elapsed_ms'] if serial else None,
            'reramp_observed': later is not None,
            'reramp_observation_ms': later['elapsed_ms'] if later else None,
            'post_recovery_verified_bytes': after[-1]['peer_bytes'] - after[0]['peer_bytes'],
            'retry_delta': rows[-1]['retries'] - warm[-1]['retries']}


# A real one-source outage is also an end-to-end check of the anonymous
# scheduler diagnostic. A valid synthetic JSON alone would not prove that
# the actual transfer emitted it or that it matched the published retry frame.
RECOVERY_KEYS = {
    'attempt', 'failures', 'recoverable_failures', 'body_deadlines',
    'nonrecoverable_failures', 'consecutive_interruptions',
    'lifetime_interruptions', 'last_disposition', 'retired_reason',
}
RECOVERY_COUNTERS = RECOVERY_KEYS - {'last_disposition', 'retired_reason'}
RECOVERY_ACTIVE = {'serial_recovery_started', 'serial_retry', 'old_epoch_ignored'}


def checked_recovery(frame):
    phase = frame.get('phases', {}).get('peer_recovery_observation')
    if phase is None:
        need(not frame.get('peer_bytes', 0), 'missing recovery diagnostic on verified frame')
        return None
    need(type(phase) is dict and set(phase) == {'schema', 'sources'}
         and type(phase['schema']) is int and phase['schema'] == 1
         and type(phase['sources']) is list and len(phase['sources']) <= 1,
         'unexpected recovery diagnostic envelope for one source')
    if not phase['sources']:
        return None
    row = phase['sources'][0]
    need(type(row) is dict and set(row) == RECOVERY_KEYS
         and all(type(row[key]) is int and row[key] >= 0 for key in RECOVERY_COUNTERS),
         'invalid anonymous recovery diagnostic fields')
    need(row['failures'] > 0 and row['failures'] <= frame['retries']
         and row['recoverable_failures'] == row['failures']
         and row['body_deadlines'] <= row['recoverable_failures']
         and row['nonrecoverable_failures'] == 0
         and 0 < row['lifetime_interruptions'] < 24
         and row['lifetime_interruptions'] <= row['recoverable_failures']
         and 0 <= row['consecutive_interruptions'] < 3
         and row['last_disposition'] in RECOVERY_ACTIVE
         and row['retired_reason'] is None,
         'recovery diagnostic contradicts live one-source recovery')
    return row.copy()


def diagnostic_proof(rows):
    seen = []
    for sample in rows:
        row = sample['peer_recovery']
        if row is None:
            need(not seen, 'published recovery diagnostic disappeared')
            continue
        if seen:
            before = seen[-1]['peer_recovery']
            need(row['attempt'] == before['attempt']
                 and all(row[key] >= before[key] for key in
                         ('failures', 'recoverable_failures', 'body_deadlines',
                          'lifetime_interruptions')),
                 'recovery diagnostic counters or anonymous ordinal regressed')
        seen.append(sample)
    if not seen:
        return {'actual_recoverable_failure_observed': False,
                'verified_progress_after_failure': False, 'final': None}
    first = seen[0]
    progressed = any(s['elapsed_ms'] > first['elapsed_ms']
                     and s['peer_bytes'] > first['peer_bytes']
                     and s['peer_recovery']['consecutive_interruptions'] == 0
                     for s in seen[1:])
    return {'actual_recoverable_failure_observed': True,
            'verified_progress_after_failure': progressed,
            'final': seen[-1]['peer_recovery']}


def child(a):
    need(os.geteuid() != 0, 'test Node owner must be nonroot')
    netem()
    binary = a.binary.resolve(strict=True)
    need(digest(binary) == a.binary_sha256, 'candidate SHA mismatch')
    with tempfile.TemporaryDirectory(prefix='bc-direct-recovery-') as tmp:
        root = Path(tmp)
        model, pin, size = H['fixture'](root)
        need(size > DURATION * UPLOAD_CAP, 'fixture can complete before observation ends')
        source = receiver = worker = None
        result = {}
        try:
            source = Node(root/'source', binary, 'direct', 'cubic', upload_cap=UPLOAD_CAP)
            mf = root/'Modelfile'
            mf.write_text('FROM '+str(model)+'\n')
            source.cli('create','seed','-f',str(mf))
            proof = source.api('/api/verify', {'model':'seed'}, timeout=60)
            need(proof.get('verified') is True and proof.get('digest') == 'sha256:'+pin
                 and proof.get('size') == size, 'synthetic source pin mismatch')
            ticket = source.cli('p2p','share','seed')
            H['M']['rewrite'](ticket,sha=pin,size=size,allow_loopback_ipv6=True)
            sender_id = source.status()['node_id']
            receiver = Node(root/'receiver',binary,'receive-direct',parallelism=6)
            H['M']['BASE']['B']['verify_status'](receiver.status())
            def fetch():
                try:
                    result['response']=receiver.api('/api/p2p/fetch',
                        {'model':'direct-recovery:latest','tickets':[ticket],'stream':False},DURATION+30)
                except Exception:
                    result['failed']=True
            start = time.monotonic_ns()
            write_new(a.output/'start.json',{'monotonic_ns':start})
            worker=threading.Thread(target=fetch,daemon=True)
            worker.start()
            rows=[]
            last={}
            def sample():
                nonlocal last
                st=receiver.status()
                frame=(st.get('active') or [st.get('last')])[0]
                if frame:
                    last=frame
                p=last.get('phases',{}).get('peer_payload_observation',{})
                return {'elapsed_ms':(time.monotonic_ns()-start)//1_000_000,
                        'peer_bytes':int(last.get('peer_bytes',0)),
                        'origin_bytes':int(last.get('origin_bytes',0)),
                        'retries':int(last.get('retries',0)),
                        'active_requests':int(p.get('active_piece_requests',0)),
                        'peak_requests':int(p.get('peak_piece_requests_per_source',0)),
                        'peer_recovery':checked_recovery(last)}
            while (time.monotonic_ns()-start) < DURATION*1_000_000_000:
                rows.append(sample())
                time.sleep(.5)
            rows.append(sample())
            final=rows[-1]
            peer,origin,elapsed=final['peer_bytes'],final['origin_bytes'],final['elapsed_ms']
            routes={k:sum(s.get('sampled_route_bytes',{}).get(k,0) for s in last.get('sources',[]))
                    for k in ('direct','relay','unknown')}
            need(H['candidate_counts'](last,[sender_id])==[peer] and origin==0
                 and last.get('reused_bytes',0)==0 and routes=={'direct':peer,'relay':0,'unknown':0},
                 'unexpected source or byte accounting')
            completed=result.get('response',{}).get('status')=='success' and peer==size
            live=worker.is_alive()
            need(not completed and elapsed>=DURATION*1000,'early complete or observation too short')
            receiver.stop();worker.join(5)
            checked=disk_check(receiver.root,model,pin,size,peer,completed)
            src_observation=H['M']['sender_counts'](source.status())
            source.api('/api/p2p/unshare',{'model':'seed'})
            need(source.status().get('shares')==[],'synthetic grant revoke not proven')
            write_new(a.output/'receiver.json',{
                'scope':'305s controlled direct loopback outage; not WAN, GPU or release',
                'binary_sha256':digest(binary),'fixture_sha256':pin,'fixture_bytes':size,
                'elapsed_ms':elapsed,'peer_bytes':peer,'origin_bytes':origin,'reused_bytes':0,
                'routes':routes,'first_verified_ms':last.get('phases',{}).get('first_verified_peer_piece_ms'),
                'disk_verified_bytes':checked,'full_hash_verified':False,'grant_revoked':True,
                'transfer_live_at_observation_end':live,'samples':rows,
                'sender':src_observation,'recovery':recovery_proof(rows),
                'scheduler_recovery':diagnostic_proof(rows)})
        finally:
            if receiver: receiver.stop()
            if worker: worker.join(5)
            if source:
                if source.proc.poll() is None:
                    try: source.api('/api/p2p/unshare',{'model':'seed'})
                    except Exception: pass
                source.stop()


def configure(loss):
    subprocess.run(['tc','qdisc','change','dev','lo','parent','1:3','handle','30:','netem',
                    'limit','20000','delay','100ms','loss',f'{loss}%'],check=True)


def config_matches(sample, loss):
    opts=sample.get('options',{})
    return abs(opts.get('delay',{}).get('delay',-1)-.1)<.001 and abs(opts.get('loss-random',{}).get('loss',0)-loss/100)<.001


def supervisor(a):
    need(os.geteuid()==0 and a.owner and pwd.getpwnam(a.owner).pw_uid!=0,'isolated supervisor requires nonroot owner')
    need(config_matches(netem(),0),'initial private 200ms RTT qdisc differs')
    proc=subprocess.Popen(['runuser','-u',a.owner,'--','python3',str(Path(__file__).resolve()),'--child',
                           '--binary',str(a.binary),'--binary-sha256',a.binary_sha256,'--output',str(a.output)])
    phases=[]
    try:
        deadline=time.monotonic()+180
        while not (a.output/'start.json').exists():
            need(proc.poll() is None and time.monotonic()<deadline,'fixture startup failed')
            time.sleep(.1)
        start=json.loads((a.output/'start.json').read_text())['monotonic_ns']
        need(abs(time.monotonic_ns()-start)<5_000_000_000,'bad start time')
        for label,end,loss in [('warm',OUTAGE_AT,0),('blackout',RECOVER_AT,100),('recovery',DURATION,0)]:
            configure(loss)
            before=netem();begin=(time.monotonic_ns()-start)//1_000_000
            need(config_matches(before,loss),'wrong qdisc configuration')
            while time.monotonic_ns()<start+end*1_000_000_000:
                need(proc.poll() is None,'measurement child exited early')
                time.sleep(.1)
            after=netem();end_ms=(time.monotonic_ns()-start)//1_000_000
            need(config_matches(after,loss),'UDP impairment unexpectedly changed')
            phases.append({'name':label,'begin_ms':begin,'end_ms':end_ms,'loss_percent':loss,
                'packets_delta':max(0,after.get('packets',0)-before.get('packets',0)),
                'drops_delta':max(0,after.get('drops',0)-before.get('drops',0))})
        need(proc.wait(timeout=90)==0,'test child failed')
        report=json.loads((a.output/'receiver.json').read_text())
        need(report['binary_sha256']==a.binary_sha256 and report['elapsed_ms']>=DURATION*1000,'candidate/duration mismatch')
        coverage=(phases[0]['packets_delta']>0 and phases[1]['drops_delta']>0
                  and phases[1]['end_ms']-phases[1]['begin_ms']>=40000 and phases[2]['packets_delta']>0)
        report['phases']=phases;report['blackout_proven']=coverage
        report['gate']=gate(report['samples'],report['peer_bytes'],report['elapsed_ms'],report['first_verified_ms'],
                            report['origin_bytes'],report['disk_verified_bytes'],coverage,False)
        p=report['recovery']
        diagnostic=report['scheduler_recovery']
        passed=all((coverage,report['transfer_live_at_observation_end'],report['gate']['pass'],
                    p['initial_parallel_proven'],p['post_outage_serial_observed'],p['reramp_observed'],p['retry_delta']>0,
                    diagnostic['actual_recoverable_failure_observed'],
                    diagnostic['verified_progress_after_failure']))
        report['result']='pass' if passed else 'fail'
        write_new(a.output/'result.json',report)
        print(json.dumps({'result':report['result'],'recovery':p,'scheduler_recovery':diagnostic,'gate':report['gate'],'blackout_proven':coverage}))
        need(passed,'direct recovery or re-ramp evidence gate not met')
    finally:
        if proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=20)
            except subprocess.TimeoutExpired: proc.kill();proc.wait()


def self_test():
    def r(t,b,retries,active):return {'elapsed_ms':t,'peer_bytes':b*PIECE,'retries':retries,'active_requests':active}
    good=[r(0,0,0,1),r(50000,3,0,3),r(105000,3,1,1),r(130000,7,1,2),r(305000,30,1,3)]
    p=recovery_proof(good);need(p['initial_parallel_proven'] and p['post_outage_serial_observed'] and p['reramp_observed'],'valid proof rejected')
    bad=[*good[:3],r(130000,3,1,3),r(305000,10,1,1)]
    need(not recovery_proof(bad)['reramp_observed'],'old parallel observation accepted')
    no_retry=[r(0,0,0,1),r(50000,3,0,3),r(105000,4,0,1),r(305000,30,0,3)]
    need(not recovery_proof(no_retry)['post_outage_serial_observed'],'no retry accepted')
    need(config_matches({'options':{'delay':{'delay':.1},'loss-random':{'loss':1.0}}},100),'valid blackout rejected')
    need(not config_matches({'options':{'delay':{'delay':.1}}},100),'unimpaired path accepted as blackout')
    # These controls cannot substitute for the 305s actual candidate run.
    from copy import deepcopy
    def frame(row, retries=1):
        return {'peer_bytes': PIECE, 'retries': retries, 'phases': {
            'peer_recovery_observation': {'schema': 1, 'sources': [row]}}}
    row={'attempt':0,'failures':1,'recoverable_failures':1,'body_deadlines':0,
         'nonrecoverable_failures':0,'consecutive_interruptions':0,'lifetime_interruptions':1,
         'last_disposition':'serial_recovery_started','retired_reason':None}
    checked=checked_recovery(frame(row))
    need(checked == row, 'valid anonymous diagnostic rejected')
    proof=diagnostic_proof([{'elapsed_ms':1,'peer_bytes':PIECE,'peer_recovery':None},
                            {'elapsed_ms':2,'peer_bytes':PIECE,'peer_recovery':checked},
                            {'elapsed_ms':3,'peer_bytes':2*PIECE,'peer_recovery':checked}])
    need(proof['actual_recoverable_failure_observed'] and proof['verified_progress_after_failure'],
         'verified progress after recovery not recognized')
    need(not diagnostic_proof([{'elapsed_ms':1,'peer_bytes':PIECE,'peer_recovery':checked}])
         ['verified_progress_after_failure'], 'a single diagnostic observation proved recovery')
    def rejected(f):
        try:
            f()
        except (RuntimeError, AssertionError, ValueError):
            return
        raise AssertionError('unsafe recovery evidence accepted')
    for key, value in [('ticket','synthetic-sensitive-field'), ('failures',2),
                       ('failures',True), ('retired_reason','retired_consecutive_budget'),
                       ('nonrecoverable_failures',1),('lifetime_interruptions',24)]:
        bad=deepcopy(row);bad[key]=value
        rejected(lambda: checked_recovery(frame(bad)))
    rejected(lambda: checked_recovery({'peer_bytes':PIECE,'retries':0}))
    rejected(lambda: diagnostic_proof([{'elapsed_ms':1,'peer_bytes':PIECE,'peer_recovery':checked},
                                        {'elapsed_ms':2,'peer_bytes':PIECE,'peer_recovery':None}]))
    print('Direct outage observation controls PASS')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--self-test',action='store_true')
    p.add_argument('--child',action='store_true')
    p.add_argument('--owner')
    p.add_argument('--binary',type=Path)
    p.add_argument('--binary-sha256')
    p.add_argument('--output',type=Path)
    a=p.parse_args()
    if a.self_test: self_test();return
    need(a.binary and a.binary_sha256 and a.output and a.output.is_dir(),'explicit pinned candidate and private output required')
    (child if a.child else supervisor)(a)
if __name__=='__main__':main()
