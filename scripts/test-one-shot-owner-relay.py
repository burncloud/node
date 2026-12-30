#!/usr/bin/env python3
"""Exact candidate one-shot source, private synthetic relay, no real WAN."""
import argparse,base64,json,os,runpy,secrets,subprocess,tempfile,time,signal
from pathlib import Path

M=runpy.run_path(str(Path(__file__).with_name('test-owner-relay-auth.py')))
need,sha,AuthNode=M['need'],M['sha'],M['AuthNode']


def run(binary,relay,manifest,report):
    m=json.loads(manifest.read_text());need(sha(binary)==m['binary_sha256'],'candidate pin mismatch')
    good=secrets.token_urlsafe(40);wrong=secrets.token_urlsafe(40)
    with tempfile.TemporaryDirectory(prefix='bc-native-one-shot-relay-') as tmp:
        root=Path(tmp);relayroot=root/'relay';relayroot.mkdir(mode=0o700)
        rp,url=M['protected_relay'](relayroot,relay,good);nodes=[];sp=None
        try:
            need(M['M']['prove_udp_reachable'](),'isolated UDP baseline')
            model,pin,size=M['fixture'](root)
            authroot=root/'auth';authroot.mkdir(mode=0o700)
            auth=M['private_auth'](authroot,url,good)
            env={'PATH':os.environ['PATH'],'HOME':str(root),'BURNCLOUD_P2P_RELAY_URLS':url,
                 'BURNCLOUD_P2P_RELAY_AUTH_FILE':str(auth),'BURNCLOUD_P2P_UPLOAD_BPS':str(M['RATE']),
                 'TOKIO_WORKER_THREADS':'2'}
            work=root/'new';out=root/'seed.stdout';err=root/'seed.stderr'
            cmd=[str(binary),'seed-once','--file',str(model),'--sha256',pin,'--bytes',str(size),
                 '--work-dir',str(work),'--relay','--seconds','600','--min-ready-seconds','420']
            # Missing source authorization must fail closed before a ticket.
            denied=cmd.copy();denied[denied.index('--work-dir')+1]=str(root/'missing-source-auth')
            badenv=env.copy();badenv.pop('BURNCLOUD_P2P_RELAY_AUTH_FILE')
            q=subprocess.run(denied,env=badenv,cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
            need(q.returncode!=0 and not (root/'missing-source-auth'/'ticket.private').exists(),'unauthenticated source emitted ticket')
            with out.open('wb') as stdout,err.open('wb') as stderr:
                sp=subprocess.Popen(cmd,env=env,cwd=root,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr)
            deadline=time.monotonic()+45;ready=None;ticketpath=work/'ticket.private'
            while time.monotonic()<deadline:
                need(sp.poll() is None,'one-shot relay exited early')
                try:
                    rows=out.read_text().splitlines()
                    if rows and ticketpath.exists():ready=json.loads(rows[0]);break
                except (OSError,json.JSONDecodeError):pass
                time.sleep(.15)
            need(ready is not None and ready.get('seed_ready') is True and ready.get('relay_only') is True,'relay-only readiness absent')
            remaining=ready.get('remaining_lease_ms');need(type(remaining) is int and 420000<=remaining<=600000,'insufficient ready window')
            # Only use generated synthetic capability, no actual customer ticket.
            ticket=ticketpath.read_text().strip();raw=ticket.split('_',1)[1]
            decoded=base64.urlsafe_b64decode(raw+'='*(-len(raw)%4));M['no_secret'](decoded,(good,wrong))
            addr=json.loads(decoded)['addr']['addrs'];need(addr==[{'Relay':url}],'unexpected direct or extra endpoint')
            cases={}
            for case,token in [('missing',None),('wrong',wrong),('correct',good)]:
                rx=AuthNode(root/('receiver-'+case),binary,url,token,True);nodes.append(rx)
                state=rx.status();need(state.get('relay_only') is True and state.get('receive_only') is True and state.get('relay_auth_configured') is (token is not None),'receiver mode mismatch')
                failed=False;result=None
                try:result=rx.api('/api/p2p/fetch',{'model':'synthetic-auth:latest','tickets':[ticket],'stream':False},45)
                except Exception:failed=True
                state=rx.status();last=state.get('last') or {};M['no_secret'](state,(good,wrong))
                obs=state.get('network_observation') or {};need(obs.get('bound_ipv4') is False and obs.get('bound_ipv6') is False,'unexpected direct receive socket')
                if case!='correct':
                    need(failed and last.get('status')=='interrupted' and last.get('peer_bytes')==last.get('origin_bytes')==0 and last.get('phases',{}).get('verified_table_sources')==0,'unapproved receiver got table or data')
                    cases[case]={'refused':True,'peer_bytes':0,'verified_table_sources':0,'origin_bytes':0}
                else:
                    need(not failed and result.get('status')=='success' and last.get('peer_bytes')==size and last.get('origin_bytes')==last.get('reused_bytes')==0,'exact relay reception failed')
                    blob=rx.root/'models'/'blobs'/('sha256-'+pin);need(blob.stat().st_size==size and sha(blob)==pin,'independent full SHA mismatch')
                    sources=last.get('sources',[]);need(len(sources)==1 and sources[0]['sampled_route_bytes']=={'direct':0,'relay':size,'unknown':0},'payload not forced relay')
                    cases[case]={'verified':True,'peer_bytes':size,'relay_bytes':size,'origin_bytes':0}
                rx.stop();M['no_secret']((rx.root/'node.log').read_bytes(),(good,wrong))
            sp.send_signal(signal.SIGTERM);sp.wait(timeout=15);need(sp.returncode==0,'source scoped stop failed')
            need(json.loads(out.read_text().splitlines()[-1]).get('seed_stopped') is True and not list(work.glob('seed-scratch-*')),'stop proof or cleanup absent')
            need(not list(work.rglob('identity.key')) and not list(work.rglob('identity.port')) and not list(work.rglob('state.json')),'one-shot persisted identity or state')
            rx=AuthNode(root/'receiver-stopped',binary,url,good,True);nodes.append(rx);failed=False
            try:rx.api('/api/p2p/fetch',{'model':'synthetic-stopped:latest','tickets':[ticket],'stream':False},25)
            except Exception:failed=True
            last=rx.status().get('last') or {};need(failed and last.get('peer_bytes')==last.get('origin_bytes')==0,'stopped source remained usable');rx.stop()
            M['no_secret'](out.read_bytes()+err.read_bytes(),(good,wrong,ticket))
            M['no_secret']((relayroot/'relay.log').read_bytes(),(good,wrong))
            report.write_text(json.dumps({'result':'pass','scope':'isolated synthetic authenticated relay; not WAN/GPU','source_sha':m['source_sha'],'binary_sha256':m['binary_sha256'],'relay_binary_sha256':sha(relay),'remaining_lease_ms':remaining,'minimum_ready_seconds':420,'fixture_bytes':size,'fixture_sha256':pin,'cases':cases,'missing_source_auth_refused':True,'no_direct_ticket_advertisement':True,'independent_full_sha256':True,'stop_invalidates_ticket':True,'owned_scratch_removed':True,'no_persisted_identity_or_peer_state':True,'no_synthetic_auth_or_ticket_in_source_logs':True},indent=2))
            print('Exact one-shot private relay, lease readiness, zero origin, stop and redaction passed')
        finally:
            for n in nodes:
                if n.proc.poll() is None:n.stop()
            for proc in (sp,rp):
                if proc is not None and proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait()

if __name__=='__main__':
    os.umask(0o077);p=argparse.ArgumentParser(description=__doc__)
    for name in ('binary','relay','manifest','report'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    try:run(a.binary.resolve(strict=True),a.relay.resolve(strict=True),a.manifest.resolve(strict=True),a.report)
    except Exception as e:raise SystemExit('One-shot authenticated relay fixture failed: '+type(e).__name__) from None
