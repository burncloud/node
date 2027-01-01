#!/usr/bin/env python3
"""Actual P2P-only starter acquisition and verified local reuse in isolated Chromium."""
import argparse
import hashlib
import json
import os
import secrets
import time
from pathlib import Path
import runpy
import subprocess
import tempfile

from playwright.sync_api import expect, sync_playwright

base = runpy.run_path(str(Path(__file__).with_name('test-runtime-resilience.py')))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('binary','manifest','browser','chat','embed'):
        p.add_argument('--'+key,type=Path,required=True)
    p.add_argument('--evidence-dir',type=Path,required=True)
    args=p.parse_args()
    for key in ('binary','manifest','browser','chat','embed'):
        setattr(args,key,getattr(args,key).resolve(strict=True))
    identity=base['candidate'](args)
    if args.evidence_dir.exists() or args.evidence_dir.is_symlink():
        raise ValueError('evidence directory must not already exist')
    args.evidence_dir.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='burncloud-smart-ui-') as root:
        server=base['Server'](args.binary,Path(root),8)
        server.env['BURNCLOUD_MAX_LOADED_MODELS']='2'
        server.env['BURNCLOUD_P2P']='receive-direct'
        # This existing CI fixture runs on Linux with a private synthetic key.
        # No actual account, remote service, or previously saved credential.
        key_file=Path(root)/'starter-worker.key'
        fd=os.open(key_file,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as out:
            out.write(secrets.token_hex(32)+'\n')
        server.env.update(BURNCLOUD_WORKER_PORT='0',
                          BURNCLOUD_WORKER_MODEL='burncloud-smollm2:135m',
                          BURNCLOUD_WORKER_SHA256='sha256:'+base['CHAT_SHA'],
                          BURNCLOUD_WORKER_KEY_FILE=str(key_file),
                          BURNCLOUD_WORKER_MAX_TOKENS='512')
        source_root=Path(root)/'owned-source'
        source_root.mkdir()
        source=base['Server'](args.binary,source_root,2)
        source.env.update(BURNCLOUD_P2P='direct',BURNCLOUD_P2P_PORT='0',BURNCLOUD_P2P_UPLOAD_BPS=str(4*1024*1024))
        shared=False
        ticket=None
        try:
            runtime=server.start()
            assert runtime['gpu_offload_supported'] is False
            # Existing trusted pinned weight: test real GUI reuse without
            # requiring registry/network traffic. Seed a wrong alias first.
            server.install('burncloud-smollm2:135m',args.embed,base['EMBED_SHA'])
            with sync_playwright() as pw:
                browser=pw.chromium.launch(executable_path=str(args.browser),headless=True,
                                           args=['--disable-dev-shm-usage'])
                try:
                    ctx=browser.new_context(viewport={'width':1280,'height':800},locale='en-US',color_scheme='light')
                    errors=[]; external=[]; pulls=[]; fetches=[]; inference_calls=[]; confirmations=[]; dismiss_next=[False]; race_on_fetch=[False]
                    def route(r):
                        if not r.request.url.startswith(server.base+'/'):
                            external.append(True);r.abort();return
                        if r.request.url==server.base+'/api/pull':
                            pulls.append(True);r.abort();return
                        if r.request.url==server.base+'/api/p2p/fetch':
                            body=r.request.post_data_json
                            # Record only nonsecret request fields. The owned test ticket is never logged.
                            fetches.append({k:body.get(k) for k in ('starter_profile','model','expected_digest','expected_bytes','replace','stream')})
                            if race_on_fetch[0]:
                                race_on_fetch[0]=False
                                # Another explicit owner action happens after
                                # the browser's read-only confirmation but
                                # before the actual starter request reaches Node.
                                owner=server.checked('/api/worker/consent')
                                opened=server.checked('/api/worker/consent',{'accepting_shared_work':True,
                                    'expected_owner_guard':owner['owner_activation_guard'],'lease_seconds':60})
                                assert opened['accepting_shared_work'] and opened['ready']
                        if r.request.method=='POST' and r.request.url in (server.base+'/api/generate',server.base+'/api/embed'):
                            inference_calls.append(True)
                        r.continue_()
                    ctx.route('**/*',route)
                    page=ctx.new_page()
                    page.on('pageerror',lambda _:errors.append(True))
                    fetch_statuses=[]
                    page.on('response',lambda response: fetch_statuses.append(response.status)
                            if response.url==server.base+'/api/p2p/fetch' else None)
                    def confirm_dialog(dialog):
                        confirmations.append(dialog.message)
                        if dismiss_next[0]:
                            dismiss_next[0]=False;dialog.dismiss()
                        else:dialog.accept()
                    page.on('dialog',confirm_dialog)
                    page.goto(server.base+'/ui',wait_until='networkidle')
                    if page.locator('html').get_attribute('lang')!='en':
                        page.locator('#lang').click()
                    page.locator('#manage').click()
                    expect(page.locator('#smartHardware')).to_contain_text('Observed RAM free',timeout=15000)
                    # Actual CPU-only service must expose the fixed v1.5
                    # sample but never allow it to run on CPU or fetch origin.
                    expect(page.locator('[data-starter="qwen3-4b"]')).to_be_disabled()
                    expect(page.locator('[data-starter="qwen3-4b"]').locator('..')).to_contain_text('no CPU fallback.',timeout=15000)
                    assert not pulls and not fetches
                    expect(page.locator('[data-starter="chat-small"]')).to_be_enabled()
                    page.locator('[data-starter="chat-small"]').click()
                    expect(page.locator('#smartStatus')).to_contain_text('refusing replacement',timeout=15000)
                    server.verify('burncloud-smollm2:135m',base['EMBED_SHA'])
                    assert not pulls, 'wrong alias triggered a pull'
                    assert not server.checked('/api/ps')['models'], 'wrong alias was loaded'
                    server.checked('/api/tags')
                    # Replace ONLY the isolated test fixture through the CLI;
                    # the application itself never overwrites the wrong alias.
                    subprocess.run([str(args.binary),'rm','burncloud-smollm2:135m'],
                                   env={**server.env,'BURNCLOUD_HOST':server.base},cwd=root,check=True,
                                   stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
                    # Cold no-source path must refuse without a registry or peer transfer.
                    page.locator('#smartRefresh').click()
                    page.locator('[data-starter="embedding-small"]').click()
                    expect(page.locator('#smartStatus')).to_contain_text('provide authorized P2P model tickets',timeout=15000)
                    assert not fetches and not pulls and server.checked('/api/p2p')['node_id']=='', 'missing ticket started transfer'
                    # Own isolated direct source with already verified small embedding fixture.
                    source.start()
                    source.install('owned-starter',args.embed,base['EMBED_SHA'])
                    ticket=source.checked('/api/p2p/share',{'model':'owned-starter'})['ticket']
                    shared=True
                    assert ticket.startswith('burncloud1_')
                    # Inspect the true local preflight before confirmation.
                    # Capture only before filling the synthetic private ticket.
                    preview=page.locator('[data-starter-preview="embedding-small"]')
                    preview.locator('summary').click()
                    expect(preview).to_contain_text('Target: this local Node')
                    expect(preview).to_contain_text('45949216 B')
                    expect(preview).to_contain_text(base['EMBED_SHA'])
                    expect(preview).to_contain_text('Caller-available disk:')
                    expect(preview).to_contain_text('No cache observed')
                    expect(preview).to_contain_text('Apache-2.0')
                    expect(preview).to_contain_text('commercial price unavailable')
                    expect(preview).to_contain_text('Shared intake closed')
                    expect(preview).to_contain_text('receive-only; automatic seeding off')
                    expect(preview.locator('a')).to_have_attribute('href','/api/starter-license/embedding-small')
                    # DOM text alone is insufficient: the actual first
                    # capture showed the full pin spilling outside its column.
                    # Check every rendered hex glyph inside the visible preview
                    # at both desktop and narrow browser widths.
                    def visible_full_pin():
                        return preview.evaluate("""(el, hash) => {
                            const line=Array.from(el.querySelectorAll('.details')).find(x=>x.textContent.includes(hash));
                            if(!line||!line.firstChild||line.firstChild.nodeType!==Node.TEXT_NODE) return false;
                            const bounds=el.getBoundingClientRect(), node=line.firstChild;
                            const index=node.textContent.indexOf(hash);
                            if(index<0||bounds.width<=0||bounds.left<0||bounds.right>innerWidth+1) return false;
                            const range=document.createRange();
                            for(let i=0;i<hash.length;i++){
                                range.setStart(node,index+i);range.setEnd(node,index+i+1);
                                const r=range.getBoundingClientRect();
                                if(r.width<=0||r.left<bounds.left-1||r.right>bounds.right+1) return false;
                            }
                            return el.scrollWidth<=el.clientWidth+1;
                        }""",base['EMBED_SHA'])
                    assert visible_full_pin(), 'desktop preview clips the independent SHA-256'
                    page.set_viewport_size({'width':390,'height':844})
                    assert visible_full_pin(), 'mobile preview clips the independent SHA-256'
                    page.set_viewport_size({'width':1280,'height':800})
                    assert visible_full_pin()
                    preflight_capture=Path(root)/'smart-deploy-preflight.png'
                    preview.screenshot(path=str(preflight_capture),animations='disabled')
                    # Decline with a real isolated source already available:
                    # no fetch API, inference, upload, share, or local model.
                    before_cancel=server.checked('/api/p2p')
                    before_tags=server.checked('/api/tags')['models']
                    before_ps=server.checked('/api/ps')['models']
                    before_calls=len(inference_calls)
                    before_fetch=len(fetches)
                    page.locator('#smartPeerTickets').fill(ticket)
                    dismiss_next[0]=True
                    page.locator('[data-starter="embedding-small"]').click()
                    expect(page.locator('#smartStatus')).to_contain_text('Cancelled; no download or inference started.')
                    expect(page.locator('#smartPeerTickets')).to_have_value('')
                    assert len(fetches)==before_fetch and len(inference_calls)==before_calls and not pulls
                    after_cancel=server.checked('/api/p2p')
                    assert all(after_cancel[k]==before_cancel[k] for k in ('node_id','uploaded','downloaded','shares'))
                    assert after_cancel['node_id']=='' and after_cancel['shares']==[]
                    assert server.checked('/api/tags')['models']==before_tags and server.checked('/api/ps')['models']==before_ps
                    assert ticket not in confirmations[-1] and 'Apache-2.0' in confirmations[-1] and base['EMBED_SHA'] in confirmations[-1]
                    cancel_receipt={'new_fetches':len(fetches)-before_fetch,'new_inference':len(inference_calls)-before_calls,
                                    'new_uploaded':after_cancel['uploaded']-before_cancel['uploaded'],
                                    'new_downloaded':after_cancel['downloaded']-before_cancel['downloaded'],
                                    'new_shares':len(after_cancel['shares'])-len(before_cancel['shares']),
                                    'unchanged_model_list':True,'unchanged_resident_models':True}
                    # A valid different-model ticket is refused before dialing.
                    page.locator('#smartPeerTickets').fill(ticket)
                    page.locator('[data-starter="chat-small"]').click()
                    expect(page.locator('#smartStatus')).to_contain_text('does not match pinned starter',timeout=15000)
                    expect(page.locator('#smartPeerTickets')).to_have_value('')
                    assert server.checked('/api/p2p')['node_id']=='' and not pulls, 'wrong pin dialed or pulled'
                    assert len(fetches)==1 and fetches[0]['model']=='burncloud-smollm2:135m'
                    # Real stale-preflight conflict: another explicit owner
                    # action wins before the browser POST; the UI must explain
                    # how to recover without retry, inference or peer payload.
                    server.install('burncloud-smollm2:135m',args.chat,base['CHAT_SHA'])
                    before_race=server.checked('/api/p2p')
                    before_race_fetches=len(fetches)
                    before_race_inference=len(inference_calls)
                    race_on_fetch[0]=True
                    page.locator('#smartPeerTickets').fill(ticket)
                    page.locator('[data-starter="embedding-small"]').click()
                    expect(page.locator('#smartStatus')).to_contain_text('Pause sharing and wait for closure',timeout=90000)
                    expect(page.locator('#smartPeerTickets')).to_have_value('')
                    assert not race_on_fetch[0] and len(fetches)==before_race_fetches+1
                    assert fetch_statuses[-1]==409
                    assert len(inference_calls)==before_race_inference and not pulls
                    after_race=server.checked('/api/p2p')
                    assert all(after_race[k]==before_race[k] for k in ('node_id','uploaded','downloaded','shares'))
                    assert server.checked('/api/worker/consent')['accepting_shared_work']
                    assert not any(m['name']=='burncloud-minilm:latest' for m in server.checked('/api/tags')['models'])
                    paused=server.checked('/api/worker/consent',{'accepting_shared_work':False})
                    assert not paused['accepting_shared_work'] and paused['local_deployment_jobs']==0
                    page.locator('#smartRefresh').click()
                    expect(page.locator('#smartRefresh')).to_be_enabled(timeout=15000)
                    expect(page.locator('[data-starter="embedding-small"]')).to_be_enabled(timeout=15000)
                    # Exact cold P2P -> independent verify -> actual 384-dimension smoke.
                    old_owner=server.checked('/api/worker/consent')
                    assert not old_owner['accepting_shared_work'] and old_owner['local_deployment_jobs']==0
                    page.locator('#smartPeerTickets').fill(ticket)
                    page.locator('[data-starter="embedding-small"]').click()
                    deadline=time.monotonic()+8
                    active=None
                    while time.monotonic()<deadline:
                        observed=server.checked('/api/worker/consent')
                        if observed['local_deployment_jobs']>0:
                            active=observed
                            break
                        # The actual fetch is intercepted by ctx.route. A blocking
                        # Python sleep does not dispatch the synchronous Playwright
                        # callbacks, so it can starve the request we are measuring.
                        # Keep dispatching browser events between independent API reads.
                        page.wait_for_timeout(100)
                    assert active and not active['accepting_shared_work'], 'no actual local starter transfer observed'
                    assert active['owner_activation_guard']['revision']!=old_owner['owner_activation_guard']['revision']
                    admitted_before=server.checked('/api/admission')['state']['accepted']
                    denied,reply=server.request('/api/worker/consent',{'accepting_shared_work':True,
                        'expected_owner_guard':active['owner_activation_guard'],'lease_seconds':60})
                    assert denied==409 and reply.get('error',{}).get('code')=='local_deployment_active'
                    assert server.checked('/api/admission')['state']['accepted']==admitted_before
                    assert not server.checked('/api/worker/consent')['accepting_shared_work']
                    expect(page.locator('#smartStatus')).to_contain_text('Real inference passed',timeout=90000)
                    completed_owner=server.checked('/api/worker/consent')
                    assert completed_owner['local_deployment_jobs']==0 and not completed_owner['accepting_shared_work']
                    stale,_=server.request('/api/worker/consent',{'accepting_shared_work':True,
                        'expected_owner_guard':old_owner['owner_activation_guard'],'lease_seconds':60})
                    assert stale==409
                    expect(page.locator('#smartPeerTickets')).to_have_value('')
                    expect(page.locator('#smartStatus')).to_contain_text('Verified P2P received')
                    expect(page.locator('#smartStatus')).to_contain_text('Origin 0 B')
                    expect(page.locator('#smartStatus')).to_contain_text('This deployment elapsed')
                    cold_capture=Path(root)/'smart-p2p-first-answer.png'
                    page.screenshot(path=str(cold_capture),animations='disabled')
                    final=server.checked('/api/p2p')['last']
                    size=args.embed.stat().st_size
                    assert final['status']=='success' and final['model']=='burncloud-minilm:latest'
                    assert final['peer_bytes']==size and final['origin_bytes']==final['reused_bytes']==0
                    assert len(fetches)==3 and fetches[2]=={'starter_profile':'embedding-small','model':'burncloud-minilm:latest',
                        'expected_digest':'sha256:'+base['EMBED_SHA'],'expected_bytes':size,'replace':False,'stream':True}
                    server.verify('burncloud-minilm:latest',base['EMBED_SHA'])
                    # Explicit actual owner activation after transfer, then
                    # refuse a fresh starter request without changing data.
                    fresh=server.checked('/api/worker/consent')
                    opened=server.checked('/api/worker/consent',{'accepting_shared_work':True,
                        'expected_owner_guard':fresh['owner_activation_guard'],'lease_seconds':60})
                    assert opened['accepting_shared_work'] and opened['ready']
                    before_conflict=server.checked('/api/p2p')
                    status,blocked=server.request('/api/p2p/fetch',{'model':'burncloud-minilm:latest',
                        'starter_profile':'embedding-small','expected_digest':'sha256:'+base['EMBED_SHA'],
                        'expected_bytes':size,'replace':False,'stream':False,'tickets':[ticket]})
                    assert status==409 and blocked['code']=='shared_activation_or_intake_active'
                    after_conflict=server.checked('/api/p2p')
                    assert all(after_conflict[k]==before_conflict[k] for k in ('node_id','uploaded','downloaded','shares'))
                    assert server.checked('/api/worker/consent')['accepting_shared_work']
                    # A warm cached starter's actual preload/smoke also
                    # cannot run behind an already-consented shared Worker.
                    # Ordinary local inference is still a separate path.
                    before_smoke=server.checked('/api/admission')['state']['accepted']
                    smoke_status,smoke_blocked=server.request('/api/generate',{'model':'burncloud-smollm2:135m',
                        'starter_profile':'chat-small','expected_digest':'sha256:'+base['CHAT_SHA'],
                        'stream':False,'prompt':'','keep_alive':'5m','options':{'num_gpu':0,'num_ctx':2048}})
                    assert smoke_status==409 and smoke_blocked['code']=='shared_activation_or_intake_active'
                    assert server.checked('/api/admission')['state']['accepted']==before_smoke
                    assert server.checked('/api/worker/consent')['accepting_shared_work']
                    paused=server.checked('/api/worker/consent',{'accepting_shared_work':False})
                    assert not paused['accepting_shared_work'] and paused['local_deployment_jobs']==0
                    source.checked('/api/p2p/unshare',{'model':'owned-starter'})
                    shared=False
                    assert source.checked('/api/p2p')['shares']==[]
                    ticket=None
                    # The second deployment reuses both verified local aliases without a source.
                    page.locator('#smartRefresh').click()
                    for kind,model,digest in (
                        ('chat-small','burncloud-smollm2:135m',base['CHAT_SHA']),
                        ('embedding-small','burncloud-minilm:latest',base['EMBED_SHA']),
                    ):
                        expect(page.locator(f'[data-starter="{kind}"]')).to_be_enabled(timeout=15000)
                        page.locator(f'[data-starter="{kind}"]').click()
                        expect(page.locator('#smartStatus')).to_contain_text('Real inference passed',timeout=90000)
                        expect(page.locator('#smartStatus')).to_contain_text('Verified local weights · no download')
                        expect(page.locator('#model')).to_have_value(model,timeout=15000)
                        assert any(m['name']==model and m['digest']==digest
                                   for m in server.checked('/api/ps')['models'])
                        server.verify(model,digest)
                        print(kind+' actual UI smart-deploy PASS',flush=True)
                    assert len(fetches)==3 and not errors and not external and not pulls,'unexpected browser error, extra transfer, registry pull or external request'
                    assert page.locator('#smartPeerTickets').input_value()==''
                    with tempfile.TemporaryDirectory(dir=args.evidence_dir.parent,prefix='.smart-ui-') as tmp:
                        out=Path(tmp)/'evidence';out.mkdir()
                        png=out/'smart-deploy.png'
                        page.screenshot(path=str(png),animations='disabled')
                        p2p_png=out/'smart-p2p-first-answer.png'
                        p2p_png.write_bytes(cold_capture.read_bytes())
                        preflight_png=out/'smart-deploy-preflight.png'
                        preflight_png.write_bytes(preflight_capture.read_bytes())
                        report={'result':'pass','candidate':{k:identity[k] for k in ('source_sha','ci_run_id','version','archive_sha256','binary_sha256')},
                                'screenshot_sha256':hashlib.sha256(png.read_bytes()).hexdigest(),
                                'p2p_entry_screenshot_sha256':hashlib.sha256(p2p_png.read_bytes()).hexdigest(),
                                'preflight_screenshot_sha256':hashlib.sha256(preflight_png.read_bytes()).hexdigest(),
                                'cancel_before_download':cancel_receipt,
                                'preflight_full_pin_visible_desktop_and_mobile':True,
                                'browser_version':browser.version,'viewport':page.viewport_size,
                                'checks':['read-only exact local deployment plan including size, cache, disk, notice, commercial-price boundary and sharing status','owner cancellation with actual available source before any fetch, inference or upload','wrong alias refused, not loaded or overwritten','missing source refused before endpoint or pull','wrong independent model pin refused before dial','cold exact peer-only embedding followed by real smoke, grant revoked','pinned text and embedding local reuse','no external browser request or registry pull'],
                                'starter_shared_exclusion':{'stale_preflight_browser_conflict_http':409,'stale_preflight_browser_conflict_actionable_no_retry_or_payload':True,
                                    'active_transfer_observed':True,'fresh_activation_during_transfer_http':denied,
                                    'no_new_admission_during_refusal':True,'old_guard_http':stale,'explicit_after_transfer_ready':True,
                                    'starter_during_active_share_http':status,'warm_starter_preload_during_active_share_http':smoke_status,
                                    'warm_starter_preload_refused_without_admission':True,'zero_new_payload_during_refusal':True,'shared_intake_closed_after_pause':True},
                                'peer_acquisition':{'verified_bytes':size,'origin_bytes':0,'reused_bytes':0,'source_revoked':True,'exact_sha256':base['EMBED_SHA']},
                                'scope':'actual same-host direct P2P and Chromium CPU smart deployment; no WAN, physical GPU or production' }
                        (out/'smart-ui-evidence.json').write_text(json.dumps(report,indent=2)+'\n')
                        out.rename(args.evidence_dir)
                except Exception as e:
                    # Emit only the failing static source line, not exception
                    # text, browser request data, DOM contents or test tickets.
                    import traceback
                    frames = traceback.extract_tb(e.__traceback__)
                    lines = [str(f.lineno) for f in frames if Path(f.filename).resolve() == Path(__file__).resolve()]
                    raise RuntimeError('smart UI acceptance failed: '+type(e).__name__+' at test line '+(','.join(lines) or 'unknown')) from None
                finally:
                    browser.close()
        finally:
            ticket=None
            if shared:
                try: source.checked('/api/p2p/unshare',{'model':'owned-starter'})
                except Exception: pass
            source.stop()
            server.stop()

if __name__=='__main__':
    main()
