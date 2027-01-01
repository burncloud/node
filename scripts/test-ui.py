#!/usr/bin/env python3
"""Exercise the actual compiled offline UI with pinned real GGUFs and Chromium.

Developer/CI test only. Requires Python 3.11+, Playwright and a Chromium/Chrome
executable. Uses a fresh loopback server, isolated model store and browser
profile. No model weights or browser tools are needed by the packaged runtime.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import struct
import tempfile
import time
import urllib.request

from playwright.sync_api import expect, sync_playwright

CHAT_SHA = 'f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57'
EMBED_SHA = '797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662'


def file_sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def api(base, path):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(base + path, timeout=10) as response:
        return json.load(response)


def waitflag(page, selector, visible=True, timeout=90000):
    page.locator(selector).wait_for(state='visible' if visible else 'hidden', timeout=timeout)


def test(args, base, runtime, capture_dir=None):
    checks = []
    captures = []

    def capture(page, name):
        if capture_dir is None:
            return
        path = capture_dir / name
        page.screenshot(path=str(path), animations='disabled')
        captures.append({'file': name, 'sha256': file_sha(path),
                         'viewport': page.viewport_size,
                         'captured_at': datetime.now(timezone.utc).isoformat()})

    def passed(name):
        checks.append(name)
        print(name + ': PASS', flush=True)

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=str(args.browser), headless=True,
                                              args=['--disable-dev-shm-usage'])
        try:
            ctx = browser.new_context(viewport={'width': 1280, 'height': 800},
                                      locale='en-US', color_scheme='light')
            errors, external, mutations, inference_posts = [], [], [], []
            guard_inference = [False]

            def local_only(route):
                if route.request.url.startswith(base + '/'):
                    path = route.request.url[len(base):]
                    if route.request.method != 'GET':
                        mutations.append(path)
                    if route.request.method == 'POST' and path in ('/api/chat', '/api/generate', '/api/embed'):
                        inference_posts.append(path)
                        if guard_inference[0]:
                            route.abort()
                            return
                    route.continue_()
                else:
                    external.append(route.request.url)
                    route.abort()

            ctx.route('**/*', local_only)
            page = ctx.new_page()
            page.on('pageerror', lambda e: errors.append(str(e)))
            page.goto(base + '/ui', wait_until='networkidle')
            expect(page).to_have_title('BurnCloud Node')
            waitflag(page, '#openImport')
            if page.locator('html').get_attribute('lang') != 'en':
                page.locator('#lang').click()
            expect(page.locator('html')).to_have_attribute('lang', 'en')
            passed('clean offline UI opens')
            expect(page.locator('#openDeployment')).to_be_visible()
            expect(page.locator('#openDeployment')).to_have_text('Check hardware & deployment')
            expect(page.locator('#setupStatus')).to_contain_text('No automatic download, launch or sharing')
            page.set_viewport_size({'width': 390, 'height': 844})
            expect(page.locator('#openDeployment')).to_be_visible()
            assert page.locator('#setupEntry').evaluate('(el) => el.getBoundingClientRect().right <= innerWidth && el.scrollWidth <= el.clientWidth + 1')
            before = len(mutations)
            page.locator('#openDeployment').click()
            expect(page.locator('#manager')).to_be_visible()
            expect(page.locator('#smartHardware')).to_contain_text('Observed RAM free', timeout=15000)
            expect(page.locator('#enginePlanState')).to_contain_text('no download or launch')
            assert len(mutations) == before, 'first-launch deployment entry performed a mutating request'
            page.locator('#manager > header .close').click()
            waitflag(page, '#manager', False)
            page.set_viewport_size({'width': 1280, 'height': 800})
            expect(page.locator('#openImport')).to_be_visible()
            passed('direct cold first-launch entry reaches read-only actual hardware preflight at mobile width')

            def choose_model(path, name, pin):
                page.locator('#openImport').click()
                page.locator('#importFile').set_input_files(str(path))
                page.locator('#importName').fill(name)
                page.locator('#importSha').fill(pin)

            choose_model(args.chat, 'ui-chat', '0' * 64)
            page.locator('#startImport').click()
            expect(page.locator('#importStatus')).to_contain_text('Import failed', timeout=90000)
            assert api(base, '/api/tags')['models'] == [], 'bad hash created a model'
            passed('wrong SHA rejected, no model created')
            page.locator('#importSha').fill(CHAT_SHA)
            page.locator('#warmAfterImport').check()
            page.locator('#startImport').click()
            waitflag(page, '#importDialog', False)
            expect(page.locator('#model')).to_have_value('ui-chat:latest', timeout=90000)
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                if any(m['name'] == 'ui-chat:latest' and m['digest'] == CHAT_SHA
                       for m in api(base, '/api/ps')['models']):
                    break
                page.wait_for_timeout(200)
            else:
                raise AssertionError('warm import not confirmed; ' + page.locator('#deployStatus').text_content())
            assert api(base, '/api/tags')['models'][0]['digest'] == CHAT_SHA
            passed('browser upload, pin, actual model residency')
            actual_tags = api(base, '/api/tags')
            assert actual_tags['inference'] is True
            tags_url = base + '/api/tags'
            before_inference = len(inference_posts)
            guard_inference[0] = True
            for no_inference in ({**actual_tags, 'inference': False, 'engine': None},
                                 {k: v for k, v in actual_tags.items() if k != 'inference'}):
                page.route(tags_url, lambda route: route.fulfill(json=no_inference))
                page.evaluate("() => refresh()")
                expect(page.locator('#setupEntry')).to_be_visible()
                expect(page.locator('#setupStatus')).to_contain_text('No automatic download')
                expect(page.locator('#intro')).to_contain_text('No inference engine is ready')
                expect(page.locator('#composer')).to_be_hidden()
                expect(page.locator('#send')).to_be_disabled()
                expect(page.locator('#openImport')).to_be_visible()
                expect(page.locator('#model')).to_have_value('ui-chat:latest')
                page.evaluate("() => { document.getElementById('prompt').value='must not send'; return send(false); }")
                assert len(inference_posts) == before_inference, 'cached model caused a request without an explicit ready backend'
                page.unroute(tags_url)
            page.evaluate("() => refresh()")
            expect(page.locator('#composer')).to_be_visible()
            page.route(tags_url, lambda route: route.abort())
            page.evaluate("() => refresh()")
            expect(page.locator('#statusText')).to_contain_text('Local server offline')
            expect(page.locator('#composer')).to_be_hidden()
            expect(page.locator('#send')).to_be_disabled()
            expect(page.locator('#openDeployment')).to_have_text('Retry local connection')
            expect(page.locator('#openImport')).to_be_hidden()
            page.evaluate("() => send(false)")
            assert len(inference_posts) == before_inference, 'stale selected model generated while offline'
            page.unroute(tags_url)
            page.locator('#openDeployment').click()
            expect(page.locator('#statusText')).to_contain_text('Local server connected')
            expect(page.locator('#composer')).to_be_visible()
            expect(page.locator('#model')).to_have_value('ui-chat:latest')
            expect(page.locator('#openDeployment')).to_be_hidden()
            page.locator('#prompt').fill('')
            passed('cached model cannot infer while backend unavailable, unknown or offline; actual CPU readiness recovers')
            guard_inference[0] = False

            page.locator('#tune').click()
            page.locator('#temperature').fill('0')
            page.locator('#num_predict').fill('12')
            page.locator('#settings button.primary').click()
            waitflag(page, '#preferences', False)
            prompt = 'What is the capital of France?'
            page.locator('#prompt').fill(prompt)
            page.locator('#send').click()
            waitflag(page, '#thread .answer .tools')
            assert page.locator('#alert').is_hidden()
            history = page.evaluate("JSON.parse(localStorage.getItem('burncloud.node.history'))")
            content = history[0]['messages'][-1]['content']
            assert history[0]['messages'][-1]['role'] == 'assistant' and content.strip()
            passed('real streamed text and local history')
            capture(page, 'chat.png')
            page.reload(wait_until='networkidle')
            expect(page.locator('#history')).to_contain_text(prompt)
            page.locator('#history button').first.click()
            expect(page.locator('#thread .answer')).to_contain_text(content)
            passed('reload and history recovery')

            page.locator('#theme').click()
            expect(page.locator('html')).to_have_class(re.compile(r'\bdark\b'))
            page.locator('#lang').click()
            expect(page.locator('html')).to_have_attribute('lang', 'zh-CN')
            page.reload(wait_until='networkidle')
            expect(page.locator('html')).to_have_attribute('lang', 'zh-CN')
            expect(page.locator('html')).to_have_class(re.compile(r'\bdark\b'))
            page.locator('#lang').click()
            passed('language and theme persistence')

            page.locator('#manage').click()
            expect(page.locator('[data-engine-backend="cpu"]')).to_be_visible(timeout=15000)
            expect(page.locator('#enginePlanState')).to_contain_text('no download or launch')
            expect(page.locator('[data-engine-backend="cpu"]')).to_contain_text('Current verified external engine')
            expect(page.locator('[data-engine-backend="cpu"] button')).to_have_count(0)
            page.locator('[data-engine-backend="cpu"] summary').click()
            expect(page.locator('[data-engine-backend="cpu"] code')).to_be_visible()
            passed('official engine package plan read-only; current CPU identity and SHA visible')
            page.locator('#enginePlan').scroll_into_view_if_needed()
            capture(page, 'engine-plan.png')
            invalid_plan = api(base, '/api/recommendations')
            invalid_plan['official_engine_plan']['choices'][0]['archives'][0]['sha256'] = 'not-a-pin'
            plan_url = base + '/api/recommendations'
            page.route(plan_url, lambda route: route.fulfill(json=invalid_plan))
            page.locator('#smartRefresh').click()
            expect(page.locator('#enginePlanState')).to_contain_text('commands withheld')
            expect(page.locator('#enginePlanRows button')).to_have_count(0)
            page.unroute(plan_url)
            page.locator('#smartRefresh').click()
            expect(page.locator('[data-engine-backend="cpu"]')).to_contain_text('Current verified external engine')
            passed('invalid engine plan fails closed and actual local plan recovers')
            # The complete cold budget is an advisory for all three files;
            # this synthetic plan proves the browser recomputes shared-volume
            # sums and cannot show sufficient from disjoint standalone checks.
            count = page.evaluate('''() => {
                const archive=657188129,model=starterPins['qwen3-4b'].bytes;
                const req=[2*archive+100,500,model+16*1024*1024+33*Math.ceil(model/(1024*1024))];
                const total=req.reduce((a,n)=>a+n,0),choice={backend:'cuda13',archive_bytes:archive};
                const v={schema:1,profile:'qwen3-4b',backend:'cuda13',payload_bytes:archive+model,
                    status:'cold-combined-insufficient',cold_total_required_bytes:total,space_is_snapshot:true,
                    cache_credit_bytes:0,grouping_basis:'local-volume-serial',
                    legs:['engine-cache','engine-install','model-cache'].map((role,i)=>(
                        {role,group:0,required_bytes:req[i],available_bytes:total-1,group_required_bytes:total}))};
                const view=el('div','');
                showFixedCudaColdSpace({choices:[choice],fixed_cuda_cold_space:v},view);
                if(view.firstElementChild.dataset.fixedCudaColdSpace!=='cold-combined-insufficient'||
                    !view.textContent.includes('Insufficient space for complete cold deployment'))throw Error('combined shortage not shown');
                let n=1;
                for(const leg of v.legs)leg.available_bytes=total;
                v.status='cold-combined-capacity-observed';view.replaceChildren();
                showFixedCudaColdSpace({choices:[choice],fixed_cuda_cold_space:v},view);
                if(view.firstElementChild.dataset.fixedCudaColdSpace!=='cold-combined-capacity-observed')throw Error('combined capacity not shown');n++;
                v.legs[1].group_required_bytes-=1;view.replaceChildren();
                showFixedCudaColdSpace({choices:[choice],fixed_cuda_cold_space:v},view);
                if(view.firstElementChild.dataset.fixedCudaColdSpace!=='unavailable')throw Error('inconsistent group sum accepted');n++;
                return n;
            }''')
            assert count==3 and api(base, '/api/engine/install')['phase']=='idle'
            cuda_hardware_controls=page.evaluate('''() => {
                const v={schema:1,profile:'qwen3-4b',backend:'cuda13',status:'cold-hardware-estimate-observed',
                    device_reason:'cuda-candidate-observed',driver_branch_minimum:620,available_gpu_bytes:6*1024**3,required_gpu_bytes:6*1024**3,
                    available_host_bytes:4*1024**3,required_host_bytes:4*1024**3,actual_gpu_execution_verified:false,observation_is_snapshot:true};
                const view=el('div','');showFixedCudaColdHardware(view,v);
                if(view.dataset.fixedCudaColdHardware!=='cold-hardware-estimate-observed'||!view.textContent.includes('real full-GPU inference still required'))throw Error('hardware estimate not shown');
                let n=1;
                for(const reason of Object.keys(cudaDeviceReasons).filter(r=>r!=='cuda-candidate-observed')){
                    const bad={...v,device_reason:reason,status:'cold-hardware-ineligible-or-unobserved'};view.replaceChildren();showFixedCudaColdHardware(view,bad);
                    if(view.dataset.fixedCudaColdHardware!==bad.status||!view.textContent.includes('do not begin full cold deployment'))throw Error('reason missing');n++;
                }
                for(const bad of [{...v,available_gpu_bytes:6*1024**3-1},{...v,available_host_bytes:null},{...v,actual_gpu_execution_verified:true},{...v,device_reason:'untrusted'}]){
                    view.replaceChildren();showFixedCudaColdHardware(view,bad);
                    if(view.dataset.fixedCudaColdHardware!=='unavailable')throw Error('inconsistent preflight accepted');n++;
                }
                if(enginePreflightAllows({backend:'cuda13',local_preflight:{device:'cuda-candidate-observed',device_reason:'driver-branch-below-required',storage:{status:'cold-capacity-observed',cache_required_if_cold:1,install_required:1,cache_available:2,install_available:2,same_capacity_group:true,space_is_snapshot:true}}}))throw Error('inconsistent device allowed');n++;
                return n;
            }''')
            assert cuda_hardware_controls==16
            passed('fixed CUDA cold hardware preflight displays specific refusal without claiming GPU readiness')
            blocked_registration=page.evaluate('''() => {
                const old=[engineSourceBusy,engineInstallBusy,engineInstallPhase,engineRegistrationObserved];let n=0;
                try {
                    engineSourceBusy=false;engineInstallBusy=false;engineRegistrationObserved=false;
                    for(const phase of ['unknown','acquiring','cancelling','finalizing']){
                        engineInstallPhase=phase;if(!sourceRegistrationBlocked())throw Error('active install source rotation permitted');n++;
                    }
                    engineInstallPhase='idle';if(sourceRegistrationBlocked())throw Error('idle source registration refused');n++;
                    engineInstallBusy=true;if(!sourceRegistrationBlocked())throw Error('pending install source rotation permitted');n++;
                    engineInstallBusy=false;engineSourceBusy=true;if(!sourceRegistrationBlocked())throw Error('competing source registration permitted');n++;
                    engineSourceBusy=false;engineRegistrationObserved=true;if(!sourceRegistrationBlocked())throw Error('other tab registration permitted');n++;
                    return n;
                } finally {[engineSourceBusy,engineInstallBusy,engineInstallPhase,engineRegistrationObserved]=old;}
            }''')
            assert blocked_registration==8
            passed('source registration and installation controls are mutually exclusive while active')
            # A terminal receipt carries its own transfer accounting; the
            # network-wide 'last' is allowed to represent another request.
            binding_controls=page.evaluate('''() => {
                const p={model:'fixture:latest',sha256:'a'.repeat(64),bytes:100},task='b'.repeat(64);
                const receipt={status:'success',independent_pin_verified:true,digest:'sha256:'+p.sha256,bytes:100,
                    local_resource_task_id:task,transfer_accounting:{schema:1,model:p.model,digest:'sha256:'+p.sha256,total:100,
                    completed:100,local_resource_task_id:task,peer_bytes:70,reused_bytes:30,origin_bytes:0,elapsed_ms:1000,speed_bps:70}};
                if(!starterTransferProof(receipt,p,task))throw Error('exact owned receipt refused');
                let n=1;
                const check=(mutate)=>{const copy=structuredClone(receipt);mutate(copy);if(starterTransferProof(copy,p,task))throw Error('bad owned receipt accepted');n++;};
                check(v=>delete v.transfer_accounting);check(v=>v.transfer_accounting.local_resource_task_id='c'.repeat(64));
                check(v=>v.local_resource_task_id='c'.repeat(64));check(v=>v.transfer_accounting.origin_bytes=1);
                check(v=>v.transfer_accounting.peer_bytes=71);check(v=>v.transfer_accounting.model='foreign:latest');
                check(v=>v.transfer_accounting.sources=[]);check(v=>v.transfer_accounting.elapsed_ms=null);
                if(starterTransferProof({last:receipt.transfer_accounting},p,task)||starterTransferProof(receipt,p,null))throw Error('global or missing binding accepted');n+=2;
                return n;
            }''')
            assert binding_controls==11
            passed('per-request terminal P2P accounting binds pin, source bytes and task without global last')
            passed('combined fixed three-resource cold budget shared-volume shortage and invalid plan; no transfer')
            # Exercise explicit browser registration without real private
            # tickets, source mutation or network: this isolated test service
            # has P2P disabled. Plan presentation is synthetic, API denial real.
            registration_plan = api(base, '/api/recommendations')
            registration_plan['official_engine_plan']['running_backend'] = None
            for choice in registration_plan['official_engine_plan']['choices']:
                choice.update(source_registration_allowed=True, source_registered=False,
                              source_registry_invalid=False)
            page.route(plan_url, lambda route: route.fulfill(json=registration_plan))
            page.locator('#smartRefresh').click()
            row = page.locator('[data-engine-backend="cpu"]')
            registration = row.locator('[data-engine-register="cpu"]')
            row.locator('details').last.locator('summary').click()
            expect(registration).to_be_visible()
            dummy = 'synthetic-private-ticket-not-a-real-grant'
            field = row.locator('[data-engine-ticket="cpu"]')
            field.fill(dummy)
            page.once('dialog', lambda dialog: dialog.accept())
            with page.expect_response(lambda response: response.url == base + '/api/engine/source-register') as response:
                registration.click()
            assert response.value.status == 400, 'disabled P2P allowed source persistence'
            expect(field).to_have_value('')
            expect(row).to_contain_text('Registration refused or uncertain')
            assert dummy not in page.evaluate('JSON.stringify(localStorage)')
            page.unroute(plan_url)
            page.locator('#smartRefresh').click()
            expect(row).to_contain_text('Current verified external engine')
            expect(row.locator('[data-engine-register]')).to_have_count(0)
            passed('explicit private engine source UI, real disabled-mode refusal, cleared transient credential')

            # A synthetic registered plan exposes the install control; the
            # actual disabled-P2P service must reject the mutation.
            install_plan = api(base, '/api/recommendations')
            install_plan['official_engine_plan']['running_backend'] = None
            for choice in install_plan['official_engine_plan']['choices']:
                choice.update(source_registration_allowed=True, source_registered=True,
                              source_registry_invalid=False, source_generation=1,
                              install_peer_policy='direct')
            preflight = install_plan['official_engine_plan']['choices'][0]['local_preflight']
            assert preflight['device'] == 'cpu-package'
            assert preflight['storage']['status'] == 'existing-install-unverified'
            # Browser proof for a synthetic insufficient-space observation.
            # It must disable the explicit action even with a registered source.
            blocked_plan=json.loads(json.dumps(install_plan))
            blocked_plan['official_engine_plan']['choices'][0]['local_preflight']['storage']={
                'status':'insufficient','cache_required_if_cold':100,'install_required':100,
                'cache_available':1,'install_available':1,'same_capacity_group':True,'space_is_snapshot':True}
            page.route(plan_url, lambda route: route.fulfill(json=blocked_plan))
            page.locator('#smartRefresh').click()
            install_button = row.locator('[data-engine-install="cpu"]')
            expect(install_button).to_be_disabled()
            expect(row).to_contain_text('Insufficient space; download will not start.')
            assert api(base, '/api/engine/install')['phase'] == 'idle'
            page.unroute(plan_url)
            page.route(plan_url, lambda route: route.fulfill(json=install_plan))
            page.locator('#smartRefresh').click()
            expect(install_button).to_be_enabled()
            expect(install_button).to_be_visible()
            page.once('dialog', lambda dialog: dialog.dismiss())
            install_button.click()
            expect(install_button).to_be_enabled()
            page.once('dialog', lambda dialog: dialog.accept())
            with page.expect_response(lambda response: response.url == base + '/api/engine/install' and response.request.method == 'POST') as response:
                install_button.click()
            assert response.value.status == 400, 'disabled P2P allowed engine install'
            assert api(base, '/api/engine/install')['phase'] == 'idle'
            page.unroute(plan_url)
            page.locator('#smartRefresh').click()
            expect(row).to_contain_text('Current verified external engine')
            expect(row.locator('[data-engine-install]')).to_have_count(0)
            passed('explicit graphical installation action refused by disabled P2P, no job or launch')

            # Synthetic plan exposes the preference control, but the real
            # explicit CPU engine configuration must refuse persistence.
            selection_plan = api(base, '/api/recommendations')
            selection_plan['official_engine_plan']['startup_selection_allowed'] = True
            for choice in selection_plan['official_engine_plan']['choices']:
                choice['startup_installed_candidate'] = True
            page.route(plan_url, lambda route: route.fulfill(json=selection_plan))
            page.locator('#smartRefresh').click()
            button = row.locator('[data-engine-startup="cpu"]')
            expect(button).to_be_visible()
            page.once('dialog', lambda dialog: dialog.accept())
            with page.expect_response(lambda response: response.url == base + '/api/engine/startup-select') as response:
                button.click()
            assert response.value.status == 400, 'explicit owner configuration allowed startup preference mutation'
            page.unroute(plan_url)
            page.locator('#smartRefresh').click()
            expect(row.locator('[data-engine-startup]')).to_have_count(0)
            passed('explicit graphical next-start selection refused by owner configuration')

            choose_model(args.embed, 'ui-embed', EMBED_SHA)
            page.locator('#startImport').click()
            waitflag(page, '#importDialog', False)
            expect(page.locator('#installed')).to_contain_text('ui-embed:latest', timeout=60000)
            assert any(m['name'] == 'ui-embed:latest' and m['digest'] == EMBED_SHA
                       for m in api(base, '/api/tags')['models'])
            page.locator('#manager .close').click()
            page.locator('#newChat').click()
            page.locator('#model').select_option('ui-embed:latest')
            waitflag(page, '#vectorLabel')
            page.locator('#prompt').fill('hello world')
            page.locator('#send').click()
            waitflag(page, '#thread .answer .tools')
            expect(page.locator('#thread .answer')).to_contain_text('384 dimensions')
            history = page.evaluate("JSON.parse(localStorage.getItem('burncloud.node.history'))")
            vector = json.loads(history[0]['messages'][-1]['content'])
            assert len(vector) == 384 and all(isinstance(x, (int, float)) and math.isfinite(x) for x in vector)
            passed('browser embedding upload and real 384 dimensions')
            capture(page, 'embedding.png')
            # all-MiniLM has a 512-token cap. Each "world" is a known
            # single token, plus CLS/SEP. Do not display a vector for
            # silently shortened text, or persist a fabricated success.
            page.locator('#newChat').click()
            page.locator('#model').select_option('ui-embed:latest')
            page.locator('#prompt').fill(' '.join(['world'] * 520))
            page.locator('#send').click()
            expect(page.locator('#alert')).to_contain_text('Input exceeds context length', timeout=60000)
            history = page.evaluate("JSON.parse(localStorage.getItem('burncloud.node.history'))")
            assert not any(m['role'] == 'assistant' for m in history[0]['messages'])
            page.locator('#prompt').fill('hello world')
            page.locator('#send').click()
            expect(page.locator('#thread .answer')).to_contain_text('384 dimensions', timeout=60000)
            passed('browser rejects overlong embedding without silent truncation and recovers')

            page.locator('#peerMenu').click()
            waitflag(page, '#peerManager')
            expect(page.locator('#peerStatus')).to_contain_text('disabled', ignore_case=True)
            page.locator('#peerManager .close').click()
            passed('offline P2P state surfaced')

            page.set_viewport_size({'width': 390, 'height': 844})
            waitflag(page, '#showSide')
            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
            page.locator('#showSide').click()
            waitflag(page, '#sidebar')
            page.locator('#hideSide').click()
            waitflag(page, '#sidebar', False)
            passed('390px mobile sidebar and no horizontal overflow')
            capture(page, 'mobile-emulated.png')
            assert not errors, errors
            assert not external, 'UI attempted an external web request'
            passed('no uncaught JS errors or attempted external web requests')
            return {
                'result': 'pass', 'runtime': runtime, 'binary_sha256': file_sha(args.binary),
                'browser_version': browser.version, 'model_sha256': {'chat': CHAT_SHA, 'embed': EMBED_SHA},
                'checks': checks, 'screenshots': captures,
                'scope': 'actual offline Chromium; 1280x800 desktop and 390x844 emulated viewport; not iOS Safari, GPU or WAN',
            }
        finally:
            browser.close()


def test_clean_storage_only(args):
    with tempfile.TemporaryDirectory(prefix='burncloud-ui-clean-storage-') as tmp:
        root = Path(tmp)
        home = root / 'home'
        home.mkdir()
        env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': str(home),
               'XDG_CONFIG_HOME': str(root / 'config'), 'XDG_DATA_HOME': str(root / 'data'),
               'XDG_CACHE_HOME': str(root / 'cache'), 'BURNCLOUD_HOST': '127.0.0.1:0',
               'BURNCLOUD_MODELS': str(root / 'models'), 'BURNCLOUD_REGISTRY': 'off',
               'BURNCLOUD_P2P': 'off', 'TOKIO_WORKER_THREADS': '2'}
        if os.name == 'nt':
            env.update({key: os.environ[key] for key in ('SystemRoot', 'WINDIR', 'SystemDrive', 'COMSPEC', 'PATHEXT') if key in os.environ})
            env.update(USERPROFILE=str(home), LOCALAPPDATA=str(home / 'AppData' / 'Local'), APPDATA=str(home / 'AppData' / 'Roaming'))
        log_path = root / 'server.log'
        with log_path.open('wb') as log:
            server = subprocess.Popen([str(args.binary), 'serve'], env=env, cwd=root,
                                      stdin=subprocess.DEVNULL, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    assert server.poll() is None, 'cold Node stopped before listening'
                    match = re.search(r'http://127\.0\.0\.1:[0-9]+', log_path.read_text(errors='replace'))
                    if match:
                        break
                    time.sleep(.1)
                else:
                    raise AssertionError('cold Node did not listen')
                base = match.group()
                tags = api(base, '/api/tags')
                assert tags['inference'] is False and tags['models'] == [] and tags['registry'] is False
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch(executable_path=str(args.browser), headless=True,
                                                          args=['--disable-dev-shm-usage'])
                    try:
                        ctx = browser.new_context(viewport={'width': 390, 'height': 844}, locale='en-US')
                        external, inference_posts, mutations, errors = [], [], [], []
                        def local_guard(route):
                            if not route.request.url.startswith(base + '/'):
                                external.append(True)
                                route.abort()
                                return
                            path = route.request.url[len(base):]
                            if route.request.method != 'GET':
                                mutations.append(path)
                            if route.request.method == 'POST' and path in ('/api/chat', '/api/generate', '/api/embed'):
                                inference_posts.append(path)
                                route.abort()
                                return
                            route.continue_()
                        ctx.route('**/*', local_guard)
                        page = ctx.new_page()
                        page.on('pageerror', lambda e: errors.append(str(e)))
                        page.goto(base + '/ui', wait_until='networkidle')
                        if page.locator('html').get_attribute('lang') != 'en':
                            page.locator('#lang').click()
                        expect(page.locator('#openDeployment')).to_have_text('Check hardware & deployment')
                        expect(page.locator('#composer')).to_be_hidden()
                        expect(page.locator('#intro')).to_contain_text('No inference engine is ready')
                        page.locator('#openDeployment').click()
                        expect(page.locator('#smartHardware')).to_contain_text('Observed RAM free', timeout=15000)
                        expect(page.locator('#enginePlanState')).to_contain_text('no download or launch')
                        assert not mutations and api(base, '/api/p2p')['node_id'] == ''
                        page.locator('#manager > header .close').click()
                        fixture = root / 'synthetic.gguf'
                        raw = b'GGUF' + struct.pack('<IQQQ', 3, 1, 0, 1) + b'x' + struct.pack('<IQIQ', 1, 1, 0, 0)
                        fixture.write_bytes(raw.ljust(68, b'\0'))
                        modelfile = root / 'Modelfile'
                        modelfile.write_text('FROM ' + json.dumps(str(fixture)) + '\n', encoding='utf-8')
                        subprocess.run([str(args.binary), 'create', 'cold-fixture', '-f', str(modelfile)],
                                       env={**env, 'BURNCLOUD_HOST':base}, cwd=root, check=True,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
                        assert api(base, '/api/tags')['inference'] is False
                        page.reload(wait_until='networkidle')
                        expect(page.locator('#model')).to_have_value('cold-fixture:latest')
                        expect(page.locator('#openDeployment')).to_be_visible()
                        expect(page.locator('#openImport')).to_be_visible()
                        expect(page.locator('#composer')).to_be_hidden()
                        page.evaluate("() => { document.getElementById('prompt').value='must not send'; return send(false); }")
                        assert not inference_posts and api(base, '/api/ps')['models'] == []
                        server.terminate()
                        server.wait(timeout=10)
                        page.evaluate("() => refresh()")
                        expect(page.locator('#statusText')).to_contain_text('Local server offline')
                        expect(page.locator('#openDeployment')).to_have_text('Retry local connection')
                        expect(page.locator('#composer')).to_be_hidden()
                        expect(page.locator('#send')).to_be_disabled()
                        assert not inference_posts and not errors and not external
                    finally:
                        browser.close()
            finally:
                if server.poll() is None:
                    server.terminate()
                    try:
                        server.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        server.kill()
                        server.wait()
    return 'actual isolated clean no-engine Node: read-only deployment entry, cached-model inference refused and offline recovery entry'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('binary', 'browser', 'chat', 'embed'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--manifest', type=Path,
                        help='verified release-candidate JSON for screenshot evidence')
    parser.add_argument('--evidence-dir', type=Path,
                        help='new directory to save actual screenshots and manifest-bound report')
    args = parser.parse_args()
    if bool(args.manifest) != bool(args.evidence_dir):
        parser.error('--manifest and --evidence-dir must be supplied together')
    manifest = None
    for name in ('binary', 'browser', 'chat', 'embed'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    if args.manifest:
        manifest = json.loads(args.manifest.read_text(encoding='utf-8'))
        if (manifest.get('result') != 'bytes-verified' or
                manifest.get('binary_sha256') != file_sha(args.binary) or
                not re.fullmatch(r'[0-9a-f]{40}', str(manifest.get('source_sha'))) or
                not re.fullmatch(r'[0-9a-f]{64}', str(manifest.get('archive_sha256'))) or
                not re.fullmatch(r'[0-9]+', str(manifest.get('ci_run_id')))):
            raise ValueError('candidate manifest identity does not match binary')
        if os.environ.get('GITHUB_SHA') and manifest['source_sha'] != os.environ['GITHUB_SHA']:
            raise ValueError('candidate source differs from CI checkout')
        if os.environ.get('GITHUB_RUN_ID') and manifest['ci_run_id'] != os.environ['GITHUB_RUN_ID']:
            raise ValueError('candidate run differs from CI run')
        args.evidence_dir = args.evidence_dir.absolute()
        if args.evidence_dir.exists() or args.evidence_dir.is_symlink():
            raise ValueError('evidence directory must not already exist')
        args.evidence_dir.parent.mkdir(parents=True, exist_ok=True)
    if file_sha(args.chat) != CHAT_SHA or file_sha(args.embed) != EMBED_SHA:
        raise ValueError('unexpected GGUF fixture bytes')
    cold_check = test_clean_storage_only(args)
    print(cold_check + ': PASS', flush=True)
    with tempfile.TemporaryDirectory(prefix='burncloud-ui-') as tmp:
        root = Path(tmp)
        log_path = root / 'server.log'
        env = {k: v for k, v in os.environ.items()
               if not k.lower().startswith(('burncloud_', 'olama_', 'ollama_'))}
        env.update(BURNCLOUD_HOST='127.0.0.1:0', BURNCLOUD_MODELS=str(root / 'models'),
                   BURNCLOUD_REGISTRY='off', BURNCLOUD_P2P='off',
                   BURNCLOUD_MAX_LOADED_MODELS='2', BURNCLOUD_NUM_THREAD='1', TOKIO_WORKER_THREADS='2')
        if os.environ.get("BURNCLOUD_TEST_OFFICIAL_BUNDLE"):
            env.update(BURNCLOUD_LLAMA_ENGINE_DIR=os.environ["BURNCLOUD_TEST_OFFICIAL_BUNDLE"], BURNCLOUD_LLAMA_BACKEND="cpu")
        with log_path.open('wb') as log:
            server = subprocess.Popen([str(args.binary), 'serve'], env=env, stdin=subprocess.DEVNULL,
                                      stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    assert server.poll() is None, 'server exited before listening'
                    match = re.search(r'http://127\.0\.0\.1:[0-9]+', log_path.read_text(errors='replace'))
                    if match:
                        break
                    time.sleep(.1)
                else:
                    raise RuntimeError('server never listened')
                base = match.group()
                runtime = api(base, '/api/runtime')
                assert runtime['runtime'] == 'burncloud-node' and runtime['inference'] is True
                version = subprocess.check_output([str(args.binary), '--version'], text=True).strip()
                assert version == 'burncloud ' + runtime['version']
                if manifest is None:
                    report = test(args, base, runtime)
                    report['checks'].insert(0, cold_check)
                    print(json.dumps(report, indent=2), flush=True)
                else:
                    assert manifest['version'] == runtime['version']
                    # Stage captures privately on the same filesystem. Publish the
                    # directory only if every existing browser assertion passed.
                    with tempfile.TemporaryDirectory(prefix='.burncloud-ui-evidence-',
                                                     dir=args.evidence_dir.parent) as evidence_temp:
                        capture_dir = Path(evidence_temp) / 'screenshots'
                        capture_dir.mkdir()
                        report = test(args, base, runtime, capture_dir)
                        report['checks'].insert(0, cold_check)
                        assert {item['file'] for item in report['screenshots']} == {
                            'chat.png', 'embedding.png', 'mobile-emulated.png', 'engine-plan.png'}
                        assert report['binary_sha256'] == manifest['binary_sha256']
                        report['candidate'] = {key: manifest[key] for key in (
                            'source_sha', 'ci_run_id', 'version', 'archive_sha256', 'binary_sha256')}
                        report['scope'] += '; synthetic chat and embedding prompts, no GPU, WAN, or handset'
                        (capture_dir / 'ui-evidence.json').write_text(
                            json.dumps(report, indent=2) + '\n', encoding='utf-8')
                        capture_dir.rename(args.evidence_dir)
                        print(json.dumps(report, indent=2), flush=True)
            finally:
                if server.poll() is None:
                    server.terminate()
                    try:
                        server.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        server.kill()
                        server.wait()


if __name__ == '__main__':
    main()
