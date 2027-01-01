#!/usr/bin/env python3
"""Real native Windows CPU browser acceptance; no release, GPU or WAN claim."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import struct
import sys
import tempfile

CHAT_SHA = 'f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57'
EMBED_SHA = '797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662'
CAPTURES = {'chat.png': (1280, 800), 'embedding.png': (1280, 800), 'engine-plan.png': (1280, 800),
            'mobile-emulated.png': (390, 844), 'receive-only.png': (1280, 800),
            'receive-relay-idle.png': (1280, 800)}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def identity(record, source, binary, run_id):
    require(re.fullmatch(r'[0-9a-f]{40}', source) and
            re.fullmatch(r'[0-9a-f]{64}', binary) and
            re.fullmatch(r'[1-9][0-9]*', run_id), 'invalid exact candidate identity')
    require(record.get('source_sha') == source and record.get('binary_sha256') == binary and
            record.get('result') == 'pass' and record.get('os') == 'windows' and
            re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', str(record.get('version'))),
            'native Windows pilot identity mismatch')
    require(all(record.get(key) is True for key in
                ('weights_verified', 'cpu_placement', 'explicit_gpu_rejected',
                 'ui_http', 'disabled_share_refused', 'windows_sharing_refused')) and
            record.get('embedding_dimensions') == 384 and
            type(record.get('chat_tokens')) is int and record['chat_tokens'] > 0,
            'native CPU pilot prerequisites did not pass')
    return {'source_sha': source, 'binary_sha256': binary, 'ci_run_id': run_id,
            'version': record['version'], 'os': 'windows'}


def validate_captures(report, directory):
    rows = report['screenshots']
    require(len(rows) == len(CAPTURES) and {x['file'] for x in rows} == set(CAPTURES),
            'missing or duplicate native UI screenshots')
    # The workflow publishes this whole newly staged capture directory.
    # Reject unreported files or directories before the identity report is added.
    require({p.name for p in directory.iterdir()} == set(CAPTURES),
            'unexpected or missing native UI capture directory members')
    for row in rows:
        path = directory / row['file']
        require(path.is_file() and not path.is_symlink() and sha(path) == row['sha256'],
                'screenshot bytes differ')
        with path.open('rb') as f:
            header = f.read(24)
        require(header[:8] == b'\x89PNG\r\n\x1a\n' and len(header) == 24 and
                header[12:16] == b'IHDR', 'not a PNG screenshot')
        width, height = struct.unpack('>II', header[16:24])
        require((width, height) == CAPTURES[row['file']] and
                row['viewport'] == {'width': width, 'height': height},
                'native UI viewport mismatch')



def receive_startup_ui(a, base, root):
    """Actual ordinary Windows start -> explicit next-start receive -> reset.
    No peer ticket, external request, model fetch, public socket or sharing."""
    from playwright.sync_api import expect, sync_playwright
    root.mkdir()
    server = base['Server'](a.binary, root, 2)
    server.env.pop('BURNCLOUD_P2P', None)
    external, errors, transfers = [], [], []

    def idle_state(enabled):
        state = server.checked('/api/p2p')
        require(state['enabled'] is enabled and state.get('node_id','') == ''
                and not state.get('active') and not state.get('shares')
                and not state.get('peers') and state['relay'] is False,
                'unexpected model receiver side effect')
        if enabled:
            require(state['receive_only'] is True, 'ordinary preference did not select receiver-only')

    def restart():
        server.stop()
        server.start()

    def visit(browser):
        ctx = browser.new_context(viewport={'width':1280,'height':800}, locale='en-US', color_scheme='light')
        def local_only(route):
            if not route.request.url.startswith(server.base+'/'):
                external.append(True);route.abort();return
            if route.request.url in (server.base+'/api/pull',server.base+'/api/p2p/fetch'):
                transfers.append(True);route.abort();return
            route.continue_()
        ctx.route('**/*',local_only)
        page=ctx.new_page()
        page.on('pageerror',lambda _:errors.append(True))
        page.on('dialog',lambda d:d.accept())
        page.goto(server.base+'/ui',wait_until='networkidle')
        if page.locator('html').get_attribute('lang')!='en':
            page.locator('#lang').click()
        page.locator('#manage').click()
        expect(page.locator('#smartReceiveStartup')).to_be_visible(timeout=15000)
        return ctx,page

    try:
        server.start()
        idle_state(False)
        initial=server.checked('/api/p2p/startup')
        require(initial['supported'] and initial['allowed'] and initial['can_enable']
                and initial['selection']=='default', 'ordinary startup preference unavailable')
        with sync_playwright() as pw:
            browser=pw.chromium.launch(executable_path=str(a.browser),headless=True,args=['--disable-dev-shm-usage'])
            try:
                ctx,page=visit(browser)
                try:
                    enable=page.locator('#smartReceiveEnable')
                    expect(enable).to_be_visible(timeout=15000)
                    with page.expect_response(lambda r:r.url==server.base+'/api/p2p/startup' and r.request.method=='POST') as response:
                        enable.click()
                    require(response.value.status==200,'explicit receive preference not saved')
                    expect(page.locator('#smartReceiveStartupStatus')).to_contain_text('direct receive-only')
                    idle_state(False)  # no current service change
                    require(server.checked('/api/p2p/startup')['selection']=='receive-direct','preference not recorded')
                finally:
                    ctx.close()
                restart()
                idle_state(True)
                # An explicit owner off always wins, without erasing preference.
                server.env['BURNCLOUD_P2P']='off'
                restart()
                idle_state(False)
                require(server.checked('/api/p2p/startup')['allowed'] is False,'explicit off not locked')
                del server.env['BURNCLOUD_P2P']
                restart()
                idle_state(True)
                ctx,page=visit(browser)
                try:
                    reset=page.locator('#smartReceiveDefault')
                    expect(reset).to_be_visible(timeout=15000)
                    with page.expect_response(lambda r:r.url==server.base+'/api/p2p/startup' and r.request.method=='POST') as response:
                        reset.click()
                    require(response.value.status==200,'default receive restore failed')
                    expect(page.locator('#smartReceiveStartupStatus')).to_contain_text('off by default')
                    idle_state(True)  # reset only affects next start
                finally:
                    ctx.close()
                restart()
                idle_state(False)
                require(server.checked('/api/p2p/startup')['selection']=='default','default not persisted')
                require(not external and not errors and not transfers, 'unexpected browser/network activity')
                require(not (root/'models/p2p').exists(),'receiver preference created persistent peer state')
            finally:
                browser.close()
    finally:
        server.stop()

def receive_only_ui(a, base, root, capture_dir, mode="receive-direct"):
    """Actual native browser on an explicitly enabled, fresh receiver-only daemon."""
    from playwright.sync_api import expect, sync_playwright
    server = base['Server'](a.binary, root, 2)
    require(mode in ('receive-direct','receive-relay'), 'invalid explicit receive mode')
    relay_allowed = mode == 'receive-relay'
    server.env['BURNCLOUD_P2P'] = mode
    root.mkdir()
    try:
        server.start()
        status = server.checked('/api/p2p')
        require(status.get('enabled') is True and status.get('receive_only') is True and
                status.get('relay') is relay_allowed and status.get('node_id') == '' and
                status.get('shares') == [] and status.get('peers') == [], 'unexpected fresh receiver state')
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=str(a.browser), headless=True,
                                         args=['--disable-dev-shm-usage'])
            try:
                ctx = browser.new_context(viewport={'width':1280,'height':800}, locale='en-US', color_scheme='light')
                external, errors, transfers = [], [], []
                def local_only(route):
                    if route.request.url in (server.base+'/api/pull',server.base+'/api/p2p/fetch'):
                        transfers.append(True);route.abort()
                    elif route.request.url.startswith(server.base + '/'):
                        route.continue_()
                    else:
                        external.append(True)
                        route.abort()
                ctx.route('**/*', local_only)
                page = ctx.new_page()
                page.on('pageerror', lambda _: errors.append(True))
                page.goto(server.base + '/ui', wait_until='networkidle')
                expect(page).to_have_title('BurnCloud Node')
                if page.locator('html').get_attribute('lang') != 'en':
                    page.locator('#lang').click()
                # Cold smart deploy under native receive-only mode must not
                # silently use a model registry or a public developer relay.
                page.on('dialog',lambda d:d.accept())
                page.locator('#manage').click()
                starter=page.locator('[data-starter="embedding-small"]')
                expect(starter).to_be_enabled(timeout=15000)
                if relay_allowed:
                    page.locator('#smartPeerSource summary').click()
                    page.locator('#smartPeerTickets').fill('burncloud1_'+'A'*64)
                starter.click()
                expected=('public development relays are not used' if relay_allowed
                          else 'provide authorized P2P model tickets')
                expect(page.locator('#smartStatus')).to_contain_text(expected,timeout=15000)
                expect(page.locator('#smartPeerTickets')).to_have_value('')
                require(not transfers and server.checked('/api/p2p')['node_id']=='',
                        'cold starter initiated transfer without authorized route')
                page.locator('#manager .close').click()
                page.locator('#peerMenu').click()
                expect(page.locator('#peerStatus')).to_contain_text('Receive only')
                if relay_allowed:
                    expect(page.locator('#peerStatus')).to_contain_text('relay allowed')
                else:
                    expect(page.locator('#peerStatus')).not_to_contain_text('relay allowed')
                expect(page.locator('#peerContent')).to_be_visible()
                expect(page.locator('#receive')).to_be_visible()
                expect(page.locator('#peerFetch')).to_be_visible()
                for sel in ('[data-page="sharing"]','[data-page="sources"]','#saveSources','#sharing','#sources','#privatePanel'):
                    expect(page.locator(sel)).to_be_hidden()
                require(page.locator('#privateIn').input_value() == '' and page.locator('#shareTicket').input_value() == '',
                        'unexpected private input content')
                require(not external and not errors, 'receiver UI requested external data or had JS failure')
                path = capture_dir / ('receive-relay-idle.png' if relay_allowed else 'receive-only.png')
                page.screenshot(path=str(path), animations='disabled')
                row = {'file':path.name, 'sha256':sha(path), 'viewport':page.viewport_size,
                       'captured_at':datetime.now(timezone.utc).isoformat()}
            finally:
                browser.close()
        require(server.checked('/api/p2p')['node_id'] == '', 'UI unexpectedly created a P2P endpoint')
        require(not (root/'models/p2p').exists(), 'UI unexpectedly persisted peer state')
        return row
    finally:
        server.stop()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ('binary', 'browser', 'chat', 'embed', 'pilot-report', 'evidence-dir'):
        p.add_argument('--' + key, required=True, type=Path)
    p.add_argument('--source-sha', required=True)
    p.add_argument('--sha256', required=True)
    p.add_argument('--run-id', required=True)
    a = p.parse_args()
    require(sys.platform == 'win32', 'native Windows host required')
    require(os.environ.get('GITHUB_SHA') == a.source_sha and
            os.environ.get('GITHUB_RUN_ID') == a.run_id, 'exact current CI source/run required')
    for key in ('binary', 'browser', 'chat', 'embed', 'pilot_report'):
        setattr(a, key, getattr(a, key).resolve(strict=True))
    require(a.binary.suffix.lower() == '.exe' and sha(a.binary) == a.sha256,
            'native executable digest differs')
    require(sha(a.chat) == CHAT_SHA and sha(a.embed) == EMBED_SHA, 'fixture digest differs')
    require(a.pilot_report.stat().st_size <= 65536, 'native pilot report too large')
    native = identity(json.loads(a.pilot_report.read_text(encoding='utf-8')),
                      a.source_sha, a.sha256, a.run_id)
    native['pilot_report_sha256'] = sha(a.pilot_report)
    browser_sha = sha(a.browser)
    a.evidence_dir = a.evidence_dir.absolute()
    require(not a.evidence_dir.exists() and not a.evidence_dir.is_symlink(),
            'evidence directory must not exist')
    a.evidence_dir.parent.mkdir(parents=True, exist_ok=True)
    scripts = Path(__file__).resolve().parent
    base = runpy.run_path(str(scripts / 'test-runtime-resilience.py'))
    ui = runpy.run_path(str(scripts / 'test-ui.py'))
    engine_startup = base['engine_startup_diagnostic'](a.binary, a.embed)
    with tempfile.TemporaryDirectory(prefix='.burncloud-win-ui-', dir=a.evidence_dir.parent) as tmp:
        capture_dir = Path(tmp) / 'screenshots'
        capture_dir.mkdir()
        with base['isolated'](a.binary, 8) as (server, runtime):
            require(runtime.get('gpu_offload_supported') is False and
                    runtime.get('version') == native['version'] and
                    server.checked('/api/tags')['models'] == [], 'unexpected native runtime')
            report = ui['test'](a, server.base, runtime, capture_dir)
            require(report.get('result') == 'pass' and report.get('binary_sha256') == a.sha256 and
                    report.get('model_sha256') == {'chat': CHAT_SHA, 'embed': EMBED_SHA},
                    'native browser result identity differs')
            server.verify('ui-chat', CHAT_SHA)
            server.verify('ui-embed', EMBED_SHA)
        receive_startup_ui(a, base, Path(tmp)/'receiver-startup-ui')
        report['checks'].append('ordinary native Windows owner receive preference applies only next start, explicit off wins, reset persists, no peer state or transfer')
        report['screenshots'].append(receive_only_ui(a, base, Path(tmp)/'receiver-ui', capture_dir))
        report['checks'].append('receiver-only UI shows just Receive; cold smart starter without ticket fails before any transfer; no sharing/saved source, endpoint or peer-state creation')
        report['screenshots'].append(receive_only_ui(a, base, Path(tmp)/'receiver-relay-idle-ui', capture_dir, 'receive-relay'))
        report['checks'].append('explicit relay-allowed receiver UI is distinct; smart starter refuses public relay before any transfer; no endpoint or peer-state creation')
        require(sha(a.binary) == a.sha256 and sha(a.browser) == browser_sha and
                sha(a.pilot_report) == native['pilot_report_sha256'],
                'native executable, browser or prerequisite changed')
        validate_captures(report, capture_dir)
        report['engine_startup_diagnostic'] = engine_startup
        report['checks'].append('actual pinned official CPU loader refusal, redacted diagnostic and verified recovery')
        report['native_candidate'] = native
        report['browser_executable_sha256'] = browser_sha
        report['scope'] = ('actual native Windows CPU Chromium browser, isolated loopback service; '
                           '1280x800 desktop and 390x844 emulated viewport; '
                           'not WSL, GPU, actual phone, WAN or production release')
        (capture_dir / 'ui-evidence.json').write_text(
            json.dumps(report, indent=2) + '\n', encoding='utf-8')
        capture_dir.rename(a.evidence_dir)
        print(json.dumps(report, indent=2), flush=True)


if __name__ == '__main__':
    if not __debug__:
        sys.exit('Assertions must be enabled')
    main()
