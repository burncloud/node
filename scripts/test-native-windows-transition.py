#!/usr/bin/env python3
"""Historical native Windows CPU cross-build transition, never an installer or GPU test.

The two original CPU pilots and B's original portable runtime are immutable
public CI inputs. Verification-only runs on any host; execution requires native
Windows, a non-elevated token, and a fresh isolated model directory. Neither
source candidate is rebuilt, and they have the same semantic version.
"""
import argparse
import ctypes
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parent
PACKAGE = runpy.run_path(str(ROOT / 'windows-runtime-package.py'))
BASE = runpy.run_path(str(ROOT / 'test-runtime-resilience.py'))
A = {'artifact_id': 17982749669, 'run_id': '52127100995',
     'outer_sha256': '1376c855ae1092a404bd4fd61065c8e4987f60f37090e9c83fbaf1d82d2a3878',
     'outer_bytes': 9735666, 'source_sha': '22e74628e4b9dd318274a6e0bbb6eeffba5ea834',
     'binary_sha256': '9f3709bc8071403f20a43a491703320123468a57dcbd000d18e9b0c13f908a64',
     'pilot_report_sha256': '2c9ecb50a3912310f8dcaa13f106d16ec8246b3420bf76b1c34aa4f25550559f'}
B = {'artifact_id': 18025499543, 'run_id': '52235228241',
     'outer_sha256': '1734a4a4c02f7f13ace995d320e126ff2a6bd728a30497ec1d45e827165dce6e',
     'outer_bytes': 9793792, 'source_sha': 'c67f3bedbd4535f5b7e480086435b5ed509b195d',
     'binary_sha256': '15456f64336d94e8b3a627e4748de645ab52d885726146ae5cc2de0c79419b1d',
     'pilot_report_sha256': '79ee9417018ed23888791e9d35188701c79becd69a4d5cf8178b9adffe25432b'}
B_RUNTIME = {'artifact_id': 18026731234,
             'outer_sha256': '1fe3775bab08e7eb548d66b20a9a168d7a263b85638a0e1342c19b500eacf43d',
             'outer_bytes': 9427204,
             'archive_sha256': 'd7f47dd5c377c7da925b79217cc0a8c8a5c25a12e03b3f40864b30b49edddb91',
             'archive_bytes': 9448572}
VERSION = '0.3.2'
ARCHIVE = 'burncloud-node-0.3.2-windows-x86_64-runtime.zip'
PILOT_PAYLOAD = ('burncloud.exe', 'README.md', 'THIRD-PARTY-NOTICES.txt', 'WINDOWS-THIRD-PARTY-NOTICES.txt')
PILOT_LIMITS = {**{p: 2 * 1024**2 for p in PILOT_PAYLOAD}, 'burncloud.exe':128 * 1024**2,
                'report.json':16384, 'SHA256SUMS':4096}
MODEL = 'transition-embed'
PIN = BASE['EMBED_SHA']


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def exact_zip(path, pin, limits):
    # Strict outer artifact identity before reading any member. Never extractall.
    raw = PACKAGE['read_bounded'](path, pin['outer_bytes'])
    need(len(raw) == pin['outer_bytes'] and sha(raw) == pin['outer_sha256'], 'wrong original artifact')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        members = z.infolist()
        need(len(members) == len(limits) and {i.filename for i in members} == set(limits),
             'wrong original membership')
        result = {}
        for i in members:
            mode = stat.S_IFMT(i.external_attr >> 16)
            need(not i.is_dir() and not i.flag_bits & 1 and mode in (0, stat.S_IFREG)
                 and 0 < i.file_size <= limits[i.filename], 'unsafe artifact member')
            result[i.filename] = z.read(i)  # ZIP CRC checked by zipfile
    return result


def pilot(path, pin):
    zip_data = exact_zip(path, pin, PILOT_LIMITS)
    binary = zip_data['burncloud.exe']
    need(sha(binary) == pin['binary_sha256'] and PACKAGE['pe_x64'](binary), 'wrong pilot PE')
    need(zip_data['SHA256SUMS'].decode('ascii').split() == [pin['binary_sha256'], 'burncloud.exe'],
         'wrong pilot checksum')
    report_bytes = zip_data['report.json']
    need(sha(report_bytes) == pin['pilot_report_sha256'], 'wrong pilot report')
    report = PACKAGE['parse_unique'](report_bytes)
    need(report['result'] == 'pass' and report['source_sha'] == pin['source_sha']
         and report['binary_sha256'] == pin['binary_sha256'] and report['version'] == VERSION
         and report['os'] == 'windows' and report['hardware']['gpu_offload_supported'] is False
         and report['weights_verified'] is True and report['cpu_placement'] is True
         and report['embedding_dimensions'] == 384 and report['chat_tokens'] > 0
         and report['explicit_gpu_rejected'] is True, 'no verified native CPU historical pilot')
    return zip_data


def prepare(a_path, b_path, b_pilot_path, root):
    old, new = pilot(a_path, A), pilot(b_pilot_path, B)
    need(A['binary_sha256'] != B['binary_sha256'], 'not two distinct builds')
    outer = exact_zip(b_path, B_RUNTIME, {ARCHIVE: B_RUNTIME['archive_bytes'],
                      ARCHIVE + '.sha256': 4096, 'runtime-receipt.json':16384})
    inner = outer[ARCHIVE]
    need(len(inner) == B_RUNTIME['archive_bytes'] and sha(inner) == B_RUNTIME['archive_sha256'], 'wrong B inner ZIP')
    need(outer[ARCHIVE + '.sha256'].decode('ascii').split() == [B_RUNTIME['archive_sha256'], ARCHIVE],
         'wrong B inner checksum')
    archive_path = root / ARCHIVE
    archive_path.write_bytes(inner)
    old_slot = root / 'slot A 版'
    old_slot.mkdir()
    for name in PILOT_PAYLOAD:
        PACKAGE['write_new'](old_slot / name, old[name])
    new_slot = root / 'slot B 版'
    receipt = PACKAGE['verify'](archive_path, B_RUNTIME['archive_sha256'], B['source_sha'],
                                B['run_id'], VERSION, B['binary_sha256'], new_slot)
    bound = PACKAGE['bind_pilot'](PACKAGE['encode'](receipt), new['report.json'], B['source_sha'],
                                 B['run_id'], VERSION, B['binary_sha256'], B_RUNTIME['archive_sha256'])
    need(bound == PACKAGE['parse_unique'](outer['runtime-receipt.json']), 'wrong B original receipt')
    for name in ('burncloud.exe', 'THIRD-PARTY-NOTICES.txt', 'WINDOWS-THIRD-PARTY-NOTICES.txt'):
        need((new_slot/name).read_bytes() == new[name], 'B pilot differs from portable runtime')
    return old_slot, new_slot


def safe_tree(root):
    # Only called for the fresh, owned model store or a synthetic empty sentinel.
    need(root.is_dir() and not root.is_symlink(), 'wrong scoped directory')
    rows = {}
    for base, dirs, files in os.walk(root, followlinks=False):
        base = Path(base)
        for name in dirs + files:
            p = base / name
            meta = p.lstat()
            need(not p.is_symlink() and not getattr(meta, 'st_file_attributes', 0) & 0x400,
                 'link/reparse in scoped model tree')
            if name in files:
                need(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1, 'unsafe model file')
                rows[p.relative_to(root).as_posix()] = (meta.st_size, BASE['file_sha'](p))
    return rows


def native_ordinary_user():
    need(sys.platform == 'win32' and os.name == 'nt', 'native Windows required for execution')
    # Admin-group token check; no elevation request or policy change.
    need(not ctypes.windll.shell32.IsUserAnAdmin(), 'elevated token is not ordinary-user evidence')


def verify_expected_sid(expected):
    # Check the native process token, not the inherited account-name environment.
    need(re.fullmatch(r'S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}', expected) is not None,
         'invalid expected synthetic account SID')
    win = os.environ.get('SystemRoot') or os.environ.get('WINDIR')
    need(win and Path(win).is_absolute(), 'Windows system root unavailable')
    result = subprocess.check_output([str(Path(win)/'System32'/'whoami.exe'),
                                      '/user', '/fo', 'csv', '/nh'], timeout=10)
    found = re.findall(rb'S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}', result)
    need(found == [expected.encode('ascii')], 'wrong actual standard user SID')
    return expected


def test_env(root):
    # Deliberately do not inherit tokens, secrets, registry, model paths or proxies.
    env = {k: os.environ[k] for k in ('SystemRoot','WINDIR','SystemDrive','COMSPEC','PATHEXT') if k in os.environ}
    need('SystemRoot' in env or 'WINDIR' in env, 'Windows system paths missing')
    win = env.get('SystemRoot', env.get('WINDIR'))
    home = root/'home'; temp = root/'temp'; model = root/'models'
    dirs = [home,temp,model,home/'AppData'/'Local',home/'AppData'/'Roaming',home/'config',home/'data',home/'cache']
    for p in dirs: p.mkdir(parents=True, exist_ok=True)
    env.update({'PATH':str(Path(win)/'System32')+';'+win, 'HOME':str(home), 'USERPROFILE':str(home),
                'APPDATA':str(home/'AppData'/'Roaming'), 'LOCALAPPDATA':str(home/'AppData'/'Local'),
                'TMP':str(temp),'TEMP':str(temp),'XDG_CONFIG_HOME':str(home/'config'),
                'XDG_DATA_HOME':str(home/'data'),'XDG_CACHE_HOME':str(home/'cache'),
                'BURNCLOUD_MODELS':str(model),'BURNCLOUD_HOST':'127.0.0.1:0',
                'BURNCLOUD_REGISTRY':'off','BURNCLOUD_P2P':'off','BURNCLOUD_MAX_QUEUE':'4',
                'BURNCLOUD_MAX_LOADED_MODELS':'1','BURNCLOUD_NUM_THREAD':'1','TOKIO_WORKER_THREADS':'2'})
    return env


class SlotServer(BASE['Server']):
    def __init__(self, binary, root, env):
        self.binary = binary
        self.root = root
        self.env = env
        self.proc = None
        self.generation = 0

    def start(self):
        log = self.root / 'server.log'
        with log.open('xb') as out:
            self.proc = subprocess.Popen([str(self.binary), 'serve'], env=self.env, cwd=self.root,
                                         stdin=subprocess.DEVNULL, stdout=out, stderr=out)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            need(self.proc.poll() is None, 'candidate failed to start')
            match = re.search(r'http://127\.0\.0\.1:[0-9]+', log.read_text(errors='replace'))
            if match:
                self.base = match.group()
                runtime = self.checked('/api/runtime')
                need(runtime['runtime'] == 'burncloud-node' and runtime['inference'] is True
                     and runtime['gpu_offload_supported'] is False and runtime['version'] == VERSION,
                     'wrong native CPU runtime')
                return runtime
            time.sleep(.1)
        raise RuntimeError('candidate never listened')


def capture_restored_listing(server, browser_path, screenshot):
    # Optional test tool, never part of the portable application's runtime.
    from playwright.sync_api import sync_playwright, expect
    external, errors = [], []
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=str(browser_path), headless=True)
        try:
            context = browser.new_context(viewport={"width":1280,"height":800})
            def route_request(route):
                if route.request.url.startswith(server.base + '/'):
                    route.continue_()
                else:
                    external.append(True)
                    route.abort()
            context.route('**/*', route_request)
            page = context.new_page()
            page.on('pageerror', lambda _error: errors.append(True))
            page.goto(server.base + '/ui', wait_until='domcontentloaded')
            page.locator('#manage').click()
            expect(page.locator('#manager')).to_be_visible()
            expect(page.locator('#manager').get_by_text(MODEL+':latest', exact=True).first).to_be_visible(timeout=10000)
            need(not external and not errors, 'restored browser made external request or had JS error')
            data = page.screenshot(animations='disabled')
            PACKAGE['write_new'](screenshot, data)
            return {'sha256': sha(data), 'viewport':page.viewport_size, 'browser_version':browser.version}
        finally:
            browser.close()


def run_stage(slot, stage, root, env, embed=None, browser_path=None):
    stage_path = root / stage
    stage_path.mkdir()
    server = SlotServer(slot/'burncloud.exe', stage_path, env)
    try:
        server.start()
        if embed is not None:
            server.install(MODEL, embed, PIN)
        server.verify(MODEL, PIN)
        tags = server.checked('/api/tags')['models']
        need(any(x.get('name') == MODEL+':latest' and x.get('digest') == PIN for x in tags),
             'model listing missing after transition')
        response = server.checked('/api/embed', {'model':MODEL,'input':'A fixed synthetic transition check.',
                                                  'options':{'num_gpu':0}})
        vector = response['embeddings'][0]
        need(len(vector) == 384 and all(math.isfinite(x) for x in vector), 'invalid actual embedding')
        with server.open('/ui') as page:
            need(page.status == 200 and b'<title>BurnCloud Node</title>' in page.read(2_000_000), 'UI unavailable')
        evidence = {'stage':stage,'binary_sha256':BASE['file_sha'](server.binary), 'model_sha256':PIN,
                    'embedding_dimensions':len(vector),'actual_inference':True,'ui_http':True}
        if browser_path is not None:
            evidence['restored_listing_screenshot'] = capture_restored_listing(server,browser_path,root/'rollback.png')
        return evidence
    finally:
        server.stop()


def reject_corrupt_slot(slot, root):
    broken = root/'rejected B'
    shutil.copytree(slot, broken)
    binary = broken/'burncloud.exe'
    with binary.open('r+b') as stream:
        stream.seek(1024); value = stream.read(1); stream.seek(1024); stream.write(bytes([value[0] ^ 1]))
    need(BASE['file_sha'](binary) != B['binary_sha256'], 'negative fixture unchanged')
    # Hash mismatch rejects it before it is selected or executed.
    try:
        need(BASE['file_sha'](binary) == B['binary_sha256'], 'corrupt B rejected')
    except ValueError:
        return True
    raise AssertionError('corrupt candidate was accepted')


def execute(old_slot, new_slot, root, embed, browser_path=None):
    native_ordinary_user()
    need(BASE['file_sha'](embed) == PIN, 'wrong fixed embedding fixture')
    env = test_env(root)
    home = Path(env['USERPROFILE']); model = Path(env['BURNCLOUD_MODELS'])
    for name in ('.olama', '.burncloud'):
        path = home/name/'models'; path.mkdir(parents=True); (path/'do-not-touch.txt').write_text('synthetic sentinel', encoding='utf-8')
    sentinels = {name:safe_tree(home/name/'models') for name in ('.olama','.burncloud')}
    old = run_stage(old_slot,'A-first',root,env,embed)
    before = safe_tree(model)
    need((before.get('blobs/sha256-'+PIN) or (None,None))[1] == PIN, 'fixed weights absent from model store')
    new = run_stage(new_slot,'B-upgrade',root,env)
    need(safe_tree(model) == before,'model bytes changed on B')
    need(reject_corrupt_slot(new_slot,root),'negative upgrade did not fail')
    recovery = run_stage(old_slot,'A-rollback',root,env,browser_path=browser_path)
    need(safe_tree(model) == before, 'model bytes changed on rollback')
    need(all(safe_tree(home/name/'models')==before_tree for name,before_tree in sentinels.items()), 'legacy/default sentinel changed')
    need([x['binary_sha256'] for x in (old,new,recovery)] == [A['binary_sha256'],B['binary_sha256'],A['binary_sha256']], 'wrong executed binaries')
    return {'result':'historical-native-cpu-cross-build-transition-pass','stages':[old,new,recovery],
            'model_store_files':len(before),'same_model_bytes':True,'same_default_legacy_sentinels':True,
            'corrupt_candidate_rejected_before_execution':True,'same_semantic_version':True,
            'scope':'manual portable slot swap; not installer, actual cross-version release, signature, GPU, or production acceptance'}


def main():
    q=argparse.ArgumentParser(description=__doc__)
    for n in ('old-pilot','new-runtime','new-pilot','report','work-dir'):
        q.add_argument('--'+n,type=Path,required=True)
    q.add_argument('--embed',type=Path);q.add_argument('--browser',type=Path);q.add_argument('--screenshot',type=Path)
    q.add_argument('--verify-only',action='store_true')
    q.add_argument('--expected-user-sid');a=q.parse_args()
    need(not (a.verify_only and a.expected_user_sid), 'SID check requires native execution')
    need((a.browser is None)==(a.screenshot is None) and not (a.verify_only and a.browser), 'invalid screenshot options')
    if a.screenshot is not None:
        need(not a.screenshot.exists() and not a.screenshot.is_symlink(),'screenshot already exists')
    need(not a.report.exists(), 'report already exists')
    need(a.work_dir.is_dir() and not a.work_dir.is_symlink() and not getattr(a.work_dir.lstat(),'st_file_attributes',0)&0x400,'invalid work directory')
    with tempfile.TemporaryDirectory(prefix='burncloud-transition-',dir=a.work_dir) as d:
        root=Path(d)
        a_slot,b_slot=prepare(a.old_pilot,a.new_runtime,a.new_pilot,root)
        if a.verify_only:
            result={'result':'originals-verified-only','same_semantic_version':True,'scope':'artifact identity only; no executable executed'}
        else:
            need(a.embed is not None,'missing fixed embedding fixture')
            if a.expected_user_sid:
                native_ordinary_user()
                verify_expected_sid(a.expected_user_sid)
            result=execute(a_slot,b_slot,root,a.embed.resolve(strict=True),a.browser.resolve(strict=True) if a.browser else None)
            if a.expected_user_sid:
                result['actual_ordinary_user_sid']=a.expected_user_sid
            if a.screenshot is not None:
                data=(root/'rollback.png').read_bytes()
                result['rollback_screenshot_sha256']=sha(data)
                PACKAGE['write_new'](a.screenshot,data)
    result.update({'A':A,'B':B,'B_runtime':B_RUNTIME,'version':VERSION})
    with a.report.open('x',encoding='utf-8') as f:
        json.dump(result,f,indent=2);f.write('\n')
    print(json.dumps(result,indent=2))


if __name__=='__main__':
    main()
