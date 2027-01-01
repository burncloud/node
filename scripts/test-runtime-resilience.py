#!/usr/bin/env python3
"""Bounded CPU candidate overload, disconnect recovery and sustained inference.

Python 3.11+ standard library only. First verify the original candidate ZIP
using verify-release-candidate.py with trusted digests. This harness checks
the extracted executable against that run's manifest again before execution.
It uses fixed GGUFs, a new temporary store and loopback-only servers; it is
not a GPU, WAN, exclusive-host throughput or production SLA test.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import statistics
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

CHAT_SHA = 'f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57'
EMBED_SHA = '797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662'
PROMPT = 'Explain in detail how the water cycle works.'


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def file_sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def candidate(args):
    record = json.loads(args.manifest.read_text(encoding='utf-8'))
    require(record.get('packaging_tree') == 'clean', 'not a clean packaged checkout')
    require(re.fullmatch(r'[0-9a-f]{40}', record.get('source_sha', '')), 'invalid source SHA')
    require(re.fullmatch(r'[0-9a-f]{64}', record.get('archive_sha256', '')), 'invalid archive SHA')
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', record.get('version', '')), 'invalid version')
    require(record.get('binary_sha256') == file_sha(args.binary), 'candidate binary SHA mismatch')
    require(file_sha(args.chat) == CHAT_SHA and file_sha(args.embed) == EMBED_SHA,
            'unexpected GGUF fixture bytes')
    return record


class Server:
    def __init__(self, binary, root, queue):
        self.binary = binary
        self.root = root
        self.env = {
            k: v for k, v in os.environ.items()
            if not k.lower().startswith(('burncloud_', 'olama_', 'ollama_'))
        }
        self.env.update(HOME=str(root), XDG_CONFIG_HOME=str(root / 'config'),
                        XDG_DATA_HOME=str(root / 'data'), XDG_CACHE_HOME=str(root / 'cache'),
                        BURNCLOUD_HOST='127.0.0.1:0', BURNCLOUD_MODELS=str(root / 'models'),
                        BURNCLOUD_REGISTRY='off', BURNCLOUD_P2P='off', BURNCLOUD_MAX_QUEUE=str(queue),
                        BURNCLOUD_MAX_LOADED_MODELS='2', BURNCLOUD_NUM_THREAD='1',
                        TOKIO_WORKER_THREADS='2')
        if os.environ.get("BURNCLOUD_TEST_OFFICIAL_BUNDLE"):
            self.env.update(BURNCLOUD_LLAMA_ENGINE_DIR=os.environ["BURNCLOUD_TEST_OFFICIAL_BUNDLE"], BURNCLOUD_LLAMA_BACKEND="cpu")
        self.proc = None
        self.generation = 0
        self.external_engine = None

    def start(self):
        self.generation += 1
        log = self.root / f'server-{self.generation}.log'
        with log.open('wb') as out:
            self.proc = subprocess.Popen([str(self.binary), 'serve'], env=self.env,
                                         stdin=subprocess.DEVNULL, stdout=out, stderr=out)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            require(self.proc.poll() is None, 'server exited before listening')
            match = re.search(r'http://127\.0\.0\.1:[0-9]+', log.read_text(errors='replace'))
            if match:
                self.base = match.group()
                status, runtime = self.request('/api/runtime')
                require(status == 200 and runtime['runtime'] == 'burncloud-node'
                        and runtime['inference'] is True, 'unexpected runtime')
                if self.env.get('BURNCLOUD_LLAMA_ENGINE_DIR'):
                    engine = runtime.get('engine')
                    require(isinstance(engine, dict) and engine.get('kind') == 'official-llama.cpp'
                            and engine.get('tag') == 'b13799' and engine.get('backend') == 'cpu'
                            and engine.get('bundle_verified') is True
                            and engine.get('gpu_device_enumerated') is False,
                            'external engine identity mismatch')
                    if os.name == 'nt':
                        executable = 'llama-server.exe'
                        executable_sha = '3505b00b7efecec68f0141e8e0714ee5ed2343e57d59edd15c69028454c958d6'
                        archive_sha = '39fec3843d82ad1c0ee7adbcadd5e784af62a380630e02a61325ba42fe9a13f5'
                    else:
                        executable = 'llama-server'
                        executable_sha = '0f0dbec11687586f01f563437fb8f47766de3f138a0588487ad66457377d59d5'
                        archive_sha = '67be1aafc8f12ec0015e8b0d2a4021e7676229bf6056ed2087d7f29d1c484e7e'
                    self.external_engine = {**engine, 'executable_sha256': executable_sha,
                                            'archive_sha256': archive_sha}
                    require(file_sha(Path(self.env['BURNCLOUD_LLAMA_ENGINE_DIR']) / executable) == executable_sha,
                            'official executable hash differs')
                return runtime
            time.sleep(.1)
        raise RuntimeError('server did not listen')

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
                raise RuntimeError('server failed to stop within 10 seconds')

    def open(self, path, data=None, timeout=120):
        req = urllib.request.Request(
            self.base + path, data=json.dumps(data).encode() if data is not None else None,
            headers={'Content-Type': 'application/json'})
        return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout)

    def request(self, path, data=None, timeout=120):
        try:
            with self.open(path, data, timeout) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            with error:
                return error.code, json.load(error)

    def checked(self, path, data=None):
        status, value = self.request(path, data)
        require(status == 200, f'{path} returned HTTP {status}')
        return value

    def install(self, name, path, sha):
        modelfile = self.root / 'Modelfile'
        modelfile.write_text('FROM ' + json.dumps(str(path)) + '\nPARAMETER num_thread 1\n',
                             encoding='utf-8')
        subprocess.run([str(self.binary), 'create', name, '-f', str(modelfile)],
                       env={**self.env, 'BURNCLOUD_HOST': self.base}, cwd=self.root,
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       check=True, timeout=120)
        self.verify(name, sha)

    def verify(self, name, sha):
        value = self.checked('/api/verify', {'model': name})
        require(value.get('verified') is True and value.get('digest') == 'sha256:' + sha,
                'installed model SHA mismatch')

    def engine_processes(self):
        if self.external_engine is None:
            return []
        result = subprocess.run(['ps', '-o', 'pid=,comm=', '--ppid', str(self.proc.pid)], text=True,
                                capture_output=True, timeout=3)
        require(result.returncode in (0, 1), 'failed external process observation')
        children = []
        for line in result.stdout.splitlines():
            pid, name = line.split(maxsplit=1)
            require(name == 'llama-server' and pid.isdigit(), 'unexpected external engine child')
            executable = Path(f'/proc/{pid}/exe')
            require(executable.resolve(strict=True) == (Path(self.env['BURNCLOUD_LLAMA_ENGINE_DIR']) / 'llama-server').resolve(strict=True),
                    'external process executable identity differs')
            children.append(int(pid))
        return sorted(children)

    def rss_kib(self):
        # Count the Node control plane and every actual resident inference
        # child; parent-only RSS is not inference memory evidence.
        require(self.proc.poll() is None, 'inference server exited')
        total = 0
        for pid in [self.proc.pid, *self.engine_processes()]:
            status = Path(f'/proc/{pid}/status').read_text(encoding='utf-8')
            total += int(re.search(r'VmRSS:\s+(\d+)', status).group(1))
        return total


@contextmanager
def isolated(binary, queue):
    with tempfile.TemporaryDirectory(prefix='burncloud-resilience-') as directory:
        server = Server(binary, Path(directory), queue)
        try:
            runtime = server.start()
            yield server, runtime
        finally:
            server.stop()


def engine_startup_diagnostic(binary, embed):
    """Actual pinned official CPU loader failure, not synthetic HTTP or GPU.
    Deliberately load a structurally valid but non-runnable tiny GGUF in a new
    private fixture store. An existing embedding stays usable, and only a
    successful new engine start clears the last startup failure.
    """
    require(file_sha(embed) == EMBED_SHA, "unexpected embedding fixture")
    with isolated(binary, 2) as (server, runtime):
        require(server.external_engine is not None and
                runtime["gpu_offload_supported"] is False, "exact CPU fixture required")
        server.install("verified-vector", embed, EMBED_SHA)
        payload = {"model":"verified-vector","input":"hello world","keep_alive":"30m",
                   "options":{"num_gpu":0,"num_thread":1}}
        vector = server.checked("/api/embed",payload)
        require(len(vector["embeddings"]) == 1 and len(vector["embeddings"][0]) == 384,
                "missing warm embedding")
        require(server.checked("/api/diagnostics")["engine_start_failure"] is None,
                "unexpected prior startup failure")
        # Valid single-file header, data and dimensions, but no real required
        # llama architecture metadata, tensors or tokenizer. No bad executable.
        text = lambda v: struct.pack("<Q",len(v))+v
        raw = (b"GGUF"+struct.pack("<IQQ",3,1,1)+text(b"general.architecture")+
               struct.pack("<I",8)+text(b"llama")+text(b"test.weight")+
               struct.pack("<IQIQ",1,8,0,0))
        raw += bytes((-len(raw)) % 32 + 32)
        fixture = server.root / "synthetic-private-startup-failure.gguf"
        fixture.write_bytes(raw)
        server.install("synthetic-private-startup-failure",fixture,hashlib.sha256(raw).hexdigest())
        status, response = server.request("/api/generate",{
            "model":"synthetic-private-startup-failure","prompt":"synthetic-private-prompt",
            "stream":False,"options":{"num_gpu":0,"num_thread":1,"num_predict":1}})
        require(status == 400 and isinstance(response.get("error"),str),
                "invalid model loader unexpectedly succeeded")
        observed = server.checked("/api/diagnostics")
        diagnostic = observed["engine_start_failure"]
        require(diagnostic == {"local_attempt":2,"stage":"readiness",
                "code":"engine-readiness-failed",
                "next_step":"check-verified-engine-model-and-local-resources"},
                "actual external loader refusal not classified")
        serialized = json.dumps(observed)
        require(all(x not in serialized for x in ("synthetic-private","127.0.0.1",str(server.root))) and
                observed["engine_install_failure"] is None and observed["model_transfer_failure"] is None,
                "diagnostic exported raw identity or wrong failure class")
        require(all("synthetic-private" not in m["name"] for m in server.checked("/api/ps")["models"]),
                "failed loader was advertised as resident")
        warmed = server.checked("/api/embed",payload)
        require(len(warmed["embeddings"][0]) == 384 and
                server.checked("/api/diagnostics")["engine_start_failure"] == diagnostic,
                "cached inference unexpectedly cleared last actual startup failure")
        server.checked("/api/generate",{"model":"verified-vector","keep_alive":0,"stream":False})
        recovered = server.checked("/api/embed",payload)
        require(len(recovered["embeddings"][0]) == 384 and
                server.checked("/api/diagnostics")["engine_start_failure"] is None,
                "successful new engine start did not clear old failure")
        return {"scope":"actual isolated official CPU engine; no GPU, WAN or production",
                "http_failure":status,"diagnostic":diagnostic,"no_failed_residency":True,
                "warm_valid_model_preserved":True,"new_verified_start_cleared":True,
                "no_private_fields":True}


def native_payload(tokens, stream=False):
    return {'model': 'resilience-chat', 'prompt': PROMPT, 'stream': stream,
            'options': {'temperature': 0, 'num_predict': tokens, 'num_thread': 1},
            'keep_alive': '30m'}


def require_real_text(body):
    require(body.get('done') is True and body.get('eval_count', 0) > 0
            and bool(body.get('response', '').strip()), 'missing real text result')


def burst(server, path, payload, check, error_message):
    barrier = threading.Barrier(16)
    first_overload = threading.Event()

    def worker():
        barrier.wait(timeout=10)
        begin = time.monotonic()
        status, body = server.request(path, payload)
        if status == 200:
            check(body)
        elif status == 503:
            require('queue unavailable' in error_message(body), 'incorrect overload error')
            first_overload.set()
        else:
            raise AssertionError(f'unexpected {path} HTTP {status}')
        return status, round(time.monotonic() - begin, 3)

    with ThreadPoolExecutor(max_workers=16) as pool:
        jobs = [pool.submit(worker) for _ in range(16)]
        # Verify metadata after a real rejection while at least one
        # other request is still outstanding, not merely before the burst.
        require(first_overload.wait(timeout=30), 'no overload response during burst')
        require(any(not job.done() for job in jobs), 'burst finished before metadata probe')
        require(server.checked('/api/runtime')['runtime'] == 'burncloud-node', 'metadata unavailable')
        results = [job.result(timeout=125) for job in jobs]
    counts = Counter(status for status, _ in results)
    require(counts[200] > 0 and counts[503] > 0, 'burst did not demonstrate success AND overload')
    return {'success': counts[200], 'expected_503': counts[503],
            'max_elapsed_s': max(elapsed for _, elapsed in results)}


def overload(args):
    with isolated(args.binary, 1) as (server, runtime):
        server.install('resilience-chat', args.chat, CHAT_SHA)
        require(runtime.get('gpu_offload_supported') is False, 'this CPU gate requires a CPU-only runtime')
        for stream in (False, True):
            positive_gpu = native_payload(8, stream)
            positive_gpu['options']['num_gpu'] = 1
            status, body = server.request('/api/generate', positive_gpu)
            require(status == 400 and 'GPU offload is unavailable' in body.get('error', ''),
                    'explicit GPU request was not rejected by the CPU-only runtime')
        require(server.checked('/api/ps')['models'] == [], 'rejected GPU request made a model resident')
        cpu = native_payload(8)
        cpu['options']['num_gpu'] = 0
        require_real_text(server.checked('/api/generate', cpu))
        resident_before = server.checked('/api/ps')
        require(resident_before['models'][0]['size_vram'] == 0,
                'explicit CPU request reports incorrect VRAM')
        status, body = server.request('/api/generate', positive_gpu)
        require(status == 400 and 'GPU offload is unavailable' in body.get('error', ''),
                'explicit GPU request on resident model was not rejected')
        require(server.checked('/api/ps') == resident_before,
                'rejected GPU request changed resident model state')
        messages = [{'role': 'user', 'content': PROMPT}]
        native = burst(server, '/api/generate', native_payload(64), require_real_text,
                       lambda body: body['error'])
        def openai_text(body):
            require(bool(body['choices'][0]['message']['content'].strip()), 'missing OpenAI text')
        openai = burst(server, '/v1/chat/completions',
                       {'model': 'resilience-chat', 'messages': messages, 'temperature': 0,
                        'max_tokens': 64, 'stream': False}, openai_text,
                       lambda body: body['error']['message'])
        def anthropic_text(body):
            require(any(bool(x.get('text', '').strip()) for x in body['content']),
                    'missing Anthropic text')
        anthropic = burst(server, '/v1/messages',
                          {'model': 'resilience-chat', 'messages': messages, 'temperature': 0,
                           'max_tokens': 64, 'stream': False}, anthropic_text,
                          lambda body: body['error']['message'])

        # Consume the first actual generated NDJSON record and then close
        # the response, independently of the server's completion.
        with server.open('/api/generate', native_payload(256, True), timeout=30) as stream:
            record = json.loads(stream.readline())
            require(record.get('done') is False, 'did not observe in-flight streaming record')
        start = time.monotonic()
        deadline = start + 35
        while True:
            status, body = server.request('/api/generate', native_payload(4),
                                          timeout=max(.1, deadline - time.monotonic()))
            if status == 200:
                require_real_text(body)
                break
            require(status == 503 and 'queue unavailable' in body['error'],
                    'unexpected recovery response')
            require(time.monotonic() < deadline, 'server did not recover from disconnect')
            time.sleep(.2)
        server.verify('resilience-chat', CHAT_SHA)
        return {'runtime_version': runtime['version'], 'waiting_queue': 1, 'burst_clients': 16,
                'native': native, 'openai': openai, 'anthropic': anthropic,
                'metadata_responsive': True, 'recovery_real_inference': True,
                'explicit_gpu_request_rejected': True, 'explicit_cpu_vram_zero': True,
                'disconnect_recovery_s': round(time.monotonic() - start, 3)}


def quantile(values, q):
    return round(sorted(values)[max(0, math.ceil(q * len(values)) - 1)], 2)


class ContinuityJournal:
    """Optional Linux-only, fail-closed continuity evidence; not host attestation."""

    MAX_GAP = 5.0
    MAX_SUSPEND = 2.0
    # The actual request timeout is 120 s. Reject a journal that records a
    # live process while either workload silently stops making progress.
    MAX_PROGRESS_GAP = 180.0

    def __init__(self, path, record, requested_seconds):
        self.file = os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                                      os.O_NOFOLLOW, 0o600), 'w', encoding='utf-8')
        self.record = record
        self.requested_seconds = requested_seconds
        self.nonce = os.urandom(16).hex()
        self.previous = '0' * 64
        self.count = 0
        self.last = None
        self.identity = None
        self.start_monotonic = None
        self.last_sync = 0.0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.file.close()

    @staticmethod
    def canonical(value):
        return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()

    def append(self, kind, payload, sync=False):
        entry = {'sequence': self.count, 'kind': kind, 'previous_sha256': self.previous,
                 'payload': payload}
        digest = hashlib.sha256(self.canonical(entry)).hexdigest()
        self.file.write(self.canonical({**entry, 'sha256': digest}).decode() + '\n')
        self.file.flush()
        if sync:
            os.fsync(self.file.fileno())
        self.previous = digest
        self.count += 1

    def observe(self, server):
        require(server.proc.poll() is None, 'continuity: inference process exited')
        engine_pids = server.engine_processes()
        if server.external_engine is not None:
            require(len(engine_pids) == 2, 'continuity: missing or extra official model child')
        processes = []
        for pid in [server.proc.pid, *engine_pids]:
            fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[-1].split()
            require(len(fields) > 19 and fields[19].isdigit() and fields[0] != 'Z',
                    'continuity: invalid or exited process')
            processes.append({'pid': pid, 'start_ticks': fields[19]})
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        require(re.fullmatch(r'[0-9a-f-]{36}', boot), 'continuity: invalid boot identity')
        identity = hashlib.sha256(self.canonical(
            {'nonce': self.nonce, 'boot': boot, 'processes': processes, 'external_engine': server.external_engine}
        )).hexdigest()
        return identity, time.monotonic(), time.clock_gettime(time.CLOCK_BOOTTIME)

    def sample_observation(self, identity, mono, boot, rss, counts, first=False, external_engine=None):
        require(math.isfinite(mono) and math.isfinite(boot) and type(rss) is int and rss > 0,
                'continuity: invalid clock or RSS observation')
        require(set(counts) == {'text', 'embedding'} and all(
            type(x) is int and x >= 0 for x in counts.values()), 'continuity: invalid counters')
        if first:
            require(self.last is None, 'continuity: duplicate start')
            self.start_monotonic = mono
            self.identity = identity
            self.last = (mono, boot, counts.copy())
            self.last_progress = {kind: mono for kind in counts}
            payload = {'candidate': self.record, 'requested_seconds': self.requested_seconds,
                       'identity_sha256': identity, 'nonce': self.nonce,
                       'elapsed_seconds': 0.0, 'boot_elapsed_seconds': 0.0,
                       'rss_kib': rss, 'counts': counts}
            if external_engine is not None:
                payload.update(external_engine=external_engine, observed_process_count=3)
            self.append('start', payload, sync=True)
            self.start_boot = boot
            self.last_sync = mono
            return
        require(self.last is not None and identity == self.identity, 'continuity: process or boot changed')
        old_mono, old_boot, old_counts = self.last
        dm, db = mono - old_mono, boot - old_boot
        require(0 <= dm <= self.MAX_GAP and 0 <= db <= self.MAX_GAP,
                'continuity: sampling gap or clock regression')
        require(abs(db - dm) <= self.MAX_SUSPEND and
                abs((boot - self.start_boot) - (mono - self.start_monotonic)) <= self.MAX_SUSPEND,
                'continuity: suspended host or clock discrepancy')
        require(all(counts[k] >= old_counts[k] for k in counts), 'continuity: counters regressed')
        for kind, count in counts.items():
            require(mono - self.last_progress[kind] <= self.MAX_PROGRESS_GAP,
                    'continuity: no recent successful ' + kind + ' inference')
            if count > old_counts[kind]:
                self.last_progress[kind] = mono
        self.last = (mono, boot, counts.copy())
        sync = mono - self.last_sync >= 60
        self.append('sample', {'identity_sha256': identity,
                               'elapsed_seconds': mono - self.start_monotonic,
                               'boot_elapsed_seconds': boot - self.start_boot,
                               'rss_kib': rss, 'counts': counts}, sync=sync)
        if sync:
            self.last_sync = mono

    def sample(self, server, rss, counts, first=False):
        self.sample_observation(*self.observe(server), rss, counts, first=first, external_engine=server.external_engine)

    def seal_soak(self):
        require(self.last is not None, 'continuity: no samples')
        require(self.last[0] - self.start_monotonic >= self.requested_seconds,
                'continuity: duration incomplete')
        self.file.flush()
        os.fsync(self.file.fileno())
        return {'identity_sha256': self.identity, 'samples_including_start': self.count,
                'sample_tip_sha256': self.previous, 'max_sample_gap_seconds': self.MAX_GAP,
                'max_clock_divergence_seconds': self.MAX_SUSPEND,
                'max_progress_gap_seconds': self.MAX_PROGRESS_GAP}

    def finish(self, encoded_report):
        self.append('complete', {'report_sha256': hashlib.sha256(encoded_report.encode()).hexdigest()},
                    sync=True)


def validate_duration(args):
    require(1 <= args.seconds <= 86400, 'seconds must be from 1 to 86400')
    require(2 <= args.concurrency <= 8, 'concurrency must be from 2 to 8')
    if args.seconds > 14400:
        require(args.authorized_long_run_host and args.continuity_journal is not None and
                args.report is not None,
                'over four hours requires an authorized dedicated host, journal and report')
        require(not os.environ.get('GITHUB_ACTIONS') or os.environ.get('RUNNER_ENVIRONMENT') == 'self-hosted',
                'GitHub-hosted job cannot certify a continuous run over four hours')
    if args.continuity_journal is not None:
        require(args.report is not None and args.continuity_journal.resolve() != args.report.resolve(),
                'journal requires a distinct new report path')


def soak(args, journal=None):
    with isolated(args.binary, 8) as (server, _):
        server.install('resilience-chat', args.chat, CHAT_SHA)
        server.install('resilience-embed', args.embed, EMBED_SHA)
        status, body = server.request('/api/embed', {'model': 'resilience-embed', 'input': 'hello',
                                                     'options': {'num_gpu': 1}})
        require(status == 400 and 'GPU offload is unavailable' in body.get('error', ''),
                'CPU-only runtime did not reject explicit GPU embedding request')
        before = server.checked('/api/tags')

        def infer(kind):
            if kind == 'text':
                require_real_text(server.checked('/api/generate', native_payload(12)))
            else:
                result = server.checked('/api/embed', {'model': 'resilience-embed',
                                                       'input': 'hello world', 'keep_alive': '30m'})
                vector = result['embeddings'][0]
                require(len(vector) == 384 and all(math.isfinite(v) for v in vector),
                        'invalid embedding result')

        infer('text')
        infer('embedding')
        samples = [server.rss_kib()]
        start = time.monotonic()
        deadline = start + args.seconds
        stop = threading.Event()
        results = {'text': [], 'embedding': []}
        lock = threading.Lock()
        if journal is not None:
            journal.sample(server, samples[0], {'text': 0, 'embedding': 0}, first=True)
            start = journal.start_monotonic
            deadline = start + args.seconds

        def worker(index):
            kind = 'text' if index % 2 == 0 else 'embedding'
            try:
                while not stop.is_set() and time.monotonic() < deadline:
                    begin = time.monotonic()
                    infer(kind)
                    with lock:
                        results[kind].append((time.monotonic() - begin) * 1000)
            except BaseException:
                stop.set()
                raise

        next_progress = start + 60
        with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
            jobs = [pool.submit(worker, index) for index in range(args.concurrency)]
            try:
                # Keep observing the same live process as the last in-flight
                # requests drain; no new work is dispatched after deadline.
                # Otherwise a lawful slow final response creates a blind gap.
                while (time.monotonic() < deadline or any(not job.done() for job in jobs)) and not stop.is_set():
                    samples.append(server.rss_kib())
                    if journal is not None:
                        with lock:
                            counts = {kind: len(values) for kind, values in results.items()}
                        journal.sample(server, samples[-1], counts)
                    now = time.monotonic()
                    if now >= next_progress:
                        with lock:
                            completed = sum(map(len, results.values()))
                        print(f'soak {now - start:.0f}s: {completed} successful requests; RSS {samples[-1]} KiB',
                              flush=True)
                        next_progress = now + 60
                    remaining = deadline - time.monotonic()
                    stop.wait(min(1, remaining) if remaining > 0 else 1)
                for job in jobs:
                    job.result(timeout=125)
            finally:
                # A journal rejection or owner interruption must stop dispatch
                # before ThreadPoolExecutor waits, even during a 24-hour run.
                stop.set()
        elapsed = time.monotonic() - start
        require(elapsed >= args.seconds and all(results.values()), 'incomplete sustained test')
        end_rss = server.rss_kib()
        continuity = None
        if journal is not None:
            journal.sample(server, end_rss, {kind: len(values) for kind, values in results.items()})
            continuity = journal.seal_soak()
        server.verify('resilience-chat', CHAT_SHA)
        server.verify('resilience-embed', EMBED_SHA)
        server.stop()
        server.start()
        require(server.checked('/api/tags') == before, 'stored models changed across restart')
        infer('text')
        infer('embedding')
        result = {'duration_s': round(elapsed, 3), 'requested_seconds': args.seconds,
                'concurrency': args.concurrency, 'errors': 0,
                'rss_kib': {'start': samples[0], 'sampled_peak': max(samples + [end_rss]),
                            'end': end_rss, 'poll_interval_s': 1},
                'requests': {kind: {'success': len(values), 'p50_ms': round(statistics.median(values), 2),
                                    'p95_ms': quantile(values, .95)} for kind, values in results.items()},
                'post_soak_weight_verification': True, 'post_restart_real_inference': True}
        if continuity is not None:
            result['continuity'] = continuity
        if server.external_engine is not None:
            result['external_engine'] = server.external_engine
            result['rss_scope'] = 'sum of Node and observed official engine child RSS (shared pages may be counted twice)'
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('binary', 'manifest', 'chat', 'embed'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--seconds', type=int, default=30)
    parser.add_argument('--concurrency', type=int, default=4)
    parser.add_argument('--report', type=Path, help='new JSON file; never overwrite an existing report')
    parser.add_argument('--continuity-journal', type=Path, help='new owner-only per-second continuity journal')
    parser.add_argument('--authorized-long-run-host', action='store_true',
                        help='explicitly attest an isolated authorized host for more than four hours')
    args = parser.parse_args()
    for name in ('binary', 'manifest', 'chat', 'embed'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    validate_duration(args)
    if args.report is not None:
        require(not args.report.exists(), 'report already exists')
    record = candidate(args)
    with (ContinuityJournal(args.continuity_journal, record, args.seconds)
          if args.continuity_journal is not None else nullcontext()) as journal:
        queue_test = overload(args)
        require(queue_test['runtime_version'] == record['version'], 'runtime version differs from manifest')
        print('real overload and disconnect recovery: PASS', flush=True)
        sustained = soak(args, journal)
        result = {'result': 'pass', 'candidate': record,
                  'fixtures': {'chat_sha256': CHAT_SHA, 'embed_sha256': EMBED_SHA},
                  'host': {'system': os.uname().sysname, 'release': os.uname().release,
                           'machine': os.uname().machine, 'logical_cpus': os.cpu_count()},
                  'overload': queue_test, 'soak': sustained,
                  'scope': 'isolated offline Linux CPU; not GPU, WAN, exclusive performance or production SLA'}
        if 'external_engine' in sustained:
            result['external_engine'] = sustained['external_engine']
        encoded = json.dumps(result, indent=2)
        if args.report is not None:
            with args.report.open('x', encoding='utf-8') as output:
                output.write(encoded + '\n')
                output.flush()
                os.fsync(output.fileno())
        if journal is not None:
            journal.finish(encoded + '\n')
        print(encoded, flush=True)


if __name__ == '__main__':
    def terminate(_signum, _frame):
        raise KeyboardInterrupt('endurance interrupted')

    signal.signal(signal.SIGTERM, terminate)
    main()
