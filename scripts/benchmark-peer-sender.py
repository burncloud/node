#!/usr/bin/env python3
"""Run a temporary authorized GGUF source for the cold receiver benchmark.

The model and candidate binary SHA must be independently known. Only the
private ticket file contains the grant. The caller transfers it privately.
Direct-only is default; relay explicitly permits external relay metadata.
No management endpoint is exposed and no user model store is touched.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import benchmark_owned_relay as owned_relay


def require(condition, message):
    if not condition:
        raise ValueError(message)


def file_sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def request(host, path, timeout=5):
    req = urllib.request.Request(host + path)
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout) as response:
        return json.load(response)


def write_private_ticket(path, ticket):
    # Publish only the complete, fsynced 0600 ticket. Link is atomic and
    # fails if another file (including a symlink) appeared at the target.
    parent = path.parent.resolve(strict=True)
    directory = parent.stat()
    require(stat.S_ISDIR(directory.st_mode) and directory.st_uid == os.geteuid()
            and not directory.st_mode & 0o022, 'ticket directory must be owned by the caller and not group/world writable')
    fd, temporary = tempfile.mkstemp(prefix='.burncloud-ticket-', dir=parent)
    staged = Path(temporary)
    identity = os.fstat(fd)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as out:
            require(stat.S_IMODE(identity.st_mode) == 0o600, 'ticket is not private mode 0600')
            out.write(ticket + '\n')
            out.flush()
            os.fsync(out.fileno())
        os.link(staged, path, follow_symlinks=False)
    finally:
        staged.unlink(missing_ok=True)
    return identity


def remove_own_file(path, identity):
    # Never unlink a replacement written by somebody else during a long run.
    try:
        current = path.lstat()
        if (current.st_dev, current.st_ino) == (identity.st_dev, identity.st_ino):
            path.unlink()
    except FileNotFoundError:
        pass


# Optional sender-side measurements use actual loopback application counters
# and a specifically selected Linux interface's host-wide transmit counter.
# Prepared application bytes are not a delivery ACK. Host-wide counters can
# include unrelated traffic; neither is per-route wire telemetry.
def interface_counter(name):
    require(re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", name) and name not in (".", ".."),
            "invalid local interface name")
    try:
        data = Path("/proc/net/dev").read_text(encoding="ascii")
    except OSError:
        raise ValueError("selected interface transmit counter unavailable") from None
    for line in data.splitlines()[2:]:
        interface, sep, fields = line.partition(":")
        if sep and interface.strip() == name:
            values = fields.split()
            require(len(values) == 16 and all(re.fullmatch(r"[0-9]{1,20}", x) for x in values),
                    "invalid interface transmit counter")
            return int(values[8])  # Linux /proc/net/dev, first TX column
    raise ValueError("selected interface transmit counter unavailable")


class SenderObservations:
    def __init__(self, upload_limit, observe_interface, start):
        self.upload_limit = upload_limit
        self.observe_interface = observe_interface
        self.start = start
        self.samples = []
        self.initial_tx = None
        self.rejected = False

    def record(self, state, tx, now):
        uploaded = state.get("uploaded")
        limit = state.get("upload_limit_bps")
        require(type(uploaded) is int and 0 <= uploaded < 2**64 and
                type(limit) is int and limit == self.upload_limit,
                "invalid application upload counter or limit")
        elapsed = round((now - self.start) * 1000)
        require(elapsed >= 0 and len(self.samples) < 1000, "invalid sender sample time or count")
        if self.observe_interface:
            require(type(tx) is int and 0 <= tx < 2**64, "invalid interface transmit counter")
        else:
            require(tx is None, "unexpected interface counter")
        if not self.samples:
            require(uploaded == 0, "isolated sender counter not initially zero")
            self.initial_tx = tx
        delta = tx - self.initial_tx if self.observe_interface else None
        require(delta is None or delta >= 0, "interface transmit counter regressed")
        if self.samples:
            last = self.samples[-1]
            require(elapsed > last["elapsed_ms"] and
                    uploaded >= last["prepared_application_bytes"] and
                    (delta is None or delta >= last["host_interface_tx_delta_bytes"]),
                    "sender observation counter or time regressed")
        self.samples.append({"elapsed_ms": elapsed, "prepared_application_bytes": uploaded,
                             "host_interface_tx_delta_bytes": delta})

    def capture(self, state):
        tx = interface_counter(self.observe_interface) if self.observe_interface else None
        self.record(state, tx, time.monotonic())

    def report(self):
        return {"status": "incomplete-or-rejected" if self.rejected else "sampled",
                "scope": "prepared application bytes, not receiver ACK; host-wide selected interface TX, not process or routed bytes",
                "interface_counter_requested": bool(self.observe_interface),
                "samples": self.samples}


# Linux-only source helper: a killed Python owner must not leave an
# unattended source serving the grant. Set PDEATHSIG in a fresh interpreter
# before exec, and check parent PID again to close the setup race. No preexec_fn.
_SOURCE_CHILD = r"""
import ctypes, os, signal, sys
libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0:
    raise OSError(ctypes.get_errno(), 'PR_SET_PDEATHSIG failed')
if os.getppid() != int(sys.argv[1]):
    sys.exit(2)
os.execv(sys.argv[2], [sys.argv[2], 'serve'])
"""


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary', type=Path, required=True)
    p.add_argument('--binary-sha256', required=True)
    p.add_argument('--fixture', type=Path, required=True)
    p.add_argument('--sha256', required=True)
    p.add_argument('--ticket-file', type=Path, required=True, help='new private local file, removed when source stops')
    p.add_argument('--report', type=Path, required=True, help='new JSON report; contains no ticket')
    p.add_argument('--mode', choices=('direct', 'relay'), default='direct')
    p.add_argument('--hold-seconds', type=int, default=1200)
    p.add_argument('--upload-bps', type=int, default=0)
    p.add_argument('--port', type=int, default=0)
    p.add_argument('--sample-interval-seconds', type=int, default=0,
                   help='optional sender observations every 1–60 seconds; 0 disables')
    p.add_argument('--observe-interface', help='optional local Linux interface TX counter (whole host, not Node only)')
    owned_relay.add_arguments(p)
    args = p.parse_args()
    config = owned_relay.load(args.owned_relay_config, args.owned_relay_sha256, args.mode)
    require(sys.platform.startswith('linux'), 'source benchmark requires Linux')
    require(re.fullmatch(r'[0-9a-f]{64}', args.sha256) and
            re.fullmatch(r'[0-9a-f]{64}', args.binary_sha256), 'invalid SHA-256')
    require(1 <= args.hold_seconds <= 86400 and 0 <= args.port <= 65535, 'invalid hold time or UDP port')
    require(args.sample_interval_seconds == 0 or
            (1 <= args.sample_interval_seconds <= 60 and
             args.hold_seconds // args.sample_interval_seconds + 2 <= 1000),
            'invalid sender observation interval or maximum sample count')
    require(args.observe_interface is None or args.sample_interval_seconds > 0,
            'interface counter requires explicit sampling')
    if args.observe_interface is not None:
        interface_counter(args.observe_interface)  # refuse an unavailable explicit counter before publishing
    require(args.upload_bps == 0 or 16384 <= args.upload_bps <= 2**63 - 1, 'invalid upload limit')
    require(not args.ticket_file.exists() and not args.ticket_file.is_symlink(), 'ticket file already exists')
    require(not args.report.exists() and not args.report.is_symlink(), 'report already exists')
    require(args.ticket_file.resolve() != args.report.resolve(), 'ticket and report must differ')
    directory = args.ticket_file.parent.resolve(strict=True).stat()
    require(stat.S_ISDIR(directory.st_mode) and directory.st_uid == os.geteuid()
            and not directory.st_mode & 0o022,
            'ticket directory must be owned by the caller and not group/world writable')
    binary = args.binary.resolve(strict=True)
    fixture = args.fixture.resolve(strict=True)
    require(binary.is_file() and fixture.is_file(), 'expected regular binary and model')
    require(file_sha(binary) == args.binary_sha256 and file_sha(fixture) == args.sha256, 'input SHA mismatch')
    size = fixture.stat().st_size
    require(size > 0, 'empty fixture')

    stopping = threading.Event()
    previous = {}
    for sig in (signal.SIGINT, signal.SIGTERM):
        previous[sig] = signal.signal(sig, lambda *_: stopping.set())

    try:
        with tempfile.TemporaryDirectory(prefix='burncloud-wan-seed-') as directory:
            root = Path(directory)
            env = {'HOME': str(root), 'PATH': str(root), 'BURNCLOUD_MODELS': str(root / 'models'),
                   'BURNCLOUD_REGISTRY': 'off', 'BURNCLOUD_HOST': '127.0.0.1:0',
                   'BURNCLOUD_P2P': args.mode, 'BURNCLOUD_P2P_PORT': str(args.port),
                   'BURNCLOUD_P2P_UPLOAD_BPS': str(args.upload_bps)}
            owned_relay.configured_env(env, config)
            log = root / 'server.log'
            with log.open('wb') as out:
                proc = subprocess.Popen([sys.executable, '-c', _SOURCE_CHILD, str(os.getpid()), str(binary)],
                                        env=env, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.DEVNULL, stderr=out)
            identity = None
            shared = False

            def cli(*commands):
                # Captured stdout may contain a ticket. Never echo stdout/stderr
                # from a failed command, or include an authorization in args.
                result = subprocess.run([str(binary), *commands], env=env, text=True,
                                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, timeout=120)
                require(result.returncode == 0, 'source CLI failed')
                return result.stdout.strip()

            try:
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    require(proc.poll() is None, 'source exited before ready')
                    match = re.search(r'http://127\.0\.0\.1:[0-9]+', log.read_text(errors='replace'))
                    if match:
                        break
                    if stopping.wait(.1):
                        raise RuntimeError('stopped before source ready')
                else:
                    raise RuntimeError('source did not listen')
                host = match.group()
                env['BURNCLOUD_HOST'] = host
                runtime = request(host, '/api/runtime')
                require(runtime.get('runtime') == 'burncloud-node', 'unexpected source runtime')
                owned_relay.verify_policy(request(host, '/api/p2p'), config)

                verified = json.loads(cli('deploy', 'benchmark-seed', '--file', str(fixture),
                                          '--offline', '--verify-only', '--sha256', args.sha256, '--json'))
                require(verified.get('verified') and verified.get('digest') == 'sha256:' + args.sha256
                        and verified.get('size') == size, 'installed source pin mismatch')
                if stopping.is_set():
                    raise RuntimeError('stopped before share')
                ticket = cli('p2p', 'share', 'benchmark-seed')
                shared = True
                require(ticket.startswith(('burncloud1_', 'olama1_')) and len(ticket.splitlines()) == 1,
                        'invalid private ticket')
                observations = None
                if args.sample_interval_seconds:
                    observations = SenderObservations(args.upload_bps, args.observe_interface, time.monotonic())
                    before = request(host, '/api/p2p')
                    owned_relay.verify_policy(before, config)
                    observations.capture(before)
                identity = write_private_ticket(args.ticket_file, ticket)
                del ticket
                print(f'Source ready (pid={proc.pid}); transfer the ticket file using a private channel.', flush=True)
                start = time.monotonic()
                next_sample = start + args.sample_interval_seconds
                while not stopping.is_set() and time.monotonic() - start < args.hold_seconds:
                    require(proc.poll() is None, 'source terminated unexpectedly')
                    now = time.monotonic()
                    remaining = args.hold_seconds - (now - start)
                    if (observations is not None and not observations.rejected and
                            now >= next_sample and remaining > 0):
                        try:
                            sample = request(host, '/api/p2p', timeout=min(2, remaining))
                            owned_relay.verify_policy(sample, config)
                            observations.capture(sample)
                        except Exception:
                            # A measurement defect must not be reported as a
                            # network or delivery result; never save the exception.
                            observations.rejected = True
                        next_sample = time.monotonic() + args.sample_interval_seconds
                    stopping.wait(min(.5, max(0, args.hold_seconds - (time.monotonic() - start))))
                hold = round(time.monotonic() - start, 3)
                state = request(host, '/api/p2p')
                owned_relay.verify_policy(state, config)
                if observations is not None and not observations.rejected:
                    try:
                        observations.capture(state)
                    except Exception:
                        observations.rejected = True
                cli('p2p', 'unshare', 'benchmark-seed')
                require(not request(host, '/api/p2p').get('shares'), 'source share was not revoked')
                shared = False
                remove_own_file(args.ticket_file, identity)
                identity = None
                report = {'version': runtime.get('version'), 'binary_sha256': args.binary_sha256,
                          'weight_sha256': args.sha256, 'size': size, 'mode': args.mode,
                          'udp_port_requested': args.port, 'upload_limit_bps': args.upload_bps,
                          'hold_seconds': hold, 'stopped_by_signal': stopping.is_set(),
                          'uploaded_application_bytes': state.get('uploaded', 0),
                          'local_node_id': state.get('node_id'), 'share_revoked': True,
                          'note': 'Sender upload counts are not confirmed receiver bytes or wire-path accounting.'}
                if observations is not None:
                    report['sender_observations'] = observations.report()
                if config is not None:
                    report.update(owned_relay_config_sha256=args.owned_relay_sha256, relay_policy='custom')
                with args.report.open('x', encoding='utf-8') as out:
                    json.dump(report, out, indent=2)
                    out.write('\n')
                print('Source stopped; share revoked.', flush=True)
            finally:
                try:
                    if identity is not None:
                        remove_own_file(args.ticket_file, identity)
                finally:
                    try:
                        if shared and proc.poll() is None:
                            try:
                                cli('p2p', 'unshare', 'benchmark-seed')
                            except Exception:
                                pass  # The isolated process must still stop.
                    finally:
                        if proc.poll() is None:
                            proc.terminate()
                            try:
                                proc.wait(timeout=10)
                            except subprocess.TimeoutExpired:
                                proc.kill()
                                proc.wait()
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


if __name__ == '__main__':
    main()
