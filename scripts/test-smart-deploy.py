#!/usr/bin/env python3
"""Real smart-deploy smoke against an exact extracted CPU candidate, offline."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile

base = runpy.run_path(str(Path(__file__).with_name('test-runtime-resilience.py')))
CHAT_SHA = base['CHAT_SHA']
EMBED_SHA = base['EMBED_SHA']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('binary', 'manifest', 'chat', 'embed'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    for name in ('binary', 'manifest', 'chat', 'embed'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    candidate = base['candidate'](args)
    with tempfile.TemporaryDirectory(prefix='burncloud-smart-deploy-') as root:
        server = base['Server'](args.binary, Path(root), 8)
        # All state is isolated; no registry or peer traffic, no user config.
        server.env['BURNCLOUD_MAX_LOADED_MODELS'] = '2'
        try:
            runtime = server.start()
            assert runtime['version'] == candidate['version']
            assert runtime['gpu_offload_supported'] is False
            report = server.checked('/api/recommendations')
            assert report['hardware']['gpu_offload_supported'] is False
            assert all(p['cpu_eligible'] and not p['gpu_eligible'] for p in report['profiles'])

            def run(profile, path):
                return subprocess.run([
                    str(args.binary), 'quick-deploy', profile, '--compute', 'cpu',
                    '--file', str(path), '--json',
                ], env={**server.env, 'BURNCLOUD_HOST': server.base},
                    cwd=root, stdin=subprocess.DEVNULL, capture_output=True,
                    text=True, timeout=180)

            wrong = run('chat-small', args.embed)
            assert wrong.returncode != 0 and 'pinned starter SHA-256' in wrong.stderr
            assert server.checked('/api/tags')['models'] == []
            for profile, path, digest, kind in (
                ('chat-small', args.chat, CHAT_SHA, 'text'),
                ('embedding-small', args.embed, EMBED_SHA, 'embedding'),
            ):
                result = run(profile, path)
                if result.returncode != 0:
                    raise RuntimeError(f'quick deploy {profile} failed: {result.stderr}')
                data = json.loads(result.stdout)
                assert data['profile'] == profile
                assert data['status'] == 'ready' and data['verified'] is True
                assert data['source'] == 'file' and data['digest'] == 'sha256:' + digest
                assert data['compute_requested'] == 'cpu' and data['num_gpu_requested'] == 0
                assert data['actual_gpu_placement_verified'] is False
                assert data['real_inference']['kind'] == kind
                assert data['real_inference']['real_result'] is True
                if kind == 'embedding':
                    assert data['real_inference']['dimensions'] == 384
                else:
                    assert data['real_inference']['generated_tokens'] > 0
                server.verify(data['model'], digest)
                license_text = server.checked('/api/show', {'model': data['model']})['license']
                expected_license = {
                    'chat-small': '58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd',
                    'embedding-small': 'c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4',
                }[profile]
                assert hashlib.sha256(license_text.encode()).hexdigest() == expected_license
                assert any(m['name'] == data['model'] and m['digest'] == digest
                           for m in server.checked('/api/ps')['models'])
                print(f'{profile}: pinned real offline CPU inference PASS', flush=True)
            measured = subprocess.run([
                str(args.binary), 'benchmark-embed', 'burncloud-minilm:latest',
                '--sha256', EMBED_SHA, '--dimensions', '384', '--compute', 'cpu',
                '--threads', '1', '--batches', '2', '--batch-size', '2', '--max-seconds', '60',
            ], env={**server.env, 'BURNCLOUD_HOST': server.base}, cwd=root,
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180)
            if measured.returncode != 0:
                raise RuntimeError(f'local embedding benchmark failed: {measured.stderr}')
            bench = json.loads(measured.stdout)
            assert bench['result'] == 'pass' and bench['documents_completed'] == 4
            assert bench['embedding_dimensions'] == 384 and bench['input_tokens'] > 0
            assert bench['weight_sha256'] == 'sha256:' + EMBED_SHA
            assert bench['admission_delta_verified'] is True and bench['actual_gpu_placement_verified'] is False
            assert bench['measured_ms'] > 0 and bench['input_tokens_per_second'] > 0
            print('Actual local embedding throughput (four synthetic documents) PASS', flush=True)
        finally:
            server.stop()
    print(f'Smart deployment PASS for exact candidate {candidate["binary_sha256"]}; no GPU or WAN', flush=True)


if __name__ == '__main__':
    main()
