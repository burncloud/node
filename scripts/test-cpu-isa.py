#!/usr/bin/env python3
"""Check the standalone Rust control plane on emulated CPU profiles.

The official external engine is independently tested natively in clean CI.
Do not mistake QEMU control-plane checks for upstream CPU/GPU compatibility.
"""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

EMBED_SHA = '797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662'


def file_sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def run(args, root, cpu, command):
    env = {k: v for k, v in os.environ.items()
           if not k.lower().startswith(('burncloud_', 'olama_', 'ollama_'))}
    env.update(HOME=str(root), XDG_CONFIG_HOME=str(root / 'config'),
               XDG_DATA_HOME=str(root / 'data'), XDG_CACHE_HOME=str(root / 'cache'),
               BURNCLOUD_MODELS=str(root / 'models'), BURNCLOUD_HOST='127.0.0.1:0',
               BURNCLOUD_REGISTRY='off', BURNCLOUD_P2P='off',
               BURNCLOUD_NUM_THREAD='1', TOKIO_WORKER_THREADS='2')
    return subprocess.run([str(args.qemu), '-cpu', cpu, str(args.binary), *command],
                          env=env, text=True, capture_output=True, timeout=120, check=False)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for path in ('qemu', 'binary', 'embed'):
        ap.add_argument('--' + path, type=Path, required=True)
    args = ap.parse_args()
    for name in ('qemu', 'binary', 'embed'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    assert file_sha(args.embed) == EMBED_SHA
    profiles = ['Nehalem', 'SandyBridge', 'Haswell-noTSX']
    profiles += ['Haswell-noTSX,-' + flag for flag in ('sse4.2','avx','avx2','fma','f16c','bmi2')]
    with tempfile.TemporaryDirectory(prefix='burncloud-cpu-isa-') as temp:
        root = Path(temp)
        for cpu in profiles:
            version = run(args, root, cpu, ['--version'])
            assert version.returncode == 0 and 'burncloud ' in version.stdout, (cpu, version)
            preflight = run(args, root, cpu, ['check-cpu'])
            assert preflight.returncode == 0 and 'Rust control-plane CPU check passed' in preflight.stdout, (cpu, preflight)
            embed = run(args, root, cpu, ['infer', str(args.embed), 'hello', '--embed',
                                          '--sha256', EMBED_SHA, '--json'])
            assert embed.returncode != 0 and 'official external engine is not configured' in embed.stderr, (cpu, embed)
            assert not (root / 'models').exists(), (cpu, 'unexpected model state')
            print(f'{cpu}: Rust control plane and fail-closed missing-engine contract PASS', flush=True)


if __name__ == '__main__':
    main()
