#!/usr/bin/env python3
"""Independent CI-only runtime package and exact-ID upload checker; never shipped."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import tarfile
import tempfile
import zipfile

FILES = {
    'BUILD-INFO': 0o644, 'README.md': 0o644, 'SHA256SUMS': 0o644,
    'THIRD-PARTY-NOTICES.txt': 0o644, 'burncloud': 0o755,
    'deploy/burncloud-node.service': 0o644, 'deploy/burncloud-node-user.sh': 0o755,
    'docs/deployment.md': 0o644, 'examples/Modelfile': 0o644,
    'examples/Modelfile.local': 0o644,
}
DIRS = {'', 'deploy', 'docs', 'examples'}
ARTIFACT_NAME = 'burncloud-node-linux-x86_64-runtime'
MAX_BYTES = 128 * 1024 * 1024


def require(condition, label):
    if not condition:
        raise ValueError(label)


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def verify(archive, checksum, original):
    version = original['version']
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version), 'invalid candidate version')
    source, binary, origin, run = (original[k] for k in
        ('source_sha', 'binary_sha256', 'archive_sha256', 'ci_run_id'))
    for value, length in ((source, 40), (binary, 64), (origin, 64)):
        require(re.fullmatch(r'[0-9a-f]{%s}' % length, value), 'invalid candidate identity')
    require(re.fullmatch(r'[1-9][0-9]*', run), 'invalid candidate run')
    root = f'burncloud-node-{version}-linux-x86_64-runtime'
    require(archive.name == root + '.tar.gz' and archive.stat().st_size <= MAX_BYTES,
            'runtime archive filename or size mismatch')
    archive_sha = sha(archive)
    require(checksum.stat().st_size <= 4096 and
            checksum.read_text(encoding='utf-8').split() == [archive_sha, archive.name],
            'runtime archive checksum mismatch')
    members, hashes, text = set(), {}, {}
    with tarfile.open(archive, 'r:gz') as tar:
        for item in tar:
            prefix = root + '/'
            require(item.name == root or item.name.startswith(prefix), 'runtime archive root differs')
            name = '' if item.name == root else item.name[len(prefix):]
            require(name in FILES or name in DIRS, 'unexpected runtime member: ' + name)
            require(name not in members, 'duplicate runtime member')
            members.add(name)
            if name in DIRS:
                require(item.isdir() and item.mode == 0o755 and item.size == 0, 'invalid runtime directory')
                continue
            require(item.isreg() and item.mode == FILES[name], 'invalid runtime regular file')
            limit = MAX_BYTES if name == 'burncloud' else 1024 * 1024
            require(0 < item.size <= limit, 'invalid runtime member size')
            with tar.extractfile(item) as stream:
                if name in {'BUILD-INFO', 'SHA256SUMS'}:
                    require(item.size <= 4096, 'oversized runtime metadata')
                    raw = stream.read()
                    text[name] = raw.decode('utf-8')
                    hashes[name] = hashlib.sha256(raw).hexdigest()
                else:
                    hashes[name] = hashlib.file_digest(stream, 'sha256').hexdigest()
    require(members == set(FILES) | DIRS, 'runtime member set is incomplete')
    expected_info = {
        'package_version': version, 'source_sha': source, 'source_candidate_archive_sha256': origin,
        'binary_sha256': binary, 'source_ci_run_id': run, 'scope': 'runtime-only-candidate',
    }
    pairs = [line.split('=', 1) for line in text['BUILD-INFO'].splitlines()]
    require(all(len(p) == 2 for p in pairs) and len(pairs) == len(expected_info) and
            dict(pairs) == expected_info, 'runtime BUILD-INFO differs from original candidate')
    check = [line.split('  ', 1) for line in text['SHA256SUMS'].splitlines()]
    expected_check = {name: digest for name, digest in hashes.items() if name != 'SHA256SUMS'}
    require(all(len(p) == 2 for p in check) and len(check) == len(expected_check) and
            {name: digest for digest, name in check} == expected_check, 'runtime file checksums differ')
    require(hashes['burncloud'] == binary, 'runtime binary differs from original candidate')
    return {'source_sha': source, 'version': version, 'ci_run_id': run,
            'origin_archive_sha256': origin, 'runtime_archive_sha256': archive_sha,
            'binary_sha256': binary, 'regular_files': len(FILES), 'directories': len(DIRS),
            'python_files': 0, 'scope': 'runtime-only candidate, no launch/GPU claim'}


def verify_uploaded(outer_path, digest, dist, original):
    require(outer_path.stat().st_size <= MAX_BYTES and sha(outer_path) == digest,
            'runtime artifact ZIP size/digest differs')
    archive_name = f"burncloud-node-{original['version']}-linux-x86_64-runtime.tar.gz"
    limits = {archive_name: MAX_BYTES, archive_name + '.sha256': 4096}
    with zipfile.ZipFile(outer_path) as outer:
        entries = outer.infolist()
        require(len(entries) == len(limits) and {x.filename for x in entries} == set(limits),
                'runtime artifact must contain exactly archive and checksum')
        for item in entries:
            kind = stat.S_IFMT(item.external_attr >> 16)
            require(not item.is_dir() and kind in (0, stat.S_IFREG) and
                    0 < item.file_size <= limits[item.filename], 'invalid runtime artifact member')
            with outer.open(item) as remote, (dist / item.filename).open('rb') as local:
                while True:
                    a, b = remote.read(1024*1024), local.read(1024*1024)
                    require(a == b, 'uploaded runtime file differs from original bytes')
                    if not a:
                        break
    return verify(dist / archive_name, dist / (archive_name + '.sha256'), original)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dist', type=Path, required=True)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--readback', action='store_true')
    args = parser.parse_args()
    require(args.manifest.stat().st_size <= 8192, 'invalid candidate metadata')
    original = json.loads(args.manifest.read_text(encoding='utf-8'))
    name = f"burncloud-node-{original['version']}-linux-x86_64-runtime.tar.gz"
    record = verify(args.dist / name, args.dist / (name + '.sha256'), original)
    if args.readback:
        repo, run, source, artifact_id, raw_digest, token = (os.environ[k] for k in
            ('GITHUB_REPOSITORY', 'GITHUB_RUN_ID', 'GITHUB_SHA', 'ARTIFACT_ID', 'ARTIFACT_DIGEST', 'GITHUB_TOKEN'))
        digest = raw_digest.removeprefix('sha256:')
        require(re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repo) and
                re.fullmatch(r'[1-9][0-9]*', artifact_id) and re.fullmatch(r'[0-9a-f]{64}', digest) and
                run == record['ci_run_id'] and source == record['source_sha'] and bool(token),
                'runtime upload identity differs from exact source/run')
        fetch = runpy.run_path(str(Path(__file__).with_name('verify-uploaded-candidate.py')))['fetch_exact']
        endpoint = f'https://api.github.com/repos/{repo}/actions/artifacts/{artifact_id}'
        with tempfile.TemporaryDirectory(prefix='node-runtime-readback-') as tmp:
            outer = Path(tmp) / 'original.zip'
            fetch(endpoint, token, artifact_id, run, digest, outer, artifact_name=ARTIFACT_NAME)
            record = verify_uploaded(outer, digest, args.dist, original)
        record.update({'artifact_id': artifact_id, 'artifact_sha256': digest,
                       'original_two_files_byte_identical': True})
    print(json.dumps(record, indent=2))


if __name__ == '__main__':
    main()
