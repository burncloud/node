#!/usr/bin/env python3
"""Offline negative controls against the exact locally built runtime-only candidate."""
import argparse
import copy
import io
import json
from pathlib import Path
import runpy
import tarfile
import tempfile
import zipfile

checker = runpy.run_path(str(Path(__file__).with_name('verify-runtime-package.py')))
verify, verify_uploaded, sha = (checker[k] for k in ('verify', 'verify_uploaded', 'sha'))


def rejected(fn, label):
    try:
        fn()
    except ValueError as exc:
        print(f'PASS rejected {label}: {exc}')
    else:
        raise AssertionError(f'accepted {label}')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--dist', type=Path, required=True)
    p.add_argument('--manifest', type=Path, required=True)
    args = p.parse_args()
    origin = json.loads(args.manifest.read_text())
    name = f"burncloud-node-{origin['version']}-linux-x86_64-runtime.tar.gz"
    archive, checksum = args.dist / name, args.dist / (name + '.sha256')
    actual = verify(archive, checksum, origin)
    assert actual['python_files'] == 0 and actual['regular_files'] == 10
    with tempfile.TemporaryDirectory(prefix='runtime-package-controls-') as tmp:
        root = Path(tmp)
        outer = root / 'good.zip'
        with zipfile.ZipFile(outer, 'w') as z:
            for f in (archive, checksum):
                z.write(f, f.name)
        assert verify_uploaded(outer, sha(outer), args.dist, origin) == actual
        print('PASS exact runtime tar and two-file ZIP')
        for key in ('source_sha', 'binary_sha256', 'archive_sha256', 'ci_run_id'):
            mutant = dict(origin)
            mutant[key] = '9' * len(mutant[key])
            rejected(lambda: verify(archive, checksum, mutant), f'false {key}')
        rejected(lambda: verify_uploaded(outer, '0'*64, args.dist, origin), 'false ZIP digest')
        extra = root / 'extra.zip'
        with zipfile.ZipFile(extra, 'w') as z:
            for f in (archive, checksum):
                z.write(f, f.name)
            z.writestr('test.py', 'print("never shipped")')
        rejected(lambda: verify_uploaded(extra, sha(extra), args.dist, origin), 'extra Python ZIP member')
        changed = root / 'changed.zip'
        with zipfile.ZipFile(changed, 'w') as z:
            z.write(archive, archive.name)
            z.writestr(checksum.name, checksum.read_bytes() + b'\n')
        rejected(lambda: verify_uploaded(changed, sha(changed), args.dist, origin), 'changed original checksum bytes')
        d = root / 'mutations'
        d.mkdir()
        new_archive, new_checksum = d / archive.name, d / checksum.name
        for mode in ('extra', 'duplicate', 'symlink', 'tampered-checksums', 'mode'):
            with tarfile.open(archive, 'r:gz') as src, tarfile.open(new_archive, 'w:gz', compresslevel=1) as dest:
                base = archive.name.removesuffix('.tar.gz')
                for item in src:
                    if mode == 'symlink' and item.name == base + '/burncloud':
                        replacement = tarfile.TarInfo(item.name)
                        replacement.type = tarfile.SYMTYPE
                        replacement.linkname = '/tmp/fake'
                        dest.addfile(replacement)
                        continue
                    if mode == 'tampered-checksums' and item.name == base + '/SHA256SUMS':
                        data = src.extractfile(item).read().replace(b'  README.md', b'  ../../README.md')
                        replacement = copy.copy(item)
                        replacement.size = len(data)
                        dest.addfile(replacement, io.BytesIO(data))
                        continue
                    if mode == 'mode' and item.name == base + '/burncloud':
                        item.mode = 0o4755
                    dest.addfile(item, src.extractfile(item) if item.isreg() else None)
                if mode in ('extra', 'duplicate'):
                    new = tarfile.TarInfo(base + ('/test.py' if mode == 'extra' else '/README.md'))
                    new.size = 1
                    dest.addfile(new, io.BytesIO(b'x'))
            new_checksum.write_text(f'{sha(new_archive)}  {new_archive.name}\n')
            rejected(lambda: verify(new_archive, new_checksum, origin), mode)
    print('PASS all runtime-only independent negative controls')


if __name__ == '__main__':
    main()
