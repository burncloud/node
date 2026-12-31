#!/usr/bin/env python3
"""Export only redacted metadata for an already-issued resident CMS grant.

This owner-local operation neither issues nor renews grants, reads plaintext
tickets, decrypts CMS, starts a source, nor communicates with the recipient.
The owner chooses the exact private receipt and ciphertext to export.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time

RECEIPT_SCOPE = "private owner receipt; share only the sealed CMS and redacted metadata"
KEYS = {"result", "grant_ids", "lease_seconds", "expires_at_utc", "recipient_sha256",
        "cipher_sha256", "cipher_bytes", "resource_digests", "scope"}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(value):
    need(type(value) is str, "invalid SHA-256 pin")
    if value.startswith("sha256:"):
        value = value[7:]
    need(re.fullmatch("[0-9a-f]{64}", value) is not None, "invalid SHA-256 pin")
    return value


def ordinary_ancestors(path):
    need(path.is_absolute() and ".." not in path.parts and
         not any(c in str(path) for c in ("\n", "\r", "\0")), "absolute local path required")
    for parent in path.parents:
        need(stat.S_ISDIR(parent.lstat().st_mode), "nonordinary ancestor")


def private_directory(path):
    ordinary_ancestors(path)
    m = path.lstat()
    need(stat.S_ISDIR(m.st_mode) and m.st_uid == os.getuid()
         and m.st_mode & 0o077 == 0, "owner-private ordinary output directory required")


def private_read(path, maximum):
    ordinary_ancestors(path)
    private_directory(path.parent)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
         and before.st_nlink == 1 and before.st_mode & 0o077 == 0
         and 0 < before.st_size <= maximum, "owner-private ordinary input required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        opened = os.fstat(f.fileno())
        need((opened.st_dev, opened.st_ino, opened.st_size, opened.st_mode,
              opened.st_uid, opened.st_nlink) ==
             (before.st_dev, before.st_ino, before.st_size, before.st_mode,
              before.st_uid, before.st_nlink), "input changed before read")
        data = f.read(maximum + 1)
        after = os.fstat(f.fileno())
        need(len(data) == before.st_size and
             (after.st_size, after.st_mtime_ns, after.st_ctime_ns,
              after.st_mode, after.st_nlink) ==
             (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns,
              opened.st_mode, opened.st_nlink), "input changed during read")
    return data


def unique_json(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            need(key not in result, "duplicate owner receipt field")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def redacted(receipt_raw, cipher, expected_recipient, expected_digests, minimum, now):
    obj = unique_json(receipt_raw)
    need(type(obj) is dict and set(obj) == KEYS and obj["result"] == "ok"
         and obj["scope"] == RECEIPT_SCOPE, "unexpected resident owner receipt")
    lease, expiry = obj["lease_seconds"], obj["expires_at_utc"]
    need(type(lease) is int and 60 <= lease <= 7200 and type(expiry) is int
         and type(now) is int and type(minimum) is int and 120 <= minimum <= 7200
         and expiry - now >= minimum and expiry <= now + lease + 5,
         "grant expiry or remaining transfer window invalid")
    supplied = obj["resource_digests"]
    need(type(supplied) is list and 1 <= len(supplied) <= 2
         and type(expected_digests) is list and len(expected_digests) == len(supplied),
         "explicit resource pin set required")
    wanted = {digest(x) for x in expected_digests}
    actual = {digest(x) for x in supplied}
    need(len(wanted) == len(actual) == len(supplied) and wanted == actual,
         "resident resource pins differ")
    ids = obj["grant_ids"]
    need(type(ids) is list and len(ids) == len(supplied)
         and all(type(x) is str and re.fullmatch("[0-9a-f]{32}",x) for x in ids)
         and len(set(ids)) == len(ids),
         "invalid local owner grant receipt")
    recipient = digest(expected_recipient)
    need(digest(obj["recipient_sha256"]) == recipient, "recipient public pin differs")
    pin = hashlib.sha256(cipher).hexdigest()
    need(type(obj["cipher_bytes"]) is int and 0 < obj["cipher_bytes"] <= 65536
         and obj["cipher_bytes"] == len(cipher) and digest(obj["cipher_sha256"]) == pin,
         "sealed CMS identity differs")
    # Construct an allow-listed projection, never serialize the input receipt.
    return {"schema":1, "result":"ready", "source_profile":"resident-grant",
            "scope":"encrypted CMS identity and bounded grant metadata only; not network or GPU acceptance",
            "cipher_sha256":pin, "cipher_bytes":len(cipher),
            "recipient_public_sha256":recipient,
            "resource_digests":["sha256:"+x for x in sorted(wanted)],
            "lease_seconds":lease, "expires_at_utc":expiry, "checked_at_utc":now,
            "minimum_remaining_seconds":minimum}


def atomic_private_json(path, data):
    private_directory(path.parent)
    need(not path.exists() and not path.is_symlink(), "redacted output already exists")
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".resident-handoff-", delete=False) as f:
        temp = Path(f.name)
        try:
            f.write((json.dumps(data, indent=2, sort_keys=True)+"\n").encode())
            f.flush()
            os.fsync(f.fileno())
            # No-clobber link; destination remains mode 0600.
            os.link(temp, path, follow_symlinks=False)
        finally:
            temp.unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def export(owner_receipt, cipher, output, expected_recipient, expected_digests, minimum):
    need(os.name == "posix" and os.getuid() != 0, "dedicated non-root Linux owner required")
    ordinary_ancestors(output)
    private_directory(output.parent)
    need(not output.exists() and not output.is_symlink(), "redacted output already exists")
    raw = private_read(owner_receipt, 16 * 1024)
    sealed = private_read(cipher, 65536)
    result = redacted(raw, sealed, expected_recipient, expected_digests, minimum, int(time.time()))
    atomic_private_json(output, result)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--owner-receipt", required=True, type=Path)
    p.add_argument("--cipher", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--expected-recipient-sha256", required=True)
    p.add_argument("--expected-digest", required=True, action="append")
    p.add_argument("--minimum-remaining-seconds", required=True, type=int)
    a = p.parse_args()
    try:
        print(json.dumps(export(a.owner_receipt, a.cipher, a.output,
                                a.expected_recipient_sha256, a.expected_digest,
                                a.minimum_remaining_seconds), sort_keys=True))
    except (OSError, ValueError, TypeError, KeyError):
        # Operator files and grant IDs must not enter a shared error log.
        raise SystemExit("resident handoff rejected; verify private inputs, pins, and expiry") from None


if __name__ == "__main__":
    main()
