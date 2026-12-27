"""Offline, explicitly pinned relay configuration for test harnesses.

The actual Node binary parses and enforces its owner relay allowlist. Do not
pass ambient configuration; the independent pin must be supplied explicitly.
"""
import hashlib
import os
import re
import stat
from pathlib import Path

MAX_BYTES = 4096
RELAY_ENV = "BURNCLOUD_P2P_RELAY_URLS"


def add_arguments(parser):
    parser.add_argument("--owned-relay-config", type=Path,
                        help="owner-only 0600 file containing exact comma-separated relay URLs")
    parser.add_argument("--owned-relay-sha256",
                        help="independently known SHA-256 of the complete configuration file")


def load(path, pin, mode):
    if path is None and pin is None:
        return None
    if path is None or not isinstance(pin, str) or not re.fullmatch(r"[0-9a-f]{64}", pin):
        raise ValueError("owned relay configuration and exact SHA-256 must be provided together")
    if mode not in ("relay", "receive-relay"):
        raise ValueError("owned relay configuration requires explicit relay mode")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or
                    before.st_uid != os.geteuid() or stat.S_IMODE(before.st_mode) != 0o600 or
                    not 0 < before.st_size <= MAX_BYTES):
                raise ValueError("owned relay configuration must be a bounded private regular file")
            with os.fdopen(fd, "rb", closefd=False) as src:
                raw = src.read(MAX_BYTES + 1)
            after = os.fstat(fd)
            if (len(raw) != before.st_size or len(raw) > MAX_BYTES or
                    (after.st_size, after.st_mtime_ns, after.st_ctime_ns) !=
                    (before.st_size, before.st_mtime_ns, before.st_ctime_ns)):
                raise ValueError("owned relay configuration changed during read")
        finally:
            os.close(fd)
    except OSError:
        raise ValueError("cannot read private owned relay configuration") from None
    if hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError("owned relay configuration SHA-256 mismatch")
    # The product parser, not Python, validates URL schemes, hosts, duplicates,
    # credentials, and limits. Disallow line breaks and non-ASCII bytes here
    # so any exact configuration has one unambiguous environment encoding.
    if not re.fullmatch(rb"[ -~]+", raw):
        raise ValueError("owned relay configuration must be a single printable ASCII line")
    return raw.decode("ascii")


def configured_env(env, config):
    env.pop(RELAY_ENV, None)
    if config is not None:
        env[RELAY_ENV] = config


def verify_policy(status, config):
    if config is not None and (not isinstance(status, dict) or
            status.get("relay") is not True or status.get("relay_policy") != "custom"):
        raise ValueError("actual runtime did not confirm the configured owned relay policy")


def verify_receipt(ctx, raw):
    pin = ctx.get("owned_relay_config_sha256")
    if pin is None:
        if "owned_relay_config_sha256" in raw or "relay_policy" in raw:
            raise ValueError("unexpected owned relay receipt without authorized context")
    elif raw.get("owned_relay_config_sha256") != pin or raw.get("relay_policy") != "custom":
        raise ValueError("actual receipt missing exact owned relay configuration")
