#!/usr/bin/env python3
"""Hosted one-shot owner-approved relay configuration, no network access.

The public request contains only a digest. An explicitly provided job-scoped
configuration must match that digest. Never echo or publish its URLs. This
helper neither sets a GitHub secret nor authorizes any relay deployment.
"""
import argparse
import hashlib
import ipaddress
import os
from pathlib import Path
import re
from urllib.parse import urlsplit
import wan_ticket as w


def validated_bytes(value, pin):
    w.need(isinstance(pin,str) and w.HEX64.fullmatch(pin),"exact pin required")
    w.need(isinstance(value,str) and 0<len(value)<=4096 and re.fullmatch(r"[!-~]+",value),"invalid configuration")
    raw=value.encode("ascii")
    w.need(hashlib.sha256(raw).hexdigest()==pin,"configuration digest mismatch")
    urls=value.split(",")
    w.need(1<=len(urls)<=8 and len(set(urls))==len(urls),"invalid relay count")
    normalized=set()
    for raw_url in urls:
        w.need(0<len(raw_url)<=512 and not any(c in raw_url for c in "@?#%\\"),"invalid relay URL")
        u=urlsplit(raw_url)
        hostname=u.hostname
        w.need(u.scheme=="https" and hostname and u.path in ("","/") and not u.username and not u.password
               and not u.netloc.endswith(":") and (u.port is None or 1<=u.port<=65535),"hosted test needs bare HTTPS relay")
        try:
            ip=ipaddress.ip_address(hostname)
        except ValueError:
            w.need(len(hostname)<=253 and "." in hostname and not hostname.endswith((".localhost",".local",".internal"))
                   and not re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]+)",hostname.rsplit(".",1)[1])
                   and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",part) for part in hostname.split(".")),"hosted relay hostname invalid")
        else:
            w.need(ip.is_global and not ip.is_multicast and not ip.is_unspecified and not ip.is_reserved and not ip.is_link_local,"hosted relay needs global address")
        authority=(hostname,u.port or 443)
        w.need(authority not in normalized,"duplicate relay authority")
        normalized.add(authority)
    return raw


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sha256",required=True)
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    raw=validated_bytes(os.environ.get("BURNCLOUD_TEST_OWNED_RELAY_CONFIG"),args.sha256)
    if args.output is not None:
        w.write_new(args.output,raw)
    print("Explicit owner relay configuration digest matched; no URL logged.")


if __name__=="__main__":
    try:main()
    except (ValueError,OSError,UnicodeError):raise SystemExit("Owned relay configuration missing, invalid, or not authorized by exact request digest.") from None
