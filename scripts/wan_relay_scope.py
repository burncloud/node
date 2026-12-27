#!/usr/bin/env python3
"""Disposable hosted-runner scope; never execute on a personal/production host.

Only the exact receiver UID's non-loopback UDP is blocked (IPv4 and IPv6).
The rules are created atomically in a unique inet table; no existing rule is
flushed, no TCP is blocked, and the table is always deleted by this scope.
This is test orchestration, not a product networking feature.
"""
import contextlib
import errno
import ipaddress
import os
from pathlib import Path
import socket
import signal
import subprocess
import time

import wan_relay_proof as proof
import wan_ticket as w


def authorized_host(ctx, env, uid):
    proof.rule_spec(ctx, uid)
    w.need(env.get("GITHUB_ACTIONS") == "true" and
           env.get("RUNNER_ENVIRONMENT") == "github-hosted" and
           env.get("RUNNER_OS") == "Linux" and
           env.get("GITHUB_REPOSITORY") == ctx["repo"] and
           env.get("GITHUB_RUN_ID") == str(ctx["run"]) and
           env.get("GITHUB_RUN_ATTEMPT") == str(ctx["attempt"]) and
           env.get("GITHUB_SHA") == ctx["candidate_source"],
           "only the exact ephemeral hosted receiver is allowed")


def table_name(ctx):
    return f"bcnode_relay_{ctx['run']}_{ctx['attempt']}"


def table_snapshot(raw, ctx, uid):
    """Accept only one exact table, base chain and UDP-drop rule."""
    data = w.parse(raw)
    w.need(isinstance(data, dict) and set(data) == {"nftables"} and
           isinstance(data["nftables"], list), "malformed nft output")
    rows = [row for row in data["nftables"] if set(row) != {"metainfo"}]
    w.need(len(rows) == 3 and all(isinstance(row, dict) and len(row) == 1 for row in rows)
           and {next(iter(row)) for row in rows} == {"table", "chain", "rule"},
           "unexpected nft table objects")
    objects = {key: value for row in rows for key, value in row.items()}
    name = table_name(ctx)
    table, chain, rule = (objects[k] for k in ("table", "chain", "rule"))
    w.need(table["family"] == chain["family"] == rule["family"] == "inet" and
           table["name"] == chain["table"] == rule["table"] == name and
           chain["name"] == rule["chain"] == "egress" and
           chain["type"] == "filter" and chain["hook"] == "output" and
           chain["prio"] == -100 and chain["policy"] == "accept",
           "incorrect table or output hook")
    match = lambda key, op, right: {"match": {"left": {"meta": {"key": key}},
                                              "op": op, "right": right}}
    expr = rule["expr"]
    w.need(len(expr) == 5 and expr[:2] == [match("skuid", "==", uid), match("oifname", "!=", "lo")]
           and expr[2] in (match("l4proto", "==", 17), match("l4proto", "==", "udp"))
           and set(expr[3]) == {"counter"} and expr[4] == {"drop": None},
           "incorrect UID/interface/protocol/drop rule")
    count = expr[3]["counter"]
    w.need(set(count) == {"packets", "bytes"} and all(type(v) is int and 0 <= v <= 2**63-1
                                                  for v in count.values()),
           "invalid kernel counters")
    w.need(all(type(obj.get("handle")) is int and obj["handle"] > 0
               for obj in (table, chain, rule)), "missing object handle")
    return tuple(obj["handle"] for obj in (table, chain, rule)), count["packets"]


def nft(*args, payload=None):
    result = subprocess.run(["sudo", "-n", "nft", *args], input=payload,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
    w.need(result.returncode == 0, "nft operation failed")
    return result.stdout


def absence(raw, ctx):
    """Verify only this named table is absent; never erase others."""
    data = w.parse(raw)
    w.need(isinstance(data, dict) and isinstance(data.get("nftables"), list),
           "invalid table listing")
    return not any(row.get("table", {}).get("family") == "inet" and
                   row["table"].get("name") == table_name(ctx) for row in data["nftables"])


def local_resolver_only(path=Path("/etc/resolv.conf")):
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        words = line.split("#", 1)[0].split()
        if words and words[0] == "nameserver":
            w.need(len(words) == 2, "invalid DNS resolver entry")
            entries.append(ipaddress.ip_address(words[1]))
    w.need(entries and all(addr.is_loopback for addr in entries),
           "runner must use a loopback DNS stub; do not silently permit external UDP DNS")


def blocked_probe():
    # RFC 5737 reserved address: no production service. The exact installed
    # rule must already have been verified. The kernel counter, not send()
    # success, establishes that the probe was dropped. No DNS is used here.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        try:
            sock.sendto(b"burncloud-relay-scope-probe", ("192.0.2.1", 9))
        except OSError as exc:
            if exc.errno not in (errno.EPERM,errno.EACCES):
                raise


def run_receiver_group(command, payload, timeout):
    """Bounded child and its descendants must exit before removing the rule."""
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, start_new_session=True) as child:
        try:
            child.communicate(input=payload, timeout=timeout)
            result = child.returncode
            try:
                os.killpg(child.pid, 0)
            except ProcessLookupError:
                return result
            # The live process group still owns the session ID; fail closed,
            # kill only that receiver's group before releasing the UDP scope.
            os.killpg(child.pid, signal.SIGKILL)
            raise ValueError("receiver left its own process group active")
        except BaseException:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait(timeout=5)
            raise


def ownership_record(ctx, uid):
    return {"schema": 1, "context": ctx, "uid": uid, "rule_sha256": proof.rule_digest(ctx, uid)}


def cleanup_owned(ctx, path, *, runner=nft, env=None, uid=None):
    """Idempotent fallback for a killed receiver step on the same hosted VM."""
    uid = os.geteuid() if uid is None else uid
    authorized_host(ctx, os.environ if env is None else env, uid)
    try:
        record = w.parse(w.read_file(path, w.MAX_JSON, private=True))
    except FileNotFoundError:
        return
    w.need(record == ownership_record(ctx, uid) and type(record["schema"]) is int,
           "owned scope marker mismatch")
    name = table_name(ctx)
    if not absence(runner("-j", "list", "tables"), ctx):
        # An unexpected table or chain is not ours to delete.
        table_snapshot(runner("-j", "-nn", "-a", "list", "table", "inet", name), ctx, uid)
        runner("delete", "table", "inet", name)
    w.need(absence(runner("-j", "list", "tables"), ctx), "owned table cleanup not established")
    path.unlink()


@contextlib.contextmanager
def scoped_udp_block(ctx, *, ownership_path, runner=nft, probe=blocked_probe,
                     local_dns=local_resolver_only, env=None, uid=None):
    uid = os.geteuid() if uid is None else uid
    env = os.environ if env is None else env
    authorized_host(ctx, env, uid)
    local_dns()
    name = table_name(ctx)
    # A previously present table is a refusal, not ours to remove. The marker
    # precedes the atomic create, so even a sudo timeout can be recovered.
    w.need(absence(runner("-j", "list", "tables"), ctx), "scope table already exists")
    w.write_new(ownership_path, w.encode(ownership_record(ctx, uid)))
    receipt = {}
    try:
        runner("-f", "-", payload=proof.rule_spec(ctx, uid).encode("ascii"))
        ids, initial = table_snapshot(runner("-j", "-nn", "-a", "list", "table", "inet", name), ctx, uid)
        probe()
        time.sleep(.05)
        probe_ids, after_probe = table_snapshot(runner("-j", "-nn", "-a", "list", "table", "inet", name), ctx, uid)
        w.need(probe_ids == ids and after_probe > initial, "UDP drop probe not established")
        yield receipt
        final_ids, final = table_snapshot(runner("-j", "-nn", "-a", "list", "table", "inet", name), ctx, uid)
        w.need(final_ids == ids and final >= after_probe, "scope changed or counter regressed")
        receipt.update(schema=1, context=ctx, profile=proof.PROFILE, uid=uid,
                       rule_sha256=proof.rule_digest(ctx, uid), probe_packets=after_probe-initial,
                       benchmark_packets=final-after_probe, rule_still_present=True)
    finally:
        cleanup_owned(ctx, ownership_path, runner=runner, env=env, uid=uid)
    receipt["cleanup_verified"] = True
    proof.verify_isolation(ctx, receipt)


def main():
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--context", type=Path, required=True)
    p.add_argument("--ownership", type=Path, required=True)
    p.add_argument("action", choices=("cleanup", "preflight"))
    a = p.parse_args()
    try:
        ctx = w.context(w.parse(w.read_file(a.context, w.MAX_JSON)))
        if a.action == "cleanup":
            cleanup_owned(ctx, a.ownership)
        else:
            authorized_host(ctx, os.environ, os.geteuid())
            local_resolver_only()
            nft("--version")
            print("Exact hosted receiver and local DNS preflight passed.")
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        raise SystemExit("Restricted hosted receiver scope rejected.") from None


if __name__ == "__main__":
    main()
