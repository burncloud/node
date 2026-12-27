#!/usr/bin/env python3
"""Extra acceptance gate for a deliberately restricted hosted receiver.

The existing receive-relay mode permits direct transport; it is not itself
evidence of relay-only operation. This module verifies the extra evidence
contract only. Do not use it as an authorization to change host networking.
"""
import argparse
import hashlib
import json
from pathlib import Path

import wan_ticket as w

PROFILE = w.RELAY_PROFILE
RECEIPT_FIELDS = {
    "schema", "context", "profile", "uid", "rule_sha256", "probe_packets",
    "benchmark_packets", "rule_still_present", "cleanup_verified",
}


def rule_spec(ctx, uid):
    """Canonical, dedicated inet-family rule for an ephemeral hosted job."""
    w.context(ctx)
    w.need(ctx["mode"] == "receive-relay" and ctx["run"] > 0 and ctx["attempt"] == 1 and ctx.get("network_profile") == PROFILE,
           "requires an explicit first-attempt hosted receive-relay run")
    w.need(type(uid) is int and 1 <= uid <= 2**31 - 1, "non-root receiver UID required")
    table = f"bcnode_relay_{ctx['run']}_{ctx['attempt']}"
    return (
        f"create table inet {table}\n"
        f"add chain inet {table} egress {{ type filter hook output priority -100; policy accept; }}\n"
        f"add rule inet {table} egress meta skuid {uid} oifname != \"lo\" "
        "meta l4proto udp counter drop\n"
    )


def rule_digest(ctx, uid):
    return hashlib.sha256(rule_spec(ctx, uid).encode("ascii")).hexdigest()


def verify_isolation(ctx, receipt):
    w.need(isinstance(receipt, dict) and set(receipt) == RECEIPT_FIELDS,
           "wrong isolation evidence fields")
    w.need(type(receipt["schema"]) is int and receipt["schema"] == 1 and
           w.context(receipt["context"]) == ctx and receipt["profile"] == PROFILE,
           "isolation evidence context/profile mismatch")
    w.need(receipt["rule_sha256"] == rule_digest(ctx, receipt["uid"]),
           "wrong non-loopback UDP rule identity")
    for key in ("probe_packets", "benchmark_packets"):
        w.need(type(receipt[key]) is int and 0 <= receipt[key] <= 2**63-1,
               "invalid packet counter")
    w.need(receipt["probe_packets"] > 0 and receipt["rule_still_present"] is True and
           receipt["cleanup_verified"] is True, "enforcement or cleanup not established")
    return receipt


def verify_routes(sources):
    w.need(isinstance(sources,list) and len(sources)==2 and all(source["route"] == "relay" and source["last_route"] == "relay"
               and source["sampled_route_bytes"] == {"direct": 0, "relay": source["bytes"], "unknown": 0}
               and type(source["bytes"]) is int and source["bytes"] > 0 for source in sources),
           "every sampled byte must come through a relay from both sources")


def bind_verified_result(ctx, result, receipt):
    verify_isolation(ctx, receipt)
    verify_routes(result["sampled_sources"])
    result.update(
        network_profile=PROFILE,
        receiver_udp_drop_probe_packets=receipt["probe_packets"],
        receiver_udp_drop_benchmark_packets=receipt["benchmark_packets"],
        scope=("Three hosted runner kernels; receiver UID non-loopback UDP blocked during the test; "
               "all sampled application bytes labeled relay; not packet-level wire accounting, "
               "not public-ISP/NAT/geographic coverage or production SLA.")
    )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("context", "source1", "source2", "receiver", "isolation", "report"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    try:
        ctx = w.context(w.parse(w.read_file(args.context, w.MAX_JSON)))
        import wan_report
        inputs = [w.parse(w.read_file(getattr(args, key), 96*1024))
                  for key in ("source1", "source2", "receiver", "isolation")]
        source1, source2, receiver, isolation = inputs
        w.need("isolation" not in receiver or receiver["isolation"] == isolation, "mismatched isolation evidence")
        receiver["isolation"] = isolation
        result = wan_report.verify(ctx, source1, source2, receiver)
        w.write_new(args.report, w.encode(result))
        print(json.dumps(result, indent=2))
    except (ValueError, OSError, KeyError, TypeError):
        raise SystemExit("Relay-only evidence rejected; do not claim relay-only acceptance.") from None


if __name__ == "__main__":
    main()
