"""Classify bounded, redacted direct-route observations, never reachability or cause.

A ticket contains candidate addresses, not a route proof. LAN/VPN paths may
reach private addresses, and a global address is not necessarily reachable.
"""
ROUTE_KEYS = {"loopback", "non_global", "global", "relay", "unknown"}


def validate_counts(routes):
    if not isinstance(routes, list) or len(routes) not in (0, 2):
        raise ValueError("invalid bounded ticket route counts")
    for counts in routes:
        if (not isinstance(counts, dict) or set(counts) != ROUTE_KEYS
                or any(type(n) is not int or not 0 <= n <= 64 for n in counts.values())
                or sum(counts.values()) > 64):
            raise ValueError("invalid bounded ticket route counts")
    return routes


def assessment(mode, diag, routes):
    """A narrowly supported negative observation, never authorization to retry."""
    validate_counts(routes)
    if (mode not in ("direct", "receive-direct") or not isinstance(diag, dict)
            or diag.get("schema") != 4 or diag.get("result") != "inconclusive"
            or diag.get("phase") != "transfer" or diag.get("reason") != "no_reachable_peer_piece_table"
            or type(diag.get("peer_bytes_observed")) is not int or diag["peer_bytes_observed"] != 0
            or len(routes) != 2):
        return "not_established"
    obs = diag.get("observation")
    if (not isinstance(obs, dict) or obs.get("endpoint_initialized") is not True
            or obs.get("last_stage") != "finding peers" or obs.get("terminal_state") != "interrupted"
            or type(obs.get("verified_progress_events")) is not int
            or obs["verified_progress_events"] != 0
            or type(obs.get("verified_peer_bytes_in_timed_polls")) is not int
            or obs["verified_peer_bytes_in_timed_polls"] != 0):
        return "not_established"
    if all(c["global"] == c["relay"] == c["unknown"] == 0
           and c["non_global"] + c["loopback"] > 0 for c in routes):
        return "no_global_direct_address_advertised"
    return "not_established"
