# Native bounded probe cache profiles

Default `-ProbeOnly` behavior remains the strict resume case used by the
physical RTX 3060: at least 64 MiB reused, both whole-window and recent
verified goodput at least 524,288 B/s, first verified progress and maximum
sampled progress gap at most 60 seconds, zero origin, independent content
pin and existing route policy.

For an explicitly authorized fresh receiver trial, add
`-ProbeProfile Cold` to the existing command. This is available only
with `-ProbeOnly`, creates a new GUID-named dedicated cache under the
specified work parent and does not inspect, replace or remove the
existing warm cache. Reuse must be exactly zero. No current physical
seed/ticket or sender role is authorized by the option.

The report separately records `network_result`, `resume_result` and
`cache_profile_result`. In Cold, `resume_result` is not-applicable
(not a pass). The top-level probe result requires both network and
the selected cache-profile criterion. A cold network pass cannot
substitute for the required RTX3060 warm resume proof. A resumed
slow route fails even with good cache reuse. Full file SHA and actual GPU
remain separate acceptance steps.

The synthetic native PowerShell control includes a cold fast sample
(verified 1 MiB/s, every 4 seconds), warm fast, warm slow, cold slow,
insufficient warm reuse and a contaminated cold cache. No actual WAN or
reverse test is implied by these controls; reverse direction requires
separate data source and receiver roles, not ACKs from an inbound test.

## Independently audit a redacted 900-second single-source cold direct report

For the separately authorized cold 900-second direct test, the receiving
owner returns only the original redacted `p2p-model-report.json` and its
independently computed SHA-256. The reviewing operator must obtain the expected
Node source and EXE pins from the already verified candidate, not from the
receipt itself. The independent Python verifier does not use PowerShell's
reported decisions as its arithmetic source of truth:

```sh
python scripts/verify-native-long-probe.py \
  --report p2p-model-report.json --report-sha256 "$OWNER_REPORT_SHA256" \
  --source-sha "$EXPECTED_NODE_SOURCE_SHA" --binary-sha256 "$EXPECTED_NODE_EXE_SHA256" \
  --parallelism 1
```

This narrow verifier accepts the single-source Cold 900s direct contract
only, with explicitly selected parallelism 1 or 6. It independently checks
zero baseline, monotonic verified bytes, source/route conservation, identity
pins, duration and observation coverage. It recomputes the whole and final
120–150-second rates, first sampled progress, largest sampled gap including
the tail, and every eligible rolling window. It compares these numbers and
all related verdicts with the original report. Exit 0 is a consistent
receiver-probe pass; exit 1 is a consistent receiver-probe failure; exit 2
is an incomplete, inconsistent, wrong-identity or wrong-hash receipt. A
slow but honest report is not treated as an invalid receipt. No secret,
source address, model data, ticket or private key is needed or printed.

This is arithmetic and identity review of operator-supplied data, not
independent attestation of the physical host or link and not proof of source
revocation. The separately pinned source ready/status/stop evidence, actual
owner-authorized topology, role, cleanup and expiry must still be reviewed.
The tool does not launch tests, download, alter a cache, authorize a new
lease, or distinguish a simulated report from genuine operator evidence by
itself. Full GGUF SHA verification, actual reverse/neighbor delivery, GPU
durability and signed first-install remain separate gates. Native CI creates
only synthetic PowerShell 5.1/7 reports and cross-checks fast, mid-session
trough, gappy, zero-progress and altered-summary negatives without any
transport or physical GPU.
