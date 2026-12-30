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
