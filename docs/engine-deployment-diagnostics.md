# Local official-engine deployment diagnostics (D22 engineering scope)

The local, same-origin owner UI's official engine installation status and
manually generated support report (schema 4, retaining the engine failure fields from schema 2) contain the most recent terminal
engine installation failure during the current Node process. A record is
limited to process-local `job_id`, `stage`, `code`, and a fixed `next_step`
label. The job's result remains failed or cancelled, not inferred ready.
Starting the next explicitly confirmed job clears the previous diagnostic.
Successful installation does not imply startup, GPU compatibility, or inference.

| Code | Meaning / action |
|---|---|
| source-unreachable | No registered source, or no verified source table was reached. Check approved source availability. |
| source-exhausted | An observed peer stream failed until all available source attempts were exhausted. Retain verified cache and refresh approved sources and current authorization. Does not establish expiry or revocation. |
| source-refused | At least one source explicitly refused the request and no table was accepted, or the final transfer error was an explicit refusal. Check current owner authorization. This does not prove expiry, revocation, or the state of other sources. |
| source-changed | The registered generation changed. Refresh and verify authorization. |
| integrity-rejected | An observed table, piece or original archive failed its independent validation. Inspect the approved pin; retain verified cache. |
| insufficient-storage | Actual caller-space preflight or an OS storage-full error. Retain verified cache; choose adequate authorized storage. |
| acquisition-failed / deadline-reached | Unclassified acquisition error or bounded download deadline. Check source and preserve cache. |
| local-setup-refused / installation-failed | Preflight or local atomic installation failed. Check local configuration and destination. |
| owner-cancelled / request-interrupted | No new transfer is intentionally started; refresh ownership/status before explicit resumption. |

No raw error messages, credentials, ticket/capabilities, paths, source identities,
network addresses, or prompts are returned in the diagnostic record. Existing
same-origin, owner confirmation, cache integrity, and P2P-only policy stay in
effect. CLI diagnostics without the UI job context report a null engine failure;
no attempt is made to trust arbitrary job JSON from a local HTTP response.

Tests cover typed diagnostic classification, caller capacity, lifecycle/reset,
a real isolated source-unavailable preflight and browser report, and browser
schema rejection of extra private fields. These are controlled local tests,
not actual WAN/driver/fault injection on physical GPU or signed D22 commercial
acceptance. Further driver, process-launch, model deployment, and real cross-network
fault evidence remain separate.


## Actual model-loader start failure (local runtime)

The separate optional engine_start_failure field records only the most
recent unsuccessful attempt to start a verified official external engine
for a model. It is a process-local positive attempt number and a fixed
stage, code and next-step label:

| Stage | Code | Next step |
|---|---|---|
| process-start | engine-process-start-failed | check-verified-engine-and-local-execution-permission |
| readiness | engine-readiness-failed | check-verified-engine-model-and-local-resources |
| gpu-offload | engine-offload-unverified | check-compatible-device-driver-and-gpu-memory |
| verification | engine-startup-unverified | check-verified-engine-model-and-local-configuration |

No model name, prompt, loaded path, port, PID, raw engine output, account or
permission is collected. No driver, power or firewall settings are changed.
A readiness failure is not proof of a bad driver or out-of-memory. Lack of
offload evidence is not proof that the device is broken. The original
request still fails closed; the failed model is not advertised as resident.
A successful *new* official engine startup clears this record; an already
resident unrelated model can serve locally without erasing it. The CLI
probe does not import the browser's engine job state. If the Node control
plane itself never starts, its unavailable status is distinct from the
successful local service reporting a model-loader failure.

The native browser acceptance harness deliberately sends an independently
pinned structurally valid but non-runnable GGUF to the actual verified CPU
loader, verifies the failed request, absence of failed residency, typed
receipt, warm-model preservation and actual new-start recovery, and validates
the strict support export schema. That is a component fault test, not a
physical incompatible-driver, thermal or actual Node-daemon-start fault.
