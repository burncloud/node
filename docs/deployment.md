# BurnCloud Node 的 Linux 单用户服务

本页说明如何安装客户端程序、升级服务和回退二进制版本。服务管理使用 systemd 用户会话。整个流程无需 sudo，不会创建系统账号，也不会下载模型。已启用的模型分享在服务重启后仍可能恢复。请在个人账号中操作。

## 准备

需要 Bash、systemctl、curl、flock、cmp 和 GNU coreutils。使用普通用户登录 Linux，在仓库根目录执行以下命令。

```sh
systemctl --user list-units --no-pager
bash deploy/burncloud-node-user.sh --help
```

如果无法连接用户管理器，可直接运行 `./target/release/burncloud serve`。不要同时让两个进程占用相同端口或同一模型目录。

## 从 Olama 0.3.0 迁移

首次安装可跳过本节。BurnCloud Node 使用独立的服务名、安装目录和配置文件。安装器不会启停、禁用或删除旧服务。如果 `olama.service` 仍在运行或已启用，安装器会停止操作，避免两个进程争用端口、模型和节点身份。

1. 确认旧服务上没有正在进行的下载或推理任务。记录旧服务的运行和自启动状态。如果使用旧版安装脚本部署，先关闭旧服务及其登录自启动。手动启动的旧进程可在原终端按 Ctrl+C 停止。

   ```sh
   systemctl --user is-active olama.service
   systemctl --user is-enabled olama.service
   systemctl --user disable --now olama.service
   ```

2. 备份旧配置和模型目录。先检查旧配置中的模型路径、网络限制和 P2P 设置。若存在旧配置，安装器要求先准备新配置。下面的命令只复制当前用户拥有的常规配置文件，不覆盖已有目标。请保护配置中的仓库令牌，不要将内容发到公共渠道。

   ```sh
   (
     set -euC
     umask 077
     src="$HOME/.config/olama/service.env"
     dst="$HOME/.config/burncloud-node/service.env"
     test -f "$src" && test -O "$src" && test ! -L "$src" || exit 1
     test ! -e "$dst" && test ! -L "$dst" || exit 1
     mkdir -p "$(dirname "$dst")"
     cat "$src" > "$dst"
   )
   ```

3. 配置文件兼容旧的 `OLAMA_*` 变量，`BURNCLOUD_*` 同名变量优先。迁移私有仓库时需一起更新仓库地址和令牌变量的前缀，防止旧令牌被发给新地址。仓库地址和令牌必须使用相同的前缀，请一并迁移 `BURNCLOUD_REGISTRY` 和 `BURNCLOUD_REGISTRY_TOKEN`。新仓库地址不会继承旧前缀的令牌。

   若未指定模型路径，默认使用 `~/.burncloud/models`。新目录不存在时会沿用已有的 `~/.olama/models`，可继续使用旧权重、断点和节点身份。若两个目录都存在，请将 `BURNCLOUD_MODELS` 设为要沿用的绝对路径。不要同时运行两个服务读取同一个目录。
4. 按下节安装并验证模型列表及 P2P 设置。若需恢复旧版，先执行 `systemctl --user disable --now burncloud-node.service`，核对数据兼容性，然后按先前记录的状态恢复旧服务。旧版原本随登录启动且处于运行状态时，可执行 `systemctl --user enable --now olama.service`。

## 安装

任选一种方式。安装成功后，服务会立即启动并在该用户后续登录时自动启动。注销后的持续运行取决于主机的用户会话策略。升级和回退会短暂中断服务，请避开正在生成或下载的任务。

**本地构建**

```sh
cargo build --locked --release
bash deploy/burncloud-node-user.sh install
```

默认读取 `target/release/burncloud`。如果已设置 `CARGO_TARGET_DIR`，则读取该目录下的 `release/burncloud`。可传入显式路径覆盖默认值。

**已解压的 Linux 预编译程序**

在解压目录执行下面的命令。请先从可信发布渠道独立取得可执行文件的 SHA-256，并设置 `BURNCLOUD_BINARY_SHA256`。摘要对应解压后的程序文件，不能用压缩包的摘要代替。预编译包要求的 CPU 指令和动态库见项目 README。

```sh
bash deploy/burncloud-node-user.sh install ./burncloud \
  --sha256 "${BURNCLOUD_BINARY_SHA256:?请提供程序的 SHA-256}"
```

文件先复制到私有暂存目录，校验完成后才执行版本检查。省略 `--sha256` 时仅在本机记录摘要。它可以发现后续损坏，无法证明来源。请仅安装可信程序。

## 配置和验证

默认监听 127.0.0.1:11434，浏览器可打开 [本机界面](http://127.0.0.1:11434/ui)。脚本核对服务主进程实际执行的文件、版本接口响应和进程存活状态。该检查不能证明某个模型可用。

```sh
bash deploy/burncloud-node-user.sh status
"$HOME/.local/lib/burncloud-node/burncloud" list
"$HOME/.local/lib/burncloud-node/burncloud" p2p status
```

用户配置保存在 `~/.config/burncloud-node/service.env`，权限应为 600。可以在首次安装前手动创建，也可在安装后编辑。保留且仅保留一行格式为 `BURNCLOUD_HOST=127.0.0.1:端口` 的监听配置。以下为更换端口并禁用模型仓库和 P2P 的示例。

```ini
BURNCLOUD_HOST=127.0.0.1:11435
BURNCLOUD_P2P=off
BURNCLOUD_REGISTRY=off
```

修改后执行以下命令。环境文件由 systemd 读取，终端需要另行设置同一地址。文件内的模型目录如需定制，请给出绝对路径。

```sh
systemctl --user restart burncloud-node.service
export BURNCLOUD_HOST=127.0.0.1:11435
bash deploy/burncloud-node-user.sh status
"$HOME/.local/lib/burncloud-node/burncloud" list
```

使用自己的 Rust 程序直接部署本地 GGUF。若只需执行一次推理，可使用 `infer`，无需安装本节的用户服务。

```sh
client="$HOME/.local/lib/burncloud-node/burncloud"
"$client" deploy local --file ./model.gguf --offline --keep-alive 30m --json
"$client" run local "Hello"
"$client" stop local
"$client" infer ./model.gguf "Hello"
```

管理接口没有多用户鉴权，仅应通过本机回环访问。节点传输由独立协议处理，详见 [P2P 配置](p2p.md)。

## 升级和恢复

再次执行安装命令即可升级。相同二进制文件且服务健康时，脚本保留当前进程。升级时会将新文件保存在 `~/.local/lib/burncloud-node/releases/`，以 SHA-256 命名。切换程序链接后，服务在约 25 秒内没有通过检查时，脚本尝试恢复原程序。原服务此前在运行时，也会尝试启动并验证原版本。

```sh
bash deploy/burncloud-node-user.sh rollback
bash deploy/burncloud-node-user.sh status
```

回退会交换当前版本和上个成功版本，第一次安装后没有回退目标。脚本在使用备份前重新验证摘要。历史程序保留在本地，可按需检查磁盘占用。安装器不会删除模型、配置、授权、凭证或断点文件。回退只切换程序，不能撤销配置变更或数据格式迁移。跨版本升级前请在服务停止后自行备份需要保留的配置和数据。

如果启动失败，检查端口冲突、模型目录占用、配置权限及动态库。手动停止或再次启用时使用下列命令。

```sh
journalctl --user -u burncloud-node.service -n 40
systemctl --user disable --now burncloud-node.service
systemctl --user enable --now burncloud-node.service
```

## 隔离测试

```sh
python3 deploy/test-user.py target/release/burncloud
```

测试需要 Python 3、可运行的 Linux 程序以及临时磁盘空间。它使用临时主目录、模拟的 systemctl 和真实的 BurnCloud Node 进程，通过随机回环端口探测版本。测试覆盖旧版服务冲突、旧配置迁移、新旧变量优先级、首次失败、正常安装、摘要不符、同版本重复安装、升级、回退、升级失败恢复、备份损坏和模型目录保留。它不更改实际账号的用户服务。真实的 systemd 登录启动和注销行为仍需在部署主机上验证。

## 标准 Ubuntu CI 中的真实用户服务测试

`deploy/test-user-systemd.sh` 只允许在 GitHub-hosted Linux VM（PID 1 为 systemd、非 root runner）执行；若发现已有服务或配置将拒绝。使用真实 systemd 用户总线和临时启用的 linger，校验 CI 解包二进制及运行中 MainPID 的实际摘要，执行安装、重启、真实 384 维 all-minilm 模型请求、同版本不同摘要的受控切换及回退。固定模型文件仅作公开测试样本，服务本身关闭仓库和 P2P。该默认检查不证明普通登录/注销启动行为、不等同真实跨版本升级，也不覆盖其他目标发行版。0.3.2 候选分支额外下载先前冻结、独立固定摘要的 0.3.1 CPU包（CI 51706781717），测试真实用户服务安装旧版本、升级/重启新版本、回退旧版本，核对旧模型清单、OpenAI时间字段和实际运行二进制摘要，确认真实模型仍可用。旧制品过期时该分支验收应改用另一个已验证且授权的原始制品，不能以同版本假装跨版本。

## 推理 CPU 预检

官方 Linux CPU 引擎另需系统运行库（Ubuntu 22.04: libstdc++6、libgcc-s1、libgomp1、libssl3、zlib1g、libzstd1），这些不是链接进 Node 的库。迁移后的 `burncloud check-cpu` 仅检查 Rust 控制面；官方 llama.cpp 引擎是独立包，必须另行设置 `BURNCLOUD_LLAMA_ENGINE_DIR`（绝对目录）与 `BURNCLOUD_LLAMA_BACKEND=cpu`，用户服务可写入受保护的 EnvironmentFile。Node 在启动和每次新模型载入前验证官方包，实际兼容性仍须运行真实模型。旧内嵌版本的 ISA 验收仅作为历史记录。
# Native Windows CPU pilot (experimental, not a production installer)

The `Native Windows CPU pilot (no GPU)` workflow builds and tests a native x64 Windows executable on an isolated standard hosted runner. The Windows product path is native EXE + local GGUF + native CPU/CUDA; WSL is not a supported runtime or acceptance substitute, and Docker is not a prerequisite. This pilot is intentionally not a CUDA, installer/service, Windows desktop, cross-ISP, or 24-hour acceptance claim. No persistent self-hosted runner is required on a household computer. The artifact contains the native executable, its SHA-256, the source-bound real CPU pilot report and the base plus additional Windows Cargo notices; the workflow rejects an unverified notice inventory before upload. Only use the matching verified artifact in a dedicated local test directory.

The Windows hardware probe uses a fixed system PowerShell executable and a fixed local read-only CIM memory query (no profiles, user module paths, arbitrary shell arguments or remote queries) and checks only fixed system/driver locations for `nvidia-smi.exe`. Missing or invalid output is unknown. Windows P2P defaults off. Explicit `BURNCLOUD_P2P=receive-direct` permits only direct outbound, per-request trusted-ticket downloads with an ephemeral identity; saved peer sources, fixed listen ports, serving pieces, direct/relay sharing, and inbound peer connections are rejected. The independent Windows Worker pilot requires explicit owner-only credential provisioning and loopback-only authentication; incomplete configuration is rejected, and shared intake remains closed until explicit owner consent. Neither feature authorizes public serving or enrollment. The smart recommendation does not certify physical GPU execution; RTX 3060 SM86 requires the verified official prebuilt Windows CUDA engine and matching official runtime plus an actual physical test. The Rust control plane does not build or link CUDA. No GPU runtime acceptance is inherited from download or enumeration. Do not install WSL or change existing applications, services, drivers, or firewall rules merely to use this pilot.

### Experimental shared embedding Worker (native Linux and Windows local CPU pilot)

The default Worker remains chat-only and its readiness schema remains 1. An
embedding Worker requires explicit owner configuration, a verified embedding
GGUF and a new local activation. It does not start sharing on restart. Set
the existing Worker port, model alias, weight digest and private key path;
in addition select `BURNCLOUD_WORKER_MODE=embedding`, a fixed
`BURNCLOUD_WORKER_EMBED_DIMENSIONS` and an owner-configured canonical
`BURNCLOUD_WORKER_EMBED_PROFILE_SHA256=sha256:...`. For this mode
`BURNCLOUD_WORKER_MAX_TOKENS` is a mandatory aggregate input token bound
(16–4096), not a completion limit. A request can contain at most 96 nonempty
text inputs, uses float vectors only, cannot select GPU/settings, and rejects
truncation or nonmatching dimensions. Text is embedded verbatim; the caller
must apply the correct prefix policy exactly once. The total token count and
per-input context bounds are verified before decoding any embedding. Inputs
that fail tokenization validation after queue admission have no successful
vectors or usage; no partial response or automatic retry is provided.

The authenticated loopback embedding listener exposes only GET /v1/models
and POST /v1/embeddings, not chat. Readiness schema 2 distinguishes the
embedding modality and declares the artifact, fixed dimension and configured
serving profile SHA. Every embedding request must contain exactly one
X-BurnCloud-Model-SHA256 and X-BurnCloud-Serving-Profile-SHA256 header matching
the authorized configuration. A serving profile should commit to the exact
weight, tokenizer, dimensions, context and prefix/pooling/normalization
policy and serving revision. The configured profile is a trusted local
identity, not remote hardware or compute attestation. The owner can pause
and drain through the existing consent endpoint; verified residency, private
key revocation and restart-closed behavior remain required.

This new modality is a local pilot only. The Router currently has a chat-only
gateway; it needs its own explicitly scoped embedding route, modality-aware
readiness, input-only usage/settlement and error/retry verification before
this can become a shared commercial service. Native Windows shared embedding requires the exact native CPU acceptance, including private key and held GGUF checks. Other operating systems and physical GPU measurements are separate.

### Experimental native Worker response recovery (development draft)

The shared embedding Worker remains closed by default. An operator can explicitly enable a bounded, volatile recovery cache with `BURNCLOUD_WORKER_EMBED_RECOVERY=true` only in the native Linux/Windows embedding mode. Both a uniquely formatted 64-character lowercase opaque `X-BurnCloud-Worker-Attempt` and `X-BurnCloud-Worker-Recovery: true` are required for a request to use it. Never pass a prompt, API key, customer identifier or other private material as the attempt ID. Request metadata alone does not authorize the device; the Worker must still be owner-enabled and authenticated with its configured artifact and serving-profile pins.

A same-host authorized Router can check GET `/v1/embeddings/recovery/capabilities` with both exact pins and the current credential; this endpoint is not registered when the operator has not selected recovery. It does not restore admission or process data. The Router can fetch the exact prior response using GET `/v1/embeddings/recovery` with the same attempt, recovery flag and both pins. This is a fetch-only interface: it never runs inference. Active/pending, missing, expired, denied or corrupt results never establish nonadmission and must not authorize automatic retry/another charge. Cached results expire after 60 seconds; process restart, invalidated credential and bounded cache state remove access. Duplicate attempt IDs are refused while their pending/ready/short tombstone records exist. A Worker restart is not durable idempotency. No prompt or response is written to disk by this cache; authenticated in-memory response retention requires explicit opt-in. This recovery protocol is not hardware attestation, a signed receipt, physical GPU acceptance, or production settlement; a Router must independently verify exact usage and enforce durable non-retry/billing and appropriate customer and owner consent.

Linux candidate acceptance runs the actual CPU shared embedding and volatile recovery contract on the verified ELF and fixed public GGUF; separate native Windows CPU acceptance must run the same contract on its separately verified EXE, initialize a private Windows key, prove the resident weight rejects a write handle, revoke the synthetic key ACL, and prove the handle is released when the process stops. It checks schema 2, all six exact pin error codes before admission, input-only 384-dimensional batches, aggregate input cap rejection without vectors/usage, explicit recovery opt-in, byte-identical fetch, actual admitted batch whose caller closed its socket without reading, duplicate attempt refusal without a new admission, owner pause, credential revocation, and process restart. The separate report shares the Worker evidence artifact; it contains no key, attempt ID or vector data. It remains same-host native CPU acceptance (Linux and separately verified Windows), not durable billing, physical GPU or WAN.

### Owner-local completed shared token observation (non-monetary)

The explicitly configured native Worker exposes `shared_usage_observation`
in the existing same-host owner `GET /api/worker/consent` response. The
observation is separate from local admission/queue counters, remote API
usage responses, and any Router wallet or customer bill. Schema 1 reports
`chat.completed_jobs`, `chat.input_tokens`, `chat.output_tokens`, and
`embedding.completed_jobs`, `embedding.input_tokens`. Only successful
engine terminal metrics for owner-shared (ready) jobs are counted: ordinary
local work, activation/warmup, rejected or failed requests are excluded.
An embedding recovery result is counted once when the underlying engine
job completes; reading a retained response never submits or counts a new
job. Chat input/output counts are based on the verified official engine
terminal token metrics, not response character length; malformed metrics or
counter overflow fail closed, without fabricated zero usage.

These counters describe successful **engine completion**, not proof of
network delivery or billable usage (a caller may disconnect). They remain
cumulative through owner pause/reactivation, and reset on Node process
restart. They contain no prompts, outputs, identities, prices or credentials
and are not persisted or a signed receipt. The Worker listener remains
loopback-only; this does not change its owner consent or authorization.
The future commercial Router and owner settlement system must independently
reconcile unique task receipts, actual delivery, exact rates and charges;
never convert this process-local observation into withdrawable earnings.
Native CPU contract tests compare real JSON/SSE and embedding response token
counts with the owner observation, prove no warmup/refusal/replay charge
and a restart reset. Physical GPU, cross-host requests, actual billing and
customer payment are not established by these local tests.


### Owner-supervised native physical shared chat (no WAN or settlement)

After a candidate with the owner-local shared usage observation has passed
its actual native CPU contract, the owner may separately run
`scripts/test-native-official-cuda-pilot.ps1 -SharedWorkerOnly` on the
RTX 3060 with the same already verified Qwen3-4B GGUF and installed official
CUDA13 engine used for the physical inference pilot. Pass the exact candidate
binary, binary SHA-256 and source SHA separately, `-ChatProfile
qwen3-4b-q4km -Backend cuda13`, a fresh work parent on local NTFS, and the
existing chat model and engine directory. The new thermal/readiness candidate
also requires the equipment owner's explicit `-SharedThermalLimitC` choice
from 50 to 80 (at or below the configured ceiling); do not pass an embedding,
archive, startup diagnostic, product-only or endurance parameter. The pilot
sets strict full-GPU and artifact-pin admission policy, uses a fresh owner
activation guard and a bounded 900-second consent, and refuses temperature
at/above the selected limit or missing telemetry. It does not deliberately
heat the GPU or alter cooling, fan, driver or power settings. No new model
or engine download, public listener, firewall change, actual Router or
payment is involved. Explicit owner supervision and separately approved
frozen-candidate physical execution remain required. Previously approved
one-shot older packages are not replaced, rerun or newly authorized by
this change.

This distinct proof starts the isolated owner and authenticated Worker
listeners on different loopback ports, creates a fresh owner-only synthetic
Worker credential, confirms shared work is closed by default and unauthenticated
catalog access is refused, then activates only the synthetic chat workload.
It checks the exact model digest, all 37 offloaded layers and positive
PID-specific dedicated GPU memory, rejects a wrong artifact pin without a
counter change, executes one authenticated JSON and one SSE chat completion using the fixed
synthetic arithmetic answer 56, hard non-thinking, and exact unmodified
visible JSON (no separate reasoning, no extra text, no length truncation).
For both it independently matches the attempt header, model, serving
profile, process instance and owner epoch to the fresh authenticated readiness
observation; only the boolean match is recorded, never raw synthetic IDs.
It checks exact visible-text terminal token totals plus the explicit
fixed-Qwen sampled/visible observation, reconciles each sampled count
independently with the owner's process-local engine work counters (not
billable visible usage), and proves the same official GPU child is resident
for both. Independent NVIDIA temperature observations are made before
activation and after each completion. It pauses owner sharing, verifies
closed readiness has no model/profile/binding, refusal and unchanged
counters, unloads the owned child and checks GPU memory returns near baseline.
This is preparation for the independently verified Router #180 receipt,
not a receipt issued by the Node or permission to update a real Router.
The new report retains only the two strictly accepted synthetic JSON answers,
numeric terminal counters, redacted domain-separated hashes of the ready
and response bindings and distinct attempt hashes. No raw instance or
attempt identifier, credential, or arbitrary response is retained. The
offline package verification covers all bundle members; the pilot also
independently measures exact `ggml-cuda.dll` and `cudart64_13.dll` to
distinguish the CUDA bundle from the identical tiny CPU server executable.

For this *new* separately approved frozen candidate, verify the original
report independently with the exact artifact source/binary hashes, recorded
owner-selected temperature and expected device/driver, not values copied
from the untrusted report:

```sh
python scripts/verify-native-shared-gpu.py --report gpu-pilot-report.json \
  --source-sha <expected-source> --binary-sha256 <expected-binary> \
  --report-sha256 <received-original-sha> --gpu-name "<expected-device>" \
  --driver "<expected-driver>" --thermal-limit-c <approved-limit>
```

The verifier checks the original file hash, strict mode, CUDA members,
actual recorded GPU memory and 37-layer placement, temperature samples,
both raw JSON answers, distinct hashed attempts with matching binding,
sampled/visible counters, timing and cleanup/VRAM baseline. Its success
is only `receipt-consistent`, explicitly **not** independent physical
attestation or a Router probe grant. A trusted external operator must
independently witness the physical GPU execution, verify identity and
authorize the real Router receipt; older one-shot reports lacking these
new fields are not promoted to this schema. Synthetic CI fixtures and
the PowerShell-to-Python cross-check are not physical evidence.
The generated fixture credential is removed, not shared or included in the
evidence. Return only the redacted `gpu-pilot-report.json` and its SHA-256.
This is not an assertion of shared embedding GPU, real remote dispatch,
customer delivery, payment or a production SLA. The CI parser controls
are synthetic, and cannot substitute for an actual owner-authorized physical
run.


### Owner-local observation in graphical manager

For an explicitly configured Worker, the local manager's **Shared job token
observation** button reads the current process counters from the same owner
endpoint. It performs exactly one read per click; opening the manager does
not poll this endpoint, activate sharing or generate credentials. It labels
the observation time and current local readiness as a snapshot. Closing the
manager or changing local intake clears the result. Local pause also revokes
shared consent; local resume does not reauthorize the Worker. A missing endpoint,
unsafe count, unknown schema or failed request never shows a previous or
fabricated balance. No model alias, authentication material, amount or
customer identifier is displayed or persisted. These counters are read-only and
do not replace explicit Worker activation/revocation, durable
receipt reconciliation, settlement or physical GPU acceptance.


### Stale owner activation snapshot guard

For a graphical owner client, read the same-host `GET /api/worker/consent`
before seeking explicit confirmation. The response includes
`owner_activation_guard` schema 1, with a random process-scoped public
`instance_id` (32 lowercase hexadecimal characters), a canonical decimal
`revision` string, and the exact configured `model_sha256`. This is a
freshness guard, not a key, capability, stable node identity, or signed
receipt. Do not send it to a remote Worker or persist it. During an
in-flight activation, `owner_activation_in_progress` is true and no new
activation guard is issued.

The owner may explicitly activate with
`POST /api/worker/consent` containing
`{"accepting_shared_work":true,"expected_owner_guard":<the exact preceding guard object>}`.
Malformed guards are rejected. A mismatch in instance, model or consent
revision returns HTTP 409, code `owner_activation_snapshot_stale`: read
the current local state and obtain fresh explicit confirmation; never
automatically retry. The admission lock compares and consumes the revision
before verified loading/warm-up. A prior pause, another activation, or
a process restart cannot be silently overridden by that stale snapshot.
An already-open Worker also rejects a guarded enable instead of warming it
again; use explicit pause and a fresh snapshot if reactivation is intended.
This guards the operation; the existing independently verified weight,
credential, consent and queue checks remain mandatory.

Pause remains unconditional with `{"accepting_shared_work":false}`, so
an outdated view cannot prevent the owner closing intake. Local pause
also closes shared intake. Local resume does not reauthorize sharing.
The existing explicit owner API without a guard remains supported for
existing operator scripts. Remote Worker clients still have no access to
this management endpoint. No Router routing, GPU attestation, billing,
settlement or earnings follow from the guard.


#### Optional bounded sharing lease

A guarded owner activation may additionally specify an integer
`"lease_seconds": 1..86400` (up to 24 hours). A bounded enable requires
the exact fresh `expected_owner_guard`; null, non-integer and out-of-range
durations are rejected. The process monotonic deadline starts when the
admission lock consumes the snapshot, before verification and warm-up.
A separate wall-clock upper bound can shorten (never extend) it after
system suspension or clock correction; a clock earlier than the start
fails closed.
The owner-only status includes `owner_shared_lease` schema 1 with state
`closed`, `manual`, `bounded` or `expired`, and duration/remaining
milliseconds only for a bounded lease. Remaining time is a local
advisory snapshot, not a wall-clock timestamp. A failed or canceled
activation revokes its own pending epoch. No old or already-open
snapshot extends the lease. Expiration is enforced when the admission
lock is taken and again at the actual reservation check; it closes only
new shared intake, preserves admitted jobs and ordinary local intake,
and does not guarantee that GPU memory is released. Pause or restart
clears the lease; the existing explicitly invoked owner API without a
duration remains manual. No automatic renewal, persisted consent,
remote management, billing or earnings are implied.

#### Require an exact request pin

For a pin-aware chat Router, the owner can explicitly configure
`BURNCLOUD_WORKER_REQUIRE_MODEL_PIN=true` **before starting Node**. This
adds an independent admission requirement: an authenticated request
missing `X-BurnCloud-Model-SHA256` returns HTTP 400
`worker_artifact_pin_required` before admission; malformed/duplicate pins
remain 400 and a canonical mismatched pin remains 409
`worker_artifact_pin_mismatch`. The locally verified configured model
and owner consent are still mandatory. Readiness advertises
`burncloud_model_pin_required` and owner-local status
`model_pin_required`. The UI explicitly distinguishes mandatory pin
mode from legacy optional-pin compatibility when enabling a session.
Unset or explicit `false` retains legacy chat compatibility; embedding
always requires the artifact and serving profile pins, so an explicit
`false` for embedding is refused at startup. Other values fail closed.
A Router must independently pin the model, compare the ready digest and
send the exact header on every request. Alias-only readiness is not
pin-verified dispatch; this is not public or actual remote Router
acceptance and does not authenticate hardware or money.

#### Graphical owner control

Open the local manager and explicitly read the shared job observation first.
Only a current, valid guard for the configured model and open local intake
enables **Authorize shared intake**. Choose this session's duration (15 minutes, 30 minutes by default, one,
four or 24 hours). The confirmation shows the chosen upper bound, the
configured model alias and full weight digest. The lease starts before
verification and warm-up; there is no automatic renewal. A manually read
snapshot labels remaining time at that observation, not a live countdown. For embedding, it also identifies the
verified serving profile digest, dimensions, input cap and recovery choice.
Canceling performs no mutation. After
a conflict or ambiguous response, the interface never retries activation
or polls the Worker; read a fresh snapshot and explicitly confirm again.

**Close shared intake** is independent of the local pause/resume switch.
It is available for an active or possibly active Worker, including when an
activation request is in flight. An explicit close sends an unconditional
revocation; the server's guarded revision prevents a delayed stale activation
from reopening intake. Closing the dialog or timing out a browser request
is not a guarantee that an already-sent request was cancelled. If uncertain,
use the explicit close or local intake pause, then read the current state.
Neither close proves that admitted jobs were cancelled or that GPU memory
was released. The interface does not persist the guard or display its
process instance/revision; it is not a remote registration or payment control.
