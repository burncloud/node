# BurnCloud Node 0.3.2（候选版本）

[English quickstart and tester guide](README.en.md)

BurnCloud Node 是独立的 Rust 本地模型运行时。它实现 Ollama 常用命令和部分 HTTP 接口，可以直接从单文件 GGUF 生成文本和向量。无需安装、启动或调用 Ollama。

Rust 负责下载、模型库、校验、模板、推理队列、模型驻留与卸载、命令行和 HTTP 服务。计算层由独立的官方 llama.cpp 预编译 `llama-server` 子进程提供，BurnCloud 不编译或链接 llama.cpp / CUDA。网页使用内嵌的 HTML、CSS 和 JavaScript。程序运行无需 Node.js 或 Python。软件包不含权重。

### 从 0.3.1 升级到 0.3.2 候选版

0.3.2 包含 P2P 路由采样统计、真实用户服务与冷缓存测速回归、直接时间依赖维护修复；保留既有模型目录、凭证和时间字段兼容。先备份模型库及配置，核对已验收软件包和校验值；升级与回退会短暂中断服务。[候选包验收及发布流程](docs/release.md)。候选版不是正式发布。

### 从 0.3.0 升级

- 可执行文件改名为 `burncloud`，Cargo 包名为 `burncloud-node`。请同时更新本地服务、脚本和客户端。只运行独立推理时无需安装后台服务。
- 新配置以 `BURNCLOUD_` 开头。未设置时仍可使用旧版 `OLAMA_` 变量。私有仓库地址与令牌需使用同一前缀。程序不会读取其他产品的 `OLLAMA_` 配置。
- 新安装将数据存入 `~/.burncloud/models`。新目录不存在且已有 `~/.olama/models` 时，程序直接复用旧目录，包括权重、下载断点和节点身份。若两个目录都存在，以新目录为准。可用 `BURNCLOUD_MODELS` 指定其他目录，程序不会自动合并目录。
- 网页沿用同一浏览器、主机名和端口下的旧设置与聊天记录。新节点能读取原有 P2P 凭证。向旧节点分发新凭证前，请升级接收端。
- 已安装 Linux 用户服务时，请先阅读[服务迁移步骤](docs/deployment.md)。

## 1. 开始使用

下列命令在解压后的 Linux x86_64 程序目录执行。当前迁移候选固定官方 [llama.cpp b13799](https://github.com/ggml-org/llama.cpp/releases/tag/b13799)（上游预发行版，不代表 BurnCloud 正式版本）。从对应平台官方资产独立取得包、校验 SHA-256 后解压到一个新的独立目录。Node 在启动时核对全部文件及链接；不会从 PATH 寻找不受信任的可执行文件，也不会自动退回 CPU。Linux/Windows x64 CPU、Windows RTX 3060 CUDA 13.5 小模型及 Qwen3-4B 的 900 秒真机连续推理已在不同历史候选实测；关闭思考模式的产品回答另行通过。真实跨境长传性能、反向与邻居实测、24 小时连续耐久、其他 GPU 和最终签名发行包仍待验收。详见[历史证据与当前边界](docs/acceptance-status.md)，不使用 WSL。

Rust 可执行文件安装本机对应官方包，无需 Python 或原生编译。首次安装前先通过 `engine peer-source-register` 将授权 P2P 小票据注册给对应后端（或显式配置绝对私有 `BURNCLOUD_ENGINE_PEER_SOURCE_FILE`）；参见下方 P2P 步骤。显式选择后端并执行：

```sh
./burncloud engine plan
./burncloud engine catalog --backend cpu
./burncloud engine install --backend cpu
./burncloud engine verify --backend cpu
export BURNCLOUD_LLAMA_BACKEND=cpu
./burncloud check-cpu
```

`burncloud engine plan` 仅观察本机硬件，输出与系统和架构对应的固定官方包、总下载字节数及摘要。仅在单张已观察、未过滤且保守支持的 NVIDIA 卡、驱动分支 R620 或更新时建议 CUDA 13.5 包候选。R620 是依据 [NVIDIA 13.5 发布说明](https://docs.nvidia.com/cuda/cuda-toolkit-release-notes/index.html#cuda-driver) 采用的保守规划门槛，并不表示旧驱动必然不能运行；非明确 GPU 候选显示 CPU 计划，已指定后端或明确关闭时尊重拥有者设置。它不下载、不启动引擎、不保证驱动兼容或 GPU 推理；CUDA 仍须安装后实际枚举设备。尚未固定并完整校验官方包的平台明确返回不支持。

本机 UI 的「智能部署」会显示官方引擎方案、原包大小与 SHA-256、当前已校验后端及可选启动命令。此方案只读，不会自动下载、执行或切换后端；显式所有者配置优先，GPU 仍须实际验证。

**一条命令安装或复用官方 CPU 引擎并启动本机 UI：** `burncloud engine serve --backend cpu`（Windows 使用 `.\burncloud.exe`）。可以显式选择 `cuda13`，或附加 `--archive-dir <本地原始官方包目录>` 完全离线启动。已有明确引擎路径/后端设置时遵循原设置；冲突或显式关停时拒绝启动。直接选择 CUDA 必须真实枚举 CUDA0，否则失败，不静默走 CPU。Windows x64 可显式选择小型官方 `vulkan` 单包（31,226,193 字节）；需真实枚举单个无歧义的 Vulkan0，且实测 GPU 层卸载，未完成物理 GPU 验收。不会自动切换到 Vulkan。

如有防火墙，使用经授权的传输方式取得原始官方包，执行 `burncloud engine install --backend cuda13 --archive-dir <本地目录>` 离线校验安装；不会自动访问其他镜像或覆盖现有目录。默认安装路径为 `~/.burncloud/engines/b13799/<系统>-<架构>-<后端>`。默认只选择 CPU，CUDA 需显式设置后端；`BURNCLOUD_LLAMA_ENGINE_DIR=off` 可明确关闭推理。

Windows 在 PowerShell 将 `BURNCLOUD_LLAMA_ENGINE_DIR` 设为已验证的绝对目录；`BURNCLOUD_LLAMA_BACKEND` 为 `cpu`、`cuda13` 或 Windows x64 的 `vulkan`。CUDA 对应官方 CUDA 13.5 包与同版本官方运行库 ZIP 合并到同一新目录。完整资产及 SHA-256 见 [引擎清单](engines/llama-b13799.json)。没有配置引擎时只保留模型管理和传输能力；`check-cpu` 检查 Rust 控制面而非官方引擎的实机兼容性。

### 直接推理

用可信的 GGUF 路径替换示例文件名。此模式无需预先启动 BurnCloud 服务；它会自行启动和清理仅回环可达的官方引擎进程。不访问仓库和 P2P，也不把文件复制到模型库。可加 `--sha256` 指定从可信渠道取得的摘要。

```sh
./burncloud infer ./chat.gguf "What is the capital of France?" --num-predict 32
./burncloud infer ./embedding.gguf "hello world" --embed --json
```

### 离线部署和复用

在第一个终端运行自己的 Rust 服务。以下设置禁用模型仓库与 P2P。

```sh
BURNCLOUD_REGISTRY=off BURNCLOUD_P2P=off ./burncloud serve
```

桌面启动：`burncloud serve --open-ui` 在本机服务成功启动后打开默认浏览器，只访问实际绑定的回环 UI。若无法自动打开，可访问终端显示的地址；服务仍运行。普通 `burncloud serve` 不会打开浏览器。保持 Node 窗口开启，Ctrl+C 停止服务。

在第二个终端执行以下命令。也可以在 [网页](http://127.0.0.1:11434/ui) 选择「导入本地 GGUF」，勾选「导入后预加载」。

```sh
./burncloud deploy demo --file ./chat.gguf --offline --keep-alive 30m --json
./burncloud run demo "What is the capital of France?"
./burncloud ps
./burncloud stop demo
./burncloud deploy demo --offline --verify-only --json
```

`deploy` 首先校验已安装的权重。指定本地文件时，只有同名同摘要才会复用，保留原模型的模板和参数。预加载后核对驻留名称及摘要，成功返回 `ready`。仅校验返回 `verified`。文件损坏会报错，需检查并修复权重。只有确实没有模型清单，且允许下载时才拉取。也可用 `./burncloud run demo --file ./chat.gguf "Hello"` 或 `./burncloud embed vector --file ./embedding.gguf "hello"` 一次完成导入和推理。

若 11434 已占用，在两个终端都先设置 `export BURNCLOUD_HOST=127.0.0.1:11435`，网页同步切换端口。客户端忽略 `OLLAMA_HOST`，发送管理、文件和推理请求之前会检查 `/api/runtime`。旧版服务需同步升级。这项检查用于识别误连，不能替代身份认证。

### 智能入门部署（候选）

在本机运行 `burncloud hardware`（别名 `burncloud recommend`，可加 `--json`），无需打开模型、启动服务或连接网络，观察 CPU、Linux 内存/可见 cgroup 限额、NVIDIA 显存及已知架构，显示保守资源估算。运行服务后 `GET /api/recommendations` 额外使用该服务的后端能力。缺失遥测或多卡/可见设备映射不确定时，不自动推荐 GPU。观测不等于内存预留、模型必然适配或 GPU 实际运行。

网页的「管理模型 → 智能部署」同时显示本机观测与保守推荐；复用已校验的本地入门模型，缺少时须明确提供授权 P2P 模型凭证，不回退仓库或源站。独立摘要、完整字节数、P2P 零源站计量、校验、预加载及真实测试推理通过后自动选中可用模型。下载过程可取消，错误摘要或同名不同权重不覆盖。公共开发中继不用于此智能部署；所有者显式镜像导入仍是单独操作。详见[入门模型 P2P 部署](docs/smart-starter-p2p.md)。

首批仅提供两份已真实烟测的固定 F16 GGUF：SmolLM2 135M（文本）与 all-MiniLM-L6-v2（向量）。[第三方模型许可记录](docs/model-notices/README.md)与权重摘要绑定，新校验导入、直连下载和纯 P2P 拉取时保留对应的仓库许可文本（已有非空许可不覆盖）。可用 `burncloud show burncloud-minilm:latest --license` 查看；再分发前仍应核查上游转换来源及适用的附加声明。明确执行 quick-deploy 才会安装或使用固定 SHA-256 权重；已安装同名不同摘要时拒绝覆盖。选择 `--file` 使用准确匹配的本地文件，不联系仓库或 P2P。

```sh
burncloud hardware --json
burncloud serve
# 在第二个终端：明确授权下载固定权重并完成校验、预热及真实测试推理
burncloud quick-deploy chat-small --compute auto --json
# 或本地固定 GGUF，明确使用 CPU
burncloud quick-deploy embedding-small --file ./all-minilm.gguf --compute cpu --json
```

`auto` 只在实际启动的后端报告支持 GPU、单张可识别目标架构且估算内存充足时请求显式 GPU 层；否则保守使用 CPU。资源条件在下载后重新检查，变化时停止而非静默改变选择。输出 `ready` 需要真实固定文本/384维向量烟测及驻留摘要确认，`compute_requested` 只是请求后端；`actual_gpu_placement_verified` 为 false，真实 GPU 验收仍需单独物理遥测。这个小型目录不是完整模型市场，也不保证更大模型/业务负载的显存、磁盘、速度或 SLA。

### 本机诊断报告

在网页「管理模型 → 本机诊断 → 生成报告」可以预览本机 JSON，
只在用户明确点击复制时写入剪贴板；打开模型管理页不会自动生成，
关闭管理页会清除预览。

`burncloud diagnose`（Windows: `.\burncloud.exe diagnose`）仅在本机生成
精简 JSON；默认不访问服务或网络。已有本机 Node 时，可显式添加
`--local-service`，仅通过回环地址读取运行时和推理队列计数。
报告不会主动上传，不收集提示词、模型名、文件路径、网络地址、私密票据、
凭据或原始错误内容；分享前请先检查。硬件观察不代表 GPU 实际推理通过。

### 本机所有者控制推理接入（候选）

仅在已启用推理的本地服务上：

```sh
curl -fsS http://127.0.0.1:11434/api/admission
curl -fsS -H 'Content-Type: application/json' -d '{"accepting_new_work":false}' \
  http://127.0.0.1:11434/api/admission
curl -fsS -H 'Content-Type: application/json' -d '{"accepting_new_work":true}' \
  http://127.0.0.1:11434/api/admission
```

关闭接入后，新推理/预加载一律 503，已进入队列及执行中的任务不因此取消。状态区分接入许可、排队、实际运行、已完成、失败、入队后取消和拒绝。仅统计真实推理 worker 的任务，不是显存或物理设备利用率；`drained` 表示接入关闭且没有待执行或活跃推理/预加载，仍可手动卸载已驻留模型，不代表 GPU 已释放，也不保证 HTTP 客户端已收到响应。重启默认恢复本地接入；不增加远程管理能力。

网页的「管理模型 → 节点接单控制」显示真实 worker 排队与执行计数，可明确暂停/恢复接单。状态未知时禁用接单控制，待同源本机 API 再次确认。已接纳任务继续完成；排空不代表物理 GPU 显存释放。

### 本地共享试点（非生产，固定合成任务）

先使用两个独立模型目录与不同 loopback 端口启动 CPU Node，各自以相同权重完成 `quick-deploy chat-small --compute cpu --file ./chat.gguf`。随后使用：

```sh
burncloud pilot serve --authorized-nonproduction \
  --node http://127.0.0.1:11434 --node http://127.0.0.1:11435 \
  --sha256 f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57 \
  --ledger ./synthetic-test.ndjson --listen 127.0.0.1:11436
curl -fsS -H 'Content-Type: application/json' -H 'Idempotency-Key: test-1' \
  -d '{"model":"burncloud-smollm2:135m","prompt":"What is the capital of France?","stream":false}' \
  http://127.0.0.1:11436/api/generate
curl -fsS http://127.0.0.1:11436/api/pilot/status
# 将返回的 ledger.root 保存到独立位置后：
burncloud pilot verify --ledger ./synthetic-test.ndjson --expected-root <已独立保留的root>
```

它只允许显式授权的 2–8 个 loopback CPU 节点及固定测试请求；每次请求前确认所有者接入许可并校验真实权重（此版本要求节点提供接入状态），轮询选择健康节点，只有推理前不可用才切换。推理结果不明时不重试、不记额度；每次进程内 ID 仅执行一次，账本同步写入，原文件不覆盖、不恢复。单并发、100 次尝试和 10,000 非货币测试额度有硬限制。额度由协调器观察的输入/输出 token 计量，只有成功的固定任务才记账；账本不保存原提示词或输出文本。验证必须使用独立保留的哈希根，重算整条历史仍无法匹配旧根。它不是正式 Router、跨主机共享网络、节点签名或公证、可兑换积分、支付产品，也不提供对同机恶意进程的认证；不要公开端口或用于真实客户数据。


### 从网络安装

服务可在 `BURNCLOUD_REGISTRY=off` 下直接下载指定文件。HTTPS 下载必须提供可信 SHA-256。不要将敏感的签名 URL 写入命令历史或公开日志。直接 URL 和节点凭证两种方式只安装单文件权重。使用 P2P 时须在启动服务时启用节点功能，默认值为 `direct`。

```sh
./burncloud deploy demo-url --url "$GGUF_URL" --sha256 "$GGUF_SHA256" --json
./burncloud deploy demo-peer --peers-only --peer - < model.ticket
```

如果需要按名称自动下载，请用默认设置运行 `./burncloud serve`，然后执行 `./burncloud run smollm2:135m "Hello"`。按名称拉取默认使用 `registry.ollama.ai` 的 Registry V2 文件接口，也可以指定自有仓库。只有权重和模型设置从仓库获取，推理由本机完成。参见 [多源下载和断点续传](docs/p2p.md) 及 [可选的 Linux 服务安装和回滚](docs/deployment.md)。

## 2. 从源码构建

需要 Rust 1.92 或更新版本及 Rust 依赖所需的系统工具链。只构建 Rust 控制面，不编译原生 llama.cpp 或 CUDA。以下示例适用于已安装 rustup 的 Debian 或 Ubuntu 系统。

```sh
sudo apt-get update
sudo apt-get install -y build-essential
rustup toolchain install 1.92.0 --profile minimal --component rustfmt,clippy
rustup override set 1.92.0
cargo build --locked --release
./target/release/burncloud serve
```

第二个终端在项目根目录执行 `export PATH="$PWD/target/release:$PATH"`，即可使用下面的 `burncloud` 命令。也可通过 `cargo install --locked --path .` 安装到 Cargo 的二进制目录。

普通构建不区分 CPU/CUDA 原生编译特性。由独立版本固定的官方引擎包选择实际计算后端。节点 ELF 的 ABI 与动态库仍单独检查。 `/api/runtime` 中 `gpu_offload_supported` 表示已校验 GPU 包且官方引擎枚举出对应 CUDA0 或单一 Vulkan0，不表示 GPU 推理通过；显式 GPU 请求必须在实际模型加载日志中证明 GPU 层卸载，否则报错，不回退 CPU。正式验收另须核对同一 Node 和官方引擎资产摘要、原生设备、PID、显存、利用率、吞吐和稳定性。保留旧 node-cuda 仓库及制品供历史追溯，不再触发旧 CUDA 编译。详见 [迁移说明](docs/external-engine-migration.md)。

只部署存储和传输节点时，可用 `cargo build --release --locked --no-default-features` 去掉推理进程管理能力。该程序支持导入、拉取、分享和接收，无法生成文本或向量。两个构建方式输出同名可执行文件，需并存时请指定不同的 `--target-dir`。

## 3. 操作示例

以下按名称下载的示例假设启动服务时启用了仓库。

```sh
burncloud pull smollm2:135m
burncloud show smollm2:135m --modelfile
burncloud run smollm2:135m
echo 'What is Rust?' | burncloud run smollm2:135m --verbose --num-predict 64
burncloud create assistant -f examples/Modelfile
burncloud run assistant 'Hello'
burncloud cp assistant assistant-backup
burncloud rm assistant-backup
burncloud embed all-minilm 'hello world'
```

向量输入默认拒绝超出模型上下文的文本，避免静默丢失内容。需要明确截断时使用 `burncloud embed --truncate`、`burncloud run --truncate-embedding` 或 `burncloud infer --embed --truncate`。原生 `/api/embed` 保留兼容默认行为；OpenAI 兼容 `/v1/embeddings` 默认拒绝超长输入，只有明确传入 `truncate: true` 才截断。

交互模式下可用 `/help`、`/show`、`/set system 文本`、`/set parameter temperature 0.2`、`/clear`、`/save 名称`、`/load 名称`、`/bye`。三引号可输入多行。保存会把对话写入派生模型，随后推送该模型会包含这些消息。网页历史存储在当前浏览器的本地存储中，清理站点数据会清空历史。

### P2P 下载

两台机器分别启动 `burncloud serve`。在已安装模型的分享机上生成访问凭证。

```sh
umask 077
burncloud p2p share smollm2:135m > model.ticket
```

把凭证安全传到接收机。凭证持有人可以下载对应权重。接收机运行以下命令。可在文件中每行放一个节点的凭证，以便同时从多个节点下载相同的权重。

```sh
burncloud p2p fetch local-smollm - < model.ticket
burncloud p2p status
burncloud run local-smollm 'Hello'
```

如果需要保留仓库的模板、系统提示和参数，改用 `burncloud pull smollm2:135m --peer - < model.ticket`。用 `burncloud p2p add - < model.ticket` 可保存来源，以后普通 pull 自动匹配。分享机用 `burncloud p2p unshare smollm2:135m` 撤销权限。凭证内含网络地址和访问密钥，避免公开。仅分发允许共享的模型。

### 导入本机 GGUF

将可信的 GGUF 文件放入 `examples/model.gguf`，或修改 `examples/Modelfile.local` 的 FROM 路径。

```sh
burncloud create local-chat -f examples/Modelfile.local
burncloud run local-chat
```

客户端根据 Modelfile 所在目录解析相对路径，计算 SHA-256 后把文件传给本地服务。服务端只按已上传的摘要或已存在的模型名创建模型。可用指令包括 FROM、SYSTEM、TEMPLATE、MESSAGE、PARAMETER、LICENSE。模板使用 Go text/template 兼容语法。未提供模板时优先使用权重内置模板。特殊模板函数和模型专用格式可能不兼容。

## 4. HTTP 接口

```sh
curl -N http://127.0.0.1:11434/api/chat -d '{
  "model":"smollm2:135m",
  "messages":[{"role":"user","content":"What is the capital of France?"}],
  "options":{"temperature":0,"num_predict":32}
}'
curl http://127.0.0.1:11434/v1/chat/completions -H 'Content-Type: application/json' -d '{
  "model":"smollm2:135m","messages":[{"role":"user","content":"Hello"}],
  "max_tokens":32
}'
```

原生对话和生成默认返回逐行 JSON。设置 `"stream":false` 可获得单个 JSON。OpenAI 和 Anthropic 文本接口默认不流式，设置 `"stream":true` 可获得 SSE。HTTP 推理需要先安装模型，命令行的 run 和 embed 可自动拉取。

| 用途 | 路由 | 当前范围 |
| --- | --- | --- |
| 服务状态 | GET /、/api/runtime、/api/version、/api/tags、/api/ps、/api/recommendations | 运行时标识、版本、已安装和驻留模型、只读硬件观测及保守入门模型估算 |
| 文本 | POST /api/chat、/api/generate | 多轮消息、流式输出、raw、停止词、JSON 和部分 JSON Schema、计时、预热与卸载 |
| 向量 | POST /api/embed、/api/embeddings | 单条或批量文本、截断、归一化、可选维度 |
| 本地部署 | POST /api/import?model=名称&sha256=摘要、/api/verify | 前者上传 GGUF 原始字节，摘要可选，拒绝重名。后者传入 JSON 的 model 字段，返回 SHA-256 和大小 |
| 模型管理 | POST /api/show、/api/create、/api/copy、/api/pull、/api/push，DELETE /api/delete | 单权重模型、别名、断点续传、文件校验、私有仓库推送 |
| P2P | GET /api/p2p 及 POST /api/p2p/{share,unshare,add,remove,fetch} | 授权分享、节点管理、权重传输与进度。详见 [接口说明](docs/p2p.md) |
| 二进制文件 | HEAD 或 POST /api/blobs/{digest} | 查询、上传并校验 SHA-256 |
| OpenAI | GET /v1/models、/v1/models/{name}，POST /v1/chat/completions、/v1/completions、/v1/embeddings、/v1/responses | 常用文本参数、无状态 Responses、浮点及 Base64 向量 |
| Anthropic | POST /v1/messages | 文本输入、系统提示、流式与非流式消息 |

`/api/chat` 和 `/v1/chat/completions` 支持每轮至多一个函数请求。BurnCloud Node 先用 JSON 语法约束输出，读完后返回参数，调用方负责验证和执行。工具模式不逐 token 返回参数。模型选择函数和参数的准确率需单独测试。Responses 和 Messages 暂不支持工具。Schema 输出受模型、上下文长度和 token 上限影响，客户端仍需检查结束原因和 JSON。

## 5. 设置与限制

| 环境变量 | 默认值 | 用途 |
| --- | --- | --- |
| BURNCLOUD_HOST | 127.0.0.1:11434 | 服务仅监听本机回环地址 |
| BURNCLOUD_MODELS | ~/.burncloud/models | 独立的 manifests 和 blobs 存储目录。不要指向现有 Ollama 模型目录 |
| BURNCLOUD_REGISTRY | https://registry.ollama.ai | 设为 off 关闭仓库。仅显式配置仓库后才允许推送，目标须支持 Registry V2 单次上传 |
| BURNCLOUD_REGISTRY_PARALLELISM | 4 | 1–8 路 HTTP 分片下载。适用于直接 URL 和常规仓库拉取 |
| BURNCLOUD_REGISTRY_TOKEN | 未设置 | 仅对显式配置的同源仓库发送 Bearer 令牌。远程仓库请使用 HTTPS |
| BURNCLOUD_MAX_LOADED_MODELS | 1 | 可设 1–32。按最近使用顺序淘汰，权重相同的别名共享同一个槽 |
| BURNCLOUD_MAX_QUEUE | 16 | 可设 1–256。推理串行执行，队列满时返回 503 |
| BURNCLOUD_NUM_THREAD | 自动 | 小于 512 MiB 的权重默认 1 线程，其他最多 8。请求和模型的 num_thread 优先 |
| BURNCLOUD_P2P | direct（Windows: off） | off 禁用，receive-direct 仅按显式凭证直连接收，receive-relay 显式允许已配置的中继，仅接收；两者不共享或保存凭证；普通 direct/relay 分享模式仍仅在非 Windows 使用；Windows 可由所有者显式执行独立、限时、限速、不可持续自动恢复的 [seed-once](docs/native-one-shot-seed.md)，默认仍仅接收或关闭。[端口、并发、读写限速与节点清单](docs/p2p.md) |
| BURNCLOUD_P2P_RELAY_URLS | 未设置 | 仅 relay / receive-relay：逗号分隔的最多 8 个所有者明确配置的中继 URL；远端必须 HTTPS，HTTP 仅允许显式非默认端口的数字回环测试地址。未设置时使用受限公共中继；自定义配置不回退到公共中继。 |
| BURNCLOUD_DEBUG | 未设置 | 设置后输出原生引擎日志 |

默认驻留 5 分钟。请求中 `keep_alive` 可用秒数、`"30s"`、`"5m"` 等时间值。0 表示完成即卸载，负值表示不按时间卸载。模型仍可能因槽位不足而被淘汰。上下文范围为 32–32768，默认 4096，实际以模型能力和可用内存为限。请根据内存设置驻留数量。每次请求新建上下文，不跨请求复用 KV 缓存。

服务没有多用户鉴权。能访问同一主机回环端口的本地进程可以管理模型。不要将此服务直接暴露到公网。仅加载可信的权重和模板。文件摘要可校验传输完整性，无法证明发布者身份。模型 ID 使用权重摘要，模板或参数不同的派生模型可能显示相同 ID。

本版本未实现官方账号和云模型、官方仓库签名推送、视觉与音频、Safetensors 转换、量化、LoRA、分片权重、并行批量生成、单独的思考内容输出、原生桌面安装器和外部应用启动器。未知推理参数可能被忽略。没有完成全版本或全模型兼容认证。

## 6. 验证

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --no-default-features --locked
cargo doc --locked --no-deps
```

真实权重测试使用独立进程和临时目录。设置 `BURNCLOUD_TEST_CHAT` 和 `BURNCLOUD_TEST_EMBED` 指向 SmolLM2 135M 及 all-minilm GGUF，运行 `bash scripts/test-real.sh --release`。如果本机已有参考权重，也可直接使用脚本按摘要查找。

测试无仓库分发时，只需要设置 `BURNCLOUD_TEST_EMBED`，并安装 Python 3.11+ 和 OpenSSL。下面的脚本启动临时 HTTPS 源和三个独立进程。下载端必须从两个 QUIC 节点收到完整权重，再在源站和发送端都停止后生成向量。临时证书只供子进程使用。

```sh
python3 scripts/test-distribution.py target/release/burncloud
```

性能对照单独执行。测试启动隔离进程，依次比较单个和两个限速节点，各测三次，并核对摘要与字节数。

```sh
cargo test --release --locked compare_http_parallelism -- --ignored --nocapture
cargo test --release --locked --test peer_transfer compare_one_and_two_senders -- --ignored --nocapture
```

可选 Python SDK 回归脚本需要运行中的服务和上述两个模型。脚本仅连接本机。安装依赖后执行以下命令。

```sh
python3 -m pip install ollama==0.6.5 openai==3.76.1 anthropic==2.25.0
python3 scripts/check_sdks.py
```

三台独立标准 Linux CI runner 的 P2P 烟测仅在主分支正常合并新增或轮换 `ci/wan-smoke-request.json` 中此前未使用的 request_id 后触发一次；普通提交和重跑不触发。该测试以确切 CPU 候选包和公开固定权重运行、临时凭证加密交付、冷缓存双源实际下载、三者内核标识独立以及权限撤销和接收/发送应用字节核对共同作为通过条件。路由采样不是线路总流量，三台 runner 不等于跨运营商、跨地区、NAT 或与迅雷同条件的正式验收。默认不启用，候选版仍不代表上线批准。

主分支每个成功的 Rust 构建均启动一次独立 45 分钟 CPU 耐久验收：读取该次构建的原始制品并验证摘要，再从同一解压二进制执行四路并发真实文本和向量推理、过载保护、重启恢复及权重复核。需更长测试时，在主分支正常合并新增或轮换 `ci/extended-endurance-request.json` 的唯一 request_id 后，该精确主分支 SHA 的首次成功 Rust 构建会触发一次 4 小时连续推理；未变更或曾用过的 request_id、普通提交及 Rust 重跑不会触发长测。也可以在 GitHub Actions 的 `Extended main candidate endurance (4 hours CPU)` 中指定当前 main 精确 SHA 的成功 Rust run ID，明确手动触发一次。不同版本或中断的测试记录不可拼接成一次连续测试；4 小时通过不等于 24 小时、物理 GPU、公网 P2P 或生产 SLA 验收。

参见 [本地验证记录](docs/verification.md)。兼容性参照 [Ollama CLI](https://docs.ollama.com/cli)、[HTTP API](https://docs.ollama.com/api/introduction)、[Modelfile](https://docs.ollama.com/modelfile)。推理使用独立官方引擎 [llama.cpp](https://github.com/ggml-org/llama.cpp)。

### 实验性 Router 本机 Worker 合同（非公网共享网络）

普通本机 UI/API 行为不变；仅当显式设置 `BURNCLOUD_WORKER_PORT`（数字 IPv4 回环端口，0 用于隔离测试）、`BURNCLOUD_WORKER_MODEL`（精确规范模型名，如 `chat:latest`）、`BURNCLOUD_WORKER_SHA256`（`sha256:` 加完整权重摘要）、`BURNCLOUD_WORKER_KEY_FILE`（Unix 当前有效用户所有、仅所有者可访问、单硬链接的普通文件，拒绝最终路径符号链接；Windows 使用下面显式创建的私有密钥文件）时，另开认证 Worker 回环接口。可选 `BURNCLOUD_WORKER_MAX_TOKENS`（默认 512，最多 4096）。没有公开监听、自动下载、外部注册或管理接口；未配置时无 Worker。

Windows 原生实验用独立终端运行 `burncloud worker-key-init --directory C:\absolute\owner-only-worker-keys`（选择有授权、尚未创建的本地 NTFS 专用绝对目录，其父路径须存在）。命令只生成 256 位随机密钥与绑定提交标记，不打印密钥、不修改既有 ACL 或覆盖既有记录。设置 `BURNCLOUD_WORKER_KEY_FILE` 为生成的 `worker.key` 的绝对路径；必须保留同目录提交标记。密钥文件与标记均须为当前所有者的受保护普通文件，拒绝广泛 ACL、硬链接、重解析路径、旧式或不完整密钥。遇到中断或文件损坏应停止共享并重新选择新的授权专用目录；不会自动迁移或修复旧密钥。经正确 Bearer 认证的每次请求及本机共享控制均重新核对私有密钥；运行中发现标记或 ACL 变化即撤销当前共享授权，恢复文件不会自动接单。Windows P2P 默认关闭；`receive-direct` 仅直连接收，`receive-relay` 则需显式选择并了解配置的中继（默认公共中继）的连接元数据暴露；两者均不开放节点分享。无 WSL，无自动对外接单。

每次正确认证的共享请求及本机共享状态/启动检查都重新核验私有密钥；启动预热完成后再核验一次。发现密钥内容、当前访问权限或路径有效性异常即撤销共享接单，恢复文件不自动重新接单。此机制在请求或本机检查时检测，不是后台文件监视器；Unix 密钥目录须由设备所有者控制。

配置了本机认证 Worker 后，也可在网页「管理模型 → 节点接单控制」中主动读取共享任务统计，核对配置的模型名及完整权重摘要（向量服务还显示服务配置摘要、维数和输入上限），选择本次共享时长（默认30分钟，最长24小时；包含校验预热，不自动续期）并明确确认后开启共享接单。到期只停止接收新共享任务，已接任务可继续，本机接单不受影响。取消确认不会发送开启请求，旧状态或重启前的快照不能重新授权；状态不确定时可关闭共享接单并重新读取，普通本机恢复不会开启共享。统计仅表示此进程已完成的共享引擎任务，不代表客户已收到结果、账单或收益。尚未配置 Worker 时不会启用共享。

每次进程启动共享接单默认关闭。由所有者使用原本机接口 `GET /api/worker/consent` 查询，`POST /api/worker/consent` 发送 `{"accepting_shared_work":true}` 明确启用才校验固定权重与模型清单并实际短推理预热；暂停共享使用 false。普通本机暂停或显式卸载同时撤销共享接单，普通本机恢复或重新预加载不自动重新共享。重启后本机接单默认行为不变，共享仍须明确启用。已接纳的任务在已验证驻留仍可用时正常完成；若此前本地维护或调度已驱逐该驻留，则共享任务失败关闭而不能自行重载未验证模型。不承诺排空即释放显存。

Worker 仅提供认证 `GET /v1/models`（单一模型，真实授权、摘要、驻留和容量检查）及 `POST /v1/chat/completions`（有界纯文本，真实 JSON/SSE 用量；接受 Router 的默认 service_tier，不接受其它等级；共享响应含实际 token 数与明确的用量明细，当前每次创建新推理上下文，因此缓存命中为零；不支持分离的推理、音频或预测计量）。模型配置/文件元数据变化、卸载、排空、未授权或队列满时拒绝。观察到当前授权模型的配置、文件或驻留漂移即撤销该次共享授权，恢复旧文件或本机预载不能自动接单，需重新由设备所有者授权并校验权重。每次共享授权重新装载已校验路径而不沿用旧本机模型映射；仅当该次授权的实际驻留仍存在时共享任务才可推理。Unix 额外检查设备/inode/变更时刻和硬链接，拒绝等长且恢复修改时刻的替换；Windows 共享授权在同一只读、拒绝写入/删除共享的文件句柄上核验权重，并由对应实际驻留保持该句柄直至卸载或逐出；尝试覆盖、改名或删除受到 Windows 文件共享限制。模型存储须为本地非重解析路径。不允许在共享权重被保护时提交会替换/删除该权重的模型清单变更（返回 409，先显式卸载再维护）；普通未共享模型不使用该文件保护。暂停接单不等于卸载；已经排队的任务只在其已验证驻留仍存在时继续。这不是对恶意本机管理员、所有文件系统或外部硬件的证明。不得用此回环接口对公网开放。假设本机文件由设备所有者信任和维护，不是对恶意本机管理员的硬件证明；模型驻留、文件一致性和实际显卡验收是不同证据。与真实 Router 双节点并发/故障和 WAN 的完整验收仍待完成。

认证 Worker 模型目录声明 `burncloud_readiness_schema: 1`；仅 `ready: true` 时在唯一模型条目返回 `burncloud_model_sha256`（`sha256:` 和 64 位小写十六进制），未就绪时 `data: []`，不宣称已驻留权重。Router 可将其独立配置的摘要与该值核对，再在每次共享请求发送 `X-BurnCloud-Model-SHA256`。若摘要格式错误或重复发送返回 400（`worker_artifact_pin_invalid`），规范但与授权摘要不匹配返回 409（`worker_artifact_pin_mismatch`），均不占用推理队列、不改变所有者授权；匹配仍须通过现有授权、驻留、容量与实际接单检查。为兼容旧 Router，默认不发送该头的对话请求保留原有行为，不能宣称享有此请求摘要约束。明确配置 `BURNCLOUD_WORKER_REQUIRE_MODEL_PIN=true`（启动前）可要求每次共享对话请求都附正确摘要；缺失返回400 `worker_artifact_pin_required`，未占用推理队列。向量模式始终要求摘要，不能显式禁用。界面确认显示当前摘要策略，真实 Router 必须独立核对并逐请求发送正确摘要，不能将别名匹配视为已校验路由。该本机接口不构成对不可信设备的硬件证明；Router 只可对已配置、受信任的本机 Worker 的明确摘要冲突执行其约定的无接单处理，不得将任意 HTTP 409 视为可重试。当前 Router 仍须独立实现、配置和验收该摘要约束，不能将新增字段当成端到端可信交付已经完成。

**通过 P2P 取得官方引擎原包（显式授权）**：已持有对应平台原始官方包的 Linux 节点执行 `burncloud engine peer-seed --target-os windows --backend vulkan --archive-dir <原包目录>`，将输出的私有票据经获准渠道交给接收方，保存在绝对路径的仅所有者可读文件（Unix 0600；Windows 当前所有者受保护 ACL）。Windows 接收方执行 `burncloud engine peer-install --backend vulkan --ticket-file <票据文件> --cache-dir <独立绝对私有缓存目录>`；CUDA 13.5 对应 `cuda13`，同一票据文件需覆盖两个官方包。仅接收不共享，默认直连，不自动启用中继（可显式 `--relay` 使用获准的中继配置）；不能保证受限网络一定可达。断点缓存只接受所选官方 SHA-256 和长度，完整归档及全部成员校验后原子安装，客户端不内嵌引擎，也不会自动执行或静默切换 CPU。

接收方可通过受控渠道取得小票据，执行 `burncloud engine peer-source-register --backend cuda13 < approved.tickets`（PowerShell 使用 `Get-Content -LiteralPath $ticket | .\burncloud.exe engine peer-source-register --backend cuda13`），自动记录本平台及后端的私有来源，不需环境变量或复制路径。再次注册完整新票据集合会新增不可覆盖的代次，只有校验和提交标记完整才启用；旧记录保留，最新已提交记录损坏时拒绝，不回退到旧授权。用 `engine peer-source-status --backend cuda13` 核对代次和数量，不透露地址/能力票据，也不声称种子在线。显式参数或所有者配置可使用已授权独立票据。自动本地发现不是全球公开种子目录，仍需可达的经授权种子。另可先经获准安全通道将票据送入 `burncloud engine peer-source-import --backend vulkan --output <绝对私有文件>` 的标准输入，自动创建仅所有者可读文件（不把票据放在命令行，不覆盖现有文件）。一次配置 `BURNCLOUD_ENGINE_PEER_SOURCE_FILE`（绝对私有票据文件）后，正常 `burncloud engine serve --backend vulkan` 或 `engine install` 在首次安装时必须使用已授权的 P2P 来源（除非显式复用已取得的离线原包）；可选 `BURNCLOUD_ENGINE_PEER_CACHE_DIR` 独立缓存、`BURNCLOUD_ENGINE_PEER_POLICY=direct|relay`。明确本地 `--archive-dir` 仍完全离线；显式 `--peer-ticket-file`、`--peer-cache-dir`、`--peer-relay` 也可用于在同一命令下载并启动。没有来源或来源不可用时直接失败，不偷偷切换到 HTTP。只有显式 Linux 种子操作 `burncloud engine peer-seed --target-os windows --backend cuda13 --official-origin` 才从官方源站下载至临时种子存储，客户端接收大包仍只走 P2P。每次安装凭证记录 acquisition.source 和分包 transfers，不把缓存复用当成新传输。Windows portable ZIP 强制不超过 12 MiB，Rust EXE 不超过 32 MiB；禁止内嵌 CUDA/llama.cpp。当前种子票据仍须经认可渠道取得，正式长期源发现/运营仍待验收。种子可用 `--work-dir` 指定较大本地工作盘，临时种子缓存随进程结束清理。
