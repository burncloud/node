# BurnCloud Node 0.3.2 多源下载

传输层使用 Rust 的 iroh 1.6.0 和底层 noq 1.7.0，节点间使用 QUIC。凭证、分片表、任务调度、回退和缓存复用由本项目实现。仅从明确授权的来源下载。没有接入迅雷的节点网络，也没有公共种子搜索。

新凭证以 `burncloud1_` 开头，接收端同时接受原有的 `olama1_` 凭证。双方优先协商 `burncloud/gguf/1`，兼容旧版 QUIC 协议。旧版接收端不能识别新凭证，建议先升级接收端，再升级分享端。

## 先选一种下载方式

| 场景 | 操作 | 需要模型仓库 | 模型设置 |
| --- | --- | --- | --- |
| 已知文件 URL 和 SHA-256 | `burncloud pull 本地名称 --url "$GGUF_URL" --sha256 "$GGUF_SHA256"` | 否 | HTTPS 下载并校验，不覆盖已安装模型 |
| 有可信分享凭证，仓库不可用 | `burncloud p2p fetch 本地名称 -` | 否 | 接收单个 GGUF 文件，使用其中的元数据 |
| 需要原仓库的模板和参数 | `burncloud pull 模型名 --peer -` | 是 | 先读仓库清单，节点和仓库并行供给匹配的权重 |
| 机房重复部署 | `burncloud p2p add -` 或只读清单，随后 `burncloud pull 模型名` | 是 | 按仓库的摘要和大小自动选源 |
| 只走模型仓库 | `burncloud pull 模型名 --no-p2p` | 是 | 使用仓库清单和常规断点续传 |

命令中的模型名请换成实际名称。也可以在本机 [网页](http://127.0.0.1:11434/ui) 的「P2P 传输」里共享、接收、添加来源和查看节点贡献。接收者不会自动对外共享。请只分发有权共享的文件，并另外提供模型许可证及必要说明。

## Windows 原生仅接收模式（无需 WSL）

Windows 默认仍关闭 P2P。如需从已获授权的分享机下载权重，显式设置 `BURNCLOUD_P2P=receive-direct`（Linux 也支持此模式）。在 PowerShell 中启动：

```powershell
$env:BURNCLOUD_P2P='receive-direct'
burncloud serve
```

从另一个终端打开本机网页「P2P 传输」接收模型，或将通过可信私密渠道取得的凭证逐行通过标准输入传给 `burncloud p2p fetch 本地名称 -`。不保存来源凭证、不分享权重、不接受入站 QUIC 协议连接、不使用外部中继或固定端口。每次进程重新启动生成新的临时节点身份；不会读取或迁移旧的 `p2p/state.json`、`identity.key`、`identity.port`。下载的已校验权重和分片进度仍可保留；再次下载必须重新提供有效凭证。不要同时配置 `BURNCLOUD_P2P_SOURCES` 或 `BURNCLOUD_P2P_PORT`。Windows 分享模式 direct/relay 仍关闭。

另一种独立的显式选项是 `BURNCLOUD_P2P=receive-relay`。仅在所有参与设备拥有者授权使用所配置的中继（未指定时为 Iroh 默认公共中继），并接受中继服务可观察 IP、临时节点标识、连接时序及流量元数据时启用。中继允许而非强制，仍尽可能直连；不会接受票据任意中继 URL、不会映射端口、不会保存分享凭证或开启入站分享协议。启动服务器但不发起已授权下载，不建立 P2P 端点或中继连接。不能使用此模式偷偷替代直连验收，且不得仅凭路径采样声称真实中继链路流量。正式公网与原生 Windows 实际中继下载尚待验证。

仅接收不等于公网 NAT 穿透或跨运营商性能达标；连接失败应重查授权来源，不降低摘要或分片校验。

## 从两台机器接收同一份模型

先在三台机器上各自启动 `burncloud serve`，再打开各自的第二个终端。若使用预编译包且未安装到 PATH，把命令中的 `burncloud` 换成 `./burncloud`。

**第一台分享机**执行以下操作。第二台分享机执行相同的命令，把文件名改成 `b.ticket`。已安装该模型时可以跳过拉取。首次共享需要完整读取一次权重。

```sh
umask 077
burncloud pull smollm2:135m
burncloud p2p share smollm2:135m > a.ticket
```

将两份凭证通过可信私密通道传到接收机。两份凭证必须来自不同节点，指向相同的权重和分片表。一个节点也可工作。不要把凭证粘到命令参数、日志、公开聊天或 Git 仓库。

**接收机**执行以下命令。从标准输入读取，一行一个凭证。

```sh
cat a.ticket b.ticket | burncloud p2p fetch local-smollm -
burncloud p2p status
burncloud run local-smollm 'What is the capital of France?'
```

直接接收默认拒绝覆盖已有名称。需要主动替换时使用 `burncloud p2p fetch local-smollm --replace -`。该操作会替换同名模型的本地设置。Ctrl+C 或网页取消后，再用相同权重的有效凭证执行下载即可续传。新下载的模型要等校验和 GGUF 检查通过后才会出现在列表里。

如果希望使用仓库设置，可在一台还没有该权重的接收机上选用以下方式。已有本机缓存时会先校验并复用，传输量可能为零。

```sh
cat a.ticket b.ticket | burncloud pull smollm2:135m --peer -
cat a.ticket b.ticket | burncloud p2p add -
burncloud pull smollm2:135m
burncloud p2p status --json
```

`burncloud p2p remove 来源ID` 仅从接收机删除已保存的来源。分享机执行 `burncloud p2p unshare smollm2:135m` 撤销当前分享。重新共享会签发新凭证。在未撤销时再次执行分享命令可更新地址，原访问权限不变。删除模型或用另一份权重替换该名称也会撤销分享。已收到的字节无法收回，传输中的字节仍可能到达。

## 网络设置

环境变量在启动服务前设置。管理接口仅绑定本机回环地址。不要把 11434 管理端口暴露给其他机器。节点之间单独使用 UDP 上的加密 QUIC。

| 变量 | 默认值 | 行为 |
| --- | --- | --- |
| BURNCLOUD_P2P | direct | direct 只使用可达的直连地址。receive-direct 仅接收、只允许直连，不持久化凭证或身份。off 禁用收发。relay / receive-relay 允许使用已配置的中继和直连协商（未设置自定义时为 iroh 默认公共中继） |
| BURNCLOUD_P2P_RELAY_URLS | 未设置 | 仅 relay / receive-relay 模式可设置；逗号分隔最多 8 个去重的中继 URL，仅 HTTPS（显式非默认端口的数字回环 HTTP 地址用于本地测试）。不允许账号、密码、路径前缀、查询或片段。 |
| BURNCLOUD_P2P_PORT | 自动 | IPv4 和 IPv6 的 UDP 端口分别持久化。也可设置固定端口，如 41134 |
| BURNCLOUD_P2P_PARALLELISM | 6 | 每个任务 1–16 个并发分片请求 |
| BURNCLOUD_P2P_UPLOAD_BPS | 0 | 每个服务的共享权重上传限速，单位为字节/秒 |
| BURNCLOUD_P2P_DOWNLOAD_BPS | 0 | 每个服务的分片下载限速，包括混合模式下的仓库分片 |
| BURNCLOUD_P2P_SOURCES | 未设置 | 每次拉取都重新读取的本机凭证文件，可用只读挂载统一分发 |

限速为 0 表示不限制，正值至少为 16384。按分片调节平均速率，短时间会有突发流量。通信开销、索引、常规仓库下载及其回退路径不受这两个限值约束。每台服务最多同时处理 4 个分片下载任务、32 个入站连接和 12 个上传请求。每次下载最多选择 32 个不同节点。每种本地列表最多 512 项。

机房可通过已有的配置分发系统，向接收机只读挂载同一份私有文件。用以下方式生成该文件。每行放一个凭证，可加空行和以 # 开始的注释。请限制所有副本的读写权限。文件内容错误或不可读时会跳过整份清单，已保存的来源和常规仓库仍可用。

```sh
umask 077
cat a.ticket b.ticket > team.ticket
BURNCLOUD_P2P_SOURCES="$PWD/team.ticket" burncloud serve
```

在受控内网里，优先使用直连。允许接收机访问分享机的 UDP 端口。网络地址或端口变化时重新导出凭证。跨 NAT 直连失败时，可在双方启用 `BURNCLOUD_P2P=relay`（接收端也可以使用 `receive-relay`）并重新导出凭证。此选项会连接中继基础设施，可能产生外部流量并暴露连接元数据。是否能打洞、是否能中继及中继速度取决于网络和服务可用性。

对于生产或大文件中继，应使用所有者明确控制的专用中继，而不是把 iroh 的公共开发中继当成有吞吐保证的服务；[iroh 官方文档](https://docs.iroh.computer/relays/rate-limiting)说明公共中继实施限速，具体限值未公布。双方可明确配置同一套可信 HTTPS 中继，例如（使用自己的实际域名）：

```sh
BURNCLOUD_P2P=relay BURNCLOUD_P2P_RELAY_URLS='https://relay-a.example.test/,https://relay-b.example.test/' burncloud serve
```

接收端使用相同受信任列表和 `BURNCLOUD_P2P=receive-relay`。列表不接受凭证内指定的任意服务器；配置自定义中继后，不隐式访问默认公共中继，但有效直连仍然优先。远程 HTTPS 使用正常证书验证；没有暴露管理接口的需求。裸 `http://127.0.0.1:3340/` 或 `http://[::1]:3340/` 只允许在明确控制的本机开发测试使用，不允许远程明文中继。安装或配置专用中继属于独立基础设施工作，节点本身不启动中继服务。

开发验收可在独立 Linux 测试机上使用明确构建的 `iroh-relay 1.7.0` 和上述固定摘要的小型嵌入模型，执行 `bash scripts/test-owned-relay.sh /path/to/iroh-relay /path/to/all-minilm.gguf`。脚本仅绑定本机回环，自动停止自己启动的中继；实际 Node 分享端必须只广告所配置的中继，另由两个仅能走中继、没有直连传输的测试源向真正的接收端传输完整 GGUF 并验证嵌入。这是本机专用中继协议验收，不是跨公网、生产 TLS 或真实 GPU 证明。

## HTTP 下载和网络切换

HTTPS 直连和常规仓库下载共用有序写入逻辑。剩余文件至少 12 MiB 时先试读 4 MiB。服务端支持精确的 Range 后并发请求后续分片，默认 4 路，`BURNCLOUD_REGISTRY_PARALLELISM` 允许 1–8 路。顺序提交确保中断时保留连续前缀。服务器返回完整文件时从头写入，拒绝错误的分片边界。复用断点后若整文件摘要不匹配，会从零重试一次。新下载仍不匹配时终止，不发布模型。

直接 URL 需要独立可信的摘要，支持 HEAD 和首字节探测，重定向最多 5 次。程序不会附带仓库的 Bearer 令牌，也不会将 URL 写入模型清单。CLI 要求 HTTPS，本机 API 另允许回环地址 HTTP。仓库禁用时仍可使用 URL、P2P 凭证或导入 GGUF。要在安装后自动预加载，将 `pull` 换成 `deploy`，或者用 `burncloud deploy 本地名称 --peers-only --peer -` 接收节点权重。

混合下载按仓库清单复核本机缓存。命中后无需建立节点连接。混合下载等待首个有效分片表的预算在直连模式为 3 秒，中继模式为 8 秒。纯节点下载保留 24 秒，必须能验证至少一个在线授权。若同摘要的 HTTP 下载留有连续前缀，会按可信分片表重新核对，只复用完整且正确的分片。反向回退到普通 HTTP 时，不直接信任稀疏的 P2P 文件。

## 传输与完整性

1. 凭证包含节点公钥、候选网络地址、随机访问密钥、文件长度、文件与分片表的 SHA-256。凭证属于持有者即可使用的授权。必须从可信渠道获取。摘要只能校验一致性，无法判断文件来源是否可信。
2. 共享时按 4 MiB 切片，末片可较短。校验完整文件并保存分片表。共享端在每次上传前重新校验对应分片。模型文件内嵌的信息随权重一起传输，额外的 Modelfile、对话、系统设置和仓库令牌不会通过节点协议发送。
3. 接收端并行连接并检查分片表。收到第一份有效表后，再给其他节点 750 毫秒加入。完成得快的来源继续领取新分片。混合模式只接受严格匹配的 HTTP 206 和 Content-Range。失败来源会被移出本次调度，未完成分片交由其他来源。
4. 当队列仅剩在途分片、接收端未设限速时，对等待超过 3 秒的分片可由已成功供给过数据的空闲来源再请求一次。先通过校验的结果生效。重复流量不会计入有效下载字节。
5. 每片通过校验后才写入进度表。重启时重新校验已标记的分片。节点不可用且已有可信分片表时，混合下载可从支持 Range 的源站补齐缺片。分片路径失败后，普通 pull 还可走常规仓库下载，其断点文件独立。直接 fetch 只访问所提供的节点。
6. 全文件 SHA-256 通过后才把临时文件移入权重库。混合下载最终以仓库清单为准。直接下载以凭证为准。随后解析 GGUF 元数据，成功后写入模型清单。

`BURNCLOUD_MODELS/p2p` 下的身份密钥和状态文件要保密，不要把整个模型目录克隆给其他节点。同一模型目录由一个服务进程独占。重启会恢复显式授权和保存的来源，`off` 只暂停分享，永久取消需执行撤销。未完成下载的 `.swarm.part`、`.swarm.map`、`.swarm.hashes` 保存在 blobs 目录，续传和最终核验会读取磁盘。为大模型预留足够空间，回退路径可能同时存在两份临时文件。

## 本机 API 与观测

| 方法与路径 | 请求字段 | 结果 |
| --- | --- | --- |
| GET /api/p2p | 无 | 模式、限速、授权、已保存的来源、active 和 last |
| POST /api/p2p/share | model | ticket、model、digest、size |
| POST /api/p2p/unshare | model | 撤销当前授权 |
| POST /api/p2p/add | tickets 数组 | 保存到本机 |
| POST /api/p2p/remove | id | 删除已保存来源 |
| POST /api/p2p/fetch | model、tickets 数组，可选 replace、stream | 只从凭证所列节点下载并安装 |
| POST /api/pull | model，可选 tickets 数组、p2p、stream | 默认尝试匹配节点，p2p 为 false 时仅使用仓库 |

`stream` 默认打开，逐行返回 JSON，客户端须检查末条 success 或 error。状态中的 `peer_bytes`、`origin_bytes`、`reused_bytes` 分别表示有效节点字节、有效仓库分片字节、已复用字节。`completed` 为三者之和。`sources` 只计已验证、首次写入的有效贡献，含节点 ID、总有效字节 `bytes`、所有完成时路由采样的汇总 `route`（仅观察到直连 `direct`、仅观察到中继 `relay`、两者均见 `mixed`、存在无法识别的采样且未同时确认两种路径 `unknown`）、最后一次采样 `last_route`，及按完成时采样归类的有效字节 `sampled_route_bytes`（直连、中继、未知三项合计等于 `bytes`）。这些不是实际链路字节计量：一个分片传输中途可能切换路径，或者采样时无法获取当前路径。公网测速不能把最后一次采样标签或这些归类字节当作实际直连/中继流量证据。`speed_bps` 以本次任务经过时间计算平均有效字节/秒。`retries` 记录失败，`hedges` 记录慢分片的额外请求。上传量表示进入发送流程的权重字节，不代表远端确认接收。累计计数重启归零。

`relay_policy` 为 `disabled`、`public` 或 `custom`，仅标识所有者的配置方式，不暴露中继地址或代表当前连接路由。

`last` 只记录最近一次分片任务，不包括随后可能发生的普通仓库回退和模型清单写入。请以命令退出码或 API 最终响应判断安装是否成功。

本版用于授权 GGUF 分发。它没有接入公网资源索引、迅雷私有网络、磁力链、BT 或电驴。只分享安装完成的完整权重。不会在下载途中向第三方转发分片。

## 公网验收工具（在获授权的三台测试机上运行）

脚本 发布候选包同时包含 `scripts/benchmark-peer-sender.py` 与 `scripts/benchmark-peer-receiver.py`（Linux，Python 3.11+ 标准库，先按发布文档验证原 ZIP 和对应 binary SHA）。在两台获授权的分享机上分别运行下列源端工具，输入同一份允许分发的真实 GGUF。程序不读取用户模型库，启动独立回环管理端口，文件摘要不符即拒绝。凭证仅在调用者拥有且不可被组/其他用户写入的目录中原子发布（0600，不覆盖），不出现在日志、报告或命令参数。

```sh
umask 077
mkdir -m 700 ./peer-private
python3 scripts/benchmark-peer-sender.py \
  --binary ./burncloud --binary-sha256 "$EXPECTED_BINARY_SHA256" \
  --fixture /path/to/model.gguf --sha256 "$EXPECTED_SHA256" \
  --ticket-file ./peer-private/node.ticket --report sender-new.json \
  --hold-seconds 1200 --mode direct
```

源端显示 ready 后，私密传送凭证至接收机，再开始下载；保持两个源端工具运行直到接收完成。可用 `--port` 指定授权 UDP 端口，用 `--upload-bps` 指定相同限速（默认 0 不限）。正常超时或 Ctrl+C/SIGTERM 会撤销分享、删除自身私票、停止独立进程并写不含票据的报告。Linux 父进程死亡信号防止强杀工具后留下无人值守的分享者；SIGKILL 等异常结束不代表正常撤销完成或有效报告，可能留下 0600 私票和私有临时目录，确认源进程停止后清理。这不是打开防火墙或生产部署工具。报告的上传数是源端应用计数，不是接收确认字节或链路流量。默认 direct，不主动使用公共中继。

`scripts/benchmark-peer-receiver.py` 需要 Python 3.11+，使用全新的临时接收目录、禁用模型仓库、管理服务仅绑定随机回环端口。发送端在各自受控测试机上导入同一份允许分发的已校验 GGUF，然后分别用 `burncloud p2p share 模型名` 将凭证写入私有文件，安全传送给接收机。不要将凭证写入日志或命令参数。接收机将两个凭证经 stdin 交给脚本，例如：

```sh
umask 077
cat a.ticket b.ticket | python3 scripts/benchmark-peer-receiver.py \
  --binary ./burncloud --binary-sha256 "$EXPECTED_BINARY_SHA256" \
  --sha256 "$EXPECTED_SHA256" --size "$EXPECTED_BYTES" \
  --mode direct --min-sources 2 --report direct.json
```

`--min-sources 2` 要求至少两个不同节点实际贡献通过校验的正字节，并校验贡献/路径采样计数守恒；两份相同票据或未贡献第二节点不会被误报成双源成功。用于正式候选验收时传入独立核对的 `--binary-sha256`，不匹配即拒绝。`relay` 仅在双方授权且允许公共中继元数据暴露时单独试验（`--mode relay`，发送端也按中继文档配置）；报告不会覆盖已有文件。归档的报告包括二进制及权重 SHA-256、总耗时、有效吞吐、首次观察到已验证分片的时间（不是网络首字节 TTFB）、每个节点/源站/复用字节与路由采样。节点 ID 和路由记录不含凭证，但对外分享报告前仍应确认授权。实际路径流量不能从采样归类推导。每轮应固定权重、接收机器、并发/限速及可用种子，冷缓存测试 direct-only 与 relay-enabled；与迅雷不能控制相同来源时只称用户体验比较，不作性能等价结论。

`python3 scripts/test-benchmark-peer.py --binary target/release/burncloud --fixture "$BURNCLOUD_TEST_EMBED" --sha256 "$EXPECTED_SHA256"` 是同机双节点回归，包括完整摘要、冷缓存、采样字节守恒和禁止覆盖报告，不是公网验收。另一个 `scripts/test-benchmark-sender.py` 在同一台主机上实测两份私票安全发布、实际双源传输、错误摘要与重复票、撤销及父进程强杀后停止源端；同样不代表跨公网或运营商性能。

### 接收模式跨机器专项验收

仅在显式一次性 CI 请求中使用三个独立 Linux runner：两台提供固定公开 all-minilm 权重并分别签发短时凭证，接收机使用 `receive-direct` 或明确授权的 `receive-relay`，凭证只通过受限加密制品临时传递。必须证明同一已校验候选程序、两台来源的正字节贡献及字节守恒、零仓库和零断点复用、实际 384 维非零有限向量、接收状态禁止共享、退出后无新持久化凭证/身份、两台源撤销授权。若直连因 NAT 或防火墙失败，不能用普通 relay 成功或同机测试代替该专项通过。三个独立 runner 也不能证明跨运营商、迅雷对标或正式生产 SLA。

当专项接收失败时，CI 上传独立的失败终态报告并提前通知两台来源撤销授权；失败的接收步骤仍保持失败，审核不能将失败报告当作验收通过。报告只记录固定阶段与原因码、HTTP 状态（若确知）、已观察到的有效节点字节数、可验证的本地端点初始化状态、最近非终态进度阶段、管理接口观察次数与实际接收并发、有限重试/耗时及清理前进程类别，以及票据中地址类别的数量（不含原始地址、端口、节点身份、票据或异常正文）。诊断只用于缩小排查范围，不足以单独判定 NAT、防火墙或实际链路故障。

首次三台 runner 的 receive-relay 专项（2026-12-27）中两份发送报告各准备了三个 4 MiB 分片，但 120 秒时接收端记录零校验完成字节；发送计数不是已送达或链路字节。后续显式 receive-relay 合成验收采用 2 路接收并发（两个来源各有机会贡献），与默认产品 6 路设置分离，验证实际运行并发且不降低两源/摘要/隔离门禁。不同 runner/网络条件不支持把结果归因于并发差异；公共中继仍仅开发测试用，不能当生产链路。成功报告仍须满足以上全部条件。

第二轮三台独立 runner 的两路 receive-relay 试验中，接收实际完成 45,949,216 个已校验对端字节且整文件摘要复核通过，耗时约 9.154 秒；双源/账务门禁仍未通过（后续真实向量推理在该轮未执行），两端准备发送计数不能证明有效贡献。新的失败证据将区分实际完整下载及可用向量验证与双源门禁，仅记录经严格校验的汇总来源贡献和完成路径采样，不持久化节点身份或凭证；当只有一个有效来源时报告仍不通过多源验收。不得把该观察解释为跨运营商、生产中继或迅雷性能结论。

### 专用中继的私有测试配置（仅验收工具）

验收脚本默认不读取宿主环境中的中继配置，原有直连和公共开发中继模式不变。只有为发送端和接收端明确提供 `--owned-relay-config`（当前用户持有的 0600、普通、单行 ASCII 配置文件，最多 4096 字节）和独立核验的 `--owned-relay-sha256` 时，脚本才将精确内容交给实际 Node 的 `BURNCLOUD_P2P_RELAY_URLS` 解析器。不要把配置值放在命令行、公开仓库、制品或日志；摘要仅用于一致性绑定，并不能让可猜出的 URL 变成秘密。运行时必须确认 `relay_policy=custom`，成功报告只增加配置文件摘要和策略标签。

跨机器强制中继审计中，只有明确的独立托管接收范围和三份实际报告均绑定同一已授权配置摘要，才可标记为自有中继；缺失、漂移或者回退到 public 均拒绝。仍需保持接收端 UDP 隔离、真实双源、完整权重、实际向量推理、退出清理及所有原有门禁。此能力不创建公网中继，不自动发起新的 GitHub 运行，不证明公网 TLS、吞吐、不同运营商或生产 SLA。真实专项须由操作者事先安全地在三个授权测试主机提供相同已核验的配置文件；当前公开一次性工作流没有配置分发步骤。不得在 GitHub 公开 marker 中填写真实地址。测试脚本只在完整验收包，用户 runtime-only 包仍不包含 Python。
