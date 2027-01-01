# 候选包、验收与正式发布

BurnCloud Node 0.3.2 是候选版本，尚不等于正式上线。Linux CPU 的普通 CI 在打包后生成 `release-candidate.json`，记录确切源码、压缩包及程序 SHA-256、构建 run ID、版本。这个记录和 SHA-256 检查不证明二进制来源的独立签名、不证明所有目标硬件/网络通过，也不授权发布。

1. 选择已合并到 main 且对应 main CI 的所有适用作业（包括最终汇总门禁）全部成功的确切提交。不要使用 PR 合成合并提交、过期制品、dirty 本地包或旧测量报告作为发布素材。
2. 下载该次 CI 的原始 `burncloud-node-linux-x86_64` artifact，记录 GitHub 所报外层摘要和内层 tar 的独立可信 SHA-256。核对 `release-candidate.json`、tar 附带摘要、包内 `BUILD-INFO` 与 `SHA256SUMS`。不必先执行未校验程序；从可信源码运行检查器：

```sh
python3 scripts/verify-release-candidate.py \
  --artifact-zip burncloud-node-linux-x86_64.zip \
  --artifact-sha256 "$GITHUB_ARTIFACT_SHA256" --run-id "$APPROVED_RUN_ID" \
  --source-sha "$APPROVED_MAIN_SHA" --version 0.3.2 \
  --archive-sha256 "$APPROVED_ARCHIVE_SHA256"
```

ZIP 必须恰好包含 tar、tar 的 SHA-256 文件与原 CI 的身份清单三个文件；缺失、重复、额外文件、摘要或运行 ID 不符均拒绝。不要以重新生成的身份清单代替原始清单。

CPU 发行包的构建主机与目标用户空间分开：保留标准 GitHub-hosted Ubuntu 24.04 runner，使用固定 amd64 digest 的 Ubuntu 22.04 构建容器（Rust 1.92.0、独立固定官方工具链镜像）进行 release build/clippy/test/doc，避免旧 runner 镜像退役后影响。宿主检查目标 ELF 符号版本边界（GLIBC ≤ 2.35、GLIBCXX ≤ 3.4.29、CXXABI ≤ 1.3.13、拒绝私有或较新 DT_RELR ABI），并在仅装运行库的独立干净 Ubuntu 22.04 容器中以禁网方式对同一份解压程序实际生成文字与 384 维向量。随后在真实 Ubuntu 24.04 VM 运行 systemd 等验收。旧宿主的 GLIBC_2.38 失败不应以重装系统或本机编译结果掩盖。容器实测不是完整旧版 VM/systemd 或 CPU 指令集覆盖；其他发行版仍须验证实际主机。每次记录 exact binary SHA 与 ABI 结果。 Linux x86_64 优化推理包明确固定 SSE4.2/AVX/AVX2/FMA/F16C/BMI2，禁用 AVX-512、AMX；实际包在 QEMU 模拟旧 CPU 及逐项屏蔽指令集时应正常退出并报告缺失能力，Haswell 级模拟 CPU 实际 384 维向量推理应通过，文字推理仍在原生 CPU 与干净用户空间实测（模拟仅证明受限指令集行为，不代替物理 CPU 验收）。

### 快速开发 CI 与 Windows 原生发行门禁

自动主线 45 分钟 CPU 验收先独立验真原始候选，再按程序 SHA-256 排队；同一程序的自动验收不会并行重复占用 runner，不同程序可并行。排队后再次读取并核对原始制品；只有之前已完成的实际 45 分钟报告通过严格版本、程序、权重、执行合同及原件核验时才允许产生明确标注的复用记录，否则仍实际执行。显式手动请求始终重新实测，不把排队、取消、正在运行或失败当作通过。

普通功能 PR 只跑本仓库的 Rust/Linux CPU 门禁；普通 feature push 不重复启动同一 PR 的整套作业。Windows 原生 CPU 完整编译与实测由独立的 Native Windows CPU pilot (no GPU) 工作流负责：仅 Windows 专属路径、构建工具链/依赖、直接 Windows 验收脚本或显式 ci/native-windows-request.json 变更触发 PR 检查，普通 main/共享源变更没有自动 Windows 重编译。混合平台源码中实际改变 Windows 行为时，应显式请求本工作流或在关联 PR 中手动运行，并验收准确的源码 SHA；不能仅依赖文件名过滤判断兼容性。

Windows seed 检查与完整原生 CPU 检查在独立作业并行执行，原有编译、Clippy、测试、真实 GGUF/Worker/浏览器推理和制品校验保留；所有实际触发的作业必须全部通过。未触发不代表通过。

**正式发行前强制**：从已验证的 main 精确提交冻结 release candidate（发行分支或显式 workflow_dispatch，使用精确 SHA 核对结果），执行两项原生 Windows CI；下载并核对该次实际 EXE、源码/run/权重摘要与 GUI 证据。再对同一最终签名发行包执行实际普通用户安装/首启与原生 GGUF 验收，不使用 WSL；升级、回滚及卸载另须执行 D18 的两份真实独立签名版本转换。目标 Windows 网络的普通用户、空下载目录、实际发行 URL 均须验证，不依赖开发者缓存或远程文件传输；记录下载、签名、SHA-256 与从浏览器准备到固定 4B GPU 首答的分阶段耗时。正常国内线路从独立实测下行 ≥ 50 Mbit/s 的合格环境开始，三份固定资源空安装/空资源缓存首答 ≤ 30 分钟；五分钟为另外的专项（≥ 200 Mbit/s、三次独立冷启动均通过），未取得证据不作宣传。网络失败不得计为通过。所有正式目标平台都需要同一冻结源码和实际对应制品的证据；无 Windows 实测证据不得宣布完成正式 Windows 发布。标签释放本身不等同于验收通过，必须先在发行候选完成验收，不得用新构建替换已验证字节。

实际发行 URL 的干净下载与已安装后的 P2P 独立验收。参见 [原生 Windows 普通用户首次签名包下载预检](native-windows-clean-download.md)：新空目录，所有者实际浏览器保存、保护未更改、 exact 签后摘要及 Authenticode，记录实际耗时。该预检不自动下载安装、不读取 URL 备用流内容，也不代替 SmartScreen、符合声明范围的 GPU 首答或发布授权。

历史 Windows 便携包的独立 `Historical native Windows portable transition (no build)` 验收使用两份已冻结的旧 CPU 原件（均为 0.3.2 的不同构建），不重新编译。PR 仅检查原始制品及离线反例；显式手动 `execute_native` 才允许实际普通用户、原生 Windows、隔离模型根目录的 A→B→A 手工包切换、损坏候选拒绝与真实向量推理。测试须拒绝提升权限的进程；默认/旧版模型目录哨兵、全部模型文件摘要和恢复后界面需核对。若历史 CI 原件已过期或丢失，须提供经过独立验真的原始归档或明确更新冻结制品，不以新构建替代同一身份。它不是正式跨版本发布、签名安装器、自动更新或 GPU 验收，不能替代正式发行门禁。

### Linux PR 依赖缓存（仅加速，不替代验收）

普通同仓库 main 目标 PR 可以恢复由已成功的、同仓库 main push 的 Rust 工作流发布的依赖快照。源码祖先、精确 Cargo 输入/固定容器及实际编译器指纹、原始制品与压缩包摘要、允许路径和容量必须全部核验；只恢复依赖，不恢复项目程序或测试二进制，当前源码仍重新编译并执行全部原有门禁。缺失、过期、来源不符、缓存不命中、摘要或布局校验失败时改为冷构建，不以缓存成功代替任何测试。main 和发行候选仍独立冷构建。只有可信 main 的实际构建及全部 CI 验收、原件回读成功后，才允许发布依赖快照；缓存实验和优化失败不降低正式验收标准。限制归档体积及仓库额度，禁止缓存密钥、客户数据或完整用户目录。跨 fork PR 保守冷构建。

### 官方外部引擎与正式 GPU 验收

2026-12-29 起改变架构：BurnCloud Node 不再编译或链接 llama.cpp / CUDA，按系统、架构、后端选择独立的官方预编译引擎资产。旧 node-cuda 仓库、分支及制品仅保留历史追溯，不删除、不触发新 CUDA 编译。每次验收须记录 Node 精确源码和二进制、官方资产版本、压缩包及全部成员 SHA-256、硬件驱动、实际运行日志。
GPU 推荐只是设备枚举及显存余量的估计；`cuda_build_targets` 兼容字段为 null。必须在实际授权物理 GPU 上核对真实 GGUF 文本与向量、GPU 层放置、显存/利用率、吞吐、长稳定性及故障回退。历史内嵌引擎证据不得复用于此新路径；不得基于官方包下载、编译或设备枚举宣称实机通过。

CPU 打包前使用 `readelf` 检查 ELF64 x86-64 及基础系统动态库白名单（`verify-cpu-abi.py --dependencies-only`）；拒绝 GPU 驱动和未知动态库、RPATH/RUNPATH。该步骤不执行待打包二进制，也不等同于便携 ABI 或运行验收，后续 CPU CI 仍单独验证 Jammy ABI 及真实推理。

CPU 发行包上传后，CI 按当前上传动作返回的不可变 artifact ID 和原 ZIP SHA-256 直接回读，而不是按同名制品搜索；有限重试仅用于短时 API/传输不可用。核验原 ZIP SHA、source/run/version、内部 tar 与二进制摘要，并逐字节比对本轮原始三文件；错误身份、权限拒绝、过期、摘要不符和超出重试上限仍严格失败。只下载该 ID 的 bytes，重试不替换先前制品或跳过检查。

普通 Linux CPU CI 固定 Python 3.12 Linux x86_64 测试 wheel 的版本与 SHA-256（`scripts/requirements-sdk-linux-x86_64-py312.txt`），使用原包中的 `scripts/test-sdk-acceptance.py` 启动独立回环服务，真实导入固定两份 GGUF 并试跑 Ollama、OpenAI 和 Anthropic SDK。涵盖文字/流式、向量、强制函数请求及流式调用形状、JSON Schema、明确不支持功能的拒绝；不执行函数、无需外部 API 密钥，不等于全版本全功能兼容。测试用 Python 依赖不属于 Rust 运行时。

普通 Linux CPU CI 还使用 Python Playwright 1.62.0 与宿主机 Chromium/Chrome，对解压后的同一份候选程序在隔离浏览器和模型目录运行 `scripts/test-ui.py`。它验证真实固定 GGUF 的导入、错误摘要拒绝、预加载、文字/384 维向量、主题语言与历史、本机离线状态和窄屏布局；390px 模拟窗口不是 iOS Safari 真机。源码开发可传入已校验的两份测试权重与 Chromium 可执行路径重跑脚本，运行程序本身不需要 Python 或浏览器开发依赖。 CI 同时保存独立的 `burncloud-node-ui-evidence` 短期制品（真实聊天、384 维向量、390px 模拟窗口截图与 `ui-evidence.json`），仅在完整浏览器断言通过后输出。报告绑定原候选 SHA、版本、CI run、模型、浏览器版本及截图摘要，不改变 CPU 发布包原有三文件布局；截图仅使用固定合成测试数据，不代表 GPU 或 WAN 实测。 同一候选还通过 `scripts/test-ui-peer.py` 从两台隔离的同机 direct-only 来源在 Chromium 图形界面实际接收固定 GGUF，确认冷接收完整摘要、两来源各自实际贡献与字节守恒、非仓库/非复用字节、使用接收的模型真实生成 384 维向量，并撤销两份临时私密凭证。`burncloud-node-ui-peer-evidence` 独立短期制品仅包含完成后截图与无凭证的身份/验收报告，不保留私密票据、原始日志或网络标识；路径是完成时采样而非链路流量，且同机直连不代表公网/NAT/跨运营商/迅雷性能。

普通 Linux CPU CI 同时在解压候选上执行 `scripts/test-runtime-resilience.py`：等待队列设为 1，并发 16 轮流请求原生、OpenAI 与 Anthropic 本机 API，要求真实成功和正确 503 拒绝并存，元数据可读，真实流式客户端提前断开后恢复。然后实际 4 并发 30 秒文字/向量推理，零意外错误、每秒采样 RSS（不是精确峰值）、权重摘要复验、重启后真实文字/向量推理。每轮结果直接绑定候选清单和二进制 SHA。脚本也随包提供，在授权 Linux CPU 主机上先验证原 ZIP 后可以运行：

```sh
python3 scripts/test-runtime-resilience.py \
  --binary ./burncloud --manifest ../release-candidate.json \
  --chat /path/to/smollm2.gguf --embed /path/to/all-minilm.gguf \
  --seconds 1200 --concurrency 4 --report ./resilience-new.json
```

需要固定摘要的两份权重和 Python 3.11+ 标准库，不读取用户模型库或外部服务，报告不覆盖已有文件。30 秒 CI 与 20 分钟实测分别记录；都不是生产 SLA 或独占性能基准，也不是 GPU/WAN 证据。

3. 在授权的实际目标环境使用**同一份**制品执行验收：CPU/GPU（GPU需独立后端包和实际卸载/显存证据）、真实模型部署/推理、安装/跨版本升级回退、真实登录启动与注销策略、跨公网多源/续传/故障/校验/权限撤销及对标。直接与中继采样不能当链路流量。记录每项准确版本、硬件、网络、测试和制品摘要；不将跳过/模拟/同机回环视为对应实机通过。历史 0.2.0 测量数据明确独立。
在冻结候选或实际 P2P 行为变更时，对已经独立验证及解压的 Linux CPU 制品运行真实 GGUF 的断点恢复验收（不重新编译，不在普通 PR 重复执行）：

```sh
python3 scripts/test-real-peer-resume.py \
  --binary ./burncloud --manifest ./release-candidate.json \
  --source-sha "$APPROVED_MAIN_SHA" --fixture /path/to/all-minilm.gguf \
  --report ./real-peer-resume-new.json
```

脚本将同一份固定摘要的 45,949,216 字节真实 GGUF 放入两个隔离的 direct-only 来源，各限速 1 MiB/s。实际接收双方分片后中止 receive-direct 接收进程，保留分片表、故意破坏一个已标记分片，撤销并停止一个来源，重启接收进程并只提供存活来源的授权。要求损坏分片不得计入复用、复用和新 peer 字节严格守恒、零源站字节、最终 SHA/大小校验、实际 384 维向量推理，以及接收身份更新、无持久化授权或身份、禁止再次共享、测试来源清理。报告不覆盖已有文件；显式请求的四小时扩展验收会先运行一次该检查并保存独立报告，再开始连续推理，失败则不浪费四小时。普通 PR 和默认 45 分钟验收不重复此项。这是同机真实数据故障恢复证据，不是跨运营商 WAN、链路丢包、GPU 或生产 SLA 证据，不替代上述实际目标网络验收。

扩展验收还会针对同一确切 CPU 制品与 SHA 校验过的 GGUF 运行 `scripts/test-live-peer-failover.py`，验证两来源均贡献真实分段后一个来源突然退出，接收进程与身份不重启仍只靠幸存来源完成；以及慢来源和快来源并行时末段真实 hedge，重复分段不重复计量；在固定的 8:1 发端限速下，慢来源贡献不得超过两个 4 MiB 分段，避免陈旧备用槽位反而长期占据并发。两种情况均核对完整文件 SHA、零 origin/复用、授权不持久化；故障恢复场景另外核对实际 384 维推理，报告独立保存。这里的限速是同机应用层限制，不是公网跨运营商吞吐、NAT、链路丢包或与迅雷的性能比较。同一组验收还验证先由一个来源开始下载，再恢复延迟可达的第二个已授权来源；在原发现截止时间内实际加入并贡献校验分片，接收进程及身份不变、最终摘要与真实向量推理通过。源进程暂停仅用于同机可重复故障注入，不是公网链路证据。普通 PR、默认 45 分钟和 CUDA/Windows 门禁不额外运行这些专项。

跨版本验证使用独立的 GitHub Actions “Exact candidate transition” 工作流（`.github/workflows/accept-candidate.yml`），只下载两份已确定的 CI 制品，不重新构建。先用上面的 ZIP 检查器独立核对当前候选/旧版本原始 ZIP 和内层 tar 摘要，再在 workflow_dispatch 中输入两者的 run ID、源码 SHA、内 tar SHA 和版本。当前默认值固定在已验证的 0.3.2 main df59b05（run 51744858652，GLIBC 2.34 portable CPU 制品，含 CPU 预检）与旧 0.3.1 fcae089（run 51706781717）；默认值不是“最新版本”。新增或修改工作流时，push/PR 路径触发验证这些固定制品。在明确的 GitHub-hosted Ubuntu 实机中，检查两份压缩包、实际安装旧版、升级新版、重启、回滚旧版，核对实际进程可执行 SHA、原模型元数据与真实向量推理。此为真实 systemd user manager linger 测试，不是普通用户登录/注销或目标生产机验收；新候选的二进制 SHA 若变化，就重新填入已核准的新制品。冻包过期或缺失须明确失败并提供对应的已存档制品，不可忽略。该工作流不会创建标签、Release 或部署生产。

4. 只有实际验收通过且批准正式发布后，才从已验证的 main 版本创建不可变版本标签及正式 GitHub Release，并附**完全相同**的包、SHA-256 和 `release-candidate.json`。不要重新构建一个只同名不同哈希的包替换已测试的字节；回滚保留旧版完整制品和配置兼容说明。当前流程从不自动创建标签或发布 Release。

### Windows 正式发行签名门禁（尚未签名或发行）

Windows 便携 CPU 候选与正式安装包分开验收。正式 EXE 及 MSI（若采用 MSI）均需由获授权的发布者独立签名并使用可信时间戳。签名密钥由发布者保管，不进入仓库、CI 日志或验收工具。签名会改变文件摘要，必须冻结签名后的字节、独立核对发布者公开签名证书的 DER SHA-256，并对**同一签名后制品**执行安装、首次启动、模型导入、推理、升级/回滚及卸载验收。测试过的未签名便携候选不能直接替代。

验收机器使用可信、隔离、所有者控制的本机暂存目录，不能使用共享目录或不受信任的安装路径。指定独立获取并核验过的 Microsoft Windows SDK SignTool 可执行文件及其 SHA-256，运行如下仅验证工具（占位符需替换成真实已核验的 64 位小写十六进制摘要）：

```powershell
& ./scripts/verify-windows-release-signature.ps1 `
    -Artifact "C:\release-staging\burncloud.exe" `
    -ArtifactSha256 "REPLACE_WITH_SIGNED_ARTIFACT_SHA256" `
    -SignerCertificateSha256 "REPLACE_WITH_APPROVED_PUBLISHER_CERT_DER_SHA256" `
    -SignTool "C:\Program Files (x86)\Windows Kits\10\bin\<sdk-version>\x64\signtool.exe" `
    -SignToolSha256 "REPLACE_WITH_TRUSTED_SDK_TOOL_SHA256"
```

工具要求 Windows `Get-AuthenticodeSignature` 状态为 Valid、嵌入签名、匹配指定发布者证书并存在时间戳；使用 SignTool 的 Authenticode 验证策略检查每个嵌入签名，任何错误或警告（含缺时间戳）均失败。验证期间保持候选与 SDK 工具的只读共享句柄并前后核对摘要。不改变证书信任、读取私钥、执行候选或发布制品；机器的信任链/撤销策略仍由 Windows 执行。验收环境、安装/卸载与签名后实际推理需要单独证据。正式发布者证书及真实签名后安装包尚未配置，测试 CI 验证未签名拒绝、模拟错误与托管测试机已安装的第三方签名文件副本（不执行、不修改原文件）；它不是 BurnCloud 正式签名的证明。

#### NSIS 发行专用签名顺序与三件制品验收

历史安装试验（#81）的两份 0.3.2 无签名包不同字节，已验证独立普通用户安装、真实推理、保留模型、手工回退及卸载。它不是两个正式版本之间的自动升级。普通 PR 保留该无签名试验，不依赖签名服务。

正式 NSIS 安装包的三件 EXE（最终 Setup、内置 burncloud.exe、NSIS 生成的 Uninstall.exe）必须**分别**通过上述验证器。外层 Setup 有效签名不能使内层两个文件自动具有签名，注册表 Publisher 字符串也不是签名身份。发行专用链严格按以下顺序：

1. 冻结已验真的 native build 源码 commit/tree、CI run、原 artifact 摘要及未签 runtime 摘要。由独立核实的获授权发布者签名 runtime 并核对签后字节；再生成该签名 runtime 的载荷清单与 SHA256SUMS。
2. 通过获授权签名接口在 NSIS `!uninstfinalize` 阶段签署生成的卸载器，使嵌入后的签名字节与签署结果一致。签署/验证失败即中止，不接受未签卸载器。
3. 完成打包后签名最终 Setup（`!finalize` 或隔离的后处理），再冻结最终签后摘要。密钥、签名凭据不得进入仓库、普通 PR CI 或制品。
4. 从独立已认证的发布者签名记录获知每件制品的角色、真实签名后 SHA-256、大小、发布者证书 DER SHA-256、签名结果及可信时间戳证据；记录独立签名来源、相应签名前构建来源与冻结源码、版本、CI run。每件制品的预期 pin 必须来自候选包之外经认证的记录，禁止以候选包自报值为信任根。托管短期证书可能每日轮换（例如 Azure 有效期 72 小时），不能把某一叶证书指纹设为所有制品、所有版本的永久 pin。不同有效叶证书仍分别绑定获授权发布者及独立签名结果，不降低原验证器要求。
5. 在实际干净 Windows 普通用户环境，先验最终 Setup 再执行；安装后、执行前分别验 runtime 和 Uninstall.exe，三次原生签名及时间戳证据与各自外部可信 pin 一致。随后对这些同一签名后字节执行首次启动、真实原生 GGUF、两个确切**不同版本**之间的实际升级与回滚、卸载，记录全部精确 EXE、原模型与独立文件哨兵的摘要。手工回滚不能计为自动更新，签名通过也不等于 SmartScreen 信誉或实际运行、GPU、WAN、正式上线。

独立发行验收记录与实际安装/推理证据分开保存；缺少任一角色、使用自报 pin、内层未签或篡改、错误证书、时间戳缺失/警告时失败。只有在真实发布者授权、签名服务及上述验收齐备后才允许正式发行；当前尚无发布者签名配置。不要为满足第三方签名服务的既有公开发行要求而预先发布未签包。

NSIS 参考：[!uninstfinalize / !finalize](https://nsis.sourceforge.io/Docs/Chapter5.html#uninstfinalize)，短期认证证书参考：[Microsoft certificate management](https://learn.microsoft.com/en-us/azure/artifact-signing/concept-certificate-management#short-lived-certificates)。

参考：[Microsoft SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) 与 [Get-AuthenticodeSignature](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature)。

正式签名后与官网/Console 的四字段发行记录及原件交接见 [Node → Console D02 交接](console-release-handoff.md)。未签或未获批准时保持官网发行记录为 `null`。

#### 正式签名载荷暂存与编译边界（不执行签名）

使用 [Windows release packaging](../packaging/windows/README.md) 的正式模板
`packaging/windows/setup-release.nsi`，不再以旧版固定 CPU pilot 替代最新版安装程序。
该模板仅安装普通用户的独立版本目录，拒绝已有版本/任意路径；启动、真实推理、
两版本回退、撤权、签名后运行和客户网络仍需验收。签名编译未授权、任何一个
签名回调失败时，编译必须非零退出。实际公开安装包仍未生成。

先由获准发布者签名已独立核验的原版 runtime，并提供独立签名记录。该记录必须
覆盖 `schema: 1`、`scope: independently-approved-runtime-signing-record`、`version`、
`source_sha`、`ci_run_id`、`unsigned_archive_sha256`、`unsigned_archive_bytes`、
`unsigned_binary_sha256`、`signed_runtime_sha256`、`signed_runtime_bytes`、
`signer_certificate_sha256`、`signtool_sha256`、`nsis_notice_sha256`、
`release_readme_sha256` 和获准对外 `publisher`。记录自身 SHA-256 必须从独立可信
渠道取得，不从待验证文件自报。新 guide `deploy/windows/RELEASE-README.txt` 另行
审核并绑定摘要，不能将旧 unsigned portable 的 README 当正式安装操作说明。

授权的原生 Windows 包装机（Python 3.12 是构建工具，不是客户端依赖）运行：

```powershell
& ./scripts/prepare-windows-release-payload.ps1 `
  -SigningRecord $approvedRecord -SigningRecordSha256 $approvedRecordSha `
  -OriginalPortable $exactOriginalZip -SignedRuntime $signedBurncloudExe `
  -SdkSignTool $validatedSdkSignTool -NsisNotice $pinnedCompilerNotices `
  -ReleaseReadme $reviewedReleaseReadme -Python $trustedPython312 `
  -PythonSha256 $trustedPythonSha -OutputDirectory $newPrivateQuarantineDirectory
```

此入口同一次调用执行实际原生 Authenticode runtime 核验，而不是读取用户提供的
自报通过回执；独立核对原始 ZIP/file pins，要求签后程序与签前程序除 PE 校验和、
证书目录及末尾签名区外逐字节相同，拒绝任意代码或其他内容替换。仅生成七个
隔离暂存文件及新的 manifest/checksums，不执行签名、不编译、不启动、不发布。
`quarantine-payload-prepared-not-approved` 仅为暂存结果。对不符合保守追加签名布局的
签名工具输出应另行复核，不关闭原字节一致性门槛。

只有正式签名授权、编译器完整可信工具包与获准 signer/verifier wrapper 准备齐备后，
发布者才可在隔离环境调用模板。wrapper 按两个参数（实际生成 PE 路径、`uninstaller`
或 `setup` 角色）完成签名及 Authenticode/时间戳验证，失败必须非零，无凭据进入
命令行或日志。编译参数示意，**不是执行授权**：

```text
makensis -WX -DRELEASE_VERSION=<frozen-version> -DPAYLOAD=<verified-private-staging> -DOUTPUT=<private-output> -DSIGNER_WRAPPER=<independently-pinned-wrapper> -DRELEASE_SIGNING_APPROVED=1 packaging/windows/setup-release.nsi
```

编译器工具包、wrapper、模板及签名角色须独立审核并固定摘要；不允许任意脚本路径
或签名命令从未验证的输入注入。任何失败制品不得进入发行记录。编译成功和
wrapper 返回 0 都不代替签名后实际 Setup、内置 runtime、已安装 uninstaller 的三件
独立验签。新的签名后文件使用新记录，先实际原生验证再交接 Console。当前测试只
使用合成 PE、惰性回调和实际未签拒绝；没有实际发布者、安全密钥或真实签后制品。

#### 独立三件签名校验入口（只读、不执行安装）

从获授权签名服务的独立记录取得三个角色各自的签后 SHA-256、精确字节数、
发布者证书 DER SHA-256，以及固定源码、CI run 和版本。不得从待验证安装包
自身提取预期 pin。新脚本 `scripts/verify-windows-release-set.ps1` 集中复用上述
原生 Authenticode 验证器，支持 Windows PowerShell 5.1 与 7；三个角色的证书
可以不同。示意（变量均来自独立已认证记录，路径为本机所有者隔离目录）：

```powershell
$pins = @{
    Version = $version; SourceSha = $frozenMainSha; CiRunId = $nativeCiRun
    Setup = $setup; SetupSha256 = $setupSha; SetupBytes = $setupBytes
    SetupSignerSha256 = $setupPublisherCertSha
    RuntimeSha256 = $runtimeSha; RuntimeBytes = $runtimeBytes
    RuntimeSignerSha256 = $runtimePublisherCertSha
    UninstallerSha256 = $uninstallerSha; UninstallerBytes = $uninstallerBytes
    UninstallerSignerSha256 = $uninstallerPublisherCertSha
    SdkSignTool = $sdkSignTool; SdkSignToolSha256 = $sdkSha
}
# 安装之前只验证 Setup；成功不能当成内层已验签。
& ./scripts/verify-windows-release-set.ps1 -Mode SetupOnly @pins
# 由获授权的普通用户在干净验收机执行已验证 Setup 后、运行内层 EXE 前：
& ./scripts/verify-windows-release-set.ps1 -Mode AllThree -RequireInstalledSlot @pins `
    -Runtime $installedBurncloudExe -Uninstaller $installedUninstallExe
```

后阶段再次检查原 Setup、已安装 burncloud.exe 与 Uninstall.exe，保持三个独立
只读文件句柄直至结束，任何长度、摘要、角色、签名、证书、时间戳或 SDK 异常
均不输出通过收据；三者不能使用相同的文件摘要或路径。收据明确区分
`setup-signature-preflight-pass`（只实际检查一件）与
`three-exact-signatures-pass`（实际检查三件），不记录本机路径或密钥。
版本、源提交与 CI run 是外部声明身份，须另外核对原始构建制品；
收据本身不证明安装先后、正式发行授权、自动更新、GPU 或生产验收。

### 第一版冻结后的现场证据矩阵（D17/D18/D20/D24）

以 [产品 v1.5 验收标准](https://github.com/burncloud/bot/blob/main/skills/product/projects/burncloud-node-acceptance.md) 为准；以下是分阶段安排，不是已完成记录、签名申请、付费或机器操作授权。

| 阶段 | 最低前置条件与验收安排 |
| --- | --- |
| D02/D18 准备 | 核对是否存在独立已批准的旧签名版本。不存在时，需另外冻结、审核并获得**第二份不同的真实签名版本**；每份分别取得 Setup、已装 runtime、Uninstall 三件签后 SHA/长度、发布者和有效时间戳。不能以历史无签名安装器、厂商签名 fixture、相同字节更名或重新编译相同标签代替。两份可留在批准的内部验收范围，标签/正式发布另行放行。 |
| D17 国内冷启动 | 首次邀请试点先备案一条实际线路和覆盖范围；至少三次独立、真实冷启动，含非高峰及北京时间 19–23 时，按每次起始空目录/空缓存、授权双包及模型、真实 4B GPU 首答留证，完整保留失败。若对外宣称电信/联通/移动全覆盖，分别真实接入并各完成日间和晚高峰，共六轮；符合条件的试点样本可复用。无专项证据不作五分钟或全国可用率承诺。 |
| D16 实际双向与邻居 | 事先确定独立实际网络和受授权角色；海外到国内、反向、国内不同网络邻居分别核对整份固定文件、来源/速度、续传和撤销。不得用同一主机或虚拟接口替代。 |
| D18 版本转换 | 对两份确切签后制品，真实标准用户验升级、回滚、卸载及中断/失败恢复。已撤销版本不允许回滚；保留原用户模型和无关文件并另留哨兵/摘要，失败不放宽权限。 |
| D20/D24 物理推理 | 冻结同一候选及固定引擎/模型，先验独立 900 秒及卸载；正式 Windows 另安排连续 24 小时独立物理 GPU 时段。会改变安装、重新启动、故障注入或共享授权的 D18/T09/D24 测试不与同一设备同一进程的正常 24 小时窗口并跑；D24 的实际 Router JSON/SSE、撤销与计量独立保留证据。 |

未拥有实际获准资源授权、运营线路、签名服务或设备时段时，保持对应门槛待验，
不得用 CI 数量或历史受控样本冒充现场结论。仅使用独立空测试目录或获准快照，
不删除所有者缓存，不改变真实用户防火墙，不因计划而新租设备或自动发版。

### Explicit local desktop launch

The signed Windows Setup template's version-specific Start menu shortcut calls
`burncloud serve --open-ui`. This starts the ordinary local Node, locks the
store, constructs the service, and then opens only the actual bound loopback
address in the default desktop browser. It neither opens a URL supplied by a
website nor starts a service as part of installation. Plain `serve`, service
configuration and the combined engine-install command keep the existing
non-interactive behavior. Failure to open a browser leaves the local service
running and prints a manual UI address; an invalid or occupied listener does
not open any browser. Keep the Node window open and use Ctrl+C to stop it.
No extra runtime dependency is added. Actual signed Setup / standard-user
Windows browser-launch acceptance is still required.
