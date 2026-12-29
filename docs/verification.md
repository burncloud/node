# BurnCloud Node 验证说明

> 本页保留历史内嵌 llama.cpp 版本的实测证据。2026-12-29 起采用独立官方外部引擎；这些历史数据不直接证明新路径，通过新路径重新验收。

本文保留 0.3.0 的实测条件与结果，复现命令适用于 0.3.2 候选版。新版本的检查结果记录在对应提交的 PR 中。

2026 年 12 月 24 日，Debian 13 x86_64，Rust 1.92.0，Linux CPU 后端。所有服务在隔离目录运行。测试使用本机回环网络，模型权重未提交到 Git。参考权重和摘要见 [0.2.0 验证记录](verification-0.2.0.md)。

## 运行时独立性

| 项目 | 本地检查 |
| --- | --- |
| 单进程文本生成 | 清空继承环境，把 PATH 指向空目录。关闭仓库和 P2P，直接执行 `infer` 并校验 SmolLM2 135M 的 SHA-256。生成 16 个 token，回答中包含 Paris。没有创建模型库 |
| 单进程向量 | 同样条件下直接加载 all-minilm，得到 384 维向量。两个命令都无需启动服务 |
| HTTP 服务 | 启动本项目编译出的 Rust 可执行程序。浏览器选择真实 all-minilm GGUF，指定摘要，导入、验证、预加载并生成 384 维向量。Chromium 只请求本机服务，没有调用 `/api/pull` |
| 客户端兼容性 | Python 客户端 ollama 0.6.5、openai 3.76.1、anthropic 2.25.0 的 [回归脚本](../scripts/check_sdks.py) 通过。它们是请求本机 API 的测试客户端。服务端计算使用进程内的 llama.cpp |
| 模型管理 | 同名同权重保留模板和设置，同名不同权重拒绝覆盖。文件损坏、校验后删除、驻留摘要不一致、URL 摘要错误均不能返回部署成功 |

### 无仓库分发

在隔离的本机进程上运行 [test-distribution.py](../scripts/test-distribution.py)。脚本仅向子进程提供临时 CA 证书。三个节点全部设置 `OLAMA_REGISTRY=off`。

1. 节点 A 从临时 HTTPS 服务分 11 段取得 all-minilm 共 45,949,216 字节，校验并加载。节点 B 导入同一份本地文件。
2. 停止 HTTPS 服务。节点 C 接收两份私有凭证，使用 `deploy --peers-only --peer -` 取得全部权重。一次实测中，两个节点分别供给 20,971,520 和 24,977,696 字节，仓库和缓存供给均为零。任务分配由实际完成顺序决定。
3. 节点 C 核对权重摘要和驻留状态。停止两个分享进程后，它仍能用已部署的模型生成 384 维向量。

复现时，设置 `BURNCLOUD_TEST_CHAT` 和 `BURNCLOUD_TEST_EMBED` 为两个参考 GGUF 的绝对路径。Python 分发脚本需要 Python 3.11+ 和 OpenSSL。

```sh
cargo build --locked --release
bash scripts/test-real.sh --release
python3 scripts/test-distribution.py target/release/burncloud
python3 deploy/test-user.py target/release/burncloud
```

## 验证边界

Linux 安装检查使用真实可执行文件、临时主目录和模拟的 systemctl。未在用户机器或生产服务器安装。没有验证实际 systemd 登录启动、GPU 加速、NAT 穿透、公共中继、跨运营商网络或公网大规模并发。兼容性检查只覆盖脚本使用的参数和接口，未验证全部 Ollama 功能。没有进行与迅雷同文件、同源、同网络的对照实验。

## 发布包证据

`docs/measurements-0.2.0.json` 只对应 0.2.0 的历史程序及摘要，不是新版本测量结果。`BUILD-INFO` 记录打包时的源码检出版本、工作区状态、程序版本及包内程序 SHA-256；它不单独证明程序由该源码编译，也不证明测试通过。正式候选包还需要核对对应构建任务、压缩包摘要和包内 `SHA256SUMS`，并使用同一份解压程序记录真实权重、主机、测试结果及摘要。


## 长时间连续验收（仅独立测试主机）

标准 GitHub-hosted 单任务最长 6 小时；不能拼接多轮短测宣称 24 小时连续运行。待有明确授权的隔离 Linux CPU 主机时，先独立校验原候选 ZIP、内包、ELF 及固定 GGUF 权重摘要，再使用同一解压二进制和原始 manifest。以下仅为验收方法，不代表已经完成 24 小时实测。

```sh
python3 scripts/test-runtime-resilience.py --binary ./burncloud \
  --manifest /path/to/verified-release-candidate.json \
  --chat /path/to/chat.gguf --embed /path/to/embed.gguf \
  --seconds 86400 --concurrency 4 --authorized-long-run-host \
  --report ./new-report.json --continuity-journal ./new-journal.ndjson
python3 scripts/verify-continuity-journal.py --seconds 86400 \
  --journal ./new-journal.ndjson --report ./new-report.json \
  --trusted-manifest /path/to/verified-release-candidate.json
```

超过四小时必须显式确认独立授权主机，并使用两个不同、尚不存在的输出文件。每秒记录一次进程/内核绑定摘要、单调及启动时钟、内存和请求计数，采样间隔超过 5 秒、休眠时钟差超过 2 秒、任一推理类型超过 180 秒没有新的成功请求、计数回退、进程退出或变更、日志缺终结记录均拒绝连续验收。每分钟持久化日志；故障后必须重新开始，不得续接或拼接。终结记录绑定完成报告，报告与日志都必须通过校验。哈希链不是远程主机或硬件认证。该测试只证明隔离 Linux CPU 负载的持续性，不证明 GPU、WAN、其他操作系统或生产 SLA。

到达目标时间后停止新请求，并继续采样直到既有请求结束；Ctrl-C 或 SIGTERM 停止分发并清理独立测试服务，不能生成通过的终结记录。进程被强制杀死后的残缺日志也不能验收。

### 本机 UDP 弱链路验收（冻结候选手动专项）

对已独立验真并解压的 Linux CPU 候选以及固定摘要的 45,949,216 字节 GGUF，另行运行两条自有回环 UDP 用户态代理上的真实 QUIC 传输。代理每个方向增加 15 ms 延迟，并丢弃每个方向观测到的第 100 个数据报。无需特权网络操作、修改防火墙、使用公网中继或第三方授权票据。脚本检查两个来源实际贡献、零源站/复用字节、最终权重摘要、实际 384 维向量推理、代理流量及接收者身份与临时授权清理。

```sh
python3 scripts/test-udp-impaired-peer.py \
  --binary /verified/burncloud --fixture /verified/all-minilm.gguf \
  --manifest /verified/release-candidate.json --source-sha "$APPROVED_MAIN_SHA" \
  --report /new/path/udp-impairment.json
python3 scripts/verify-udp-impaired-peer.py \
  --report /new/path/udp-impairment.json --manifest /verified/release-candidate.json
```

与同机应用层限速不同，这里实际丢弃 UDP 数据报，并记录代理观察到的字节及校验成功的 peer 分片字节守恒。数据报统计包含协议开销与重传，不等于应用有效字节；即使两条代理均观察到实际流量，也不能据此证明路径从未迁移或全部链路字节均经过代理。此验收仅为同机弱链路模拟，**不代表**实际公网/NAT/跨运营商、迅雷对标、GPU 或生产 SLA。仍需独立的实际网络门禁。普通 PR 只执行微型代理和合成报告反例检查，不重复 45.95 MB 实际下载。
