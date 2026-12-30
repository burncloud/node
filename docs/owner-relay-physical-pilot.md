# 原生 Windows P2P 固定中继验收（实验）

这是待通过正式真机门禁的工具说明，不是上线、可达性、性能或新建服务器声明。
先有同一已获授权、零新增费用、接收端和发送端均可达的自定义中继，运营者
在两端安全分发相同的单行配置及独立 SHA-256。不得将真实 URL/凭证或票据
放入公开 workflow 输入、仓库、日志或报告。无此条件就暂停真实专项。

原生小客户端使用支持 `BURNCLOUD_P2P_RELAY_ONLY` 的确切版本。
模型 pilot 在隔离启动子进程前清理所有既有环境别名，因此必须明确使用
`-Relay -RelayOnly -OwnedRelayConfig <本机私有文件> -OwnedRelaySha256 <校验值>`；
不会从外部环境继承强制中继设置。先明确 `-ProbeOnly -MaxTransferSeconds 300`，
沿用现有专用缓存、确切二进制及源码校验值和授权小票据文件。
报告要求 requested/confirmed relay-only，实际自定义 relay policy、已初始化
端点的 IPv4/IPv6 UDP socket 均未绑定、全部新校验来源字节为 relay，direct、
unknown、origin 均为零。只有缓存命中、没有新增 P2P 字节不证明路径。
任何不匹配安全失败，保留原缓存；不回退源站、不放宽逐片/全文件哈希。

受控源工具新增成对本机环境引用 `WAN_OWNED_RELAY_CONFIG_FILE` 与
`WAN_OWNED_RELAY_CONFIG_SHA256`，只接受当前所有者的普通、无组/其他访问、
非符号链接、单行可打印 ASCII 文件。副本保留在一次性私有目录，独立摘要绑定
每个阶段；隔离 Node 启动时实际配置 owner allowlist。公开旧 dispatch 不提供
自定义文件的安全分发，也不隐式变成 custom；缺失或不匹配的明确自定义请求失败，
禁止回退 public。只有已经明确授权、具备安全配置交付的现有免费环境才可执行。
自定义源报告只增加策略及摘要，停止后清理私有临时配置，不输出任何票据内容。

必须先验证完整300秒的整体/近期 >=0.5 MiB/s、首块/最大停顿 <=60秒、origin=0；
达标后完整下载4B，独立 SHA-256，900秒真实 GPU 推理，再验证反方向。

### 官方公开新加坡中继的单次有界探测（需明确选择，非生产）
Iroh 官方文档说明默认公开中继有新加坡节点、限速，仅适合开发测试。
经明确授权可用 `public-ap-dev` 枚举选择固定官方公共 Asia-Pacific 地址
`https://aps1-1.relay.n0.iroh.link/`（不是自有中继、不是私有配置或新采购）。
与接收端的显式 owner allowlist 文件精确一致，无任意 URL 输入或公开凭据。
默认旧路线不变；该选项源端2 MiB/s上限、最长30分钟且首片准备后6分钟必停止，
只供一次300秒 ProbeOnly；不在公共中继擅自跑完整2.5GB或反复试探限流。
公共测试即使通过也不是生产容量或自建中继证据，实际全模型仍需要明确适用的
授权路径。来源：Iroh 官方 FAQ、Add a relay 与 1.6.0 源码 defaults.rs。
