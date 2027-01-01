BurnCloud Node - Native Windows x64 installation guide

Use only a release approved through the official BurnCloud distribution
record. A staged package or its SHA-256 alone is not a trusted release.
Before installing, verify the exact Setup and its trusted publisher and time
stamp. Do not bypass Windows security warnings or install an unsigned copy.

1. Install as an ordinary user; no WSL, Docker, Python, developer tools or
   administrator rights are required by the client. Installation does not
   start Node, install a service, change drivers, or modify the firewall.
2. Before first launch, check the installed burncloud.exe and Uninstall.exe
   against the same official release record, including trusted signatures and
   timestamps. Then launch the version-specific BurnCloud Node Start menu shortcut.
   Node opens its own bound loopback UI in the default browser once the local
   server starts. If the browser does not open, use the local address shown in
   the Node window (normally http://127.0.0.1:11434/ui). Keep the Node window
   open; Ctrl+C stops the service.
3. Review the device, driver, memory and space estimate and the exact fixed
   model/source before starting. Official llama.cpp and CUDA archives and the
   model are separate verified resources, not embedded in Setup. Use the
   approved P2P delivery path; do not replace missing resources with unknown
   mirrors or silently use CPU for a GPU-required deployment. If approved
   sources are unavailable, retain verified pieces and follow the local status.
4. Local receive/inference does not authorize sharing. Owner approval is
   separate for outbound distribution and shared inference. No automatic
   public service or background paid job is enabled by this installer.
5. Stop Node before replacing or removing a version. Version-specific
   installation/uninstallation does not recursively remove other versions,
   user files, engine packages or model caches. Do not manually remove data
   you want to retain. A staged version is not an approved rollback target;
   use only the currently authorized release/rollback decision.

奔云节点 - Windows x64 原生安装指南

仅使用经奔云正式发行记录核准的版本。暂存包或单独的 SHA-256 不代表已发布；
安装前核对 Setup 的受信签名、时间戳和完整摘要，不绕过系统保护。

- 普通用户安装，无需 WSL、Docker、Python 或开发工具。安装不自动启动 Node，
  不安装系统服务、不更改驱动或防火墙。
- 首次运行前核对已安装的 burncloud.exe 和 Uninstall.exe 的正式发行记录、
  受信签名及时间戳。然后从开始菜单打开对应版本；本机服务启动后自动打开默认浏览器。
  如未打开，请访问 Node 窗口显示的回环地址。保持窗口开启，Ctrl+C 停止服务。先核对设备、空间和
  固定模型；官方 llama.cpp、CUDA 和模型独立校验，通过获准 P2P 来源交付。
- 来源不可用时保留已校验缓存，按本机诊断恢复；GPU 要求不得静默切换 CPU。
- 仅接收不等于对外分享，本机运行也不等于接受共享推理任务；机主另行授权。
- 更换或卸载前停止 Node；卸载不递归删除模型、引擎缓存、其他版本和用户文件。
  仅允许根据正式发布/回滚授权使用相应版本。
