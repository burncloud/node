# BurnCloud Node 运行包

此包仅包含 BurnCloud Node 原生可执行文件、用户服务安装脚本、示例和第三方许可说明；不包含 Python、Node.js、模型权重、验收工具、构建工具，也不是正式上线或 GPU 验收声明。

BurnCloud Node 的 Rust 控制面不编译、不链接 llama.cpp。另行获取、校验并解压对应平台的官方 llama.cpp 预编译引擎。当前迁移候选固定 b13799。最短路径：`burncloud engine serve --backend cpu` 一次启动已验证的外部引擎和本机服务；支持 `--backend cuda13` 和 `--archive-dir`。Windows x64 另有显式 `--backend vulkan`（31,226,193 字节官方单包，仅在确认真实设备及实际 GPU 卸载后才能承接 GPU 请求；并非 CUDA 验收）。已有用户配置冲突时拒绝，不擅自修改环境变量或启动第二个服务。先运行 `burncloud engine peer-source-register --backend cpu` 从 stdin 注册已授权小票据（或配置私有来源文件），再执行 `burncloud engine install --backend cpu` 下载并核验；没有来源则明确失败，不访问 HTTP 源站；或者指定 `--archive-dir` 从原始官方包离线安装。见 [官方 Release](https://github.com/ggml-org/llama.cpp/releases/tag/b13799)。默认安装目录可由 Node 自动识别；自定义目录设置 `BURNCLOUD_LLAMA_ENGINE_DIR` 为其绝对路径，`BURNCLOUD_LLAMA_BACKEND=cpu`。Node 在运行前验证全部文件。Windows CUDA 13.5 需匹配的官方运行库，RTX 3060 原生 CUDA13 小模型短测已通过，长期稳定性和 4B 验收仍待完成。

## 校验与启动

先从可信发布渠道独立获取发布摘要。解压后，在包目录进行校验：

```sh
sha256sum -c SHA256SUMS
./burncloud --version
./burncloud check-cpu
./burncloud hardware --json
```

仅在本机使用，且显式禁用仓库和 P2P：

```sh
BURNCLOUD_LLAMA_ENGINE_DIR="$HOME/llama-b13799-cpu" BURNCLOUD_LLAMA_BACKEND=cpu BURNCLOUD_HOST=127.0.0.1:11434 BURNCLOUD_REGISTRY=off BURNCLOUD_P2P=off ./burncloud serve
```

浏览器访问 http://127.0.0.1:11434/ui。另一个终端可导入可信且已经校验的 GGUF：

```sh
./burncloud deploy demo --file /path/to/model.gguf --offline --keep-alive 30m --json
./burncloud run demo 'Hello'
./burncloud ps
./burncloud stop demo
```

也可不启动服务，直接推理本地 GGUF：

```sh
./burncloud infer /path/to/model.gguf 'Hello' --num-predict 16
```

## 可选用户服务

见 [docs/deployment.md](docs/deployment.md)。安装器只需 Bash 和系统工具，不需要 Python；不要求管理员权限。不应把测试包、未验证的二进制或私有模型凭证作为产品交付。
