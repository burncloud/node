# BurnCloud Node 运行包

此包仅包含 BurnCloud Node 原生可执行文件、用户服务安装脚本、示例和第三方许可说明；不包含 Python、Node.js、模型权重、验收工具、构建工具，也不是正式上线或 GPU 验收声明。

当前 Linux x86_64 CPU 候选需要支持 SSE4.2、AVX、AVX2、FMA、F16C、BMI2 的 CPU 与操作系统，以及对应的 glibc、libstdc++、libgcc 运行库。推理计算由 Rust 在进程内调用 llama.cpp 的 C/C++ 实现。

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
BURNCLOUD_HOST=127.0.0.1:11434 BURNCLOUD_REGISTRY=off BURNCLOUD_P2P=off ./burncloud serve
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
