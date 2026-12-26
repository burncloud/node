# Linux 单用户服务：运行包

仅在普通 Linux 用户的私有账号安装。需要 systemd 用户管理器、Bash、curl、flock、cmp 和 GNU coreutils；无需 sudo、Rust 编译器或 Python。不下载模型、不修改系统服务。默认仅监听回环，勿将未经多用户鉴权的管理接口暴露到公网。

## 安装

先从可信发布渠道独立获得压缩包及程序 SHA-256，并在解压目录校验：

```sh
sha256sum -c SHA256SUMS
./burncloud check-cpu
systemctl --user list-units --no-pager
bash deploy/burncloud-node-user.sh --help
```

确认无其他实例正在占用同一监听端口或模型目录。在首次安装前，可在 `~/.config/burncloud-node/service.env` 中设置下列配置；保护现有配置，不要覆盖原文件或公开其中的私有凭证。

```ini
BURNCLOUD_HOST=127.0.0.1:11434
BURNCLOUD_REGISTRY=off
BURNCLOUD_P2P=off
```

配置应当属于当前用户且权限为 600；已有配置需手动核对。这里的设置是本机离线示例，不是让已加入共享网络的节点自动改变授权。

在解压目录执行：

```sh
bash deploy/burncloud-node-user.sh install ./burncloud \
  --sha256 "${BURNCLOUD_BINARY_SHA256:?请提供独立确认的程序 SHA-256}"
bash deploy/burncloud-node-user.sh status
```

服务成功启动后会在用户后续登录时自动启动。注销后能否继续运行取决于系统用户会话策略。浏览器访问 http://127.0.0.1:11434/ui。若没有 systemd 用户管理器，可以直接运行 `./burncloud serve`，不用安装服务。

如曾安装旧版 `olama.service`，安装器会在旧服务仍启用或运行时拒绝操作。先备份旧配置与模型目录，确认无活动任务，再按原服务的管理方式停止旧服务。旧版配置迁移请参阅对应源码版本的开发文档，勿让两个服务使用同一数据目录。

## 升级、回退与停用

在没有生成和下载任务时，使用新运行包及其独立确认的程序摘要重复安装。安装器按 SHA-256 保存版本，验证新服务健康后切换；失败时尝试恢复原版本。

```sh
bash deploy/burncloud-node-user.sh rollback
bash deploy/burncloud-node-user.sh status
journalctl --user -u burncloud-node.service -n 40
systemctl --user disable --now burncloud-node.service
```

第一次安装后没有回退目标。回退只切换程序，不能撤销数据格式迁移或配置更改；跨版本升级前需备份。停用服务不会删除模型、配置或历史版本。
