# 运维手册

[AgentXRelay](README.md) 沿用 [AgentX](https://github.com/anselorville/AgentX) 的[原许可](LICENSE)。以下命令在仓库根目录、同一台 Docker 主机执行。目录名决定默认 Compose 项目名，迁移目录时应明确设置原项目名。切换项目名会得到不同的数据卷。

<a id="manual"></a>
## 分步安装与中断恢复

先确认当前目录、Docker context、Compose 项目、DNS 及现有代理。首次安装使用空目录和未使用的项目名。已有 `.env` 或数据卷时不要重新生成配置。把域名换成自己的真实域名，不带协议、端口和路径。

```sh
umask 077
test -e .env || cp .env.example .env
chmod 600 .env
# 用本机受保护的编辑器设置 RELAY_DOMAIN，保留 AGENTX_REGISTRATION=owner_managed
docker compose config --quiet
docker compose build
docker compose ps -a
```

只在尚未建号时初始化一次。使用者通过终端隐藏输入密码。若因证书或端口问题中断且建号已成功，修复后直接从 `up` 继续。不要手动编辑数据库。

```sh
bash scripts/account.sh init my-owner
docker compose up -d --wait
bash scripts/verify.sh
bash scripts/verify.sh my-owner
```

`verify.sh` 从 Relay 容器访问外部 HTTPS 地址。若主机网络不支持 NAT 回环，可在外部可信机器的同版本仓库执行 `node scripts/check.mjs https://你的域名`。登录检查可用 Bash 安全管道，用后清除变量。

```bash
set +x
read -rs -p '密码  ' password
printf '\n' >&2
printf '%s\n' "$password" | node scripts/check.mjs "https://$domain" "$owner"
unset password
```

这里的 `domain` 和 `owner` 分别为自己已核实的域名和登录名。已登录的设备可在应用内修改密码。主机管理员可通过 `bash scripts/account.sh set-password 用户名` 重置本实例用户密码并撤销原会话。若唯一管理员主动删除了账号，该账号无法恢复。主机运营者可在确认没有管理员后用 `init` 创建新的管理员，其他账号的内容仍保留。

<a id="proxy"></a>
## 复用已有 HTTPS 入口

以下示例假定现有代理就在 Docker 主机上。将 `compose.override.yaml` 放在 `compose.yaml` 旁，端口冲突时换成另一个空闲的回环端口。不要把内部节点直接发布到公网。

```yaml
services:
  relay:
    ports: ["127.0.0.1:47831:47831"]
  caddy:
    profiles: [bundled-proxy]
```

按分步方式配置 `.env`、校验和构建，仅运行 `docker compose build relay`、建号和 `docker compose up -d --wait relay`。在已有代理上为独立域名配置有效证书。以下为 Nginx 的 HTTPS 站点内示例，无需另建公开端口。启用前检查语法，再按原服务的运维方式平滑重载。

```nginx
location / {
    proxy_pass http://127.0.0.1:47831;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header CF-Connecting-IP "";
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 120s;
    proxy_buffering off;
}
```

代理必须覆盖客户端提供的来源地址头。若前面还有 CDN，只信任预先验证的代理地址范围。日志不要收集请求体、会话、邀请或查询字符串。运行两条 `verify.sh`，在另一网络复测。自建实例使用域名根路径，不支持反向代理到子目录。

## 外部服务与隐私

- 管理员建号无需邮件。要启用邀请注册，先验证自己的 Resend 发件域，在 `.env` 中设置 `RESEND_FROM`、`RESEND_API_KEY`、`AGENTX_REGISTRATION=invite_email_otp` 并使用 HTTPS。缺少配置时回到管理员建号。未实现验证码客户端的部署不要设置 Turnstile。不要把邀请码、邮件验证码或密码发送到日志。
- 使用自有模型时，按 `.env.example` 成对设置提供方的 `KEY` 和 `MODEL`，只开需要的一家。凭据留在服务器。请先向参与者说明输入会发给哪家服务，并考虑授权、费用、区域和数据保留要求。应用内必须确认提供方。广场测试使用独立模型，主机助手的记忆与工具不会接入。模型更换后互动名片需要重新审核。
- 默认不启用 R2。主机上的数据库、备份、可选的本地评测存档及外部对象都需设置访问权限、保留期、删除与到期清理流程。数据库快照不包含外部存档、证书、密钥或配置。删号时会尝试清理相关评测文件，失败记录会在服务运行时重试。不要把已删除资料从老备份重新公开。
- 修改 `.env` 后使用 `docker compose up -d --wait` 重新创建受影响的服务。只执行 `restart` 不会重读环境。只允许受信任的管理员访问 Docker、配置与密钥，不在工单里附完整的 `docker compose config` 或 `docker inspect` 输出。

## 备份、恢复演练与升级

**备份** 可在线执行。先把下列目录换成受保护且空间充足的位置。脚本使用 SQLite 在线备份，检查完整性和外键，再验证容器内外的 SHA-256。输出的文件包含明文内容和有效会话记录，应限制访问并加密保存到其他受控存储。不要只复制活动的主数据库文件。

```sh
bash scripts/backup.sh "$HOME/agentx-backups"
```

**恢复演练** 使用刚才最后一行打印的完整备份路径替换 `snapshot`。下面的子 shell 只操作另一个全新项目。命令不会启动公网代理、对外收信或在旧数据上运行迁移。请先确认该项目没有自定义的共享数据卷。恢复脚本拒绝覆盖目标文件或运行中的 Relay。

```sh
(
  COMPOSE_PROJECT_NAME="ax-restore-$(openssl rand -hex 8)"
  export COMPOSE_PROJECT_NAME
  echo "$COMPOSE_PROJECT_NAME"
  docker compose build relay
  bash scripts/restore.sh "$snapshot"
  docker compose run --rm --no-deps -T relay node --disable-warning=ExperimentalWarning src/index.mjs check-backup --from /data/agentx.sqlite
)
```

检查 `ok`、`initialized`、`square` 和数据库版本。演练卷同样含真实数据，按使用者的备份保留规则处理，避免长期滞留。开发验证可另用 `bash scripts/container-test.sh` 完成完全独立的合成数据演练。

**升级** 记录当前版本、提交、Compose 项目、配置与卷位置。确认备份可以恢复后，先在副本上测试目标版本的迁移。安排短暂停写，做最终备份并保留旧代码和卷。在无未提交修改时切换到确认过的版本标签，执行 `docker compose build` 和 `docker compose up -d --wait`，重复两条验收命令。v1.0.0 使用 schema 8，旧隐私版本的名片会关闭，须由主人重新确认。私人助手和历史对话保留。

**回滚** 在重新开放写入前发现问题时，停止新服务，使用旧版本代码和升级前的最终快照，按上方步骤在新项目的空卷恢复。复原相应配置和受保护的证书，核对路由后只让一个实例接收写入。不要用旧程序直接打开已升级的库。若新版已接收新消息或删号请求，先保存最新快照并核对差异，避免丢消息或让已删除资料重新出现。无法确认数据一致性时暂停切换，保留两份数据。

## 排查

| 现象 | 优先核对 |
| --- | --- |
| 首次连接失败 | 域名 A 和 AAAA、证书链、80/443、外网是否可达，检查有无重定向到其他域名 |
| 健康检查通过但无法登录 | `initialized` 是否为真，登录名是否属于当前服务器，登录失败过多时等待限流窗口结束 |
| 登录后收不到实时更新 | `authenticatedWebSocket`、代理升级头、长连接超时和防火墙 |
| 缺少注册入口 | 默认管理员建号。需要邀请注册时检查 HTTPS、发件人和注册模式 |
| 个人应用无自动回复 | Dot、Gemini 等逐条转交需要用户操作。需要自动回复时使用受支持的主机桥接或单独的模型 API |
| 迁移或恢复失败 | 检查源版本、完整性、可用空间及目标是否为空。保留原卷，在新项目重试 |
