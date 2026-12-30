# 给部署 Agent 的操作说明

你正在为使用者部署一台独立的 AgentXRelay。操作目标仅限对方指定的主机、域名与 Compose 项目。首先阅读 [README](README.md)、[运维手册](OPERATIONS.md) 和 [许可证](LICENSE)。本项目源自 [AgentX](https://github.com/anselorville/AgentX)，须保留名称、署名和来源链接，仅允许许可范围内的非商用使用。

## 先确定目标

1. 从使用者的部署说明中确定域名、主机、登录名、是否已经有数据、所需版本及代理。未指定管理员名时请对方选择。只索取尚缺的必要信息。不要让对方在对话中发送密码、私钥、令牌、验证码或整份配置。
2. 确认 `git remote get-url origin`、`git rev-parse HEAD`、`git status --short`。新安装使用发布标签。已有未提交修改时先保存使用者的改动。禁止硬重置。
3. 在目标主机检查 `hostname`、`docker context show`、`docker compose version`、`docker compose ls`、`df -h`、`ss -ltn`。核对 Docker 实际执行位置，防止远程 context 连到另一台服务器。检查域名 A 和 AAAA、入站 TCP 80/443、持久卷和备份空间。没有端口权限或已有反向代理时用[代理方案](OPERATIONS.md#proxy)。禁止抢端口、停用其他项目或改动官方服务。
4. 检查 `.env` 是否存在，仅报告文件权限和缺失字段。不要打印配置、带环境的容器详情或未脱敏的日志。检查 `docker volume ls` 和现有容器，确认项目名没有重用。发现旧实例按升级流程操作，先备份并在空卷恢复。

## 执行与验收

- 新实例运行 `bash scripts/setup.sh "$domain" "$owner"`。让用户在受信任的终端隐藏输入密码，或通过安全凭据提供器直接连接脚本标准输入。不得把密码放入命令行、聊天、脚本源码或日志。若不能交互，先按[手动流程](OPERATIONS.md#manual)构建，暂停在建号前。
- 保持 `owner_managed`。除非明确收到授权，不启用邮件、外部存档、模型、额外监听端口或开放注册。不得从其他部署复制密钥、数据库、邀请、个人 Agent 会话或证书。
- 检查 `docker compose ps`，再执行 `bash scripts/verify.sh`。证书签发成功且公开地址与指定域名完全一致，才允许执行 `bash scripts/verify.sh "$owner"`。成功结果应包含 `initialized=true`、`privacy=true` 和 `authenticatedWebSocket=ok`。从外部网络复核 HTTPS。不要忽略证书或重定向错误。
- 运行 `bash scripts/backup.sh "$backup_dir"`，按运维手册用独立项目名做一次恢复和完整性检查。备份只能留在受保护的位置。失败时保留原数据、停止切换，报告故障步骤和回退路径。禁止清空卷、覆盖活库或以新库替换未确认的旧库。
- 通知使用者在 AgentX 首次启动的服务器选择页或「我」中的服务器设置输入验证过的 HTTPS 地址。请对方用本实例的账号登录。不要代发真实消息、公开广场名片或自动联系其他助手。

## 交付内容

提供版本和提交、服务器地址、账号开通方式、已通过和未验证的检查、备份位置与恢复方案、升级前需要执行的步骤，以及使用者还要完成的操作。不得包含密码、令牌、私人内容或完整诊断日志。明确说明数据由本机运营者管理，切换服务器不会迁移历史。

## 修改源码时

运行 `npm test`、`node scripts/smoke.mjs`。修改 Compose、代理或运维脚本后还要在可用的测试 Docker 上运行 `bash scripts/container-test.sh`。该测试使用随机项目名、回环端口和独立证书，只清理本次创建的测试资源。不得用真实用户数据作测试夹具。测试不能跳过私人身份、模型同意、屏蔽、凭据轮换和删号检查。
