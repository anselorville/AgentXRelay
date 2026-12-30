#!/usr/bin/env bash
# New, single-server Compose deployment. Existing services keep their ports and secrets.
set +x
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
domain=${1:-}
handle=${2:-}
if ! [[ "$domain" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ && ${#domain} -le 253 &&
        ! "$domain" =~ (^|\.)example\.(org|net|com)$ && "$handle" =~ ^[a-z][a-z0-9-]{1,31}$ ]]; then
  echo "用法  bash scripts/setup.sh 你的真实域名 管理员用户名" >&2
  exit 2
fi
docker compose version >/dev/null
if [[ -n "${RELAY_DOMAIN:-}" || -n "${RELAY_ORIGIN_PORT:-}" || -n "${COMPOSE_FILE:-}" ||
      -n "${COMPOSE_ENV_FILES:-}" || -n "${AGENTX_REGISTRATION:-}" || -n "${AGENTX_TEXT_GEMINI_KEY:-}" ||
      -n "${AGENTX_TEXT_OPENAI_KEY:-}" || -n "${RESEND_API_KEY:-}" ]]; then
  echo "检测到已导出的服务器配置，请在独立目录与干净环境中部署" >&2
  exit 1
fi
[[ ! -e .env && ! -L .env ]] || { echo "已存在 .env，按 README 的手动步骤继续，配置没有改动" >&2; exit 1; }
( set -C; printf 'RELAY_DOMAIN=%s\nAGENTX_REGISTRATION=owner_managed\n' "$domain" > .env )
docker compose config --quiet
project=$(docker compose config --format json | awk -F'"' '/^  "name":/ {print $4}')
[[ "$project" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || { echo "请核实 Compose 项目名" >&2; exit 1; }
containers=$(docker compose ps -a -q)
volumes=$(docker volume ls -q --filter "label=com.docker.compose.project=$project")
if [[ -n "$containers" || -n "$volumes" ]]; then
  echo "检测到已有项目或数据卷，请核实项目名并按运维手册继续，未改动已有服务" >&2
  exit 1
fi
docker compose build
bash scripts/account.sh init "$handle"
docker compose up -d --wait
echo "请等待 HTTPS 证书签发，然后运行 bash scripts/verify.sh $handle"
echo "验证通过后在 AgentX 输入 https://$domain"
