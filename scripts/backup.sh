#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077
target=${1:?请指定服务器上的备份目录}
mkdir -p "$target"
target=$(cd "$target" && pwd -P)
cd "$(dirname "$0")/.."
name="agentx-$(date -u +%Y%m%dT%H%M%SZ)-$(openssl rand -hex 4).sqlite"
dst="$target/$name"
docker compose exec -T relay node --disable-warning=ExperimentalWarning src/index.mjs backup --to "/snapshots/$name"
docker compose exec -T relay node --disable-warning=ExperimentalWarning src/index.mjs check-backup --from "/snapshots/$name"
docker compose cp "relay:/snapshots/$name" "$dst"
chmod 600 "$dst"
remote=$(docker compose exec -T relay sha256sum "/snapshots/$name" | awk '{print $1}')
local_sum=$(openssl dgst -sha256 -r "$dst" | awk '{print $1}')
[[ "$remote" == "$local_sum" ]] || { echo "备份文件校验失败，容器副本已保留" >&2; exit 1; }
docker compose exec -T relay rm -- "/snapshots/$name"
printf '%s\n' "$dst"
