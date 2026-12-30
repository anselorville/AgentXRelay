#!/usr/bin/env bash
# No in-place restoration. The database layer refuses existing database or journal files.
set +x
set -euo pipefail
umask 077
source_file=${1:?请指定来自受信任服务器的备份文件}
[[ -f "$source_file" && ! -L "$source_file" ]] || { echo "请使用本地普通文件" >&2; exit 2; }
source_file=$(cd "$(dirname "$source_file")" && pwd -P)/$(basename "$source_file")
cd "$(dirname "$0")/.."
running=$(docker compose ps --status running -q relay)
[[ -z "$running" ]] || { echo "请在新的空白 Compose 项目中恢复，保留当前项目供回退" >&2; exit 1; }
docker compose run --rm -T --no-deps relay sh -ec '
  umask 077
  tmp=$(mktemp /snapshots/restore.XXXXXXXX)
  trap '\''rm -f "$tmp" "$tmp-shm" "$tmp-wal"'\'' EXIT
  cat > "$tmp"
  node --disable-warning=ExperimentalWarning src/index.mjs restore --from "$tmp"
' < "$source_file"
