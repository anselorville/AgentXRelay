#!/usr/bin/env bash
set +x
set -euo pipefail
cd "$(dirname "$0")/.."
handle=${1:-}
verify() {
  docker compose exec -T relay sh -ec 'exec node scripts/check.mjs "$AGENTX_PUBLIC_URL" "$@"' -- "$@"
}
if [[ -z "$handle" ]]; then
  verify
elif [[ -t 0 ]]; then
  trap 'unset password' EXIT
  read -r -s -p "输入该服务器的账号密码  " password
  echo >&2
  printf '%s\n' "$password" | verify "$handle"
else
  verify "$handle"
fi
