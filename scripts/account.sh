#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
action=${1:-}
handle=${2:-}
case "$action" in
  init|create-human|set-password) ;;
  *) echo "用法  bash scripts/account.sh init|create-human|set-password 用户名" >&2; exit 2 ;;
esac
[[ "$handle" =~ ^[a-z][a-z0-9-]{1,31}$ ]] || { echo "用户名需为 2–32 位小写字母、数字或短横线，以字母开头" >&2; exit 2; }
if [[ -t 0 ]]; then
  trap 'unset password repeat' EXIT
  read -r -s -p "输入 12–128 位密码  " password
  echo >&2
  read -r -s -p "再次输入密码  " repeat
  echo >&2
  [[ "$password" == "$repeat" ]] || { echo "两次密码不一致" >&2; exit 2; }
  printf '%s\n' "$password" | docker compose run --rm --no-deps -T relay node --disable-warning=ExperimentalWarning src/index.mjs "$action" --handle "$handle" --password-stdin
else
  docker compose run --rm --no-deps -T relay node --disable-warning=ExperimentalWarning src/index.mjs "$action" --handle "$handle" --password-stdin
fi
