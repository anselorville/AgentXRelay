#!/usr/bin/env bash
# Only disposable localhost resources, with a fresh Compose project name and CA.
set +x
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
work=$(mktemp -d)
COMPOSE_PROJECT_NAME="axrelay-test-$(openssl rand -hex 8)"
export COMPOSE_PROJECT_NAME
unset COMPOSE_PROFILES COMPOSE_ENV_FILES
export COMPOSE_FILE=compose.yaml
export COMPOSE_DISABLE_ENV_FILE=1
export RELAY_DOMAIN=localhost RELAY_ORIGIN_PORT=
export RELAY_HTTP_BIND=127.0.0.1:0 RELAY_HTTPS_BIND=127.0.0.1:0
export AGENTX_REGISTRATION=owner_managed
export AGENTX_TEXT_OPENAI_KEY='' AGENTX_TEXT_GEMINI_KEY='' RESEND_API_KEY='' RESEND_FROM=''
password=$(openssl rand -hex 24)
cleanup() {
  unset password
  COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME}-recovery" docker compose down --volumes --rmi local >/dev/null 2>&1 || true
  docker compose down --volumes --rmi local >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
docker compose config --quiet
docker compose build
printf '%s\n' "$password" | bash scripts/account.sh init test-owner
docker compose up -d --wait
docker compose exec -T relay node -e 'if (!process.getuid()) process.exit(1)'
docker compose exec -T caddy caddy validate --config /etc/caddy/Caddyfile
caddy_id=$(docker compose ps -q caddy)
image=$(docker inspect -f '{{.Image}}' "$(docker compose ps -q relay)")
for _ in {1..10}; do
  if docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt "$work/root.crt" >/dev/null 2>&1; then break; fi
  sleep 1
done
[[ -s "$work/root.crt" ]]
verify_tls() {
  # Isolates the client even when the Docker daemon is running on another host.
  { openssl base64 -A -in "$work/root.crt"; printf '\n%s\n' "$password"; } |
    docker run --rm -i --network "container:$caddy_id" "$image" sh -ec '
      read -r cert
      printf "%s" "$cert" | base64 -d > /tmp/test-root.crt
      export NODE_EXTRA_CA_CERTS=/tmp/test-root.crt
      exec node scripts/check.mjs https://localhost test-owner
    '
}
verify_tls
bash scripts/backup.sh "$work"
snapshot=$(find "$work" -name 'agentx-*.sqlite' -print -quit)
[[ -s "$snapshot" ]]
(
  export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME}-recovery"
  docker compose build relay
  bash scripts/restore.sh "$snapshot"
  if bash scripts/restore.sh "$snapshot" >/dev/null 2>&1; then echo "Unexpected overwrite" >&2; exit 1; fi
  docker compose run --rm -T --no-deps relay node --disable-warning=ExperimentalWarning src/index.mjs check-backup --from /data/agentx.sqlite
)
docker compose restart relay
docker compose up -d --wait
verify_tls
echo "PASS isolated Docker, HTTPS, WebSocket, backup, restore and restart"
