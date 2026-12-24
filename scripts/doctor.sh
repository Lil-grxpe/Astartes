#!/usr/bin/env bash
set -euo pipefail

CONTROL_URL="${JEDI_CONTROL_URL:-http://127.0.0.1:3000}"

echo "Jedi environment diagnostic"
echo "---------------------------"

for env_file in .env worker/.env; do
  if [[ -f "$env_file" ]]; then
    mode="$(stat -c '%a' "$env_file" 2>/dev/null || true)"
    if [[ "$mode" == "600" ]]; then
      echo "Permissions $env_file: $mode"
    else
      echo "Permissions $env_file: ${mode:-unknown} (expected 600)"
    fi
  else
    echo "Config $env_file: missing"
  fi
done

if [[ -f .env ]]; then
  bind_addr="$(awk -F= '$1=="JEDI_BIND_ADDR" {print substr($0,index($0,"=")+1)}' .env)"
  bind_port="$(awk -F= '$1=="JEDI_PORT" {print substr($0,index($0,"=")+1)}' .env)"
  api_token="$(awk -F= '$1=="JEDI_API_TOKEN" {print substr($0,index($0,"=")+1)}' .env)"
  pwn_native="$(awk -F= '$1=="JEDI_PWN_NATIVE_EXEC" {print substr($0,index($0,"=")+1)}' .env)"
  wine_pe="$(awk -F= '$1=="JEDI_WINE_PE_EXEC" {print substr($0,index($0,"=")+1)}' .env)"
  ghidra_timeout="$(awk -F= '$1=="JEDI_GHIDRA_TIMEOUT_MS" {print substr($0,index($0,"=")+1)}' .env)"
  max_artifact="$(awk -F= '$1=="JEDI_MAX_ARTIFACT_MB" {print substr($0,index($0,"=")+1)}' .env)"
  allowed_remote="$(awk -F= '$1=="JEDI_ALLOWED_REMOTE_HOSTS" {print substr($0,index($0,"=")+1)}' .env)"
  echo "Configured bind: ${bind_addr:-127.0.0.1}:${bind_port:-3000}"
  echo "API token: $([[ -n "$api_token" ]] && echo 'configured' || echo 'unset')"
  echo "Pwn native exec (isolated worker): ${pwn_native:-false}"
  if [[ -z "$wine_pe" ]]; then
    echo "Wine PE exec: ${pwn_native:-false} (repli JEDI_PWN_NATIVE_EXEC)"
  else
    echo "Wine PE exec: $wine_pe"
  fi
  echo "Ghidra timeout: ${ghidra_timeout:-600000} ms"
  echo "Max artifact: ${max_artifact:-1024} Mio (JEDI_MAX_UPLOAD_MB si défini)"
  echo "Remote replay allowlist: $([[ -n "$allowed_remote" ]] && echo 'configured' || echo 'loopback_only')"
fi

if [[ -f worker/.env ]]; then
  worker_control="$(awk -F= '$1=="JEDI_CONTROL_URL" {print substr($0,index($0,"=")+1)}' worker/.env)"
  worker_token="$(awk -F= '$1=="JEDI_WORKER_TOKEN" {print substr($0,index($0,"=")+1)}' worker/.env)"
  echo "Worker control URL: ${worker_control:-unset}"
  if [[ -n "$worker_token" ]]; then
    echo "Worker token: configured"
  else
    echo "Worker token: missing"
  fi
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker: missing"
else
  echo "Docker: $(docker --version)"
  if docker compose version >/dev/null 2>&1; then
    echo "Docker Compose: $(docker compose version --short)"
  else
    echo "Docker Compose v2: missing"
  fi
fi

HEALTH_TMP="$(mktemp)"
trap 'rm -f "$HEALTH_TMP"' EXIT
if curl -fsS --max-time 5 "${CONTROL_URL}/api/health" >"$HEALTH_TMP" 2>/dev/null; then
  echo "Control plane: reachable at ${CONTROL_URL}"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$HEALTH_TMP" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    data = json.load(handle)

for category, values in data.get("runtimes", {}).items():
    if isinstance(values, dict):
        for name, available in values.items():
            print(f"{category}.{name}: {'ok' if available else 'missing'}")
    else:
        print(f"{category}: {'ok' if available else 'missing'}")
PY
  else
    cat "$HEALTH_TMP"
  fi
else
  echo "Control plane: unreachable at ${CONTROL_URL}"
fi

if docker compose ps >/dev/null 2>&1; then
  echo
  echo "Containers"
  docker compose ps
fi
