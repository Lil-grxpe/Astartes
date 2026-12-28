#!/usr/bin/env bash
# Arrête la pile Jedi-REA : API et les 2 conteneurs Docker (jedi-static, jedi-dynamic).
# Les volumes persistants (jedi-static-tools, jedi-dynamic-tools) sont conservés.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"
RUNTIME_DIR="${XDG_RUNTIME_DIR:-/tmp}/jedi"

echo "== Arrêt de l’API =="
if [ -f "$RUNTIME_DIR/api.pid" ]; then
  kill -- -"$(cat "$RUNTIME_DIR/api.pid")" 2>/dev/null || true
  rm -f "$RUNTIME_DIR/api.pid"
fi
fuser -k -TERM 3000/tcp 2>/dev/null || true

echo "== Arrêt des conteneurs Docker =="
if command -v docker >/dev/null 2>&1; then
  COMPOSE_FILES=(-f "$REPO_DIR/worker/docker-compose.yml")
  if [[ -f "$REPO_DIR/worker/docker-compose.override.yml" ]]; then
    COMPOSE_FILES+=(-f "$REPO_DIR/worker/docker-compose.override.yml")
  fi
  docker compose "${COMPOSE_FILES[@]}" down --remove-orphans
else
  echo "docker absent : rien à arrêter" >&2
fi

echo "Jedi est arrêté (volumes conservés)."
