#!/usr/bin/env bash
# Démarre la pile Jedi-REA : les 2 workers Docker (jedi-static & jedi-dynamic) + API.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"
RUNTIME_DIR="${XDG_RUNTIME_DIR:-/tmp}/jedi"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/jedi"
mkdir -p "$RUNTIME_DIR" "$STATE_DIR"

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  echo "Usage: $0"
  echo "  Démarre les 2 workers Docker (jedi-static et jedi-dynamic) ainsi que l'API Jedi."
  echo "  Paquets additionnels au build : STATIC_EXTRA_APT_PACKAGES, STATIC_EXTRA_PIP_PACKAGES,"
  echo "  DYNAMIC_EXTRA_APT_PACKAGES, DYNAMIC_EXTRA_PIP_PACKAGES."
  exit 0
fi

# Jeton API local par défaut : $JEDI_STORE_DIR/api-token (fallback .jedi-store), jamais affiché.
if bash "$SCRIPT_DIR/ensure-api-token.sh"; then
  echo "Rappel : le jeton API local est stocké dans le fichier api-token en permissions 0600."
else
  echo "Avertissement : jeton API local non généré (l’API démarrera sans jeton local si JEDI_API_TOKEN est vide)." >&2
fi

echo "== Conteneurs Docker Jedi-REA (statique & dynamique) =="
if command -v docker >/dev/null 2>&1; then
  COMPOSE_FILES=(-f "$REPO_DIR/worker/docker-compose.yml")
  if [[ -f "$REPO_DIR/worker/docker-compose.override.yml" ]]; then
    COMPOSE_FILES+=(-f "$REPO_DIR/worker/docker-compose.override.yml")
  fi
  docker compose "${COMPOSE_FILES[@]}" up -d --build
else
  echo "docker absent : conteneurs ignorés" >&2
fi

if curl -fsS -m 1 http://127.0.0.1:3000/api/health >/dev/null 2>&1; then
  echo "== API déjà active sur http://127.0.0.1:3000 =="
else
  echo "== Démarrage de l’API Jedi =="
  (cd "$REPO_DIR" && setsid nohup npm start >"$STATE_DIR/api.log" 2>&1 </dev/null & echo $! >"$RUNTIME_DIR/api.pid")
  ready=0
  for _ in $(seq 1 40); do
    if curl -fsS -m 1 http://127.0.0.1:3000/api/health >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 1
  done
  if [ "$ready" != 1 ]; then
    echo "L’API n’a pas répondu. Journal : $STATE_DIR/api.log" >&2
    exit 1
  fi
fi

containers=$(docker ps --filter name=jedi --format '{{.Names}}' 2>/dev/null | wc -l)
echo "Jedi est prêt : API http://127.0.0.1:3000 · $containers conteneur(s) actif(s)."
echo "Pour utiliser Jedi : lancez OpenCode dans ce dossier (serveur MCP jedi)."
