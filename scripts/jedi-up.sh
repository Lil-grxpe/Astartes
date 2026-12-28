#!/usr/bin/env bash
# Démarre la pile Jedi-REA : noyau léger par défaut (+ profils optionnels heavy / pwn) + API.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"
RUNTIME_DIR="${XDG_RUNTIME_DIR:-/tmp}/jedi"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/jedi"
mkdir -p "$RUNTIME_DIR" "$STATE_DIR"

ENABLE_HEAVY=0
ENABLE_PWN=0
for arg in "$@"; do
  case "$arg" in
    --heavy) ENABLE_HEAVY=1 ;;
    --pwn) ENABLE_PWN=1 ;;
    --all) ENABLE_HEAVY=1; ENABLE_PWN=1 ;;
    -h|--help)
      echo "Usage: $0 [--heavy] [--pwn] [--all]"
      echo "  (défaut) : noyau léger (jedi-worker)"
      echo "  --heavy  : ajoute jedi-heavy-worker (Ghidra, JADX, apktool, Wine, Go, Rust, QEMU)"
      echo "  --pwn    : ajoute jedi-pwn-worker isolé (internal: true, read_only, SYS_PTRACE)"
      echo "  --all    : active heavy + pwn"
      exit 0
      ;;
    *)
      echo "Option inconnue : $arg (utilise --heavy, --pwn ou --all)" >&2
      exit 2
      ;;
  esac
done

# Jeton API local par défaut : $JEDI_STORE_DIR/api-token (fallback .jedi-store), jamais affiché.
if bash "$SCRIPT_DIR/ensure-api-token.sh"; then
  echo "Rappel : le jeton API local est stocké dans le fichier api-token en permissions 0600."
else
  echo "Avertissement : jeton API local non généré (l’API démarrera sans jeton local si JEDI_API_TOKEN est vide)." >&2
fi

echo "== Conteneurs Docker Jedi-REA =="
if command -v docker >/dev/null 2>&1; then
  COMPOSE_ARGS=()
  if [[ "$ENABLE_HEAVY" == 1 ]] \
    || [[ "${JEDI_HEAVY_WORKER:-}" =~ ^(true|1|yes|TRUE)$ ]] \
    || grep -Eq '^JEDI_HEAVY_WORKER=(true|1|yes|TRUE)$' "$REPO_DIR/.env" 2>/dev/null; then
    COMPOSE_ARGS+=(--profile heavy)
    echo "Profil heavy activé (jedi-heavy-worker)"
  fi
  if [[ "$ENABLE_PWN" == 1 ]] \
    || [[ "${JEDI_PWN_NATIVE_EXEC:-}" =~ ^(true|1|yes|TRUE)$ ]] \
    || grep -Eq '^JEDI_PWN_NATIVE_EXEC=(true|1|yes|TRUE)$' "$REPO_DIR/.env" 2>/dev/null; then
    COMPOSE_ARGS+=(--profile pwn)
    echo "Profil pwn activé (jedi-pwn-worker)"
  fi
  COMPOSE_FILES=(-f "$REPO_DIR/worker/docker-compose.yml")
  if [[ -f "$REPO_DIR/worker/docker-compose.override.yml" ]]; then
    COMPOSE_FILES+=(-f "$REPO_DIR/worker/docker-compose.override.yml")
  fi
  docker compose "${COMPOSE_FILES[@]}" "${COMPOSE_ARGS[@]}" up -d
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
