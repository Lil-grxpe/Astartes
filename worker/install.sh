#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Jedi Système 2 — Installateur autonome du Worker Lourd (Docker + Firecrawl)
# Fonctionne aussi si le dossier worker/ est copié seul sur un VPS Linux.
# ==============================================================================

WORKER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_INSTALLER="$WORKER_DIR/../install.sh"

# Si exécuté depuis le dépôt complet, déléguer au script racine unifié
if [[ -f "$ROOT_INSTALLER" && -f "$WORKER_DIR/../package.json" ]]; then
  exec bash "$ROOT_INSTALLER" --mode system2 "$@"
fi

CONTROL_URL="http://host.docker.internal:3000"
WORKER_TOKEN=""
WORKER_NAME="jedi-heavy-worker-docker"
AUTO_YES=0
NO_START=0
WITH_PWN=1
WITH_PWN_EXPLICIT=0
GHIDRA_SHA256=""

usage() {
  cat <<'EOF'
Jedi Système 2 — Installateur autonome du Worker Docker

USAGE:
  ./install.sh [options]

OPTIONS:
  --control-url <url>     URL du serveur Web Jedi (Système 1)
  --worker-token <token>  Jeton d'appairage généré dans Jedi -> Arène -> Système 2
  --worker-name <nom>     Nom affiché du nœud Worker (défaut: jedi-heavy-worker-docker)
  --ghidra-sha256 <hash>  SHA-256 de l'archive Ghidra (requis pour construire le profil pwn)
  --no-start              Construit l'image sans démarrer les conteneurs
  --with-pwn              Construit aussi le Worker pwn/kernel (profil pwn, requiert GHIDRA_SHA256)
  --no-pwn                Ignore le Worker pwn/kernel (image pwn non construite)
  -y, --yes               Mode non-interactif
  -h, --help              Affiche cette aide
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --control-url)
      [[ $# -ge 2 ]] || { echo "[ERR] Valeur manquante pour --control-url" >&2; exit 1; }
      CONTROL_URL="${2:-}"
      shift 2
      ;;
    --worker-token)
      [[ $# -ge 2 ]] || { echo "[ERR] Valeur manquante pour --worker-token" >&2; exit 1; }
      WORKER_TOKEN="${2:-}"
      shift 2
      ;;
    --worker-name)
      [[ $# -ge 2 ]] || { echo "[ERR] Valeur manquante pour --worker-name" >&2; exit 1; }
      WORKER_NAME="${2:-}"
      shift 2
      ;;
    --ghidra-sha256)
      [[ $# -ge 2 ]] || { echo "[ERR] Valeur manquante pour --ghidra-sha256" >&2; exit 1; }
      GHIDRA_SHA256="${2:-}"
      shift 2
      ;;
    --no-start)
      NO_START=1
      shift
      ;;
    --with-pwn)
      WITH_PWN=1
      WITH_PWN_EXPLICIT=1
      shift
      ;;
    --no-pwn)
      WITH_PWN=0
      shift
      ;;
    -y|--yes)
      AUTO_YES=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Option inconnue : $1" >&2
      usage
      exit 1
      ;;
  esac
done

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  echo "[ERR] Docker et Docker Compose v2 sont requis pour exécuter le Worker Système 2." >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "[ERR] Le démon Docker ne répond pas (vérifiez systemctl start docker ou le groupe docker)." >&2
  exit 1
fi

get_env_value() {
  local file="$1" key="$2"
  [[ -f "$file" ]] || return 0
  awk -F= -v k="$key" '
    $0 !~ /^[[:space:]]*#/ && $1 == k { sub(/^[^=]*=/, "", $0); val = $0 }
    END { print val }
  ' "$file"
}

set_env_value() {
  local file="$1" key="$2" val="$3"
  umask 077
  touch "$file"
  chmod 600 "$file"
  local tmp_file
  tmp_file="$(mktemp "${file}.XXXXXX")"
  awk -v k="$key" -v v="$val" '
    BEGIN { updated = 0 }
    {
      if ($0 !~ /^[[:space:]]*#/ && index($0, "=") > 0 && substr($0, 1, index($0, "=") - 1) == k) {
        if (!updated) { print k "=" v; updated = 1 }
        next
      }
      print $0
    }
    END { if (!updated) print k "=" v }
  ' "$file" > "$tmp_file"
  mv "$tmp_file" "$file"
  chmod 600 "$file"
}

if [[ ! -f "$WORKER_DIR/.env" ]]; then
  umask 077
  if [[ -f "$WORKER_DIR/.env.example" ]]; then
    cp "$WORKER_DIR/.env.example" "$WORKER_DIR/.env"
  else
    : > "$WORKER_DIR/.env"
  fi
  chmod 600 "$WORKER_DIR/.env"
fi

if [[ "$AUTO_YES" -eq 0 && -z "$WORKER_TOKEN" ]]; then
  read -r -p "URL du serveur Web Jedi [$CONTROL_URL] : " in_url || true
  [[ -n "${in_url:-}" ]] && CONTROL_URL="$in_url"
  read -r -p "Jeton Worker (JEDI_WORKER_TOKEN) : " in_tok || true
  WORKER_TOKEN="${in_tok:-}"
fi

set_env_value "$WORKER_DIR/.env" "JEDI_CONTROL_URL" "$CONTROL_URL"
set_env_value "$WORKER_DIR/.env" "JEDI_WORKER_NAME" "$WORKER_NAME"
if [[ -n "$WORKER_TOKEN" ]]; then
  set_env_value "$WORKER_DIR/.env" "JEDI_WORKER_TOKEN" "$WORKER_TOKEN"
fi
if [[ -z "$GHIDRA_SHA256" ]]; then
  GHIDRA_SHA256="$(get_env_value "$WORKER_DIR/.env" "GHIDRA_SHA256")"
fi
if [[ -n "$GHIDRA_SHA256" ]]; then
  set_env_value "$WORKER_DIR/.env" "GHIDRA_SHA256" "$GHIDRA_SHA256"
fi

if [[ "$WITH_PWN" -eq 1 && -z "$GHIDRA_SHA256" ]]; then
  if [[ "$WITH_PWN_EXPLICIT" -eq 1 ]]; then
    echo "[ERR] --with-pwn exige GHIDRA_SHA256 (définissez GHIDRA_SHA256 dans worker/.env ou passez --ghidra-sha256 <hash>)." >&2
    exit 1
  fi
  echo "[WARN] GHIDRA_SHA256 non défini : le worker pwn isolé est ignoré (ajoutez GHIDRA_SHA256 et relancez avec --with-pwn pour l'activer)." >&2
  WITH_PWN=0
fi

COMPOSE_ARGS=(-f "$WORKER_DIR/docker-compose.yml" --env-file "$WORKER_DIR/.env")
if [[ -f "$WORKER_DIR/docker-compose.override.yml" ]]; then
  COMPOSE_ARGS+=(-f "$WORKER_DIR/docker-compose.override.yml")
fi
if [[ "$WITH_PWN" -eq 1 ]]; then
  COMPOSE_ARGS+=(--profile pwn)
fi

if [[ "$NO_START" -eq 1 ]]; then
  docker compose "${COMPOSE_ARGS[@]}" build
else
  docker compose "${COMPOSE_ARGS[@]}" up -d --build
  docker compose "${COMPOSE_ARGS[@]}" ps
fi
