#!/usr/bin/env bash
# Télécharge et indexe le corpus public RE / Bug Bounty dans le RAG SQLite FTS5 de Jedi.
# Les contenus téléchargés sont mis en cache hors dépôt Git dans .jedi-store/re-corpus/.
# La liste des sources est maintenue dans scripts/re-corpus-urls.txt.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
DEST_DIR="${1:-$ROOT_DIR/.jedi-store/re-corpus}"
MANIFEST="${2:-$SCRIPT_DIR/re-corpus-urls.txt}"
if [[ "$DEST_DIR" != /* ]]; then
  DEST_DIR="$(pwd)/$DEST_DIR"
fi
if [[ "$MANIFEST" != /* ]]; then
  MANIFEST="$(pwd)/$MANIFEST"
fi
if [[ ! -f "$MANIFEST" ]]; then
  echo "[re-corpus] Manifeste introuvable : $MANIFEST" >&2
  exit 1
fi
mkdir -p "$DEST_DIR"

cd "$ROOT_DIR"
echo "[re-corpus] Téléchargement et indexation depuis $MANIFEST..."
npm run cli -- re-kb --import-urls "$MANIFEST" --cache-dir "$DEST_DIR" --strict
echo "[re-corpus] Terminé (cache hors dépôt Git : $DEST_DIR)."
