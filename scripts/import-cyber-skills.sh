#!/usr/bin/env bash
# Importe les skills du dépôt « Anthropic-Cybersecurity-Skills » (format agentskills.io)
# dans la base de connaissances SQLite FTS5 de Jedi.
#
# AUCUNE LISTE DE SKILLS N'EST FIGÉE : la sélection se fait par sous-domaine
# (cf. DEFAULT_CYBER_SKILL_SUBDOMAINS dans server/reKnowledgeBase.ts), donc les
# nouveaux skills et les commits à venir sont repris à chaque exécution.
# Le clone de travail est conservé hors dépôt Git dans .jedi-store/cyber-skills.
#
# Usage :
#   ./scripts/import-cyber-skills.sh                 # import les sous-domaines utiles à Jedi, et prune les obsolètes
#   ./scripts/import-cyber-skills.sh --list          # aperçu sans écrire
#   ./scripts/import-cyber-skills.sh --all           # tous les skills du dépôt
#   ./scripts/import-cyber-skills.sh --subdomains malware-analysis,digital-forensics
#   ./scripts/import-cyber-skills.sh --match "ghidra|frida"
#   ./scripts/import-cyber-skills.sh --no-bundles    # ne régénère pas les bundles Markdown
#   ./scripts/import-cyber-skills.sh --bundle-dir /chemin  # dossier des bundles (défaut .jedi-store/skill-bundles)
#
# Variables :
#   JEDI_CYBER_SKILLS_REPO  URL du dépôt (défaut : https://github.com/Lil-grxpe/Anthropic-Cybersecurity-Skills.git)
#   JEDI_CYBER_SKILLS_REF   branche/tag/commit à importer (défaut : main ; jamais figé)
#   JEDI_CYBER_SKILLS_DIR   dossier du clone local (défaut : .jedi-store/cyber-skills)
#   JEDI_CYBER_SKILLS_OFFLINE=1  n'exécute pas git fetch (utilise le clone existant)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"

SOURCE_URL="${JEDI_CYBER_SKILLS_REPO:-https://github.com/Lil-grxpe/Anthropic-Cybersecurity-Skills.git}"
REF="${JEDI_CYBER_SKILLS_REF:-main}"
DEST_DIR="${JEDI_CYBER_SKILLS_DIR:-$ROOT_DIR/.jedi-store/cyber-skills}"
OFFLINE="${JEDI_CYBER_SKILLS_OFFLINE:-0}"

if ! command -v git >/dev/null 2>&1; then
  echo "[cyber-skills] git est requis." >&2
  exit 1
fi

if [[ ! -d "$DEST_DIR/.git" ]]; then
  echo "[cyber-skills] Clone initial de $SOURCE_URL (ref: $REF) dans $DEST_DIR"
  mkdir -p "$DEST_DIR"
  git -C "$DEST_DIR" init -q
  git -C "$DEST_DIR" remote add origin "$SOURCE_URL" 2>/dev/null || git -C "$DEST_DIR" remote set-url origin "$SOURCE_URL"
fi

if [[ "$OFFLINE" != "1" ]]; then
  echo "[cyber-skills] Récupération de la dernière version de $REF…"
  if ! git -C "$DEST_DIR" fetch -q --depth 1 origin "$REF"; then
    echo "[cyber-skills] Échec git fetch de $REF depuis $SOURCE_URL" >&2
    echo "[cyber-skills] Vérifiez le réseau ou définissez JEDI_CYBER_SKILLS_REF / JEDI_CYBER_SKILLS_REPO." >&2
    exit 1
  fi
  git -C "$DEST_DIR" reset -q --hard FETCH_HEAD
  git -C "$DEST_DIR" clean -fdqx
else
  echo "[cyber-skills] Mode hors-ligne : clone existant utilisé tel quel."
fi

COMMIT="$(git -C "$DEST_DIR" rev-parse HEAD)"
SHORT_COMMIT="${COMMIT:0:7}"
echo "[cyber-skills] Commit importé : $COMMIT"

if [[ ! -d "$DEST_DIR/skills" ]]; then
  echo "[cyber-skills] Dossier 'skills/' introuvable dans $DEST_DIR" >&2
  exit 1
fi

# Séparation : options propres au script vs options transmises à l'import.
WITH_BUNDLES=1
BUNDLE_DIR="${JEDI_CYBER_SKILL_BUNDLE_DIR:-$ROOT_DIR/.jedi-store/skill-bundles}"
IMPORT_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-bundles) WITH_BUNDLES=0; shift ;;
    --bundle-dir) BUNDLE_DIR="${2:?--bundle-dir exige un chemin}"; shift 2 ;;
    *) IMPORT_ARGS+=("$1"); shift ;;
  esac
done

cd "$ROOT_DIR"
npm run cli -- re-kb \
  --import-skills "$DEST_DIR/skills" \
  --source-prefix "${SOURCE_URL}@${SHORT_COMMIT}" \
  "${IMPORT_ARGS[@]}" \
  --prune

# Bundles Markdown par sous-domaine pour le scout grand contexte
# (jedi-skill-scout-deep). Aucun import si --list (mode aperçu).
if [[ "$WITH_BUNDLES" -eq 1 && ! " ${IMPORT_ARGS[*]} " =~ " --list " ]]; then
  BUNDLE_SELECT=()
  for ((i = 0; i < ${#IMPORT_ARGS[@]}; i++)); do
    if [[ "${IMPORT_ARGS[i]}" == "--subdomains" && $((i + 1)) -lt ${#IMPORT_ARGS[@]} ]]; then
      BUNDLE_SELECT+=(--subdomains "${IMPORT_ARGS[i + 1]}")
    elif [[ "${IMPORT_ARGS[i]}" == "--all" ]]; then
      BUNDLE_SELECT+=(--all)
    fi
  done
  echo "[cyber-skills] Génération des bundles Markdown dans $BUNDLE_DIR"
  npm run cli -- re-kb \
    --export-skills "$DEST_DIR/skills" \
    --bundle-dir "$BUNDLE_DIR" \
    --source-prefix "${SOURCE_URL}@${SHORT_COMMIT}" \
    "${BUNDLE_SELECT[@]}"
fi
