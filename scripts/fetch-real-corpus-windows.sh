#!/usr/bin/env bash
# Corpus d'exécutables Windows réels vulnérables, exécutés sous Wine dans le worker heavy.
# Les binaires et les PoC lourds restent sous .jedi-store/ (ignoré par Git) : ce script
# n'écrit JAMAIS dans bench/real/windows/ ni ailleurs dans le dépôt.
#
# Usage :
#   scripts/fetch-real-corpus-windows.sh --list [--target <id>]
#   scripts/fetch-real-corpus-windows.sh --fetch [--target <id>] [--force]
#   scripts/fetch-real-corpus-windows.sh --status [--target <id>]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BENCH_DIR="$ROOT_DIR/bench/real/windows"
STORE_DIR="$ROOT_DIR/.jedi-store/real-corpus/windows"

TARGET=""
FORCE=0
CMD=""

usage() {
  sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --list|--fetch|--status) CMD="$1"; shift ;;
    --target) TARGET="${2:?--target attend un id}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Option inconnue : $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$CMD" ]]; then usage; exit 0; fi
if [[ ! -d "$BENCH_DIR" ]]; then
  echo "[corpus] Aucun manifeste : $BENCH_DIR" >&2; exit 1
fi
mkdir -p "$STORE_DIR"

manifest_ids() {
  python3 - "$BENCH_DIR" "$TARGET" <<'PY'
import glob, json, os, sys
bench, target = sys.argv[1], sys.argv[2]
for p in sorted(glob.glob(os.path.join(bench, "*", "manifest.json"))):
    m = json.load(open(p, encoding="utf-8"))
    if target and m["id"] != target:
        continue
    print("\t".join([m["id"], m["cve"], m["project"], m["version"],
                     m["sourceUrl"], m["pocUrl"], m["binary"], m["notes"]]))
PY
}

cmd_list() {
  printf '%-28s %-16s %-22s %-10s %s\n' "ID" "CVE" "PROJET" "STATUT" "BINAIRE/SEED"
  while IFS=$'\t' read -r id cve project version src poc binary notes; do
    status="$(printf '%s' "$notes" | sed -n 's/^\[\([^]]*\)\].*/\1/p')"
    [[ -n "$status" ]] || status="?"
    bin_state="absent"
    [[ -f "$ROOT_DIR/$binary" ]] && bin_state="app présente"
    seed_count=$(find "$BENCH_DIR/$id/seeds" -maxdepth 1 -type f ! -name SOURCES.md 2>/dev/null | wc -l)
    printf '%-28s %-16s %-22s %-10s %s (%s seeds)\n' "$id" "$cve" "$project $version" "$status" "$bin_state" "$seed_count"
  done < <(manifest_ids)
}

cmd_status() {
  cmd_list
  echo
  echo "Détail des notes :"
  while IFS=$'\t' read -r id cve project version src poc binary notes; do
    printf '%s\n  %s\n' "$id" "$notes"
  done < <(manifest_ids)
}

download() { # download <url> <destination>
  local url="$1" dest="$2"
  if [[ -s "$dest" && "$FORCE" -eq 0 ]]; then
    echo "  déjà présent : ${dest#$ROOT_DIR/}"
    return 0
  fi
  mkdir -p "$(dirname "$dest")"
  echo "  téléchargement : $url"
  curl -fL --retry 3 --retry-all-errors --max-time 600 -o "$dest.part" "$url"
  mv "$dest.part" "$dest"
}

cmd_fetch() {
  echo "[corpus] Téléchargements dans ${STORE_DIR#$ROOT_DIR/} (jamais dans bench/)"
  while IFS=$'\t' read -r id cve project version src poc binary notes; do
    echo "== $id ($cve)"
    local dest_dir="$STORE_DIR/$id"
    mkdir -p "$dest_dir/downloads" "$dest_dir/poc" "$dest_dir/oracle"

    # 1) Application vulnérable : installateur officiel, uniquement hors dépôt.
    if [[ -f "$ROOT_DIR/$binary" ]]; then
      echo "  application déjà extraite : ${binary}"
    else
      download "$src" "$dest_dir/downloads/$(basename "${src%%\?*}")"
      echo "  extraction à faire : 7z x <installateur> -o$dest_dir/app"
    fi

    # 2) PoC / entrée malveillante : fichier direct quand il existe, sinon référence.
    local purl="" pname=""
    case "$id" in
      7zip-cve-2023-31102) purl="https://ds-security.com/files/minimized"; pname="minimized" ;;
      7zip-cve-2024-11477) purl="https://raw.githubusercontent.com/TheN00bBuilder/cve-2024-11477-writeup/main/segfault.zstd"; pname="segfault.zstd" ;;
      7zip-cve-2025-55188) purl="https://raw.githubusercontent.com/lunbun/CVE-2025-55188/main/poc_hardlink/arb_write.tar"; pname="arb_write.tar" ;;
      winrar-cve-2019-25677) purl="https://www.exploit-db.com/download/46432"; pname="edb46432.pl" ;;
      vlc-cve-2018-11529) purl="https://www.exploit-db.com/download/44979"; pname="edb44979.txt" ;;
      vlc-cve-2012-2396) purl="https://www.exploit-db.com/download/18757"; pname="edb18757.txt" ;;
      vlc-cve-2016-5108) purl="https://gitlab.com/exploit-database/exploitdb-bin-sploits/-/raw/main/bin-sploits/41025.mov"; pname="41025.mov" ;;
      xnview-cve-2012-0282) purl="https://gitlab.com/exploit-database/exploitdb-bin-sploits/-/raw/main/bin-sploits/37347.gif"; pname="37347.gif" ;;
      sumatrapdf-cve-2012-5340) purl="https://gitlab.com/exploit-database/exploitdb-bin-sploits/-/raw/main/bin-sploits/23246.tar.gz"; pname="23246.tar.gz" ;;
      ghostscript-cve-2019-6116) purl="https://gitlab.com/exploit-database/exploitdb-bin-sploits/-/raw/main/bin-sploits/46242.zip"; pname="46242.zip" ;;
      wireshark-cve-2014-2299) purl="https://www.exploit-db.com/download/33069"; pname="edb33069.rb" ;;
    esac
    if [[ -n "$purl" ]]; then
      download "$purl" "$dest_dir/poc/$pname"
      case "$pname" in
        *.tar.gz) echo "  extraction : tar -xzf $dest_dir/poc/$pname -C $dest_dir/poc" ;;
        *.zip) echo "  extraction : unzip -o $dest_dir/poc/$pname -d $dest_dir/poc" ;;
      esac
    else
      echo "  PoC non téléchargeable automatiquement, voir : $poc"
    fi
  done < <(manifest_ids)
  echo "[corpus] Terminé. Rien n'a été copié dans le dépôt Git."
}

case "$CMD" in
  --list) cmd_list ;;
  --status) cmd_status ;;
  --fetch) cmd_fetch ;;
esac
