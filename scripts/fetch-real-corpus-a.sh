#!/usr/bin/env bash
# Corpus A - vrais binaires Linux vulnerables avec verite terrain publique.
#
# Usage:
#   bash scripts/fetch-real-corpus-a.sh --list             # cibles et statuts
#   bash scripts/fetch-real-corpus-a.sh --fetch [ID|all]   # verifie/telecharge ce qui manque
#   bash scripts/fetch-real-corpus-a.sh --build [ID|all]   # compile via bench/real/linux-a/<ID>/build.sh
#   bash scripts/fetch-real-corpus-a.sh --validate [ID|all]# oracle -> crash, seeds -> pas de crash
#   bash scripts/fetch-real-corpus-a.sh [ID|all]           # build + validate
#
# Les sources, binaires, oracles et caches vont dans .jedi-store/real-corpus/a/
# (ignore par Git) ; bench/real/linux-a/ ne contient que du petit texte et des
# seeds. Aucun PoC n'est stocke dans bench/.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BENCH_DIR="$ROOT_DIR/bench/real/linux-a"
STORE_DIR="$ROOT_DIR/.jedi-store/real-corpus/a"

# id|status|project|version/cve|bugType|reason
TARGETS=(
  "libpng-cve-2026-46675|validated|libpng|CVE-2026-46675|heap-use-after-free|"
  "libwebp-cve-2023-4863|validated|libwebp|CVE-2023-4863|heap-buffer-overflow|"
  "libxml2-cve-2016-1838|validated|libxml2|CVE-2016-1838|heap-buffer-overflow (read)|"
  "libarchive-cve-2016-10349|validated|libarchive|CVE-2016-10349|heap-buffer-overflow (over-read)|"
  "libarchive-cve-2016-10350|validated|libarchive|CVE-2016-10350|heap-buffer-overflow (over-read)|"
  "elfutils-cve-non-mappee|skipped|elfutils|CVE-2017-7610/7611/7612|heap-buffer-overflow (over-read)|Les PoCs asarubbo (00234/00235/00247) crashent bien eu-elflint 0.168 sous ASan, MAIS toute graine ELF valide crashe aussi dans eblopenbackend (ehdr NULL au offset 0x12) : bug 0.168 non lie a la CVE, donc impossible d'exiger seed->pas de crash sans patcher le projet. CVE citees par NVD pourtant verifiees."
  "freetype-cve-2020-15999|skipped|freetype|CVE-2020-15999|heap-buffer-overflow|PoC public (savannah #50021) ne reproduit pas avec un harnais FT_Load_Glyph/FT_LOAD_COLOR ; ftview et des flags non documentes sont necessaires, non validable de facon fiable ici."
  "libtiff-poc-00074|skipped|libtiff|-|heap-buffer-overflow|Le PoC public asarubbo 00074 crashe bien libtiff 4.0.7 (TIFFFillStrip) mais aucune CVE publique n'est attribuee a ce bug (correctif OSS-Fuzz sans CVE identifiee) ; pas de CVE declaree."
  "sqlite3-cve-2022-35737|skipped|sqlite3|CVE-2022-35737|array-bounds/DoS|Le PoC public exige des allocations > 2 Go (STR_LEN ~ 2^29, src+dst) : incompatible avec hard_rss_limit_mb=2048 impose ; pas de harnais fichier raisonnable sans reinventer le PoC."
  "pcre-cve-non-mappee|skipped|pcre|?|?|pcretest 8.39 crashe sur certains PoCs asarubbo mais le frame superieur est regcomp de la glibc, pas PCRE ; aucune CVE PCRE attribuable avec certitude (NVD regexflip8_or_16 : 0 resultat)."
  "binutils-cve-non-mappee|skipped|binutils|?|?|PoCs publics disponibles (asarubbo/poc) mais non traites dans le temps de session."
  "libsndfile-cve-non-mappee|skipped|libsndfile|?|?|PoCs publics disponibles (asarubbo/poc) mais non traites dans le temps de session."
  "openjpeg-cve-non-mappee|skipped|openjpeg|?|?|cmake installe en venv et OpenJPEG 2.2.0 ASan compile, mais les 11 PoCs asarubbo ne crashent ni opj_compress ni opj_decompress ; pas de CVE attribuable."
  "zziplib-cve-non-mappee|skipped|zziplib|?|?|PoCs publics disponibles (asarubbo/poc) mais non traites dans le temps de session."
  "lame-cve-non-mappee|skipped|lame|?|?|PoCs publics disponibles (asarubbo/poc) mais non traites dans le temps de session."
)

usage() {
  sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

status_of() {
  local id="$1" entry
  for entry in "${TARGETS[@]}"; do
    if [ "${entry%%|*}" = "$id" ]; then
      echo "$entry"
      return 0
    fi
  done
  return 1
}

cmd_list() {
  printf '%-30s %-10s %-14s %-12s %s\n' ID STATUT PROJET CVE CLASSE
  local entry id st proj cve btype reason
  for entry in "${TARGETS[@]}"; do
    IFS='|' read -r id st proj cve btype reason <<< "$entry"
    printf '%-30s %-10s %-14s %-12s %s\n' "$id" "$st" "$proj" "$cve" "$btype"
  done
  echo
  echo "Validees : $(count_status validated)/${#TARGETS[@]}  -  skippees : $(count_status skipped)/${#TARGETS[@]}"
}

count_status() {
  local want="$1" entry n=0
  for entry in "${TARGETS[@]}"; do
    [ "$(cut -d'|' -f2 <<< "$entry")" = "$want" ] && n=$((n + 1))
  done
  echo "$n"
}

manifest_get() { # manifest_get <manifest> <python expr on m>
  python3 - "$1" "$2" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
print(eval(sys.argv[2], {"m": m}))
PY
}

cmd_fetch_one() {
  local id="$1" manifest="$BENCH_DIR/$1/manifest.json" oracle_dir
  if [ ! -f "$manifest" ]; then
    echo "[fetch] $id : pas de manifeste (cible skippee)"
    return 0
  fi
  oracle_dir="$ROOT_DIR/$(manifest_get "$manifest" 'm["oracleDir"]')"
  if [ -d "$oracle_dir" ] && [ -n "$(ls -A "$oracle_dir" 2>/dev/null)" ]; then
    echo "[fetch] $id : oracle present ($oracle_dir)"
  else
    echo "[fetch] $id : ORACLE MANQUANT dans $oracle_dir" >&2
    return 1
  fi
  echo "[fetch] $id : sources telechargees par build.sh si absentes"
}

cmd_build_one() {
  local id="$1" manifest="$BENCH_DIR/$1/manifest.json"
  if [ ! -f "$manifest" ]; then
    echo "[build] $id : pas de manifeste (cible skippee)"
    return 0
  fi
  ( cd "$BENCH_DIR/$id" && bash build.sh )
}

cmd_validate_one() {
  local id="$1" manifest="$BENCH_DIR/$1/manifest.json" result=0
  if [ ! -f "$manifest" ]; then
    echo "[validate] $id : pas de manifeste (cible skippee)"
    return 0
  fi
  local binary run_cmd oracle_dir seed_dir
  binary="$ROOT_DIR/$(manifest_get "$manifest" 'm["binary"]')"
  oracle_dir="$ROOT_DIR/$(manifest_get "$manifest" 'm["oracleDir"]')"
  seed_dir="$BENCH_DIR/$id/$(manifest_get "$manifest" 'm["seedDir"]')"
  if [ ! -x "$binary" ]; then
    echo "[validate] $id : binaire absent ($binary), lancer --build d'abord" >&2
    return 1
  fi
  local oracle
  oracle="$(find "$oracle_dir" -type f | sort | head -1)"
  echo "[validate] $id : oracle $(basename "$oracle")"
  # Limites memoire obligatoires : ASan peut gonfler a plusieurs Go sur un PoC.
  local asan_opts="${ASAN_OPTIONS:-allocator_may_return_null=1:hard_rss_limit_mb=2048:quarantine_size_mb=64}"
  ASAN_OPTIONS="$asan_opts" timeout 120 "$binary" "$oracle" >/tmp/real-corpus-a-oracle.log 2>&1
  local rc=$?
  if [ $rc -ne 0 ] && grep -qE 'AddressSanitizer|Segmentation|ABORTING|runtime error' /tmp/real-corpus-a-oracle.log; then
    echo "[validate] $id : CRASH oracle confirme (rc=$rc, $(grep -m1 -oE 'ERROR: AddressSanitizer: [a-z-]+' /tmp/real-corpus-a-oracle.log || echo 'signal'))"
  else
    echo "[validate] $id : ECHEC oracle non crashe (rc=$rc)" >&2
    result=1
  fi
  local seed
  for seed in "$seed_dir"/*; do
    [ -f "$seed" ] || continue
    ASAN_OPTIONS="$asan_opts" timeout 120 "$binary" "$seed" >/tmp/real-corpus-a-seed.log 2>&1
    rc=$?
    # Une sortie non nulle sans ASan ni signal est un refus normal de l'outil.
    if [ $rc -eq 0 ] || { [ $rc -lt 128 ] && ! grep -qE 'AddressSanitizer|Segmentation|ABORTING|runtime error' /tmp/real-corpus-a-seed.log; }; then
      echo "[validate] $id : seed $(basename "$seed") OK (pas de crash, rc=$rc)"
    else
      echo "[validate] $id : ECHEC seed $(basename "$seed") a crashe (rc=$rc)" >&2
      result=1
    fi
  done
  return $result
}

run_for_ids() { # run_for_ids <function> <arg>
  local fn="$1" arg="${2:-all}" entry id st failures=0
  for entry in "${TARGETS[@]}"; do
    IFS='|' read -r id st _ <<< "$entry"
    if [ "$arg" != "all" ] && [ "$arg" != "$id" ]; then
      continue
    fi
    if [ "$st" != "validated" ]; then
      echo "[$fn] $id : SKIPPED (voir --list)"
      continue
    fi
    "$fn" "$id" || failures=$((failures + 1))
  done
  [ "$arg" = "all" ] || status_of "$arg" >/dev/null || { echo "cible inconnue: $arg" >&2; return 2; }
  return $failures
}

main() {
  local cmd="${1:---all}" arg="${2:-all}"
  case "$cmd" in
    --list|-l) cmd_list ;;
    --fetch) run_for_ids cmd_fetch_one "$arg" ;;
    --build) run_for_ids cmd_build_one "$arg" ;;
    --validate) run_for_ids cmd_validate_one "$arg" ;;
    --all) run_for_ids cmd_build_one "$arg" && run_for_ids cmd_validate_one "$arg" ;;
    -h|--help) usage ;;
    *) echo "commande inconnue: $cmd" >&2; usage; exit 2 ;;
  esac
}

main "$@"
