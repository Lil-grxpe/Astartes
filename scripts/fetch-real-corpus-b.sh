#!/usr/bin/env bash
# Télécharge les sources vulnérables et les PoC publics du corpus B
# dans .jedi-store/real-corpus/b/<id>/ (hors dépôt Git).
#
# Usage :
#   bash scripts/fetch-real-corpus-b.sh --list
#   bash scripts/fetch-real-corpus-b.sh                 # tout télécharger
#   bash scripts/fetch-real-corpus-b.sh --only <id>     # une seule cible
#   bash scripts/fetch-real-corpus-b.sh --force          # re-télécharger
#
# Chaque cible est ensuite compilée avec AddressSanitizer par
# bench/real/linux-b/<id>/build.sh, qui lit .jedi-store/real-corpus/b/<id>/src/.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
DEST_DIR="$ROOT_DIR/.jedi-store/real-corpus/b"

# id|projet|version|CVE|classe de bug|url source|fichier source|url PoC|fichier PoC|url extra|fichier extra
# "extra" sert aux cibles qui ont besoin d'un second archive (en-têtes optionnels).
TARGETS=(
  "libtiff-cve-2016-10092|libtiff|4.0.6|CVE-2016-10092|heap-buffer-overflow|https://download.osgeo.org/libtiff/tiff-4.0.6.tar.gz|tiff-4.0.6.tar.gz|https://raw.githubusercontent.com/Hack-Me/Pocs_for_Multi_Versions/main/CVE-2016-10092/CVE-2016-10092_v4.0.6|CVE-2016-10092_v4.0.6|-|-"
  "libtiff-cve-2016-10272|libtiff|4.0.6|CVE-2016-10272|heap-buffer-overflow|https://download.osgeo.org/libtiff/tiff-4.0.6.tar.gz|tiff-4.0.6.tar.gz|https://raw.githubusercontent.com/mudongliang/LinuxFlaw/master/CVE-2016-10272/00103-libtiff-heapoverflow-NeXTDecode|00103-libtiff-heapoverflow-NeXTDecode|-|-"
  "libtiff-cve-2006-2025|libtiff|3.8.0|CVE-2006-2025|integer-overflow (SEGV)|https://raw.githubusercontent.com/mudongliang/source-packages/master/CVE-2006-2025/tiff-3.8.0.tar.gz|tiff-3.8.0.tar.gz|https://raw.githubusercontent.com/mudongliang/LinuxFlaw/master/CVE-2006-2025/input.tiff.11|input.tiff.11|-|-"
  "libtiff-cve-2009-2285|libtiff|3.8.2|CVE-2009-2285|heap-buffer-overflow|https://raw.githubusercontent.com/mudongliang/source-packages/master/CVE-2009-2285/tiff-3.8.2.tar.gz|tiff-3.8.2.tar.gz|https://raw.githubusercontent.com/mudongliang/LinuxFlaw/master/CVE-2009-2285/libtiff_crash/wololo.tif|wololo.tif|-|-"
  "jasper-cve-2016-9560|jasper|1.900.26|CVE-2016-9560|stack-buffer-overflow|https://codeload.github.com/jasper-software/jasper/tar.gz/refs/tags/version-1.900.26|jasper-1.900.26.tar.gz|https://raw.githubusercontent.com/Hack-Me/Pocs_for_Multi_Versions/main/CVE-2016-9560/CVE-2016-9560_1.900.26|CVE-2016-9560_1.900.26|-|-"
  "zziplib-cve-2018-6381|zziplib|0.13.62|CVE-2018-6381|invalid-read (wild pointer)|https://deb.debian.org/debian/pool/main/z/zziplib/zziplib_0.13.62.orig.tar.bz2|zziplib-0.13.62.tar.bz2|https://raw.githubusercontent.com/Hack-Me/Pocs_for_Multi_Versions/main/CVE-2018-6381/CVE-2018-6381_0.13.62|CVE-2018-6381_0.13.62|-|-"
  "zziplib-cve-2017-5974|zziplib|0.13.62|CVE-2017-5974|heap-buffer-overflow|https://deb.debian.org/debian/pool/main/z/zziplib/zziplib_0.13.62.orig.tar.bz2|zziplib-0.13.62.tar.bz2|https://raw.githubusercontent.com/mudongliang/LinuxFlaw/master/CVE-2017-5974/00150-zziplib-heapoverflow-__zzip_get32|00150-zziplib-heapoverflow-__zzip_get32|-|-"
  "jq-cve-2023-50246|jq|1.7|CVE-2023-50246|heap-buffer-overflow|https://github.com/jqlang/jq/releases/download/jq-1.7/jq-1.7.tar.gz|jq-1.7.tar.gz|-|poc.json|-|-"
  "libpng-cve-2004-0597|libpng|1.2.5|CVE-2004-0597|stack-buffer-overflow|https://raw.githubusercontent.com/mudongliang/source-packages/master/CVE-2004-0597/libpng-1.2.5.tar.gz|libpng-1.2.5.tar.gz|https://raw.githubusercontent.com/mudongliang/LinuxFlaw/master/CVE-2004-0597/pngtest_bad.png|pngtest_bad.png|-|-"
  "imageworsener-cve-2017-9207|imageworsener|1.3.1|CVE-2017-9207|heap-buffer-overflow|https://raw.githubusercontent.com/mudongliang/source-packages/master/CVE-2017-9207/imageworsener-1.3.1.tar.gz|imageworsener-1.3.1.tar.gz|https://raw.githubusercontent.com/mudongliang/LinuxFlaw/master/CVE-2017-9207/00284-imageworsener-heapoverflow-iw_get_ui16be|00284-imageworsener-heapoverflow-iw_get_ui16be|https://codeload.github.com/libjpeg-turbo/libjpeg-turbo/tar.gz/refs/tags/3.1.4.1|libjpeg-turbo-3.1.4.1.tar.gz"
  "sqlite-cve-2015-5895|sqlite|3.8.6|CVE-2015-5895|double-free|https://raw.githubusercontent.com/mudongliang/source-packages/master/CVE-2015-5895/sqlite-autoconf-3080600.tar.gz|sqlite-autoconf-3080600.tar.gz|https://raw.githubusercontent.com/mudongliang/LinuxFlaw/master/CVE-2015-5895/sqlitepoc.txt|sqlitepoc.txt|-|-"
  "binutils-cve-2017-9038|binutils|2.28|CVE-2017-9038|heap-buffer-overflow|https://ftp.gnu.org/gnu/binutils/binutils-2.28.tar.gz|binutils-2.28.tar.gz|https://raw.githubusercontent.com/mudongliang/LinuxFlaw/master/CVE-2017-9038/00258-binutils-readelf-heapoverflow2-byte_get_little_endian|00258-binutils-readelf-heapoverflow2-byte_get_little_endian|-|-"
  "openjpeg-cve-2016-7445|openjpeg|2.1.1|CVE-2016-7445|null-pointer-dereference|https://raw.githubusercontent.com/mudongliang/source-packages/master/CVE-2016-7445/openjpeg-2.1.1.tar.gz|openjpeg-2.1.1.tar.gz|https://raw.githubusercontent.com/mudongliang/LinuxFlaw/master/CVE-2016-7445/openjpeg-nullptr-github-issue-842.ppm|openjpeg-nullptr-github-issue-842.ppm|-|-"
  "binutils-cve-2018-9138|binutils|2.29|CVE-2018-9138|stack-overflow|https://raw.githubusercontent.com/mudongliang/source-packages/master/CVE-2018-9138/binutils-2.29.tar.gz|binutils-2.29.tar.gz|https://raw.githubusercontent.com/mudongliang/LinuxFlaw/master/CVE-2018-9138/poc|poc|-|-"
  "binutils-cve-2017-15938|binutils|2.29|CVE-2017-15938|invalid-read (SEGV)|https://raw.githubusercontent.com/mudongliang/source-packages/master/CVE-2018-9138/binutils-2.29.tar.gz|binutils-2.29.tar.gz|https://raw.githubusercontent.com/mudongliang/LinuxFlaw/master/CVE-2017-15938/00381-binutils-invalidread-find_abstract_instance_name|00381-binutils-invalidread-find_abstract_instance_name|-|-"
)

# Cibles étudiées puis écartées (jamais inventées : PoC testé, crash non reproduit
# ou environnement de build trop lourd). Elles ne sont pas téléchargées.
# - audiofile-cve-2017-6831 : le PoC public (Hack-Me, audiofile 0.3.5) ne déclenche
#   pas de crash ASan sur un build 0.3.5 pristine ; la validation oracle→crash échoue.
# - libtiff-cve-2016-10093 : le PoC (tiffcp -i, TIFF OJPEG) exige ~2 Go de RSS avant
#   le débordement ; avec la limite de sécurité hard_rss_limit_mb=2048, ASan aborte
#   sur la limite mémoire au lieu de rapporter le heap-buffer-overflow. Remplacé par
#   CVE-2016-10272 (même projet, crash reproductible sous la limite).

usage() {
  sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

LIST_ONLY=0
ONLY=""
FORCE=0
while (($#)); do
  case "$1" in
    --list) LIST_ONLY=1 ;;
    --only) shift; ONLY="${1:?valeur manquante pour --only}" ;;
    --force) FORCE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "option inconnue : $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

if ((LIST_ONLY)); then
  printf '%-34s %-16s %-8s %-18s %s\n' "ID" "PROJET" "VERSION" "CVE" "CLASSE"
  for entry in "${TARGETS[@]}"; do
    IFS='|' read -r id project version cve kind _ _ _ _ _ _ <<<"$entry"
    printf '%-34s %-16s %-8s %-18s %s\n' "$id" "$project" "$version" "$cve" "$kind"
  done
  exit 0
fi

download() {
  local url="$1" file="$2" label="$3"
  if [[ -s "$file" ]] && ((FORCE == 0)); then
    echo "  [ok] $label déjà présent : ${file#$ROOT_DIR/}"
    return 0
  fi
  echo "  [dl] $label <- $url"
  curl -fsSL --retry 3 --connect-timeout 20 -o "$file.part" "$url"
  mv "$file.part" "$file"
}

found=0
for entry in "${TARGETS[@]}"; do
  IFS='|' read -r id project version cve kind src_url src_file poc_url poc_file extra_url extra_file <<<"$entry"
  if [[ -n "$ONLY" && "$id" != "$ONLY" ]]; then
    continue
  fi
  found=1
  echo "== $id ($project $version, $cve)"
  mkdir -p "$DEST_DIR/$id"/{dl,src,build,oracle}
  download "$src_url" "$DEST_DIR/$id/dl/$src_file" "source"
  if [[ "$poc_url" != "-" ]]; then
    download "$poc_url" "$DEST_DIR/$id/oracle/$poc_file" "PoC"
  elif [[ "$poc_file" == "poc.json" ]]; then
    # PoC jq : entrée minimale du correctif (tests/shtest, commit 71c2ab5).
    if [[ -s "$DEST_DIR/$id/oracle/$poc_file" ]] && ((FORCE == 0)); then
      echo "  [ok] PoC déjà présent : $poc_file"
    else
      printf '%s\n' '-10E-1000000001' > "$DEST_DIR/$id/oracle/$poc_file"
      echo "  [ok] PoC généré localement : $poc_file"
    fi
  fi
  if [[ "$extra_url" != "-" ]]; then
    download "$extra_url" "$DEST_DIR/$id/dl/$extra_file" "archive complémentaire"
  fi
done

if ((found == 0)); then
  echo "aucune cible nommée '$ONLY'" >&2
  exit 1
fi
echo "Terminé. Sources et PoC sous ${DEST_DIR#$ROOT_DIR/}/<id>/{dl,src,oracle}."
