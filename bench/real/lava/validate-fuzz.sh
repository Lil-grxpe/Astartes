#!/usr/bin/env bash
# Validation locale bornée du corpus LAVA-M : compile une cible avec AFL++ dans
# un conteneur éphémère de l'image worker pwn, fuzz pendant N secondes, puis
# attribue chaque crash au bug LAVA correspondant (message "triggered bug N" +
# backtrace gdb fichier:ligne comparée à l'index de bugs).
#
# Usage: bench/real/lava/validate-fuzz.sh [--target base64] [--seconds 120] [--image ...]
# Prérequis: docker, l'image worker pwn locale, avoir lancé scripts/fetch-real-lava.sh --build.
# Aucun fichier .env n'est lu ; le conteneur est supprimé à la fin (docker rm -f).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../../.." && pwd)"
DEST_DIR="${LAVA_DEST_DIR:-$ROOT_DIR/.jedi-store/real-corpus/lava}"
SEEDS_DIR="${LAVA_SEEDS_DIR:-$ROOT_DIR/bench/real/lava/seeds}"
IMAGE="${JEDI_PWN_IMAGE:-worker-jedi-pwn-worker:latest}"
TARGET="base64"
SECS=120

while (($#)); do
  case "$1" in
    --target) TARGET="$2"; shift 2 ;;
    --seconds) SECS="$2"; shift 2 ;;
    --image) IMAGE="$2"; shift 2 ;;
    *) echo "option inconnue: $1" >&2; exit 2 ;;
  esac
done

LM="$(find "$DEST_DIR/src" -maxdepth 3 -type d -name 'LAVA-M' 2>/dev/null | head -1 || true)"
TDIR="$LM/$TARGET"
CU="$(find "$TDIR" -maxdepth 1 -type d -name 'coreutils-*-lava-safe' 2>/dev/null | head -1 || true)"
IDX="$DEST_DIR/bugs/$TARGET.json"
SEEDS="$SEEDS_DIR/$TARGET"
CRASH_OUT="$DEST_DIR/fuzz-crashes/$TARGET"

[[ -n "$LM" && -n "$CU" ]] || { echo "corpus LAVA absent : lancer scripts/fetch-real-lava.sh --fetch --build" >&2; exit 1; }
[[ -f "$IDX" ]] || { echo "index de bugs absent : $IDX (lancer --build)" >&2; exit 1; }
[[ -d "$SEEDS" ]] || { echo "seeds absents : $SEEDS" >&2; exit 1; }
docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "image absente : $IMAGE" >&2; exit 1; }

# Arguments d'exécution de la cible (ex. base64: -d ; md5sum: -c ; uniq/who: rien).
mapfile -t RUN_ARGS < <(python3 - "$IDX" <<'PY'
import json, sys
cmd = json.load(open(sys.argv[1]))["runCommand"]
for a in cmd:
    if a not in ("{binary}", "{input}"):
        print(a)
PY
)

NAME="lava-fuzz-$TARGET-$$"
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

echo "[fuzz] conteneur éphémère $NAME ($IMAGE)"
docker run -d --name "$NAME" --entrypoint sleep "$IMAGE" infinity >/dev/null

echo "[fuzz] copie des sources ($(basename "$CU")) et des seeds"
tar -C "$TDIR" -cf - "$(basename "$CU")" | docker exec -i "$NAME" tar -xf - -C /tmp
tar -C "$SEEDS" -cf - . | docker exec -i "$NAME" sh -c 'mkdir -p /tmp/in && tar -xf - -C /tmp/in'

docker exec -i "$NAME" sh -s -- "$TARGET" <<'EOS'
#!/bin/sh
set -e
t="$1"
cd /tmp/coreutils-8.24-lava-safe
# Rustines glibc/gcc modernes (idempotentes).
grep -rl 'IO_ftrylockfile' lib 2>/dev/null | while read -r f; do sed -i 's/IO_ftrylockfile/IO_EOF_SEEN/' "$f"; done
grep -q '_IO_IN_BACKUP' lib/stdio-impl.h || echo '#define _IO_IN_BACKUP 0x100' >> lib/stdio-impl.h
grep -q 'sys/sysmacros.h' lib/mountlist.c || sed -i '1i #include <sys/sysmacros.h>' lib/mountlist.c
find . \( -name 'Makefile.in' -o -name 'aclocal.m4' \) -exec touch {} +
find . \( -name 'configure' -o -name 'config.hin' -o -name 'config.h.in' \) -exec touch {} +
export CFLAGS="-O0 -g -std=gnu99 -fno-strict-aliasing -fcommon -Wno-implicit-function-declaration -Wno-int-conversion -Wno-incompatible-pointer-types"
./configure --disable-acl --disable-nls CC=afl-clang-fast >/tmp/conf.log 2>&1 || { tail -30 /tmp/conf.log; exit 1; }
make -j2 "src/$t" >/tmp/make1.log 2>&1 || make -j2 >/tmp/make1.log 2>&1 || { tail -30 /tmp/make1.log; exit 1; }
cp "src/$t" "/tmp/$t"
make clean >/dev/null 2>&1
AFL_LLVM_CMPLOG=1 make -j2 "src/$t" >/tmp/make2.log 2>&1 || AFL_LLVM_CMPLOG=1 make -j2 >/tmp/make2.log 2>&1 || { tail -30 /tmp/make2.log; exit 1; }
cp "src/$t" "/tmp/$t.cmplog"
echo "build ok: $t et $t.cmplog"
EOS

echo "[fuzz] campagne AFL++ de ${SECS}s sur $TARGET"
docker exec "$NAME" sh -c "cd /tmp && mkdir -p out && AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_SKIP_CPUFREQ=1 AFL_NO_UI=1 timeout $((SECS + 60)) afl-fuzz -m none -V $SECS -i in -o out -c ./$TARGET.cmplog -- ./$TARGET $(printf '%q ' "${RUN_ARGS[@]}")@@ >/tmp/afl.log 2>&1; echo afl_rc=\$?; tail -4 /tmp/afl.log"

echo "[fuzz] attribution des crashes"
docker exec -i "$NAME" sh -s -- "$TARGET" "${RUN_ARGS[@]}" <<'EOS' | tee /tmp/opencode/lava-attr-$TARGET.txt
#!/bin/sh
t="$1"; shift
args="$*"
cd /tmp
n=0
for c in out/default/crashes/id:*; do
  [ -f "$c" ] || continue
  n=$((n + 1))
  msg=$(./"$t" $args "$c" 2>&1 | grep -o 'Successfully triggered bug [0-9]*' | head -1)
  bt=$(gdb -q -batch -nx -ex "run $args $c" -ex 'bt 8' ./"$t" 2>&1 | grep -E '^#[0-9].* at .*\.c:[0-9]+' | head -1)
  echo "CRASH $n: $c"
  echo "  message: ${msg:-<aucun>}"
  echo "  frame:   ${bt:-<aucune>}"
done
EOS

mkdir -p "$CRASH_OUT"
docker cp "$NAME:/tmp/out/default/crashes" "$CRASH_OUT/" 2>/dev/null || true
find "$CRASH_OUT/crashes" -type f ! -name 'README.txt' -print0 2>/dev/null | xargs -0 -r sha256sum > "$CRASH_OUT/sha256.txt" || true
echo "[fuzz] crashes copiés dans $CRASH_OUT ; attribution: /tmp/opencode/lava-attr-$TARGET.txt"
echo "[fuzz] nettoyage du conteneur"
