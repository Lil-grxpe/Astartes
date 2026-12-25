#!/usr/bin/env bash
# Récupère, extrait et compile le corpus LAVA-M (LAVA: Large-scale Automated
# Vulnerability Addition, Lincoln et al., 2016) pour le bench réel Jedi.
#
#   scripts/fetch-real-lava.sh --list
#   scripts/fetch-real-lava.sh --fetch
#   scripts/fetch-real-lava.sh --build
#
# Les données lourdes (tarball, sources, binaires, index de bugs, oracle) sont
# stockées hors dépôt Git dans .jedi-store/real-corpus/lava/. Seuls le
# manifeste et les seeds vivent dans bench/real/lava/.
#
# Source canonique : https://panda.moyix.net/~moyix/lava_corpus.tar.xz
# (le serveur historique ne répond plus ; un miroir Web Archive est utilisé
# en repli et la provenance réelle est écrite dans provenance.json).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

DEST_DIR="${LAVA_DEST_DIR:-$ROOT_DIR/.jedi-store/real-corpus/lava}"
MANIFEST_PATH="${LAVA_MANIFEST:-$ROOT_DIR/bench/real/lava/manifest.json}"
SEEDS_DIR="${LAVA_SEEDS_DIR:-$ROOT_DIR/bench/real/lava/seeds}"

SOURCE_URL="https://panda.moyix.net/~moyix/lava_corpus.tar.xz"
MIRROR_URL="https://web.archive.org/web/20221123013141id_/https://panda.moyix.net/~moyix/lava_corpus.tar.xz"
TARBALL="$DEST_DIR/lava_corpus.tar.xz"
SRC_DIR="$DEST_DIR/src"
BUILD_DIR="$DEST_DIR/build"
BUGS_DIR="$DEST_DIR/bugs"
ORACLE_DIR="$DEST_DIR/oracle"
PROVENANCE="$DEST_DIR/provenance.json"

TARGETS=(base64 md5sum uniq who)
JOBS="$(nproc 2>/dev/null || echo 2)"
ACTION=""
URL_OVERRIDE=""
FORCE=0
SELECTED_TARGETS=()
ASAN=0
BUILD_TIMEOUT="${LAVA_BUILD_TIMEOUT:-1800}"

log() { printf '[lava] %s\n' "$*" >&2; }
die() { printf '[lava] erreur: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<EOF
Usage: scripts/fetch-real-lava.sh <action> [options]

Actions:
  --list                     Liste les cibles LAVA-M et l'état local (sources, binaires, bugs).
  --fetch                    Télécharge et extrait lava_corpus.tar.xz dans $DEST_DIR.
  --build                    Compile les binaires LAVA-M, génère l'index des bugs, l'oracle,
                             les seeds et bench/real/lava/manifest.json.

Options:
  --target <nom>             Limite --build à une cible (répétable ; base64, md5sum, uniq, who).
  --jobs <n>                 Parallélisme make (défaut: $JOBS).
  --url <url>                URL alternative pour --fetch.
  --force                    Re-télécharge même si le tarball est présent.
  --asan                     Compile avec -fsanitize=address (si la chaîne le supporte).
  --dest <dir>               Racine des données (défaut: $DEST_DIR).
  --manifest <fichier>       Manifeste de sortie (défaut: $MANIFEST_PATH).
  --seeds <dir>              Dossier des seeds (défaut: $SEEDS_DIR).
  -h, --help                 Cette aide.
EOF
}

while (($#)); do
  case "$1" in
    --list|--fetch|--build) ACTION="${1#--}"; shift ;;
    --target) SELECTED_TARGETS+=("$2"); shift 2 ;;
    --jobs) JOBS="$2"; shift 2 ;;
    --url) URL_OVERRIDE="$2"; shift 2 ;;
    --force) FORCE=1; shift ;;
    --asan) ASAN=1; shift ;;
    --dest) DEST_DIR="$2"; TARBALL="$DEST_DIR/lava_corpus.tar.xz"; SRC_DIR="$DEST_DIR/src"; BUILD_DIR="$DEST_DIR/build"; BUGS_DIR="$DEST_DIR/bugs"; ORACLE_DIR="$DEST_DIR/oracle"; PROVENANCE="$DEST_DIR/provenance.json"; shift 2 ;;
    --manifest) MANIFEST_PATH="$2"; shift 2 ;;
    --seeds) SEEDS_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "option inconnue: $1 (voir --help)" ;;
  esac
done

[[ -n "$ACTION" ]] || { usage; exit 2; }

# Répertoire LAVA-M extrait (le tarball contient lava_corpus/LAVA-M/...).
lava_m_dir() {
  find "$SRC_DIR" -maxdepth 3 -type d -name 'LAVA-M' 2>/dev/null | head -1
}

targets_to_process() {
  if ((${#SELECTED_TARGETS[@]})); then
    printf '%s\n' "${SELECTED_TARGETS[@]}"
  else
    printf '%s\n' "${TARGETS[@]}"
  fi
}

do_list() {
  local lm; lm="$(lava_m_dir || true)"
  printf '%-8s %-26s %-10s %s\n' "CIBLE" "SOURCES" "BINAIRE" "BUGS VALIDÉS"
  local t src bin bugs
  for t in "${TARGETS[@]}"; do
    src="absent"; bin="absent"; bugs="?"
    if [[ -n "$lm" && -d "$lm/$t" ]]; then
      if [[ -d "$lm/$t/coreutils-8.24-lava-safe" ]]; then src="présent"; else src="incomplet"; fi
      [[ -f "$lm/$t/validated_bugs" ]] && bugs="$(grep -cve '^[[:space:]]*$' "$lm/$t/validated_bugs" || true)"
    fi
    [[ -x "$BUILD_DIR/$t" ]] && bin="présent"
    printf '%-8s %-26s %-10s %s\n' "$t" "$src" "$bin" "$bugs"
  done
  if [[ -n "$lm" ]]; then
    printf '\nCorpus extrait : %s\n' "$lm"
  else
    printf '\nCorpus non extrait (lancer --fetch). Données attendues dans %s\n' "$DEST_DIR"
  fi
  if [[ -f "$MANIFEST_PATH" ]]; then
    printf 'Manifeste : %s\n' "$MANIFEST_PATH"
  fi
}

do_fetch() {
  mkdir -p "$DEST_DIR"
  local url="${URL_OVERRIDE:-$SOURCE_URL}"
  local used_mirror=0
  if [[ $FORCE -eq 0 && -s "$TARBALL" ]]; then
    log "tarball déjà présent : $TARBALL (--force pour re-télécharger)"
  else
    rm -f "$TARBALL"
    log "téléchargement depuis $url"
    if ! curl -fL --connect-timeout 15 --max-time 1800 --retry 2 -o "$TARBALL.part" "$url"; then
      [[ -n "$URL_OVERRIDE" ]] && die "échec du téléchargement depuis $url"
      used_mirror=1
      url="$MIRROR_URL"
      log "source canonique inaccessible ; repli sur le miroir Web Archive"
      log "téléchargement depuis $url"
      curl -fL --connect-timeout 15 --max-time 1800 --retry 2 -o "$TARBALL.part" "$url" \
        || die "échec du téléchargement (canonique et miroir)"
    fi
    mv "$TARBALL.part" "$TARBALL"
  fi
  log "vérification de l'intégrité xz"
  xz -t "$TARBALL" || die "archive xz corrompue : $TARBALL"
  local sha size
  sha="$(sha256sum "$TARBALL" | cut -d' ' -f1)"
  size="$(stat -c%s "$TARBALL")"
  if [[ -d "$SRC_DIR" ]] && find "$SRC_DIR" -maxdepth 4 -type d -name 'LAVA-M' | grep -q .; then
    log "sources déjà extraites dans $SRC_DIR"
  else
    mkdir -p "$SRC_DIR"
    log "extraction dans $SRC_DIR"
    tar -xJf "$TARBALL" -C "$SRC_DIR"
  fi
  local lm; lm="$(lava_m_dir || true)"
  [[ -n "$lm" ]] || die "LAVA-M introuvable après extraction"
  # Provenance honnête : ce qui a réellement été téléchargé.
  local retrieved_at
  retrieved_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  python3 - "$PROVENANCE" "$url" "$SOURCE_URL" "$sha" "$size" "$retrieved_at" "$lm" <<'PY'
import json, sys
path, url, canonical, sha, size, when, lm = sys.argv[1:8]
data = {
    "corpus": "LAVA-M",
    "canonicalUrl": canonical,
    "retrievedFrom": url,
    "mirrorUsed": url != canonical,
    "sha256": sha,
    "bytes": int(size),
    "retrievedAt": when,
    "extractedLavaM": lm,
    "note": "Corpus LAVA-M publié par les auteurs (Lincoln et al., 2016). "
            "Le serveur panda.moyix.net ne répondait plus en 2026 ; repli Web Archive.",
}
with open(path, "w") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
PY
  log "provenance écrite dans $PROVENANCE"
  do_list
}

# Applique les rustines de compilation coreutils 8.24 sur glibc/gcc modernes.
prepare_coreutils() {
  local cu="$1"
  [[ -f "$cu/configure" ]] || die "configure absent dans $cu"
  if [[ -f "$cu/lib/stdio-impl.h" ]] && ! grep -q '_IO_IN_BACKUP' "$cu/lib/stdio-impl.h"; then
    grep -rl 'IO_ftrylockfile' "$cu/lib" 2>/dev/null | while read -r f; do
      sed -i 's/IO_ftrylockfile/IO_EOF_SEEN/' "$f"
    done
    printf '\n#define _IO_IN_BACKUP 0x100\n' >> "$cu/lib/stdio-impl.h"
    log "rustine glibc appliquée (_IO_IN_BACKUP) dans $(basename "$cu")"
  fi
  if [[ -f "$cu/lib/mountlist.c" ]] && ! grep -q 'sys/sysmacros.h' "$cu/lib/mountlist.c"; then
    sed -i '1i #include <sys/sysmacros.h>' "$cu/lib/mountlist.c"
  fi
  chmod +x "$cu/configure" 2>/dev/null || true
  [[ -f "$cu/build-aux/git-version-gen" ]] && chmod +x "$cu/build-aux/git-version-gen"
  # Horodatages : évite que make relance autoconf/automake/texinfo.
  # configure/config.hin doivent rester plus récents que configure.ac/aclocal.m4.
  find "$cu" \( -name 'Makefile.in' -o -name 'aclocal.m4' \) -exec touch {} +
  find "$cu" \( -name 'configure' -o -name 'config.hin' -o -name 'config.h.in' \) -exec touch {} +
}

# Comptes de bugs et index par cible.
# validated_bugs : une entrée par bug validé (id numérique).
# inputs/        : entrée déclenchante nommée via INPUT_PATTERN de validate.sh.
# backtraces/    : trace gdb par bug, d'où l'on extrait fichier:ligne + fonction.
write_bug_index() {
  local tool="$1" tdir="$2" cu="$3" binary="$4" progopt="$5" input_pattern="$6" clean_input="$7"
  mkdir -p "$BUGS_DIR" "$ORACLE_DIR/$tool"
  python3 - "$tool" "$tdir" "$cu" "$binary" "$BUGS_DIR/$tool.json" "$ORACLE_DIR/$tool" "$DEST_DIR" "$progopt" "$input_pattern" "$clean_input" <<'PY'
import json, os, re, shlex, sys

(tool, tdir, cu, binary, out_json, oracle_dir,
 dest_root, progopt, input_pattern, clean_input) = sys.argv[1:11]
validated = os.path.join(tdir, "validated_bugs")
bt_dir = os.path.join(tdir, "backtraces")

raw_ids = []
if os.path.isfile(validated):
    for line in open(validated, errors="replace"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        raw_ids.append(line.split()[0].rstrip(":"))

# validated.txt généré par validate.sh : "<id> <exit code>"
exit_codes = {}
vt = os.path.join(tdir, "validated.txt")
if os.path.isfile(vt):
    for line in open(vt, errors="replace"):
        parts = line.split()
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            exit_codes[parts[0]] = int(parts[1])

loc_re = re.compile(r'([A-Za-z0-9_./+-]+\.(?:c|h)):(\d+)')
fun_res = [re.compile(r'\bin\s+([A-Za-z0-9_$.]+)\s*\('),
           re.compile(r'^#\d+\s+(?:0x[0-9a-f]+ in )?([A-Za-z0-9_$.]+)\s*\(')]

def resolves(relpath):
    if os.path.isabs(relpath):
        return False
    return os.path.exists(os.path.join(cu, relpath))

def input_for(bug_id):
    if "%s" in input_pattern:
        return os.path.join(tdir, input_pattern % bug_id)
    p = os.path.join(tdir, input_pattern, bug_id)
    return p if os.path.exists(p) else os.path.join(tdir, "inputs", bug_id)

bugs = []
for i, bug_id in enumerate(raw_ids):
    bt = os.path.join(bt_dir, bug_id)
    if not os.path.isfile(bt):
        bt = None
    inp = input_for(bug_id)
    if not os.path.isfile(inp):
        inp = None

    file = line = func = trigger_id = None
    if bt:
        text = open(bt, errors="replace").read()
        m = re.search(r'Successfully triggered bug (\d+)', text)
        trigger_id = int(m.group(1)) if m else None
        for l in text.splitlines():
            lm = loc_re.search(l)
            if not lm or not resolves(lm.group(1)):
                continue
            file, line = lm.group(1), int(lm.group(2))
            for fr in fun_res:
                fm = fr.search(l)
                if fm:
                    func = fm.group(1)
                    break
            break

    trigger = None
    if inp:
        name = f"{i:04d}-{os.path.basename(inp)}"
        dst = os.path.join(oracle_dir, name)
        if not os.path.exists(dst):
            try:
                os.link(inp, dst)
            except OSError:
                import shutil; shutil.copy2(inp, dst)
        trigger = os.path.relpath(dst, dest_root)

    bugs.append({
        "id": bug_id,
        "ordinal": i,
        "file": file,
        "line": line,
        "function": func,
        "lavaTriggerId": trigger_id,
        "validatedExitCode": exit_codes.get(bug_id),
        "triggerInput": trigger,
        "backtraceFile": os.path.relpath(bt, tdir) if bt else None,
    })

index = {
    "target": tool,
    "binary": os.path.relpath(binary, dest_root),
    "sourceDir": os.path.relpath(tdir, dest_root),
    "runCommand": ["{binary}"] + shlex.split(progopt) + ["{input}"],
    "inputPattern": input_pattern,
    "cleanInput": clean_input,
    "bugCount": len(bugs),
    "attribution": "file:line = première frame projet résolue dans les backtraces gdb LAVA-M ; "
                   "lavaTriggerId = numéro imprimé par le binaire quand le bug se déclenche ; "
                   "triggerInput = entrée validée par LAVA pour ce bug.",
    "bugs": bugs,
}
os.makedirs(os.path.dirname(out_json), exist_ok=True)
with open(out_json, "w") as f:
    json.dump(index, f, indent=2)
    f.write("\n")
print(f"{tool}: {len(bugs)} bugs -> {out_json}")
PY
}

# Lit une variable (PROG, PROGOPT, INPUT_PATTERN, INPUT_CLEAN) de validate.sh.
meta_get() {
  local key="$1" f="$2"
  grep -m1 -E "^[[:space:]]*${key}=" "$f" | sed -E "s/^[[:space:]]*${key}=//; s/^\"//; s/\"[[:space:]]*$//"
}

# Copie 3 à 10 seeds réellement non déclenchants (vérifiés par exécution).
install_seeds() {
  local tool="$1" tdir="$2" binary="$3" progopt="$4" clean_input="$5"
  local out="$SEEDS_DIR/$tool"
  mkdir -p "$out"
  local -a cand=()
  [[ -n "$clean_input" && -f "$tdir/$clean_input" ]] && cand+=("$tdir/$clean_input")
  if [[ -d "$tdir/fuzzer_input" ]]; then
    while IFS= read -r f; do cand+=("$f"); done < <(find "$tdir/fuzzer_input" -maxdepth 1 -type f -size -64k | sort)
  fi
  # Dérivés bornés de l'entrée propre (troncatures) + entrées minimales.
  if [[ -n "$clean_input" && -f "$tdir/$clean_input" ]]; then
    local tmpd; tmpd="$(mktemp -d)"
    head -c 384 "$tdir/$clean_input" > "$tmpd/clean-head384"
    head -c 768 "$tdir/$clean_input" > "$tmpd/clean-head768"
    cand+=("$tmpd/clean-head384" "$tmpd/clean-head768")
    : > "$tmpd/empty"
    cand+=("$tmpd/empty")
    case "$tool" in
      base64)
        printf 'aGVsbG8gd29ybGQK\n' > "$tmpd/b64-hello"
        printf 'QUJDREVGR0g=\n' > "$tmpd/b64-abc"
        printf 'plain text, not base64!\n' > "$tmpd/text"
        cand+=("$tmpd/b64-hello" "$tmpd/b64-abc" "$tmpd/text") ;;
      md5sum)
        printf 'd41d8cd98f00b204e9800998ecf8427e  /dev/null\n' > "$tmpd/md5-null"
        printf '900150983cd24fb0d6963f7d28e17f72  /dev/null\n' > "$tmpd/md5-fixed"
        cand+=("$tmpd/md5-null" "$tmpd/md5-fixed") ;;
      uniq)
        printf 'alpha\nalpha\nbeta\ngamma\ngamma\n' > "$tmpd/sorted-lines"
        printf 'x\ny\nz\n' > "$tmpd/xyz"
        cand+=("$tmpd/sorted-lines" "$tmpd/xyz") ;;
      who)
        printf 'not a utmp file\n' > "$tmpd/text"
        cand+=("$tmpd/text") ;;
    esac
  fi

  local -a opts=()
  [[ -n "$progopt" ]] && read -r -a opts <<< "$progopt"
  local kept=0 i=0 cand_file rc base
  for cand_file in "${cand[@]}"; do
    [[ -f "$cand_file" ]] || continue
    ( cd "$tdir" && "$binary" "${opts[@]}" "$cand_file" ) >/dev/null 2>&1
    rc=$?
    if ((rc < 128)); then
      base="$(printf 'seed%02d-%s' "$kept" "$(basename "$cand_file")")"
      cp "$cand_file" "$out/$base"
      kept=$((kept + 1))
      ((kept >= 10)) && break
    fi
    i=$((i + 1))
  done
  rm -rf "${tmpd:-}" 2>/dev/null || true
  if ((kept < 3)); then
    log "$tool: seulement $kept seeds non déclenchants vérifiés"
  else
    log "$tool: $kept seeds non déclenchants dans $out"
  fi
}

build_target() {
  local tool="$1" lm="$2"
  local tdir="$lm/$tool"
  local cu
  cu="$(find "$tdir" -maxdepth 1 -type d -name 'coreutils-*-lava-safe' | head -1)"
  [[ -n "$cu" ]] || { log "$tool: sources coreutils introuvables, ignoré"; return 1; }
  [[ -f "$tdir/validate.sh" ]] || { log "$tool: validate.sh absent, ignoré"; return 1; }

  log "$tool: compilation ($(basename "$cu"))"
  prepare_coreutils "$cu"
  chmod +x "$tdir/validate.sh"
  # libacl-devel est absent de l'hôte : ACL désactivée pour ces 4 utilitaires
  # (aucun des quatre n'en dépend fonctionnellement). Changement tracé dans le manifeste.
  if grep -q 'LIBS="-lacl"' "$tdir/validate.sh"; then
    sed -i 's/LIBS="-lacl"/--disable-acl/' "$tdir/validate.sh"
    log "$tool: ACL désactivée dans validate.sh (libacl-devel absent)"
  fi
  local prog progopt input_pattern clean_input
  prog="$(meta_get PROG "$tdir/validate.sh")"
  progopt="$(meta_get PROGOPT "$tdir/validate.sh")"
  input_pattern="$(meta_get INPUT_PATTERN "$tdir/validate.sh")"
  clean_input="$(meta_get INPUT_CLEAN "$tdir/validate.sh")"
  [[ -n "$prog" ]] || prog="$tool"

  local cc="gcc" cflags="-O0 -g -std=gnu99 -fno-strict-aliasing -fcommon -Wno-error -Wno-implicit-function-declaration -Wno-int-conversion -Wno-incompatible-pointer-types"
  if [[ $ASAN -eq 1 ]]; then
    cflags="$cflags -fsanitize=address"
  fi
  local logfile="$DEST_DIR/build-$tool.log"
  ( cd "$tdir" && \
    CC="$cc" CFLAGS="$cflags" FORCE_UNSAFE_CONFIGURE=1 MAKEINFO=true MAKEFLAGS="-j$JOBS" \
    timeout "$BUILD_TIMEOUT" ./validate.sh ) >"$logfile" 2>&1 || {
      log "$tool: échec de validate.sh (voir $logfile, tail:)"; tail -n 15 "$logfile" >&2; return 1
    }
  tail -n 3 "$logfile" | sed 's/^/  /' >&2

  local bin
  bin="$(find "$cu" -type f -path '*/lava-install/bin/*' -name "$tool" | head -1)"
  [[ -n "$bin" ]] || bin="$(find "$cu" -type f -name "$tool" -perm -u+x | head -1)"
  [[ -n "$bin" ]] || { log "$tool: binaire compilé introuvable"; return 1; }
  mkdir -p "$BUILD_DIR"
  cp "$bin" "$BUILD_DIR/$tool"
  chmod +x "$BUILD_DIR/$tool"
  log "$tool: binaire -> $BUILD_DIR/$tool"
  write_bug_index "$tool" "$tdir" "$cu" "$BUILD_DIR/$tool" "$progopt" "$input_pattern" "$clean_input"
  install_seeds "$tool" "$tdir" "$BUILD_DIR/$tool" "$progopt" "$clean_input"
}

write_manifest() {
  local lm="$1"
  mkdir -p "$(dirname "$MANIFEST_PATH")"
  python3 - "$ROOT_DIR" "$MANIFEST_PATH" "$DEST_DIR" "$lm" "$SOURCE_URL" "$PROVENANCE" "${TARGETS[@]}" <<'PY'
import json, os, sys
root, manifest, dest, lm, source_url, prov = sys.argv[1:7]
tools = sys.argv[7:]
rel = lambda p: os.path.relpath(p, root) if p.startswith(root) else p

prov_data = {}
if os.path.isfile(prov):
    prov_data = json.load(open(prov))

run = {
    "base64": ["{binary}", "-d", "{input}"],
    "md5sum": ["{binary}", "-c", "{input}"],
    "uniq":   ["{binary}", "{input}"],
    "who":    ["{binary}", "{input}"],
}
notes = {
    "base64": "GNU coreutils 8.24 + bugs injectés LAVA-M ; décodage base64 (-d) sur fichier. "
              "Compilé 64 bits avec gcc moderne, ACL désactivée (libacl-devel absent).",
    "md5sum": "GNU coreutils 8.24 + bugs injectés LAVA-M ; vérification de sommes MD5 (-c). "
              "Compilé 64 bits avec gcc moderne, ACL désactivée (libacl-devel absent).",
    "uniq":   "GNU coreutils 8.24 + bugs injectés LAVA-M ; filtrage de lignes adjacentes. "
              "Compilé 64 bits avec gcc moderne, ACL désactivée (libacl-devel absent).",
    "who":    "GNU coreutils 8.24 + bugs injectés LAVA-M ; who lit un fichier utmp passé en argument. "
              "Compilé 64 bits avec gcc moderne, ACL désactivée (libacl-devel absent).",
}
targets = []
for t in tools:
    idx = os.path.join(dest, "bugs", t + ".json")
    bugs = None
    if os.path.isfile(idx):
        bugs = json.load(open(idx))["bugCount"]
        run[t] = json.load(open(idx)).get("runCommand", run[t])
    binpath = os.path.join(dest, "build", t)
    if not os.path.isfile(binpath):
        continue
    targets.append({
        "id": f"lava-m/{t}",
        "binary": rel(binpath),
        "runCommand": run[t],
        "inputMode": "file-arg",
        "seedDir": f"seeds/{t}/",
        "bugType": "multiple-injected",
        "expectedVulnerable": True,
        "groundTruthBugs": bugs,
        "bugIndex": rel(idx),
        "oracleDir": rel(os.path.join(dest, "oracle", t)),
        "notes": notes[t],
    })

data = {
    "family": "lava-m",
    "platform": "linux",
    "sourceUrl": source_url,
    "version": "LAVA-M (lava_corpus, coreutils-8.24-lava-safe)",
    "license": "GPL-2.0 (outillage LAVA, MIT Lincoln Laboratory) ; sources GNU coreutils 8.24 dérivées sous GPL-3.0-or-later",
    "generatedBy": "scripts/fetch-real-lava.sh",
    "retrievedFrom": prov_data.get("retrievedFrom"),
    "corpusSha256": prov_data.get("sha256"),
    "targets": targets,
}
with open(manifest, "w") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
print(f"manifeste: {manifest} ({len(targets)} cibles)")
PY
}

do_build() {
  local lm; lm="$(lava_m_dir || true)"
  [[ -n "$lm" ]] || die "corpus absenta : lancer --fetch d'abord"
  mkdir -p "$BUILD_DIR" "$BUGS_DIR"
  local failures=0
  local t
  while IFS= read -r t; do
    [[ -d "$lm/$t" ]] || { log "cible inconnue: $t"; failures=$((failures + 1)); continue; }
    build_target "$t" "$lm" || failures=$((failures + 1))
  done < <(targets_to_process)
  write_manifest "$lm"
  if ((failures)); then
    log "$failures cible(s) en échec"
    return 1
  fi
  log "build terminé"
}

case "$ACTION" in
  list) do_list ;;
  fetch) do_fetch ;;
  build) do_build ;;
esac
