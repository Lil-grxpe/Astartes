#!/usr/bin/env bash
# Juliet C/C++ 1.3 (NIST SARD) : téléchargement, extraction et constitution d'un
# corpus de binaires de test étiquetés (bad = vulnérable, good = corrigé).
#
# Source officielle : https://samate.nist.gov/SARD/test-suites/112
# Licence : domaine public aux États-Unis (17 USC 105) ; CC0-1.0 pour les
# éventuels droits étrangers. Voir C/doc/ dans l'archive.
#
# Les sources et binaires sont stockés HORS dépôt Git dans
# .jedi-store/real-corpus/juliet/ ; seul le manifeste (bench/real/juliet/) est
# versionnable. Aucun binaire n'est committé.
#
# Usage :
#   scripts/fetch-real-juliet.sh --list
#   scripts/fetch-real-juliet.sh --fetch
#   scripts/fetch-real-juliet.sh --build [--limit N] [--cwe 121,122,...] [--timeout S]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
STORE_DIR="$ROOT_DIR/.jedi-store/real-corpus/juliet"
SRC_DIR="$STORE_DIR/src"
BUILD_DIR="$STORE_DIR/build"
MANIFEST_DIR="$ROOT_DIR/bench/real/juliet"
MANIFEST="$MANIFEST_DIR/manifest.json"

JULIET_URL="${JULIET_URL:-https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3.zip}"
JULIET_SHA256="${JULIET_SHA256:-ada9d7e1c323d283446df3f55bdee0d00bda1fed786785fe98764d58688f38eb}"
DEFAULT_CWES="121,122,126,190,415,416,134,476,401"
DEFAULT_LIMIT=400

usage() {
  cat <<EOF
Juliet C/C++ 1.3 (NIST SARD) - corpus de test étiqueté pour Jedi

Usage: $(basename "$0") <commande> [options]

Commandes:
  --list                    Liste les classes CWE disponibles dans les sources
                            extraites (compte les cas candidats par CWE).
  --fetch                   Télécharge l'archive officielle, vérifie son sha256
                            puis l'extrait dans .jedi-store/real-corpus/juliet/src/.
  --build [options]         Compile des cas en binaires bad/good avec gcc+ASan,
                            les exécute pour valider l'étiquette, écrit l'index
                            JSONL et le manifeste bench/real/juliet/manifest.json.
      --limit N             Plafond total de binaires indexés (défaut: $DEFAULT_LIMIT,
                            soit N/2 paires bad/good). Les entrées déjà indexées
                            comptent et ne sont pas recompilées.
      --cwe LIST            Liste CWE séparés par des virgules (défaut: $DEFAULT_CWES).
                            CWE 125 (OOB read) est aliasé vers CWE126, seul
                            équivalent présent dans la suite C de Juliet 1.3.
      --timeout S           Délai d'exécution par binaire, en secondes (défaut: 10).

Variables d'environnement: JULIET_URL, JULIET_SHA256 (miroir/contrôle d'intégrité).

Exemples:
  $(basename "$0") --fetch
  $(basename "$0") --build --limit 200
  $(basename "$0") --build --cwe 121,122,126 --limit 120
EOF
}

require_source() {
  if [[ ! -f "$SRC_DIR/C/testcasesupport/std_testcase.h" ]]; then
    echo "[juliet] Sources absentes: $SRC_DIR" >&2
    echo "[juliet] Lance d'abord: $(basename "$0") --fetch" >&2
    exit 1
  fi
}

cmd_fetch() {
  mkdir -p "$STORE_DIR/download"
  local zip="$STORE_DIR/download/juliet-c-cpp-1.3.zip"
  if [[ -f "$zip" ]] && printf '%s  %s\n' "$JULIET_SHA256" "$zip" | sha256sum -c --status - 2>/dev/null; then
    echo "[fetch] Archive déjà présente et intègre: $zip"
  else
    echo "[fetch] Téléchargement: $JULIET_URL"
    curl -L --fail --retry 3 -o "$zip.part" "$JULIET_URL"
    mv "$zip.part" "$zip"
  fi
  echo "[fetch] Vérification sha256 (attendu: $JULIET_SHA256)"
  printf '%s  %s\n' "$JULIET_SHA256" "$zip" | sha256sum -c -
  mkdir -p "$SRC_DIR"
  if [[ -f "$SRC_DIR/C/testcasesupport/std_testcase.h" ]]; then
    echo "[fetch] Sources déjà extraites: $SRC_DIR"
  else
    echo "[fetch] Extraction vers $SRC_DIR ..."
    ( cd "$SRC_DIR" && unzip -q -o "$zip" )
  fi
  echo "[fetch] Prêt. Version: $(head -3 "$SRC_DIR/C/doc/changelog_Juliet_C_Cpp.txt" 2>/dev/null | tail -1 || echo '1.3')"
}

cmd_list() {
  local tc="$SRC_DIR/C/testcases"
  echo "Juliet C/C++ 1.3 - NIST SARD (domaine public / CC0-1.0)"
  echo "Archive : $STORE_DIR/download/juliet-c-cpp-1.3.zip"
  if [[ ! -d "$tc" ]]; then
    echo "Sources absentes: $SRC_DIR (lancer: $(basename "$0") --fetch)" >&2
    exit 1
  fi
  local total_c total_dirs
  total_c=$(find "$tc" -type f -name '*.c' | wc -l)
  total_dirs=$(find "$tc" -mindepth 1 -maxdepth 1 -type d | wc -l)
  echo "Sources : $SRC_DIR"
  echo "Suite   : $total_c fichiers .c, $total_dirs classes CWE (C et C++ inclus dans l'archive)"
  echo
  printf '%-5s %-46s %7s %10s\n' "CWE" "Dossier Juliet" ".c" "candidats"
  local n dir cnt
  for n in 121 122 126 190 415 416 134 476 401; do
    dir=$(find "$tc" -mindepth 1 -maxdepth 1 -type d -name "CWE${n}_*" | sort | head -1)
    [[ -z "$dir" ]] && continue
    cnt=$(find "$dir" -type f -name '*.c' \
          | grep -E '_(0[1-9]|1[0-8]|21|22|3[1-4])\.c$' \
          | grep -v -e connect_socket -e listen_socket \
          | xargs -r grep -l 'int main' 2>/dev/null | wc -l)
    printf '%-5s %-46s %7s %10s\n' "$n" "$(basename "$dir")" \
      "$(find "$dir" -type f -name '*.c' | wc -l)" "$cnt"
  done
  echo
  echo "Sélection par défaut : $DEFAULT_CWES"
  echo "Variantes de flux admises : _01.._18, _21, _22, _31.._34 (cas mono-fichier)."
  echo "Cas écartés de la sélection : sources connect_socket/listen_socket (pair réseau requis)."
  echo "Note : CWE125 (OOB read) n'existe pas dans la suite C ; alias vers CWE126_Buffer_Overread."
}

cmd_build() {
  require_source
  mkdir -p "$BUILD_DIR"
  JULIET_ROOT="$ROOT_DIR" \
  JULIET_SRC="$SRC_DIR" \
  JULIET_BUILD="$BUILD_DIR" \
  JULIET_MANIFEST="$MANIFEST" \
  JULIET_URL="$JULIET_URL" \
  JULIET_DEFAULT_CWES="$DEFAULT_CWES" \
  JULIET_DEFAULT_LIMIT="$DEFAULT_LIMIT" \
  python3 - "$@" <<'PY'
import hashlib
import json
import os
import re
import subprocess
import sys
import time

ROOT = os.environ["JULIET_ROOT"]
SRC = os.environ["JULIET_SRC"]
BUILD = os.environ["JULIET_BUILD"]
MANIFEST = os.environ["JULIET_MANIFEST"]
SOURCE_URL = os.environ["JULIET_URL"]
DEFAULT_CWES = os.environ["JULIET_DEFAULT_CWES"]
DEFAULT_LIMIT = int(os.environ["JULIET_DEFAULT_LIMIT"])

SUPPORT = os.path.join(SRC, "C", "testcasesupport")
TESTCASES = os.path.join(SRC, "C", "testcases")
INDEX = os.path.join(BUILD, "index.jsonl")
BIN_DIR = os.path.join(BUILD, "bin")
LOG_DIR = os.path.join(BUILD, "logs")
RUN_DIR = os.path.join(BUILD, "runs")
INPUT_DIR = os.path.join(BUILD, "inputs")

# Entrées fixes (inputMode "fixed") : un bad est validé si AU MOINS UNE entrée
# produit un signal ; un good doit rester propre sur TOUTES les entrées.
# - long : chaîne longue (fgets/gets/scanf %s, copies)
# - int  : grand entier puis chaîne longue (fscanf %d, fgets+atoi, index)
# - fmt  : spécificateurs de format (CWE134 : données passées à printf)
INPUT_SPECS = [
    ("stdin_long.txt", "A" * 4096 + "\n"),
    ("stdin_int.txt", "2147483647 " + "A" * 4096 + "\n"),
    ("stdin_fmt.txt", "%n%n%n%n%s%s%s%s%s%s\n"),
    ("stdin_byte.txt", "\x7f" * 64 + "\n"),
]

VARIANT_RE = re.compile(r"_(0[1-9]|1[0-8]|21|22|3[1-4])\.c$")
VARIANT_ORDER = [f"{i:02d}" for i in range(1, 19)] + ["21", "22", "31", "32", "33", "34"]
SKIP_TOKENS = ("connect_socket", "listen_socket")


def fail(msg):
    print(f"[juliet] {msg}", file=sys.stderr)
    sys.exit(1)


def parse_args(argv):
    limit = DEFAULT_LIMIT
    cwes = [c.strip() for c in DEFAULT_CWES.split(",") if c.strip()]
    timeout = 10
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--limit":
            i += 1
            if i >= len(argv):
                fail("--limit exige une valeur")
            try:
                limit = int(argv[i])
            except ValueError:
                fail(f"--limit invalide: {argv[i]}")
            if limit < 2:
                fail("--limit doit valoir au moins 2 (une paire bad/good)")
        elif a == "--cwe":
            i += 1
            if i >= len(argv):
                fail("--cwe exige une liste, ex: 121,122,126")
            cwes = [c.strip() for c in argv[i].split(",") if c.strip()]
        elif a == "--timeout":
            i += 1
            try:
                timeout = int(argv[i])
            except (ValueError, IndexError):
                fail("--timeout exige un entier (secondes)")
            if timeout < 1:
                fail("--timeout doit être >= 1")
        elif a in ("-h", "--help"):
            print(__doc__ or "voir --help du script")
            sys.exit(0)
        else:
            fail(f"option inconnue pour --build: {a}")
        i += 1
    return limit, cwes, timeout


def cwe_dirs_for(num):
    """Dossiers Juliet pour un numéro CWE. 125 est aliasé vers CWE126 (suite C)."""
    if not os.path.isdir(TESTCASES):
        return []
    prefix = f"CWE{num}_"
    dirs = sorted(d for d in os.listdir(TESTCASES)
                  if d.startswith(prefix) and os.path.isdir(os.path.join(TESTCASES, d)))
    if not dirs and num == 125:
        dirs = sorted(d for d in os.listdir(TESTCASES)
                      if d.startswith("CWE126_") and os.path.isdir(os.path.join(TESTCASES, d)))
    return dirs


def cwe_num_of(dirname):
    m = re.match(r"CWE(\d+)_", dirname)
    return int(m.group(1)) if m else 0


def find_candidates(cwe_dir):
    base = os.path.join(TESTCASES, cwe_dir)
    out = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames.sort()
        for fn in sorted(filenames):
            if not VARIANT_RE.search(fn):
                continue
            if any(tok in fn for tok in SKIP_TOKENS):
                continue
            path = os.path.join(dirpath, fn)
            try:
                with open(path, "rb") as fh:
                    if b"int main" not in fh.read():
                        continue
            except OSError:
                continue
            out.append(path)
    return out


def combo_key(f):
    """Clé stable : dossier, puis hash du combo source/sink (diversité des types
    au lieu de l'ordre alphabétique qui regroupe char_*, int_*, ...)."""
    name = os.path.basename(f)
    m = VARIANT_RE.search(name)
    stem = name[:m.start()] if m else name
    return (os.path.dirname(f), hashlib.sha1(stem.encode()).hexdigest(), name)


def roundrobin_by_dir(files):
    groups = {}
    for f in sorted(files, key=combo_key):
        groups.setdefault(os.path.dirname(f), []).append(f)
    dirs = sorted(groups)
    seq = []
    while True:
        progressed = False
        for d in dirs:
            if groups[d]:
                seq.append(groups[d].pop(0))
                progressed = True
        if not progressed:
            break
    return seq


def stratified(files):
    """Round-robin sur les variantes de flux (rotation diagonale pour varier les
    sources/sinks), puis sur les sous-dossiers sNN à l'intérieur de chaque variante."""
    by_var = {}
    for f in files:
        m = VARIANT_RE.search(os.path.basename(f))
        if m:
            by_var.setdefault(m.group(1), []).append(f)
    queues = {}
    for j, v in enumerate(VARIANT_ORDER):
        if v not in by_var:
            continue
        q = roundrobin_by_dir(by_var[v])
        # Rotation diagonale : la variante j démarre sur un combo source/sink
        # différent, sinon toutes les variantes commencent par le même combo.
        if q:
            off = j % len(q)
            q = q[off:] + q[:off]
        queues[v] = q
    seq = []
    while any(queues.values()):
        for v in VARIANT_ORDER:
            q = queues.get(v)
            if q:
                seq.append(q.pop(0))
    return seq


def interleave(seqs):
    seqs = [list(s) for s in seqs]
    merged = []
    while any(seqs):
        for s in seqs:
            if s:
                merged.append(s.pop(0))
    return merged


def sanitizer_flags(cwe_num):
    # CWE190/191 : ASan seul n'observe pas le débordement d'entier -> UBSan en plus.
    if cwe_num in (190, 191):
        return ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    return ["-fsanitize=address"]


def compile_case(src, out, variant, cwe_num, log_path):
    omit = "OMITGOOD" if variant == "bad" else "OMITBAD"
    # -O0 : à -O1 le compilateur élimine certaines UB (double free, UAF) et
    # l'oracle ASan ne les voit plus. -O0 garde le comportement du code source.
    cmd = ["gcc", "-DINCLUDEMAIN", f"-D{omit}", "-I", SUPPORT,
           *sanitizer_flags(cwe_num), "-fno-omit-frame-pointer", "-g", "-O0",
           "-o", out, src,
           os.path.join(SUPPORT, "io.c"),
           os.path.join(SUPPORT, "std_thread.c"),
           "-pthread", "-lm"]
    os.makedirs(os.path.dirname(out), exist_ok=True)
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    with open(log_path, "wb") as log:
        p = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT)
    return p.returncode


def run_case(binary, cwe_num, timeout, log_path, stdin_path):
    run_dir = os.path.join(RUN_DIR, re.sub(r"[^A-Za-z0-9_.-]+", "_",
                                          os.path.relpath(binary, BIN_DIR)))
    os.makedirs(run_dir, exist_ok=True)
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    env = dict(os.environ)
    # Le fuite mémoire n'est l'oracle que pour CWE401 ; ailleurs on l'ignore pour
    # ne pas valider un cas pour une raison étrangère à la classe testée.
    env["ASAN_OPTIONS"] = "detect_leaks=%d" % (1 if cwe_num == 401 else 0)
    env["UBSAN_OPTIONS"] = "print_stacktrace=0"
    try:
        with open(stdin_path, "rb") as fin, open(log_path, "wb") as log:
            p = subprocess.run([binary], stdin=fin, cwd=run_dir, env=env,
                               stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
        rc = p.returncode
        timed_out = False
    except subprocess.TimeoutExpired:
        rc = None
        timed_out = True
    text = ""
    if os.path.exists(log_path):
        with open(log_path, "rb") as fh:
            text = fh.read().decode("utf-8", "replace")
    m = re.search(r"AddressSanitizer: ([\w-]+)", text)
    sanitizer = m.group(1) if m else None
    if sanitizer is None and "LeakSanitizer" in text:
        sanitizer = "leak"
    mu = re.search(r"runtime error: ([^\n]+)", text)
    ubsan = mu.group(1).strip() if mu else None
    signal = -rc if (rc is not None and rc < 0) else None
    return {"timeout": timed_out, "exitCode": rc, "signal": signal,
            "sanitizer": sanitizer, "ubsan": ubsan}


def rel(path):
    return os.path.relpath(path, ROOT)


def has_signal(run):
    return bool(run["sanitizer"] or run["ubsan"] or run["signal"] is not None)


def observed_summary(variant, runs):
    if not runs:
        return "non exécuté"
    for r in runs:
        if has_signal(r):
            what = (f"AddressSanitizer: {r['sanitizer']}" if r["sanitizer"]
                    else f"UBSan: {r['ubsan']}" if r["ubsan"]
                    else f"signal {r['signal']}")
            return f"{what} (exit {r['exitCode']}) via {r['input']}"
    r = runs[-1]
    if r["timeout"]:
        return "timeout"
    return f"sortie propre (exit {r['exitCode']})"


def classify(variant, runs):
    """Retourne (status, reason). L'étiquette de vérité terrain n'est jamais modifiée."""
    if not runs:
        return "excluded", "compile-error"
    if variant == "bad":
        if any(has_signal(r) for r in runs):
            return "validated", None
        if all(r["timeout"] for r in runs):
            return "excluded", "timeout"
        codes = ",".join(str(r["exitCode"]) for r in runs)
        return "excluded", f"aucun-signal-asan-ubsan-segv (exit {codes})"
    # good : doit sortir sans crash sur toutes les entrées (exit 0 ou erreur
    # fonctionnelle acceptée, mais aucun signal ASan/UBSan/SEGV)
    for r in runs:
        if r["timeout"]:
            return "excluded", "timeout"
        if r["sanitizer"]:
            return "excluded", f"asan-inattendu-{r['sanitizer']}"
        if r["ubsan"]:
            return "excluded", "ubsan-inattendu"
        if r["signal"] is not None:
            return "excluded", f"crash-inattendu-signal-{r['signal']}"
    return "validated", None


def load_index():
    entries = {}
    if os.path.exists(INDEX):
        with open(INDEX, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    e = json.loads(line)
                except json.JSONDecodeError:
                    continue
                entries[e["id"]] = e
    return entries


def append_index(entry):
    with open(INDEX, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


def write_manifest(entries):
    targets = []
    for e in sorted(entries.values(), key=lambda x: x["id"]):
        if e["status"] != "validated":
            continue
        obs = observed_summary(e["variant"], e["runs"])
        targets.append({
            "id": e["id"],
            "binary": e["binary"],
            "runCommand": ["{binary}"],
            "inputMode": "fixed",
            "expectedVulnerable": e["expectedVulnerable"],
            "cwe": e["cwe"],
            "seedDir": None,
            "oracleDir": None,
            "notes": obs,
        })
    manifest = {
        "family": "juliet-sard",
        "platform": "linux",
        "sourceUrl": SOURCE_URL,
        "version": "1.3",
        "license": "NIST SARD (public domain / CC0-1.0)",
        "generatedBy": "scripts/fetch-real-juliet.sh",
        "targets": targets,
    }
    os.makedirs(os.path.dirname(MANIFEST), exist_ok=True)
    tmp = MANIFEST + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp, MANIFEST)
    return len(targets)


def print_summary(entries, limit):
    by_cwe = {}
    reasons = {}
    for e in entries.values():
        s = by_cwe.setdefault(e["cwe"], {"bad": 0, "good": 0, "ebad": 0, "egood": 0})
        if e["status"] == "validated":
            s[e["variant"]] += 1
        else:
            s["e" + e["variant"]] += 1
            reasons[e["reason"]] = reasons.get(e["reason"], 0) + 1
    print()
    print("=== Résumé Juliet (corpus indexé) ===")
    print(f"{'CWE':8} {'validés bad':>12} {'validés good':>13} {'exclus bad':>11} {'exclus good':>12}")
    tot = {"bad": 0, "good": 0, "ebad": 0, "egood": 0}
    for cwe in sorted(by_cwe, key=lambda c: int(c.split('-')[1])):
        s = by_cwe[cwe]
        print(f"{cwe:8} {s['bad']:>12} {s['good']:>13} {s['ebad']:>11} {s['egood']:>12}")
        for k in tot:
            tot[k] += s[k]
    print(f"{'TOTAL':8} {tot['bad']:>12} {tot['good']:>13} {tot['ebad']:>11} {tot['egood']:>12}")
    print(f"Total indexé: {len(entries)} binaires (plafond de cette exécution: {limit})")
    if reasons:
        print("Raisons d'exclusion:")
        for r, n in sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0])):
            print(f"  - {r}: {n}")
    print(f"Index JSONL : {rel(INDEX)}")
    print(f"Manifeste   : {rel(MANIFEST)}")


def main():
    limit, cwe_nums, timeout = parse_args(sys.argv[1:])
    os.makedirs(BIN_DIR, exist_ok=True)
    os.makedirs(LOG_DIR, exist_ok=True)
    os.makedirs(RUN_DIR, exist_ok=True)
    os.makedirs(INPUT_DIR, exist_ok=True)
    for input_name, content in INPUT_SPECS:
        path = os.path.join(INPUT_DIR, input_name)
        if not os.path.exists(path):
            with open(path, "w", encoding="ascii") as fh:
                fh.write(content)

    # Résolution des dossiers CWE (dédoublonnage, alias 125 -> 126).
    dirs = []
    seen = set()
    aliases = []
    for n in cwe_nums:
        found = cwe_dirs_for(int(n))
        if not found:
            print(f"[juliet] CWE {n}: aucun dossier dans la suite C, ignoré", file=sys.stderr)
            continue
        for d in found:
            if d not in seen:
                seen.add(d)
                dirs.append(d)
                if int(n) == 125 and d.startswith("CWE126_"):
                    aliases.append(f"CWE-125 demandé -> {d} (équivalent OOB read)")
    if not dirs:
        fail("Aucun dossier CWE sélectionné n'existe dans les sources.")

    # Séquence déterministe et stratifiée : round-robin CWE -> variante -> sNN.
    seqs = [stratified(find_candidates(d)) for d in dirs]
    sources = interleave(seqs)
    print(f"[juliet] {len(sources)} sources candidates retenues pour la sélection "
          f"({', '.join(d.split('_')[0] for d in dirs)})")
    for a in aliases:
        print(f"[juliet] note: {a}")

    existing = load_index()
    built = 0
    slot = 0
    started = time.time()
    for src in sources:
        if slot >= limit:
            break
        # src = .../testcases/<cwe_dir>/sNN/<fichier>.c
        cwe_dir = src.split(os.sep + "testcases" + os.sep, 1)[1].split(os.sep)[0]
        sdir = os.path.dirname(src).split(os.sep)[-1]
        stem = os.path.splitext(os.path.basename(src))[0]
        cwe_num = cwe_num_of(cwe_dir)
        id_base = f"{cwe_dir}/{sdir}/{stem}"
        for variant in ("bad", "good"):
            if slot >= limit:
                break
            slot += 1
            tid = f"{id_base}/{variant}"
            if tid in existing:
                continue
            out = os.path.join(BIN_DIR, cwe_dir, sdir, f"{stem}_{variant}")
            clog = os.path.join(LOG_DIR, cwe_dir, sdir, f"{stem}_{variant}.compile.log")
            rc = compile_case(src, out, variant, cwe_num, clog)
            runs = []
            if rc == 0:
                # Certains variants (_11, _12, ...) utilisent
                # globalReturnsTrueOrFalse() = rand()%2 : le chemin bad n'est pris
                # qu'une fois sur deux. On retente alors, en changeant de seconde
                # (main fait srand(time(NULL))), sinon le tirage est identique.
                rand_based = False
                try:
                    with open(src, "rb") as fh:
                        rand_based = b"globalReturnsTrueOrFalse" in fh.read()
                except OSError:
                    pass
                max_attempts = 3 if (variant == "bad" and rand_based) else 1
                for input_name, _ in INPUT_SPECS:
                    rlog = os.path.join(LOG_DIR, cwe_dir, sdir,
                                        f"{stem}_{variant}.{input_name}.run.log")
                    r = None
                    attempt = 0
                    while attempt < max_attempts:
                        attempt += 1
                        r = run_case(out, cwe_num, timeout, rlog,
                                     os.path.join(INPUT_DIR, input_name))
                        if variant == "bad" and has_signal(r):
                            break
                        if attempt < max_attempts:
                            time.sleep(1.1)
                    r["input"] = input_name
                    r["attempts"] = attempt
                    r["log"] = rel(rlog)
                    runs.append(r)
                    if variant == "bad" and has_signal(r):
                        break
            status, reason = classify(variant, runs)
            trigger = None
            if variant == "bad" and status == "validated":
                trigger = next(r["input"] for r in runs if has_signal(r))
            entry = {
                "id": tid,
                "cwe": f"CWE-{cwe_num}",
                "cweDir": cwe_dir,
                "variant": variant,
                "expectedVulnerable": variant == "bad",
                "source": rel(src),
                "binary": rel(out),
                "inputMode": "fixed",
                "inputs": [rel(os.path.join(INPUT_DIR, n)) for n, _ in INPUT_SPECS],
                "compile": {"ok": rc == 0, "log": rel(clog)},
                "runs": [
                    {
                        "input": r["input"],
                        "attempts": r.get("attempts", 1),
                        "exitCode": r["exitCode"],
                        "signal": r["signal"],
                        "sanitizer": r["sanitizer"],
                        "ubsan": r["ubsan"],
                        "timeout": r["timeout"],
                        "log": r["log"],
                    } for r in runs
                ],
                "triggerInput": trigger,
                "status": status,
                "reason": reason,
            }
            append_index(entry)
            existing[tid] = entry
            built += 1
            obs = observed_summary(variant, runs)
            print(f"[{cwe_num}] {tid} -> {status}"
                  + (f" ({obs})" if status == "validated" else f" (exclu: {reason})"))

    n_targets = write_manifest(existing)
    print_summary(existing, limit)
    print(f"Nouveaux binaires construits cette exécution: {built} en {time.time()-started:.0f}s")
    print(f"Cibles validées dans le manifeste: {n_targets}")


main()
PY
}

case "${1:-}" in
  --fetch) shift; cmd_fetch "$@" ;;
  --list) shift; cmd_list "$@" ;;
  --build) shift; cmd_build "$@" ;;
  -h|--help|"") usage ;;
  *) echo "Commande inconnue: $1" >&2; usage; exit 2 ;;
esac
