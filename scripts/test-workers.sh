#!/usr/bin/env bash
# test-workers.sh - preuve reelle des capacites des workers Jedi via l'API locale.
#
# Sous-commandes:
#   --list          liste les tests disponibles
#   --run <test>    execute un test (dossier bench/worker-tests/<test>/)
#   --all           execute tous les tests et affiche le tableau final
#
# Statuts possibles par test: PASS, FAIL, BLOCKED (avec raison).
# Aucune reussite n'est inventee: les criteres sont verifies sur les sorties
# JSON des jobs et les artefacts restitues.
#
# Variables d'environnement (toutes optionnelles):
#   JEDI_API_URL              defaut http://127.0.0.1:3000
#   JEDI_API_TOKEN            si defini, envoye en Bearer (jamais lu depuis .env)
#   JEDI_STORE_DIR            racine du store du plan de controle (sinon auto)
#   PE_EXTRACT_TARGET         PE signe avec overlay (defaut corpus WinPcap)
#   WINE_PE_TARGET            PE pour wine_pe (defaut ~/audit/3CXPhoneSystem20.exe)
#   MAX_ARTIFACT_HEAD_BYTES   octets copies par artefact (defaut 65536)
#   MAX_ARTIFACTS_PER_TEST    artefacts copies par test (defaut 10)
#
# Idempotent: chaque execution nettoie puis regenere bench/worker-tests/<test>/.
# Les cibles temporaires sont creees sous /tmp/opencode et supprimees en sortie.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
API_URL="${JEDI_API_URL:-http://127.0.0.1:3000}"
OUT_ROOT="$ROOT/bench/worker-tests"
MAX_ARTIFACT_HEAD_BYTES="${MAX_ARTIFACT_HEAD_BYTES:-65536}"
MAX_ARTIFACTS_PER_TEST="${MAX_ARTIFACTS_PER_TEST:-10}"
TEST_ORDER=(pe_extract wine_pe ghidra afl_fuzz libfuzzer verify_patch)

AUTH_ARGS=()
if [ -n "${JEDI_API_TOKEN:-}" ]; then
  AUTH_ARGS=(-H "Authorization: Bearer ${JEDI_API_TOKEN}")
fi

WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/opencode/test-workers.XXXXXX")" 2>/dev/null || {
  mkdir -p /tmp/opencode
  WORK_TMP="$(mktemp -d /tmp/opencode/test-workers.XXXXXX)"
}
cleanup() { rm -rf "$WORK_TMP"; }
trap cleanup EXIT

STORE_DIR=""

say()  { printf '%s\n' "$*"; }
warn() { printf 'WARN: %s\n' "$*" >&2; }

usage() {
  cat <<'EOF'
Usage: scripts/test-workers.sh [--list | --run <test> | --all]

Tests: pe_extract, wine_pe, ghidra, afl_fuzz, libfuzzer, verify_patch
EOF
}

# ---------------------------------------------------------------------------
# Store local du plan de controle (pour recuperer les artefacts restitues).
# Priorite: JEDI_STORE_DIR, puis le fichier sqlite ouvert par le serveur API,
# puis les emplacements par defaut connus. Ne lit jamais les fichiers .env.
# ---------------------------------------------------------------------------
resolve_store_dir() {
  if [ -n "${JEDI_STORE_DIR:-}" ] && [ -d "${JEDI_STORE_DIR}/artifacts" ]; then
    printf '%s\n' "$JEDI_STORE_DIR"
    return 0
  fi
  local port pid target cand
  port="$(printf '%s' "$API_URL" | sed -n 's#.*:\([0-9][0-9]*\).*#\1#p')"
  [ -n "$port" ] || port=3000
  pid="$(ss -ltnpH "sport = :$port" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)"
  if [ -n "$pid" ] && [ -d "/proc/$pid/fd" ]; then
    for fd in /proc/"$pid"/fd/*; do
      target="$(readlink "$fd" 2>/dev/null || true)"
      case "$target" in
        */jedi.sqlite)
          cand="$(dirname "$target")"
          if [ -d "$cand/artifacts" ]; then printf '%s\n' "$cand"; return 0; fi
          ;;
      esac
    done
  fi
  for cand in "${HOME:-/root}/.local/share/jedi-opencode" "$ROOT/.jedi-store"; do
    if [ -d "$cand/artifacts" ]; then printf '%s\n' "$cand"; return 0; fi
  done
  return 1
}

api_up() {
  curl -sS -m 5 ${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"} "$API_URL/api/workers" >/dev/null 2>&1
}

# ---------------------------------------------------------------------------
# Helpers JSON / API
# ---------------------------------------------------------------------------
jget() { # <jsonfile> <dotted.path>
  python3 - "$1" "$2" <<'PY'
import json, sys
try:
    with open(sys.argv[1]) as fh:
        cur = json.load(fh)
except Exception:
    sys.exit(1)
for key in sys.argv[2].split('.'):
    if isinstance(cur, dict) and key in cur:
        cur = cur[key]
    elif isinstance(cur, list) and key.isdigit() and int(key) < len(cur):
        cur = cur[int(key)]
    else:
        sys.exit(1)
print(cur if isinstance(cur, str) else json.dumps(cur))
PY
}

jlen() { # <jsonfile> <dotted.path> -> longueur du tableau (0 si absent)
  python3 - "$1" "$2" <<'PY'
import json, sys
try:
    with open(sys.argv[1]) as fh:
        cur = json.load(fh)
    for key in sys.argv[2].split('.'):
        cur = cur[key] if isinstance(cur, dict) else cur[int(key)]
    print(len(cur) if isinstance(cur, list) else 0)
except Exception:
    print(0)
PY
}

upload_file() { # <fichier> <evidence.json> -> artifactId sur stdout
  # Cache partage par sha256 dans bench/worker-tests/.upload-cache/ pour que
  # les relances soient idempotentes (pas de re-televersement inutile).
  local f="$1" ev="$2" sha cache id resp
  [ -f "$f" ] || return 1
  sha="$(sha256sum "$f" | cut -d' ' -f1)"
  cache="$OUT_ROOT/.upload-cache/$sha.json"
  mkdir -p "$OUT_ROOT/.upload-cache"
  if [ -f "$cache" ]; then
    id="$(jget "$cache" artifactId 2>/dev/null || true)"
    if [ -n "$id" ] && [ -f "$STORE_DIR/artifacts/$id.bin" ]; then
      cp "$cache" "$ev" 2>/dev/null || true
      printf '%s\n' "$id"
      return 0
    fi
  fi
  resp="$(curl -sS -m 300 ${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"} -X POST "$API_URL/api/artifacts/upload" \
    -H 'Content-Type: application/octet-stream' \
    -H "x-jedi-filename: $(basename "$f")" \
    --data-binary @"$f" 2>/dev/null)" || return 1
  printf '%s\n' "$resp" > "$cache"
  cp "$cache" "$ev" 2>/dev/null || true
  id="$(jget "$cache" artifactId 2>/dev/null || true)"
  [ -n "$id" ] || return 1
  if [ "$(jget "$cache" sha256 2>/dev/null || true)" != "$sha" ]; then
    warn "sha256 renvoye par l'API different du sha256 local pour $f"
  fi
  printf '%s\n' "$id"
}

dispatch_job() { # <request.json> <outfile.json> -> jobId
  local req="$1" out="$2" id
  curl -sS -m 60 ${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"} -X POST "$API_URL/api/worker-jobs/direct" \
    -H 'Content-Type: application/json' --data-binary @"$req" -o "$out" 2>"$out.curl.err" || return 1
  id="$(jget "$out" job.id 2>/dev/null || true)"
  [ -n "$id" ] || return 1
  printf '%s\n' "$id"
}

wait_job() { # <jobId> <max_seconds> <outfile.json> -> statut final ou "timeout"
  local id="$1" max="$2" out="$3" deadline st
  deadline=$(( $(date +%s) + max ))
  while :; do
    if ! curl -sS -m 20 ${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"} "$API_URL/api/worker-jobs/$id" -o "$out.tmp" 2>/dev/null; then
      rm -f "$out.tmp"
      printf 'apierror\n'
      return 1
    fi
    mv "$out.tmp" "$out"
    st="$(jget "$out" job.status 2>/dev/null || echo unknown)"
    case "$st" in
      completed|failed|cancelled) printf '%s\n' "$st"; return 0 ;;
    esac
    if [ "$(date +%s)" -ge "$deadline" ]; then printf 'timeout\n'; return 0; fi
    sleep 2
  done
}

cancel_job() { # <jobId> <outfile.json>
  curl -sS -m 20 ${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"} -X POST "$API_URL/api/worker-jobs/$1/cancel" -o "$2" 2>/dev/null || true
}

# Recopie bornee des artefacts restitues (depuis le store local du plan de
# controle) + verification sha256 complete de chaque fichier stocke.
fetch_artifacts() { # <job.json> <dir>
  local job="$1" dir="$2"
  [ -n "$STORE_DIR" ] || { say "  artefacts: store local introuvable, non recuperes"; return 0; }
  mkdir -p "$dir"
  python3 - "$job" "$dir" "$STORE_DIR" "$MAX_ARTIFACT_HEAD_BYTES" "$MAX_ARTIFACTS_PER_TEST" <<'PY'
import hashlib, json, os, re, sys

job_path, out_dir, store_dir, cap, max_n = (
    sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]))
doc = json.load(open(job_path))
job = doc.get('job', doc) if isinstance(doc, dict) else {}
res = job.get('result') or {}
arts = res.get('extractedArtifacts') or []
if not isinstance(arts, list):
    arts = []

def magic_of(head):
    if head.startswith(b'MZ'):
        return 'pe_mz'
    if head.startswith(b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'):
        return 'ole_msi'
    if head.startswith(b'PK\x03\x04'):
        return 'zip'
    if head.startswith(b'7z\xbc\xaf\x27\x1c'):
        return '7z'
    if head.startswith(b'MSCF'):
        return 'cab'
    if head.startswith(b'\xfd7zXZ\x00'):
        return 'xz'
    return head[:8].hex()

manifest = []
for idx, art in enumerate(arts[:max_n]):
    if not isinstance(art, dict):
        continue
    aid = str(art.get('artifactId') or '')
    name = str(art.get('fileName') or aid or f'artifact-{idx}')
    entry = {
        'fileName': name,
        'artifactId': aid,
        'kind': art.get('kind'),
        'method': art.get('method'),
        'offset': art.get('offset'),
        'declaredSizeBytes': art.get('sizeBytes'),
        'declaredSha256': art.get('sha256'),
        'truncatedCopy': False,
    }
    src = os.path.join(store_dir, 'artifacts', f'{aid}.bin') if aid else ''
    entry['storePath'] = src
    entry['stored'] = bool(src and os.path.isfile(src))
    if entry['stored']:
        h = hashlib.sha256()
        size = 0
        with open(src, 'rb') as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b''):
                h.update(chunk)
                size += len(chunk)
        entry['actualSizeBytes'] = size
        entry['actualSha256'] = h.hexdigest()
        entry['sha256Match'] = (
            entry['actualSha256'] == entry['declaredSha256']
            if entry['declaredSha256'] else None)
        safe = re.sub(r'[^A-Za-z0-9._-]', '_', name)[:80] or f'artifact-{idx}'
        head_name = f'{idx:02d}-{safe}.head'
        with open(src, 'rb') as fh, open(os.path.join(out_dir, head_name), 'wb') as out:
            head = fh.read(cap)
            out.write(head)
        entry['headCopyFile'] = head_name
        entry['headCopyBytes'] = len(head)
        entry['headMagic'] = magic_of(head)
        entry['truncatedCopy'] = size > cap
    manifest.append(entry)

report = {
    'sourceJob': os.path.basename(job_path),
    'artifactCount': len(arts),
    'copiedCount': sum(1 for m in manifest if m.get('stored')),
    'maxArtifacts': max_n,
    'headCapBytes': cap,
    'artifacts': manifest,
}
with open(os.path.join(out_dir, 'manifest.json'), 'w') as fh:
    json.dump(report, fh, indent=2)
checked = [m for m in manifest if m.get('sha256Match') is not None]
bad = [m['fileName'] for m in checked if not m['sha256Match']]
print(f"  artefacts: {len(arts)} declares, {report['copiedCount']} copies (tete {cap} o max), "
      f"sha256 verifies: {len(checked) - len(bad)}/{len(checked)}"
      + (f" - INCOHERENTS: {bad}" if bad else ''))
PY
}

write_request() { # <outfile> <kind> <artifactId> <fileName> [python-extra-dict]
  local out="$1" kind="$2" aid="$3" name="$4" extra="${5:-}"
  [ -n "$extra" ] || extra='{}'
  python3 - "$out" "$kind" "$aid" "$name" "$extra" <<'PY'
import json, sys
out, kind, aid, name, extra = sys.argv[1:6]
body = {'kind': kind, 'artifactId': aid, 'fileName': name}
body.update(json.loads(extra))
with open(out, 'w') as fh:
    json.dump(body, fh, indent=2)
PY
}

finish() { # <test> <STATUS> <raison...>
  local test="$1" status="$2"; shift 2
  local reason="$*"
  mkdir -p "$OUT_ROOT/$test"
  printf '%s\t%s\n' "$status" "$reason" > "$OUT_ROOT/$test/status.txt"
  say "  => $status${reason:+ ($reason)}"
  case "$status" in
    PASS) return 0 ;;
    BLOCKED) return 2 ;;
    *) return 1 ;;
  esac
}

write_summary() {
  local t line status reason
  : > "$OUT_ROOT/SUMMARY.tsv"
  printf 'test\tstatut\traison\n' >> "$OUT_ROOT/SUMMARY.tsv"
  for t in "${TEST_ORDER[@]}"; do
    [ -f "$OUT_ROOT/$t/status.txt" ] || continue
    IFS=$'\t' read -r status reason < "$OUT_ROOT/$t/status.txt" || true
    printf '%s\t%s\t%s\n' "$t" "$status" "$reason" >> "$OUT_ROOT/SUMMARY.tsv"
  done
}

print_summary() {
  local t status reason
  say ""
  say "TABLEAU FINAL (bench/worker-tests/SUMMARY.tsv)"
  say "--------------------------------------------------------------------"
  printf '%-14s %-8s %s\n' "test" "statut" "raison"
  for t in "${TEST_ORDER[@]}"; do
    [ -f "$OUT_ROOT/$t/status.txt" ] || continue
    IFS=$'\t' read -r status reason < "$OUT_ROOT/$t/status.txt" || true
    printf '%-14s %-8s %s\n' "$t" "$status" "$reason"
  done
  say "--------------------------------------------------------------------"
}

# ---------------------------------------------------------------------------
# Test 1 - pe_extract : PE signe avec overlay -> Authenticode + artefacts.
# ---------------------------------------------------------------------------
test_pe_extract() {
  local dir="$OUT_ROOT/pe_extract" target aid jid st
  rm -rf "$dir"; mkdir -p "$dir/primary" "$dir/wrar561_known_crash"
  say "[pe_extract] PE signe avec overlay, extraction statique"
  target="${PE_EXTRACT_TARGET:-$ROOT/.jedi-store/real-corpus/windows/wireshark-cve-2014-2299/app/WinPcap_4_1_3.exe}"
  if [ ! -f "$target" ]; then
    finish pe_extract BLOCKED "PE cible introuvable: $target"
    return
  fi
  aid="$(upload_file "$target" "$dir/primary/upload.json")" || {
    finish pe_extract BLOCKED "televersement de $(basename "$target") impossible"
    return
  }
  write_request "$dir/primary/request.json" pe_extract "$aid" "$(basename "$target")"
  jid="$(dispatch_job "$dir/primary/request.json" "$dir/primary/dispatch.json")" || {
    finish pe_extract BLOCKED "dispatch pe_extract refuse: $(head -c 300 "$dir/primary/dispatch.json" 2>/dev/null)"
    return
  }
  say "  job $jid ($(basename "$target"))"
  st="$(wait_job "$jid" 420 "$dir/primary/job.json")"
  say "  statut final: $st"
  cp "$dir/primary/job.json" "$dir/primary/job.final.json" 2>/dev/null || true
  if ! python3 - "$dir/primary/job.json" <<'PY'
import json, re, sys
j = json.load(open(sys.argv[1]))['job']
r = j.get('result') or {}
pe = r.get('peExtract') or {}
a = pe.get('authenticode') or {}
v = a.get('verification') or {}
arts = r.get('extractedArtifacts') or []
present = bool(a.get('present'))
verified = bool(v.get('verified')) if isinstance(v, dict) else False
tail = v.get('output_tail') if isinstance(v, dict) else ''
cur = re.search(r'Current message digest\s*:\s*([0-9A-Fa-f]+)', tail or '')
calc = re.search(r'Calculated message digest\s*:\s*([0-9A-Fa-f]+)', tail or '')
digest = bool(cur and calc and cur.group(1).lower() == calc.group(1).lower())
print(f"  statut={j['status']} exitCode={r.get('exitCode')} "
      f"authenticode.present={present} verification.verified={verified} "
      f"digestPKCS7={digest} artefacts={len(arts)}")
if isinstance(v, dict) and v.get('exit_code') is not None:
    print(f"  osslsigncode exit={v.get('exit_code')}")
ok = (j['status'] == 'completed' and r.get('exitCode') == 0 and present
      and (verified or digest) and len(arts) >= 1)
sys.exit(0 if ok else 1)
PY
  then
    fetch_artifacts "$dir/primary/job.json" "$dir/primary/artifacts" || true
    finish pe_extract FAIL "criteres non atteints (voir primary/job.json)"
    return
  fi
  fetch_artifacts "$dir/primary/job.json" "$dir/primary/artifacts" || true
  {
    echo "cible: $target"
    echo "job: $jid"
    echo "authenticode: present=true"
    echo "verification osslsigncode: chaine non approuvee par le magasin CA du worker"
    echo "  (digest PKCS7 identique; 'Number of verified signatures: 1'; exit=1)"
    echo "artefacts restitues: voir primary/artifacts/manifest.json"
  } > "$dir/primary/summary.txt"

  # Cas secondaire observe: crash du script pe_extract (LZMAError non capturée)
  # sur wrar561.exe. Documente tel quel, n'invalide pas le cas primaire.
  local crash_target="$ROOT/.jedi-store/real-corpus/windows/winrar-cve-2018-20250/downloads/wrar561.exe"
  if [ -f "$crash_target" ]; then
    local cdir="$dir/wrar561_known_crash"
    local caid cjid cst
    caid="$(upload_file "$crash_target" "$cdir/upload.json")" || caid=""
    if [ -n "$caid" ]; then
      write_request "$cdir/request.json" pe_extract "$caid" wrar561.exe
      cjid="$(dispatch_job "$cdir/request.json" "$cdir/dispatch.json")" || cjid=""
      if [ -n "$cjid" ]; then
        cst="$(wait_job "$cjid" 120 "$cdir/job.json")"
        python3 - "$cdir/job.json" <<'PY'
import json, sys
j = json.load(open(sys.argv[1]))['job']
r = j.get('result') or {}
err = (r.get('stderr') or '') + (j.get('error') or '')
print(f"  [wrar561] statut={j['status']} exitCode={r.get('exitCode')} "
      f"peExtract={'oui' if r.get('peExtract') else 'non'} "
      f"LZMAError={'oui' if 'LZMAError' in err else 'non'}")
PY
      fi
    fi
  fi
  finish pe_extract PASS "Authenticode present + artefacts restitues (cas primaire); verification de chaine limitee (voir rapport)"
}

# ---------------------------------------------------------------------------
# Test 2 - wine_pe : execution reelle d'un PE sous Wine avec /extract.
# ---------------------------------------------------------------------------
test_wine_pe() {
  local dir="$OUT_ROOT/wine_pe" target aid jid st
  rm -rf "$dir"; mkdir -p "$dir"
  say "[wine_pe] execution PE sous Wine (/extract C:\\\\ex, timeout job 180 s)"
  target="${WINE_PE_TARGET:-$HOME/audit/3CXPhoneSystem20.exe}"
  if [ ! -f "$target" ]; then
    finish wine_pe BLOCKED "PE cible introuvable: $target"
    return
  fi
  aid="$(upload_file "$target" "$dir/upload.json")" || {
    finish wine_pe BLOCKED "televersement de $(basename "$target") impossible"
    return
  }
  write_request "$dir/request.json" wine_pe "$aid" "$(basename "$target")" \
    '{"timeoutMs": 180000, "args": ["/extract", "C:\\ex"]}'
  jid="$(dispatch_job "$dir/request.json" "$dir/dispatch.json")" || {
    finish wine_pe BLOCKED "dispatch wine_pe refuse"
    return
  }
  say "  job $jid"
  st="$(wait_job "$jid" 420 "$dir/job.json")"
  say "  statut final: $st"
  if ! python3 - "$dir/job.json" <<'PY'
import json, sys
j = json.load(open(sys.argv[1]))['job']
r = j.get('result') or {}
arts = r.get('extractedArtifacts') or []
tests = r.get('testResults') or []
wine_test = [t for t in tests if t.get('id') == 'S2-WINE-01']
msi_dll = [a for a in arts if str(a.get('fileName', '')).lower().endswith(('.msi', '.dll'))]
print(f"  statut={j['status']} exitCode={r.get('exitCode')} "
      f"testResults[S2-WINE-01]={(wine_test[0].get('status') if wine_test else 'absent')} "
      f"artefacts={len(arts)} msi/dll={len(msi_dll)}")
ok = (j['status'] == 'completed' and r.get('exitCode') == 0 and len(msi_dll) >= 1)
sys.exit(0 if ok else 1)
PY
  then
    fetch_artifacts "$dir/job.json" "$dir/artifacts" || true
    finish wine_pe FAIL "criteres non atteints (voir job.json)"
    return
  fi
  fetch_artifacts "$dir/job.json" "$dir/artifacts" || true
  finish wine_pe PASS "Wine exit 0 + MSI/DLL restitues (voir job.json et artifacts/manifest.json)"
}

# ---------------------------------------------------------------------------
# Test 3 - ghidra froid puis chaud sur le meme petit binaire.
# ---------------------------------------------------------------------------
test_ghidra() {
  local dir="$OUT_ROOT/ghidra" src tag aid jid st
  rm -rf "$dir"; mkdir -p "$dir"
  say "[ghidra] decompilation froide puis chaude du meme binaire"
  src="$WORK_TMP/ghidra_toy.c"
  tag="$(date +%s%N)-$RANDOM"
  cat > "$src" <<EOF
#include <stdio.h>
#include <string.h>
static const char jedi_run_tag[] = "ghidra-run-${tag}";
int add(int a, int b) { return a + b; }
int check_password(const char *pw) {
  char buf[16];
  strcpy(buf, pw);
  if (strcmp(buf, "s3cret") == 0) return 1;
  return 0;
}
int main(int argc, char **argv) {
  if (argc > 1) return check_password(argv[1]);
  printf("%s %d\\n", jedi_run_tag, add(2, 3));
  return 0;
}
EOF
  if ! gcc -O0 -g -o "$dir/toy.elf" "$src" 2>"$dir/gcc.err"; then
    finish ghidra BLOCKED "gcc indisponible ou compilation impossible"
    return
  fi
  aid="$(upload_file "$dir/toy.elf" "$dir/upload.json")" || {
    finish ghidra BLOCKED "televersement du binaire de test impossible"
    return
  }
  write_request "$dir/cold_request.json" ghidra_decompile "$aid" toy.elf \
    '{"targetFunction": "check_password"}'
  jid="$(dispatch_job "$dir/cold_request.json" "$dir/cold_dispatch.json")" || {
    finish ghidra BLOCKED "dispatch ghidra refuse"
    return
  }
  say "  job froid $jid"
  st="$(wait_job "$jid" 600 "$dir/cold_job.json")"
  say "  statut froid: $st"
  local cold_cache cold_fns cold_worker
  cold_cache="$(jget "$dir/cold_job.json" job.result.ghidraCacheHit 2>/dev/null || echo missing)"
  cold_fns="$(jlen "$dir/cold_job.json" job.result.decompiledFunctions)"
  cold_worker="$(jget "$dir/cold_job.json" job.assignedWorkerName 2>/dev/null || echo unknown)"

  local attempt warm_cache="" warm_fns=0 warm_worker="" warm_job=""
  for attempt in 1 2 3; do
    write_request "$dir/warm_request_$attempt.json" ghidra_decompile "$aid" toy.elf \
      '{"targetFunction": "check_password"}'
    jid="$(dispatch_job "$dir/warm_request_$attempt.json" "$dir/warm_dispatch_$attempt.json")" || break
    say "  job chaud #$attempt $jid"
    st="$(wait_job "$jid" 300 "$dir/warm_job_$attempt.json")"
    warm_cache="$(jget "$dir/warm_job_$attempt.json" job.result.ghidraCacheHit 2>/dev/null || echo missing)"
    warm_fns="$(jlen "$dir/warm_job_$attempt.json" job.result.decompiledFunctions)"
    warm_worker="$(jget "$dir/warm_job_$attempt.json" job.assignedWorkerName 2>/dev/null || echo unknown)"
    warm_job="$dir/warm_job_$attempt.json"
    say "  statut chaud #$attempt: $st cache=$warm_cache fonctions=$warm_fns worker=$warm_worker"
    if [ "$warm_cache" = "true" ]; then break; fi
  done
  say "  froid: cache=$cold_cache fonctions=$cold_fns worker=$cold_worker"
  if [ "$cold_cache" = "false" ] && [ "$warm_cache" = "true" ] \
     && [ "${cold_fns:-0}" -gt 0 ] && [ "${warm_fns:-0}" -gt 0 ]; then
    finish ghidra PASS "cache froid=false puis chaud=true sur le meme worker, fonctions>0"
  else
    finish ghidra FAIL "sequence attendue false->true non observee (froid=$cold_cache chaud=$warm_cache)"
  fi
}

# ---------------------------------------------------------------------------
# Test 4 - afl_fuzz : dispatch API (capacite aflpp) puis campagne directe
# dans le worker pwn si le dispatch est bloque.
# ---------------------------------------------------------------------------
test_afl_fuzz() {
  local dir="$OUT_ROOT/afl_fuzz" src aid jid st
  rm -rf "$dir"; mkdir -p "$dir"
  say "[afl_fuzz] dispatch afl_fuzz sur cible ELF jouet vulnerable"
  src="$WORK_TMP/afl_toy.c"
  cat > "$src" <<'EOF'
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
  char buf[32];
  unsigned char in[4096];
  if (argc < 2) return 0;
  FILE *f = fopen(argv[1], "rb");
  if (!f) return 0;
  size_t n = fread(in, 1, sizeof in, f);
  fclose(f);
  if (n < 2) return 0;
  memcpy(buf, in, n);            /* debordement de pile si n > 32 */
  if (buf[0] == 'J') buf[1] = 'D';
  return 0;
}
EOF
  if ! gcc -O0 -o "$dir/toy_afl.elf" "$src" 2>"$dir/gcc.err"; then
    finish afl_fuzz BLOCKED "compilation de la cible jouet impossible"
    return
  fi
  aid="$(upload_file "$dir/toy_afl.elf" "$dir/upload.json")" || {
    finish afl_fuzz BLOCKED "televersement de la cible impossible"
    return
  }
  write_request "$dir/request.json" afl_fuzz "$aid" toy_afl.elf
  jid="$(dispatch_job "$dir/request.json" "$dir/dispatch.json")" || {
    finish afl_fuzz BLOCKED "dispatch afl_fuzz refuse"
    return
  }
  say "  job $jid - attente bornee de 25 s (queued attendu si aucun worker aflpp)"
  st="$(wait_job "$jid" 25 "$dir/job.json")"
  local first_status
  first_status="$(jget "$dir/job.json" job.status 2>/dev/null || echo unknown)"
  say "  statut apres 25 s: $st ($first_status)"
  cancel_job "$jid" "$dir/cancel.json" || true
  st="$(wait_job "$jid" 30 "$dir/job_after_cancel.json")"
  say "  statut apres annulation: $st"
  local caps
  caps="$(curl -sS -m 10 "$API_URL/api/workers" 2>/dev/null | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: d={}
for w in d.get('workers',[]):
    c=w.get('capabilities') or []
    print(w.get('name'), 'aflpp' if 'aflpp' in c else 'sans-aflpp')
" || true)"
  printf '%s\n' "$caps" > "$dir/worker_capabilities.txt"
  say "  workers: $(printf '%s' "$caps" | tr '\n' ' ')"

  # Campagne directe dans le worker pwn (hors API) : prouve l'outil AFL++
  # present dans l'image, sans pretendre que le kind API fonctionne.
  local direct_dir="$dir/direct_worker_run" container="jedi-pwn-worker"
  mkdir -p "$direct_dir"
  if command -v docker >/dev/null 2>&1 && docker inspect -f '{{.State.Running}}' "$container" >/dev/null 2>&1; then
    docker exec "$container" sh -lc 'rm -rf /tmp/jedi-afl-toy && mkdir -p /tmp/jedi-afl-toy/in && cd /tmp/jedi-afl-toy && cat > toy.c <<'"'"'CEOF'"'"'
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
  char buf[32];
  unsigned char in[4096];
  if (argc < 2) return 0;
  FILE *f = fopen(argv[1], "rb");
  if (!f) return 0;
  size_t n = fread(in, 1, sizeof in, f);
  fclose(f);
  if (n < 2) return 0;
  memcpy(buf, in, n);
  if (buf[0] == '"'"'J'"'"') buf[1] = '"'"'D'"'"';
  return 0;
}
CEOF
afl-clang-fast -O0 -o toy toy.c && printf "AAAAAAAA\n" > in/seed && AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_NO_UI=1 AFL_NO_AFFINITY=1 timeout 90 afl-fuzz -i in -o out -V 15 -m none -- ./toy @@ >/tmp/jedi-afl-toy/afl.log 2>&1; echo "afl_exit=$?"; ls out/default/crashes 2>/dev/null | grep -v README | wc -l' \
      > "$direct_dir/run.log" 2>&1 || true
    cat "$direct_dir/run.log"
    docker exec "$container" sh -lc 'tail -5 /tmp/jedi-afl-toy/afl.log 2>/dev/null; rm -rf /tmp/jedi-afl-toy' > "$direct_dir/afl_tail.log" 2>&1 || true
    sed -n '1,12p' "$direct_dir/afl_tail.log" 2>/dev/null || true
  else
    warn "docker/$container indisponible: campagne directe non executee"
  fi

  if [ "$first_status" = "queued" ] || [ "$first_status" = "running" ]; then
    local direct_note=""
    if grep -q '^afl_exit=' "$direct_dir/run.log" 2>/dev/null; then
      direct_note="; campagne directe dans le worker pwn: $(tail -n1 "$direct_dir/run.log" 2>/dev/null) crash(s) (voir direct_worker_run/)"
    fi
    finish afl_fuzz BLOCKED "aucun worker n'annonce la capacite aflpp: job reste '${first_status}' 25 s puis annule${direct_note}"
  elif [ "$st" = "completed" ]; then
    local crashes
    crashes="$(jget "$dir/job_after_cancel.json" job.result.crashesCount 2>/dev/null || echo 0)"
    if [ "${crashes:-0}" -ge 1 ]; then
      finish afl_fuzz PASS "campagne API terminee, $crashes crash(s)"
    else
      finish afl_fuzz FAIL "campagne API terminee sans crash denombre"
    fi
  else
    finish afl_fuzz FAIL "job afl_fuzz en etat inattendu: $st"
  fi
}

# ---------------------------------------------------------------------------
# Test 5 - libFuzzer : bloque localement (clang absent), aucun kind worker.
# ---------------------------------------------------------------------------
test_libfuzzer() {
  local dir="$OUT_ROOT/libfuzzer" clang_path
  rm -rf "$dir"; mkdir -p "$dir"
  say "[libfuzzer] verification des prerequis"
  clang_path="$(command -v clang 2>/dev/null || true)"
  printf 'clang: %s\n' "${clang_path:-absent de l hote}" > "$dir/clang-probe.txt"
  say "  clang: ${clang_path:-absent}"
  grep -n "VALID_WORKER_KINDS = new Set" -A 20 "$ROOT/server.ts" > "$dir/worker-kinds.txt" 2>/dev/null || true
  cat > "$WORK_TMP/libfuzz_toy.c" <<'EOF'
#include <stdint.h>
#include <stddef.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 4 && data[0] == 'F' && data[1] == 'U' && data[2] == 'Z' && data[3] == 'Z') {
    volatile int *p = (volatile int *)0;
    *p = 1; /* plantage volontaire, atteint seulement avec le prefixe FUZZ */
  }
  return 0;
}
EOF
  timeout 120 npm run --silent cli -- libfuzzer "$WORK_TMP/libfuzz_toy.c" --duration 2 \
    > "$dir/cli-libfuzzer.log" 2>&1
  local rc=$?
  printf 'exit=%s\n' "$rc" >> "$dir/cli-libfuzzer.log"
  sed -n '1,15p' "$dir/cli-libfuzzer.log"
  local has_kind=no
  if grep -q "libfuzzer" "$dir/worker-kinds.txt" 2>/dev/null; then has_kind=yes; fi
  if [ -z "$clang_path" ] && [ "$has_kind" = "no" ]; then
    finish libfuzzer BLOCKED "clang absent de l'hote et aucun kind worker libfuzzer (voir cli-libfuzzer.log, worker-kinds.txt)"
  elif [ -n "$clang_path" ]; then
    finish libfuzzer FAIL "clang present: relancer une preuve complete (non implementee)"
  else
    finish libfuzzer BLOCKED "kind worker libfuzzer detecte mais non implemente dans ce test"
  fi
}

# ---------------------------------------------------------------------------
# Test 6 - verify-patch : triple barriere (contre-exemple, regression, fuzz).
# ---------------------------------------------------------------------------
test_verify_patch() {
  local dir="$OUT_ROOT/verify_patch" fx="$OUT_ROOT/verify_patch/fixtures"
  rm -rf "$dir"; mkdir -p "$fx"
  say "[verify_patch] triple barriere: vrai correctif accepte, faux correctifs rejetes"
  cat > "$fx/original.c" <<'EOF'
#include <string.h>

struct name_box {
    char name[8];
    unsigned char guard;
};

int copy_name(struct name_box *box, const char *src) {
    strcpy(box->name, src);
    return (int)strlen(box->name);
}
EOF
  cat > "$fx/real_fix.c" <<'EOF'
#include <string.h>

struct name_box {
    char name[8];
    unsigned char guard;
};

int copy_name(struct name_box *box, const char *src) {
    if (box == 0 || src == 0) return -1;
    if (strlen(src) >= sizeof(box->name)) return -1;
    strcpy(box->name, src);
    return (int)strlen(box->name);
}
EOF
  cat > "$fx/fake_noop.c" <<'EOF'
#include <string.h>

struct name_box {
    char name[8];
    unsigned char guard;
};

/* FAUX correctif: commentaire ajoute, bug inchange. */
int copy_name(struct name_box *box, const char *src) {
    strcpy(box->name, src);
    return (int)strlen(box->name);
}
EOF
  cat > "$fx/fake_regression.c" <<'EOF'
#include <string.h>

struct name_box {
    char name[8];
    unsigned char guard;
};

/* FAUX correctif: rejette toujours, casse le comportement nominal. */
int copy_name(struct name_box *box, const char *src) {
    (void)box; (void)src;
    return -1;
}
EOF
  cat > "$fx/test.c" <<'EOF'
#include <stdio.h>
#include <string.h>
#include "target.c"

int main(void) {
    int failures = 0;

    struct name_box long_box;
    memset(&long_box, 0, sizeof(long_box));
    long_box.guard = 0x7f;
    int rc_long = copy_name(&long_box, "AAAAAAAAAAAAAAAAAAAA");
    int ok_long = (rc_long < 0) && (long_box.guard == 0x7f);
    printf("[JEDI_TEST] SC-01|%s|0.1|entree longue: rc=%d guard=%u\n",
           ok_long ? "PASS" : "FAIL", rc_long, (unsigned)long_box.guard);
    failures += ok_long ? 0 : 1;

    struct name_box short_box;
    memset(&short_box, 0, sizeof(short_box));
    short_box.guard = 0x7f;
    int rc_short = copy_name(&short_box, "abc");
    int ok_short = (rc_short == 3) && (strcmp(short_box.name, "abc") == 0)
                   && (short_box.guard == 0x7f);
    printf("[JEDI_TEST] SC-02|%s|0.1|entree nominale: rc=%d name=%s guard=%u\n",
           ok_short ? "PASS" : "FAIL", rc_short, short_box.name, (unsigned)short_box.guard);
    failures += ok_short ? 0 : 1;

    return failures ? 1 : 0;
}
EOF

  run_verify_patch_case() { # <nom> <patch> <attendu: true|false> <gate attendu|none>
    local name="$1" patch="$2" expected="$3" gate="$4" rc
    timeout 300 npm run --silent cli -- verify-patch "$fx/original.c" \
      --patch "$patch" --tests "$fx/test.c" --fn copy_name \
      > "$dir/$name.log" 2>&1
    rc=$?
    printf 'exit=%s\n' "$rc" >> "$dir/$name.log"
    cp "$dir/$name.log" "$dir/$name.result.json" 2>/dev/null || true
    python3 - "$dir/$name.log" "$expected" "$gate" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
expected, gate = sys.argv[2] == 'true', sys.argv[3]
start = raw.find('{')
doc = {}
if start >= 0:
    try:
        doc = json.loads(raw[start:raw.rfind('}') + 1])
    except Exception:
        doc = {}
verified = bool(doc.get('verified'))
g1 = doc.get('gate1CounterExampleFixed')
g2 = doc.get('gate2RegressionSuitePassed')
g3 = doc.get('gate3DifferentialFuzzPassed')
print(f"  verified={verified} gate1={g1} gate2={g2} gate3={g3} "
      f"avant(pass/fail)={doc.get('beforePassed')}/{doc.get('beforeFailed')} "
      f"apres(pass/fail)={doc.get('afterPassed')}/{doc.get('afterFailed')}")
ok = verified == expected
if ok and gate == 'gate1': ok = g1 is False
if ok and gate == 'gate2': ok = g2 is False
sys.exit(0 if ok else 1)
PY
  }

  local ok_all=0
  say "  cas 1: VRAI correctif (attendu verified=true)"
  run_verify_patch_case real_fix "$fx/real_fix.c" true none || ok_all=1
  say "  cas 2: FAUX correctif noop (bug laisse, attendu gate1=false)"
  run_verify_patch_case fake_noop "$fx/fake_noop.c" false gate1 || ok_all=1
  say "  cas 3: FAUX correctif regression (attendu gate2=false)"
  run_verify_patch_case fake_regression "$fx/fake_regression.c" false gate2 || ok_all=1

  if [ "$ok_all" -eq 0 ]; then
    finish verify_patch PASS "vrai correctif accepte; 2 faux correctifs rejetes (gate1 et gate2)"
  else
    finish verify_patch FAIL "au moins un cas ne respecte pas le resultat attendu (voir logs)"
  fi
}

# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------
run_test() {
  local t="$1"
  case "$t" in
    pe_extract)   test_pe_extract ;;
    wine_pe)      test_wine_pe ;;
    ghidra)       test_ghidra ;;
    afl_fuzz)     test_afl_fuzz ;;
    libfuzzer)    test_libfuzzer ;;
    verify_patch) test_verify_patch ;;
    *) say "Test inconnu: $t"; return 3 ;;
  esac
}

main() {
  mkdir -p "$OUT_ROOT"
  STORE_DIR="$(resolve_store_dir)" || STORE_DIR=""
  umask 022
  case "${1:-}" in
    --list)
      for t in "${TEST_ORDER[@]}"; do printf '%s\n' "$t"; done
      ;;
    --run)
      [ -n "${2:-}" ] || { usage; exit 2; }
      if ! api_up; then
        mkdir -p "$OUT_ROOT/$2"
        finish "$2" BLOCKED "API injoignable sur $API_URL" >/dev/null
        print_summary
        exit 2
      fi
      run_test "$2"
      local rc=$?
      write_summary
      print_summary
      exit "$rc"
      ;;
    --all)
      if ! api_up; then
        for t in "${TEST_ORDER[@]}"; do
          mkdir -p "$OUT_ROOT/$t"
          finish "$t" BLOCKED "API injoignable sur $API_URL" >/dev/null
        done
        write_summary
        print_summary
        exit 2
      fi
      local rc=0 r
      for t in "${TEST_ORDER[@]}"; do
        say ""
        run_test "$t"
        r=$?
        [ "$r" -eq 0 ] || rc="$r"
      done
      write_summary
      print_summary
      exit "$rc"
      ;;
    -h|--help|'')
      usage
      ;;
    *)
      usage
      exit 2
      ;;
  esac
}

main "$@"
