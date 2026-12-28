import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { findCrashOffset, type CrashTriageResult } from './crashTriage.ts';
import { buildNoCoreCommand } from './binaryFuzzTriage.ts';
import { buildSanitizedEnv } from './sandboxRunner.ts';

const execFileAsync = promisify(execFile);

export interface CoverageFuzzerAvailability {
  aflFuzz: boolean;
  aflCc: boolean;
  aflShowmap: boolean;
  aflTmin: boolean;
  clang: boolean;
  libFuzzer: boolean;
  qemuMode: boolean;
  gdb: boolean;
}

export interface AflFuzzStats {
  execsDone: number;
  execsPerSec: number;
  bitmapCvgPct: number | null;
  corpusCount: number;
  corpusFavored: number;
  savedCrashes: number;
  savedHangs: number;
  cyclesDone: number;
  runTimeSec: number;
  lastFindSec: number;
}

export interface CoverageFuzzArtifact {
  kind: 'crash' | 'hang';
  fileName: string;
  sizeBytes: number;
  sha256: string;
  preview: string;
  hexSample: string;
  triage?: CrashTriageResult;
}

export interface CoverageFuzzReport {
  engine: 'afl++' | 'libfuzzer';
  available: boolean;
  target: string;
  mode: 'stdin' | 'argv_file' | 'qemu' | 'persistent_harness' | 'libfuzzer_harness';
  durationMs: number;
  stats: AflFuzzStats | null;
  crashes: CoverageFuzzArtifact[];
  hangs: CoverageFuzzArtifact[];
  command: string;
  stdoutTail: string;
  stderrTail: string;
  limitations: string[];
  note?: string;
}

async function hasExecutable(bin: string): Promise<boolean> {
  try {
    await execFileAsync('which', [bin], { timeout: 2000 });
    return true;
  } catch {
    return false;
  }
}

async function supportsLibFuzzer(): Promise<boolean> {
  const hasClang = await hasExecutable('clang');
  if (!hasClang) return false;
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-lf-probe-'));
  try {
    const probe = path.join(tmpDir, 'probe.c');
    const out = path.join(tmpDir, 'probe');
    await fs.writeFile(
      probe,
      '#include <stdint.h>\n#include <stddef.h>\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { (void)data; (void)size; return 0; }\n',
      'utf8',
    );
    await execFileAsync('clang', ['-fsanitize=fuzzer', '-O1', probe, '-o', out], { timeout: 8000 });
    return true;
  } catch {
    return false;
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

export async function detectCoverageFuzzers(): Promise<CoverageFuzzerAvailability> {
  const [aflFuzz, aflCc, aflClangFast, aflShowmap, aflTmin, clang, qemuX86, gdb, libFuzzer] = await Promise.all([
    hasExecutable('afl-fuzz'),
    hasExecutable('afl-cc'),
    hasExecutable('afl-clang-fast'),
    hasExecutable('afl-showmap'),
    hasExecutable('afl-tmin'),
    hasExecutable('clang'),
    hasExecutable('qemu-x86_64'),
    hasExecutable('gdb'),
    supportsLibFuzzer(),
  ]);
  return {
    aflFuzz,
    aflCc: aflCc || aflClangFast,
    aflShowmap,
    aflTmin,
    clang,
    libFuzzer,
    qemuMode: qemuX86 && aflFuzz,
    gdb,
  };
}

export function generateFuzzHarness(params: {
  targetFunction: string;
  mode?: 'libfuzzer' | 'afl_persistent';
  language?: 'c' | 'cpp';
  includeHeader?: string;
  signatureHint?: string;
}): { code: string; compileCommand: string; mode: 'libfuzzer' | 'afl_persistent'; notes: string[] } {
  const mode = params.mode ?? 'libfuzzer';
  const lang = params.language ?? 'c';
  const fn = params.targetFunction.replace(/[^a-zA-Z0-9_]/g, '') || 'parse_input';
  const headerLine = params.includeHeader
    ? `#include "${params.includeHeader.replace(/["\\\n\r]/g, '')}"`
    : `// Déclarer ou inclure le header exposant ${fn}(const uint8_t *data, size_t size)\nextern int ${fn}(const uint8_t *data, size_t size);`;
  const sigNote = params.signatureHint ? `// Signature observée : ${params.signatureHint.replace(/[\r\n]/g, ' ')}\n` : '';

  if (mode === 'afl_persistent') {
    const compiler = lang === 'cpp' ? 'afl-clang-fast++' : 'afl-clang-fast';
    const ext = lang === 'cpp' ? 'cpp' : 'c';
    const code = `#include <stdint.h>
#include <stddef.h>
#include <unistd.h>
#include <string.h>
${headerLine}
${sigNote}
__AFL_FUZZ_INIT();

int main(void) {
#ifdef __AFL_HAVE_MANUAL_CONTROL
  __AFL_INIT();
#endif
  unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;
  while (__AFL_LOOP(10000)) {
    size_t len = (size_t)__AFL_FUZZ_TESTCASE_LEN;
    if (len < 1 || len > 65536) continue;
    // Adapter les arguments si ${fn} attend d'autres paramètres (ex: buffer de sortie, flags).
    (void)${fn}((const uint8_t *)buf, len);
  }
  return 0;
}
`;
    return {
      mode,
      code,
      compileCommand: `${compiler} -O2 -g -fsanitize=address,undefined harness_${fn}.${ext} target.${ext} -o fuzz_${fn}_afl`,
      notes: [
        'Compiler avec afl-clang-fast / afl-cc pour activer __AFL_LOOP (mode persistant x10-x100 plus rapide).',
        'Vérifier que la fonction cible réinitialise tout état global entre deux itérations.',
      ],
    };
  }

  const compiler = lang === 'cpp' ? 'clang++' : 'clang';
  const ext = lang === 'cpp' ? 'cpp' : 'c';
  const code = `#include <stdint.h>
#include <stddef.h>
${headerLine}
${sigNote}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!data || size < 1 || size > 65536) return 0;
  // Adapter l'appel à la signature exacte de ${fn}.
  (void)${fn}(data, size);
  return 0;
}
`;
  return {
    mode,
    code,
    compileCommand: `${compiler} -O1 -g -fsanitize=fuzzer,address,undefined harness_${fn}.${ext} target.${ext} -o fuzz_${fn}_lf`,
    notes: [
      'libFuzzer gère automatiquement couverture, corpus et minimisation des crashs.',
      'Lancer avec : ./fuzz_' + fn + '_lf -max_total_time=60 -max_len=4096 corpus/',
    ],
  };
}

function parseAflStats(raw: string): AflFuzzStats {
  const map = new Map<string, string>();
  for (const line of raw.split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    map.set(line.slice(0, idx).trim(), line.slice(idx + 1).trim());
  }
  const num = (k: string): number => {
    const v = Number(map.get(k));
    return Number.isFinite(v) ? v : 0;
  };
  const cvgRaw = map.get('bitmap_cvg')?.replace('%', '');
  const cvgNum = cvgRaw !== undefined ? Number(cvgRaw) : Number.NaN;
  return {
    execsDone: num('execs_done'),
    execsPerSec: num('execs_per_sec'),
    bitmapCvgPct: Number.isFinite(cvgNum) ? cvgNum : null,
    corpusCount: num('corpus_count'),
    corpusFavored: num('corpus_favored'),
    savedCrashes: num('saved_crashes'),
    savedHangs: num('saved_hangs'),
    cyclesDone: num('cycles_done'),
    runTimeSec: num('run_time'),
    lastFindSec: num('last_find'),
  };
}

function previewArtifact(buf: Buffer): { preview: string; hexSample: string } {
  const hexSample = buf.subarray(0, 48).toString('hex');
  const txt = buf.subarray(0, 120).toString('utf8');
  const printable = /^[\x20-\x7e\t\r\n]*$/.test(txt) ? JSON.stringify(txt) : `binary(${buf.length}B)`;
  return { preview: printable, hexSample };
}

async function collectArtifactsFromDir(params: {
  dirPath: string;
  kind: 'crash' | 'hang';
  limit: number;
  binaryPath?: string;
  triageCrashes?: boolean;
  mode?: 'stdin' | 'argv';
}): Promise<CoverageFuzzArtifact[]> {
  const out: CoverageFuzzArtifact[] = [];
  let entries: string[] = [];
  try {
    entries = (await fs.readdir(params.dirPath)).filter((f) => f !== 'README.txt').sort();
  } catch {
    return out;
  }
  for (const fileName of entries.slice(0, params.limit)) {
    const full = path.join(params.dirPath, fileName);
    const stat = await fs.stat(full).catch(() => null);
    if (!stat || !stat.isFile()) continue;
    const buf = await fs.readFile(full);
    const sha256 = crypto.createHash('sha256').update(buf).digest('hex').slice(0, 16);
    const { preview, hexSample } = previewArtifact(buf);
    let triage: CrashTriageResult | undefined;
    if (params.kind === 'crash' && params.triageCrashes && params.binaryPath && out.length < 3) {
      triage = await findCrashOffset({
        binaryPath: params.binaryPath,
        mode: params.mode ?? 'stdin',
        input: buf.toString('latin1'),
        timeoutMs: 4000,
      }).catch(() => undefined);
    }
    out.push({
      kind: params.kind,
      fileName,
      sizeBytes: buf.length,
      sha256,
      preview,
      hexSample,
      triage,
    });
  }
  return out;
}

async function seedCorpusDir(corpusDir: string, seeds?: Array<Buffer | string>, seedFiles?: string[]): Promise<void> {
  await fs.mkdir(corpusDir, { recursive: true });
  let count = 0;
  for (const sf of seedFiles ?? []) {
    try {
      const data = await fs.readFile(path.resolve(sf));
      await fs.writeFile(path.join(corpusDir, `seed_file_${count++}`), data);
    } catch {
      // ignore missing seed file
    }
  }
  for (const s of seeds ?? []) {
    const buf = Buffer.isBuffer(s) ? s : Buffer.from(s, 'utf8');
    await fs.writeFile(path.join(corpusDir, `seed_${count++}`), buf);
  }
  if (count === 0) {
    await fs.writeFile(path.join(corpusDir, 'seed_init_a'), Buffer.from('A\n'));
    await fs.writeFile(path.join(corpusDir, 'seed_init_hdr'), Buffer.from('\x7fELF\x00\x00\x00\x00test'));
  }
}

function runProcessBounded(params: {
  cmd: string;
  args: string[];
  cwd: string;
  env: NodeJS.ProcessEnv;
  timeoutMs: number;
}): Promise<{ exitCode: number | null; stdout: string; stderr: string; timedOut: boolean }> {
  return new Promise((resolve) => {
    const child = spawn(params.cmd, params.args, {
      cwd: params.cwd,
      env: params.env,
      detached: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let settled = false;
    let killTimer: NodeJS.Timeout | undefined;
    const finish = (code: number | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
      resolve({ exitCode: code, stdout, stderr, timedOut });
    };
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        if (child.pid) process.kill(-child.pid, 'SIGTERM');
      } catch {
        child.kill('SIGTERM');
      }
      killTimer = setTimeout(() => {
        try {
          if (child.pid) process.kill(-child.pid, 'SIGKILL');
        } catch {
          child.kill('SIGKILL');
        }
      }, 400);
      killTimer.unref();
    }, params.timeoutMs);
    child.stdout.on('data', (c: Buffer) => {
      if (stdout.length < 256 * 1024) stdout += c.toString('utf8');
    });
    child.stderr.on('data', (c: Buffer) => {
      if (stderr.length < 256 * 1024) stderr += c.toString('utf8');
    });
    child.on('error', (err) => {
      stderr += err.message;
      finish(127);
    });
    child.on('close', (code) => finish(code));
  });
}

/**
 * Orchestrates a real AFL++ campaign (`afl-fuzz`) against a target ELF binary
 * (instrumented or QEMU mode `-Q` for closed-source binaries), parses
 * `fuzzer_stats`, and collects deduplicated crashes/hangs with optional gdb triage.
 */
export async function runAflFuzzCampaign(params: {
  binaryPath: string;
  durationSec?: number;
  qemuMode?: boolean;
  fileInputArg?: boolean;
  seeds?: Array<Buffer | string>;
  seedFiles?: string[];
  dictionaryEntries?: string[];
  timeoutPerExecMs?: number;
  memoryLimit?: string;
  triageCrashes?: boolean;
  maxArtifacts?: number;
}): Promise<CoverageFuzzReport> {
  const start = Date.now();
  const resolvedBin = path.resolve(params.binaryPath);
  const avail = await detectCoverageFuzzers();
  const mode = params.qemuMode ? 'qemu' : params.fileInputArg ? 'argv_file' : 'stdin';

  if (!avail.aflFuzz) {
    return {
      engine: 'afl++',
      available: false,
      target: path.basename(resolvedBin),
      mode,
      durationMs: Date.now() - start,
      stats: null,
      crashes: [],
      hangs: [],
      command: 'afl-fuzz',
      stdoutTail: '',
      stderrTail: '',
      limitations: [
        'afl-fuzz absent sur cet hôte — utilisez le worker dynamique (worker/Dockerfile.dynamic inclut afl++) ou installez afl++.',
      ],
      note: 'Fallback recommandé : `fuzz-bin` (mutationnel local) ou libFuzzer si clang est disponible.',
    };
  }

  const durationSec = Math.max(2, Math.min(params.durationSec ?? 15, 600));
  const execTimeoutMs = Math.max(100, Math.min(params.timeoutPerExecMs ?? 1000, 10_000));
  const workDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-afl-'));
  const corpusDir = path.join(workDir, 'in');
  const outDir = path.join(workDir, 'out');
  const binCopy = path.join(workDir, 'target.elf');

  try {
    await fs.copyFile(resolvedBin, binCopy);
    await fs.chmod(binCopy, 0o555);
    await seedCorpusDir(corpusDir, params.seeds, params.seedFiles);
    await fs.mkdir(outDir, { recursive: true });

    const aflArgs = [
      '-i', corpusDir,
      '-o', outDir,
      '-V', String(durationSec),
      '-t', String(execTimeoutMs),
      '-m', params.memoryLimit || 'none',
    ];
    if (params.qemuMode) aflArgs.push('-Q');
    if (params.dictionaryEntries && params.dictionaryEntries.length > 0) {
      const dictPath = path.join(workDir, 'fuzz.dict');
      const lines = params.dictionaryEntries
        .slice(0, 128)
        .map((e, i) => `tok_${i}=${JSON.stringify(e)}`);
      await fs.writeFile(dictPath, lines.join('\n') + '\n', 'utf8');
      aflArgs.push('-x', dictPath);
    }
    aflArgs.push('--', binCopy);
    if (params.fileInputArg) aflArgs.push('@@');

    const env: NodeJS.ProcessEnv = {
      ...buildSanitizedEnv(workDir),
      AFL_SKIP_CPUFREQ: '1',
      AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES: '1',
      AFL_NO_UI: '1',
      AFL_NO_AFFINITY: '1',
      AFL_DISABLE_TRIM: '0',
    };
    const wrapped = buildNoCoreCommand('afl-fuzz', aflArgs, await hasExecutable('prlimit'));
    const run = await runProcessBounded({
      cmd: wrapped.cmd,
      args: wrapped.args,
      cwd: workDir,
      env,
      timeoutMs: (durationSec + 15) * 1000,
    });

    const statsPath = path.join(outDir, 'default', 'fuzzer_stats');
    const statsRaw = await fs.readFile(statsPath, 'utf8').catch(() => '');
    const stats = statsRaw ? parseAflStats(statsRaw) : null;
    const maxArtifacts = Math.max(1, Math.min(params.maxArtifacts ?? 10, 50));

    const [crashes, hangs] = await Promise.all([
      collectArtifactsFromDir({
        dirPath: path.join(outDir, 'default', 'crashes'),
        kind: 'crash',
        limit: maxArtifacts,
        binaryPath: binCopy,
        triageCrashes: Boolean(params.triageCrashes && !params.fileInputArg),
        mode: 'stdin',
      }),
      collectArtifactsFromDir({
        dirPath: path.join(outDir, 'default', 'hangs'),
        kind: 'hang',
        limit: Math.min(5, maxArtifacts),
      }),
    ]);

    const limitations: string[] = [];
    if (!stats) {
      limitations.push(
        'fuzzer_stats non généré : le binaire n’est peut-être pas instrumenté AFL++ (essayez qemuMode=true / -Q ou recompilez avec afl-cc).',
      );
    }

    return {
      engine: 'afl++',
      available: true,
      target: path.basename(resolvedBin),
      mode,
      durationMs: Date.now() - start,
      stats,
      crashes,
      hangs,
      command: `afl-fuzz ${aflArgs.join(' ')}`,
      stdoutTail: run.stdout.slice(-3000),
      stderrTail: run.stderr.slice(-3000),
      limitations,
    };
  } finally {
    await fs.rm(workDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

function parseLibFuzzerOutput(text: string): AflFuzzStats {
  let execsDone = 0;
  let execsPerSec = 0;
  let bitmapCvgPct: number | null = null;
  let corpusCount = 0;
  let savedCrashes = 0;
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/#(\d+)\s+\w+\s+cov:\s*(\d+)\s+ft:\s*(\d+)(?:\s+corp:\s*(\d+))?.*?exec\/s:\s*(\d+)/);
    if (m) {
      execsDone = Math.max(execsDone, Number(m[1]));
      bitmapCvgPct = Number(m[2]); // edge count proxy when denominator unknown
      if (m[4]) corpusCount = Number(m[4]);
      execsPerSec = Number(m[5]);
    }
    if (/ERROR: (AddressSanitizer|UndefinedBehaviorSanitizer|libFuzzer)/.test(line)) {
      savedCrashes++;
    }
  }
  const doneM = text.match(/Done\s+(\d+)\s+runs\s+in\s+(\d+)\s+second/);
  const runTimeSec = doneM ? Number(doneM[2]) : 0;
  if (doneM) execsDone = Math.max(execsDone, Number(doneM[1]));
  return {
    execsDone,
    execsPerSec,
    bitmapCvgPct,
    corpusCount,
    corpusFavored: 0,
    savedCrashes,
    savedHangs: 0,
    cyclesDone: 0,
    runTimeSec,
    lastFindSec: 0,
  };
}

/**
 * Compiles and runs a real libFuzzer harness (`clang -fsanitize=fuzzer,address,undefined`)
 * directly from C/C++ source or harness code, collecting coverage progress and crash artifacts.
 */
export async function runLibFuzzerCampaign(params: {
  sourceFiles: Array<{ fileName: string; content: string }>;
  durationSec?: number;
  maxLen?: number;
  seeds?: Array<Buffer | string>;
  dictionaryEntries?: string[];
  language?: 'c' | 'cpp';
}): Promise<CoverageFuzzReport> {
  const start = Date.now();
  const avail = await detectCoverageFuzzers();
  if (!avail.libFuzzer) {
    return {
      engine: 'libfuzzer',
      available: false,
      target: params.sourceFiles[0]?.fileName || 'harness.c',
      mode: 'libfuzzer_harness',
      durationMs: Date.now() - start,
      stats: null,
      crashes: [],
      hangs: [],
      command: 'clang -fsanitize=fuzzer,address,undefined',
      stdoutTail: '',
      stderrTail: '',
      limitations: [
        'clang avec runtime libFuzzer introuvable sur cet hôte (installez clang + compiler-rt ou utilisez le Worker Système 2).',
      ],
    };
  }

  const workDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-lf-'));
  const corpusDir = path.join(workDir, 'corpus');
  const artifactDir = path.join(workDir, 'artifacts');
  const binPath = path.join(workDir, 'fuzzer_bin');
  const durationSec = Math.max(2, Math.min(params.durationSec ?? 10, 300));
  const maxLen = Math.max(16, Math.min(params.maxLen ?? 4096, 65_536));
  const compiler = params.language === 'cpp' ? 'clang++' : 'clang';

  try {
    await seedCorpusDir(corpusDir, params.seeds);
    await fs.mkdir(artifactDir, { recursive: true });
    const compileInputs: string[] = [];
    for (const sf of params.sourceFiles) {
      const safeName = path.basename(sf.fileName || 'target.c');
      const full = path.join(workDir, safeName);
      await fs.writeFile(full, sf.content, 'utf8');
      if (/\.(c|cc|cpp|cxx)$/i.test(safeName)) compileInputs.push(full);
    }

    const compileArgs = [
      '-O1',
      '-g',
      '-fsanitize=fuzzer,address,undefined',
      ...compileInputs,
      '-o',
      binPath,
    ];
    try {
      await execFileAsync(compiler, compileArgs, { cwd: workDir, timeout: 30_000, maxBuffer: 4 * 1024 * 1024 });
    } catch (err: unknown) {
      const e = err as { stdout?: string; stderr?: string; message?: string };
      return {
        engine: 'libfuzzer',
        available: true,
        target: params.sourceFiles[0]?.fileName || 'harness.c',
        mode: 'libfuzzer_harness',
        durationMs: Date.now() - start,
        stats: null,
        crashes: [],
        hangs: [],
        command: `${compiler} ${compileArgs.join(' ')}`,
        stdoutTail: (e.stdout || '').slice(-2000),
        stderrTail: (e.stderr || e.message || '').slice(-2000),
        limitations: ['Échec de compilation du harness libFuzzer (vérifier stderr).'],
      };
    }

    const runArgs = [
      `-max_total_time=${durationSec}`,
      `-max_len=${maxLen}`,
      `-artifact_prefix=${artifactDir}/`,
      corpusDir,
    ];
    if (params.dictionaryEntries && params.dictionaryEntries.length > 0) {
      const dictPath = path.join(workDir, 'lf.dict');
      await fs.writeFile(
        dictPath,
        params.dictionaryEntries.slice(0, 128).map((e) => JSON.stringify(e)).join('\n') + '\n',
        'utf8',
      );
      runArgs.unshift(`-dict=${dictPath}`);
    }

    const run = await runProcessBounded({
      cmd: binPath,
      args: runArgs,
      cwd: workDir,
      env: buildSanitizedEnv(workDir),
      timeoutMs: (durationSec + 15) * 1000,
    });
    const combined = `${run.stdout}\n${run.stderr}`;
    const stats = parseLibFuzzerOutput(combined);
    const crashes = await collectArtifactsFromDir({
      dirPath: artifactDir,
      kind: 'crash',
      limit: 10,
    });
    stats.savedCrashes = Math.max(stats.savedCrashes, crashes.length);

    return {
      engine: 'libfuzzer',
      available: true,
      target: params.sourceFiles[0]?.fileName || 'harness.c',
      mode: 'libfuzzer_harness',
      durationMs: Date.now() - start,
      stats,
      crashes,
      hangs: [],
      command: `./fuzzer_bin ${runArgs.join(' ')}`,
      stdoutTail: run.stdout.slice(-3000),
      stderrTail: run.stderr.slice(-3000),
      limitations: [
        'Pour libFuzzer, bitmapCvgPct contient le nombre brut d’arêtes couvertes (cov:), pas un pourcentage.',
      ],
    };
  } finally {
    await fs.rm(workDir, { recursive: true, force: true }).catch(() => undefined);
  }
}
