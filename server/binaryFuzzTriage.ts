import crypto from 'node:crypto';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import type { ElfDetailedMeta } from '../src/types/architecture.ts';
import { analyzeElfBinaryComplete, isElfBinary } from '../src/utils/elfAnalyzer.ts';
import { buildSanitizedEnv, supportsLinuxUnshare } from './sandboxRunner.ts';
import { buildUnshareArgs, isSandboxNetworkIsolationEnabled } from './sandboxNetworkPolicy.ts';
import { triageCrashWithGdb, type CrashTriageResult } from './crashTriage.ts';

const execFileAsync = promisify(execFile);

const CRASH_SIGNALS = new Set(['SIGSEGV', 'SIGABRT', 'SIGBUS', 'SIGFPE', 'SIGILL', 'SIGTRAP']);
const RISKY_LIBC_IMPORTS = new Set([
  'gets',
  'strcpy',
  'strcat',
  'strncat',
  'sprintf',
  'snprintf',
  'vsprintf',
  'vsnprintf',
  'printf',
  'fprintf',
  'scanf',
  'sscanf',
  'fscanf',
  'memcpy',
  'memmove',
  'alloca',
  'realloc',
  'system',
  'popen',
  'mktemp',
  'tmpnam',
  'strncpy',
  'realpath',
  'execvp',
  'execl',
]);

export interface BinaryTriageReport {
  fileName: string;
  sizeBytes: number;
  sha256: string;
  format: string;
  elfDetails?: ElfDetailedMeta;
  rwxSections: string[];
  highEntropySections: Array<{ name: string; entropy: number; size: number }>;
  riskyImports: string[];
  hardeningNotes: string[];
  availableDiagnostics: {
    file: boolean;
    readelf: boolean;
    objdump: boolean;
    gdb: boolean;
    strace: boolean;
    ltrace: boolean;
    valgrind: boolean;
  };
  fileOutput?: string;
}

export interface BinaryCrashFinding {
  signatureHash: string;
  signal: string | null;
  exitCode: number | null;
  mode: 'stdin' | 'argv';
  inputPreview: string;
  minimizedPreview: string;
  inputLength: number;
  minimizedLength: number;
  occurrences: number;
  stderrSnippet: string;
  stdoutSnippet: string;
  gdbBacktrace?: string;
  triage?: CrashTriageResult;
}

export interface BinaryFuzzReport {
  fileName: string;
  mode: 'stdin' | 'argv';
  seed: number;
  totalExecutions: number;
  durationMs: number;
  execsPerSecond: number;
  uniqueCrashes: BinaryCrashFinding[];
  totalCrashHits: number;
  timeouts: number;
  networkIsolated: boolean;
}

function createMulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

async function hasBin(name: string): Promise<boolean> {
  try {
    await execFileAsync('which', [name], { timeout: 2000 });
    return true;
  } catch {
    return false;
  }
}

let cachedPrlimitSupport: boolean | null = null;
async function supportsPrlimit(): Promise<boolean> {
  if (cachedPrlimitSupport !== null) return cachedPrlimitSupport;
  cachedPrlimitSupport = await hasBin('prlimit');
  return cachedPrlimitSupport;
}

/**
 * Wraps a command with `prlimit --core=0` to suppress core dumps. On hosts where
 * core_pattern invokes a slow coredump helper (e.g. systemd-coredump), crashing
 * children can otherwise stay unreaped for seconds and be misclassified as timeouts.
 */
export function buildNoCoreCommand(
  cmd: string,
  args: string[],
  usePrlimit: boolean,
): { cmd: string; args: string[] } {
  if (!usePrlimit) return { cmd, args };
  return { cmd: 'prlimit', args: ['--core=0', '--', cmd, ...args] };
}

export async function triageBinaryFile(filePath: string): Promise<BinaryTriageReport> {
  const resolved = path.resolve(filePath);
  const bytes = await fs.readFile(resolved);
  const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
  const fileName = path.basename(resolved);

  const [fileOk, readelfOk, objdumpOk, gdbOk, straceOk, ltraceOk, valgrindOk] = await Promise.all([
    hasBin('file'),
    hasBin('readelf'),
    hasBin('objdump'),
    hasBin('gdb'),
    hasBin('strace'),
    hasBin('ltrace'),
    hasBin('valgrind'),
  ]);

  let fileOutput: string | undefined;
  if (fileOk) {
    fileOutput = await execFileAsync('file', ['-b', resolved], { timeout: 3000 })
      .then((r) => r.stdout.trim())
      .catch(() => undefined);
  }

  let elfDetails: ElfDetailedMeta | undefined;
  let format = fileOutput || 'unknown';
  const rwxSections: string[] = [];
  const highEntropySections: Array<{ name: string; entropy: number; size: number }> = [];
  const riskyImports: string[] = [];
  const hardeningNotes: string[] = [];

  if (isElfBinary(new Uint8Array(bytes))) {
    const analysis = analyzeElfBinaryComplete(new Uint8Array(bytes), fileName, sha256);
    elfDetails = analysis.project.carteMeta?.elfDetails;
    format = analysis.project.language || 'Linux ELF';

    if (elfDetails) {
      if (!elfDetails.hasNxStack) hardeningNotes.push('Pile exécutable (NX désactivé)');
      if (!elfDetails.isPie) hardeningNotes.push('PIE désactivé (adresses fixes)');
      if (elfDetails.relro === 'none') hardeningNotes.push('RELRO absent');
      else if (elfDetails.relro === 'partial') hardeningNotes.push('RELRO partiel');
      if (!elfDetails.hasCanary) hardeningNotes.push('Stack canary absent');
      if (!elfDetails.hasFortify) hardeningNotes.push('FORTIFY_SOURCE absent');
      if (elfDetails.rpath) hardeningNotes.push(`RPATH/RUNPATH présent (${elfDetails.rpath})`);

      for (const sec of elfDetails.sections) {
        if (sec.writable && sec.executable) {
          rwxSections.push(sec.name);
        }
        if (sec.size >= 1024 && sec.entropy >= 7.2) {
          highEntropySections.push({ name: sec.name, entropy: Number(sec.entropy.toFixed(2)), size: sec.size });
        }
      }
      if (rwxSections.length > 0) {
        hardeningNotes.push(`Sections RWX détectées : ${rwxSections.join(', ')}`);
      }
    }

    for (const node of analysis.project.nodes) {
      const cleanName = node.name.replace(/@plt$/i, '').replace(/@@.*$/, '').trim();
      if (RISKY_LIBC_IMPORTS.has(cleanName) && !riskyImports.includes(cleanName)) {
        riskyImports.push(cleanName);
      }
    }
  }

  return {
    fileName,
    sizeBytes: bytes.length,
    sha256,
    format,
    elfDetails,
    rwxSections,
    highEntropySections,
    riskyImports,
    hardeningNotes,
    availableDiagnostics: {
      file: fileOk,
      readelf: readelfOk,
      objdump: objdumpOk,
      gdb: gdbOk,
      strace: straceOk,
      ltrace: ltraceOk,
      valgrind: valgrindOk,
    },
    fileOutput,
  };
}

function normalizeStderrSignature(stderr: string): string {
  return stderr
    .replace(/0x[0-9a-f]+/gi, '0xADDR')
    .replace(/\b\d{4,}\b/g, 'NUM')
    .trim()
    .split(/\r?\n/)
    .slice(0, 3)
    .join('|')
    .slice(0, 200);
}

function computeCrashSignature(signal: string | null, exitCode: number | null, stderr: string): string {
  const norm = `${signal ?? 'EXIT'}|${exitCode ?? 'null'}|${normalizeStderrSignature(stderr)}`;
  return crypto.createHash('sha256').update(norm).digest('hex').slice(0, 12);
}

function formatInputPreview(buf: Buffer): string {
  const printable = buf.toString('utf8');
  if (/^[\x20-\x7e\t\r\n]*$/.test(printable) && buf.length <= 160) {
    return JSON.stringify(printable);
  }
  return `len=${buf.length} hex=${buf.subarray(0, 48).toString('hex')}${buf.length > 48 ? '...' : ''}`;
}

function mutateBuffer(base: Buffer, rand: () => number): Buffer {
  const choice = rand();
  if (choice < 0.2 && base.length > 0) {
    // Repeat/expand to stress length bounds
    const reps = 2 + Math.floor(rand() * 12);
    return Buffer.concat(Array.from({ length: reps }, () => base)).subarray(0, 4096);
  }
  if (choice < 0.4) {
    // Long ASCII boundary buffer
    const len = [32, 64, 128, 256, 512, 1024, 2048][Math.floor(rand() * 7)];
    const ch = [0x41, 0x42, 0x30, 0x25, 0x0a][Math.floor(rand() * 5)];
    return Buffer.alloc(len, ch);
  }
  if (choice < 0.6 && base.length > 0) {
    // Single-byte flips
    const copy = Buffer.from(base);
    const flips = 1 + Math.floor(rand() * 4);
    for (let i = 0; i < flips; i++) {
      const idx = Math.floor(rand() * copy.length);
      copy[idx] = Math.floor(rand() * 256);
    }
    return copy;
  }
  if (choice < 0.8) {
    // Boundary integers / delimiters / format tokens
    const tokens = ['0', '-1', '-2147483648', '2147483647', '4294967295', '999999999999', '%s%s%s%s', '%n', '\x00', '\n', '../../', 'NaN', 'null'];
    const count = 1 + Math.floor(rand() * 6);
    return Buffer.from(Array.from({ length: count }, () => tokens[Math.floor(rand() * tokens.length)]).join(' '), 'utf8');
  }
  // Truncate or random slice
  if (base.length > 1) {
    const end = Math.max(1, Math.floor(rand() * base.length));
    return base.subarray(0, end);
  }
  return Buffer.from('A'.repeat(16 + Math.floor(rand() * 64)));
}

async function runSingleElfInput(params: {
  binPath: string;
  runDir: string;
  env: NodeJS.ProcessEnv;
  useUnshare: boolean;
  usePrlimit: boolean;
  mode: 'stdin' | 'argv';
  input: Buffer;
  timeoutMs: number;
}): Promise<{ exitCode: number | null; signal: string | null; stdout: string; stderr: string; timedOut: boolean }> {
  const execArgs =
    params.mode === 'argv'
      ? [params.input.toString('utf8').replace(/\0/g, '').slice(0, 4096)]
      : [];
  const finalCmd = params.useUnshare ? 'unshare' : params.binPath;
  const finalArgs = params.useUnshare
    ? [
        ...buildUnshareArgs({ isolateNetwork: isSandboxNetworkIsolationEnabled() }),
        params.binPath,
        ...execArgs,
      ]
    : execArgs;
  const wrapped = buildNoCoreCommand(finalCmd, finalArgs, params.usePrlimit);

  return new Promise((resolve) => {
    const child = spawn(wrapped.cmd, wrapped.args, {
      cwd: params.runDir,
      env: params.env,
      detached: true,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let settled = false;
    let killTimer: NodeJS.Timeout | undefined;
    const finish = (exitCode: number | null, signal: string | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
      resolve({ exitCode, signal, stdout, stderr, timedOut });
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
      }, 200);
      killTimer.unref();
    }, params.timeoutMs);

    child.stdout.on('data', (c: Buffer) => {
      if (stdout.length < 16_384) stdout += c.toString('utf8');
    });
    child.stderr.on('data', (c: Buffer) => {
      if (stderr.length < 16_384) stderr += c.toString('utf8');
    });
    child.on('error', (err) => finish(1, err.message));
    child.on('close', (code, signal) => finish(code, signal));
    if (params.mode === 'stdin' && params.input.length > 0) {
      child.stdin.write(params.input);
    }
    child.stdin.end();
  });
}


/**
 * Local, sandboxed mutation-based ELF fuzzer with crash deduplication by signature hash,
 * automatic delta input minimization, and optional gdb -batch backtrace capture for triage.
 */
export async function fuzzElfBinary(params: {
  binaryPath: string;
  mode?: 'stdin' | 'argv';
  budgetMs?: number;
  maxExecutions?: number;
  perRunTimeoutMs?: number;
  seed?: number;
  extraSeeds?: Buffer[];
  captureBacktrace?: boolean;
}): Promise<BinaryFuzzReport> {
  const mode = params.mode === 'argv' ? 'argv' : 'stdin';
  const budgetMs = Math.max(500, Math.min(params.budgetMs ?? 4000, 60_000));
  const maxExecutions = Math.max(10, Math.min(params.maxExecutions ?? 200, 5000));
  const perRunTimeoutMs = Math.max(100, Math.min(params.perRunTimeoutMs ?? 600, 3000));
  const seed = params.seed ?? 42;
  const rand = createMulberry32(seed);

  const srcBin = path.resolve(params.binaryPath);
  const runDir = path.join(os.tmpdir(), 'jedi-bin-fuzz', crypto.randomUUID());
  await fs.mkdir(runDir, { recursive: true });
  const mountedBin = path.join(runDir, 'target.elf');

  try {
    await fs.copyFile(srcBin, mountedBin);
    await fs.chmod(mountedBin, 0o555);

    const canUnshare = await supportsLinuxUnshare();
    const usePrlimit = await supportsPrlimit();
    const env = buildSanitizedEnv(runDir);
    const corpus: Buffer[] = [
      Buffer.alloc(0),
      Buffer.from('A\n'),
      Buffer.from('0\n'),
      Buffer.from('-1\n'),
      Buffer.from('2147483647\n'),
      Buffer.from('A'.repeat(128) + '\n'),
      Buffer.from('A'.repeat(512) + '\n'),
      Buffer.from('%s%s%s%s%s\n'),
      ...(params.extraSeeds ?? []),
    ];

    const crashesBySig = new Map<string, { finding: BinaryCrashFinding; rawInput: Buffer }>();
    let totalExecutions = 0;
    let totalCrashHits = 0;
    let timeouts = 0;
    const start = Date.now();

    for (let i = 0; i < maxExecutions; i++) {
      if (Date.now() - start >= budgetMs) break;
      const input =
        i < corpus.length
          ? corpus[i]
          : mutateBuffer(corpus[Math.floor(rand() * corpus.length)], rand);

      const res = await runSingleElfInput({
        binPath: mountedBin,
        runDir,
        env,
        useUnshare: canUnshare,
        usePrlimit,
        mode,
        input,
        timeoutMs: perRunTimeoutMs,
      });
      totalExecutions += 1;

      if (res.timedOut) {
        timeouts += 1;
        continue;
      }

      const isCrash =
        (res.signal !== null && CRASH_SIGNALS.has(res.signal)) ||
        (res.exitCode !== null && res.exitCode >= 128 && res.exitCode <= 192) ||
        /stack smashing detected|segmentation fault|addresssanitizer|undefinedbehavior|double free|corrupted/i.test(res.stderr);

      if (!isCrash) continue;
      totalCrashHits += 1;

      const sig = computeCrashSignature(res.signal, res.exitCode, res.stderr);
      const existing = crashesBySig.get(sig);
      if (existing) {
        existing.finding.occurrences += 1;
        if (input.length < existing.rawInput.length) {
          existing.rawInput = Buffer.from(input);
          existing.finding.minimizedPreview = formatInputPreview(input);
          existing.finding.minimizedLength = input.length;
        }
        continue;
      }

      // Quick binary-search length shrink for the unique crash input
      let minBuf = Buffer.from(input);
      if (minBuf.length > 8) {
        let lo = 1;
        let hi = minBuf.length;
        for (let step = 0; step < 8 && lo < hi; step++) {
          const mid = Math.floor((lo + hi) / 2);
          const cand = minBuf.subarray(0, mid);
          const check = await runSingleElfInput({
            binPath: mountedBin,
            runDir,
            env,
            useUnshare: canUnshare,
            usePrlimit,
            mode,
            input: cand,
            timeoutMs: perRunTimeoutMs,
          });
          totalExecutions += 1;
          const stillCrash =
            (check.signal !== null && CRASH_SIGNALS.has(check.signal)) ||
            check.signal === res.signal ||
            /stack smashing detected|segmentation fault|addresssanitizer|double free/i.test(check.stderr);
          if (stillCrash && computeCrashSignature(check.signal, check.exitCode, check.stderr) === sig) {
            minBuf = Buffer.from(cand);
            hi = mid;
          } else {
            lo = mid + 1;
          }
        }
      }

      let triage: CrashTriageResult | undefined;
      if (params.captureBacktrace) {
        triage = await triageCrashWithGdb({ binaryPath: srcBin, mode, input: minBuf, timeoutMs: 12_000 });
      }

      crashesBySig.set(sig, {
        rawInput: minBuf,
        finding: {
          signatureHash: sig,
          signal: res.signal,
          exitCode: res.exitCode,
          mode,
          inputPreview: formatInputPreview(input),
          minimizedPreview: formatInputPreview(minBuf),
          inputLength: input.length,
          minimizedLength: minBuf.length,
          occurrences: 1,
          stderrSnippet: res.stderr.trim().slice(0, 600),
          stdoutSnippet: res.stdout.trim().slice(0, 400),
          gdbBacktrace: triage?.rawGdbOutput ? triage.rawGdbOutput.slice(0, 3000) : undefined,
          triage,
        },
      });
    }

    const durationMs = Math.max(1, Date.now() - start);
    return {
      fileName: path.basename(srcBin),
      mode,
      seed,
      totalExecutions,
      durationMs,
      execsPerSecond: Math.round((totalExecutions / durationMs) * 1000),
      uniqueCrashes: Array.from(crashesBySig.values()).map((v) => v.finding),
      totalCrashHits,
      timeouts,
      networkIsolated: canUnshare && isSandboxNetworkIsolationEnabled(),
    };
  } finally {
    await fs.rm(runDir, { recursive: true, force: true }).catch(() => undefined);
  }
}
