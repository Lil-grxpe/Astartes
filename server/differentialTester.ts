import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { buildNoCoreCommand } from './binaryFuzzTriage.ts';
import { buildSanitizedEnv, supportsLinuxUnshare } from './sandboxRunner.ts';
import { buildUnshareArgs, isSandboxNetworkIsolationEnabled } from './sandboxNetworkPolicy.ts';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export type DivergenceKind =
  | 'crash_asymmetry'
  | 'sanitizer_asymmetry'
  | 'timeout_asymmetry'
  | 'exit_code_divergence'
  | 'output_divergence';

export interface DifferentialExecOutcome {
  exitCode: number | null;
  signal: string | null;
  timedOut: boolean;
  sanitizerHit: boolean;
  stdoutHash: string;
  stdoutSnippet: string;
  stderrSnippet: string;
}

export interface DifferentialFinding {
  id: string;
  signature: string;
  kind: DivergenceKind;
  severity: 'critique' | 'elevee' | 'moyenne' | 'faible';
  inputLength: number;
  minimizedLength: number;
  inputPreview: string;
  outcomeA: DifferentialExecOutcome;
  outcomeB: DifferentialExecOutcome;
  occurrences: number;
  summary: string;
}

export interface DifferentialTestReport {
  targetA: string;
  targetB: string;
  mode: 'stdin' | 'argv';
  totalInputs: number;
  durationMs: number;
  divergencesFound: number;
  uniqueFindings: DifferentialFinding[];
  networkIsolated: boolean;
  limitations: string[];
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

function normalizeOutput(s: string): string {
  return s
    .replace(/0x[0-9a-fA-F]+/g, '0xADDR')
    .replace(/\b\d{6,}\b/g, 'NUM')
    .trim();
}

function hasSanitizerHit(stderr: string): boolean {
  return /ERROR:\s*(AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer|MemorySanitizer)|runtime error:/i.test(stderr);
}

function previewBuf(buf: Buffer): string {
  const txt = buf.toString('utf8');
  if (/^[\x20-\x7e\t\r\n]*$/.test(txt) && buf.length <= 160) {
    return JSON.stringify(txt);
  }
  return `len=${buf.length} hex=${buf.subarray(0, 48).toString('hex')}${buf.length > 48 ? '...' : ''}`;
}

function isCrashSignal(signal: string | null): boolean {
  return Boolean(signal && ['SIGSEGV', 'SIGABRT', 'SIGBUS', 'SIGFPE', 'SIGILL', 'SIGTRAP'].includes(signal));
}

function mutateSeed(base: Buffer, rand: () => number): Buffer {
  const r = rand();
  if (r < 0.25 && base.length > 0) {
    const copy = Buffer.from(base);
    const flips = 1 + Math.floor(rand() * 4);
    for (let i = 0; i < flips; i++) {
      const idx = Math.floor(rand() * copy.length);
      copy[idx] = Math.floor(rand() * 256);
    }
    return copy;
  }
  if (r < 0.5 && base.length > 0) {
    const reps = 2 + Math.floor(rand() * 8);
    return Buffer.concat(Array.from({ length: reps }, () => base)).subarray(0, 4096);
  }
  if (r < 0.75 && base.length > 1) {
    const cut = 1 + Math.floor(rand() * (base.length - 1));
    return base.subarray(0, cut);
  }
  const edge = ['\x00', '\xff\xff\xff\xff', '-1', '0', '9999999999', '../../etc/passwd', '{"a":1}', '%s%n'];
  const tok = edge[Math.floor(rand() * edge.length)];
  return Buffer.concat([base.subarray(0, 128), Buffer.from(tok, 'utf8')]);
}

async function hasPrlimit(): Promise<boolean> {
  try {
    await execFileAsync('which', ['prlimit'], { timeout: 2000 });
    return true;
  } catch {
    return false;
  }
}

async function runTarget(params: {
  binPath: string;
  runDir: string;
  env: NodeJS.ProcessEnv;
  useUnshare: boolean;
  usePrlimit: boolean;
  mode: 'stdin' | 'argv';
  input: Buffer;
  timeoutMs: number;
}): Promise<DifferentialExecOutcome> {
  const execArgs =
    params.mode === 'argv'
      ? [params.input.toString('utf8').replace(/\0/g, '').slice(0, 4096)]
      : [];
  const baseCmd = params.useUnshare ? 'unshare' : params.binPath;
  const baseArgs = params.useUnshare
    ? [
        ...buildUnshareArgs({ isolateNetwork: isSandboxNetworkIsolationEnabled() }),
        params.binPath,
        ...execArgs,
      ]
    : execArgs;
  const wrapped = buildNoCoreCommand(baseCmd, baseArgs, params.usePrlimit);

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
      const normOut = normalizeOutput(stdout);
      resolve({
        exitCode,
        signal,
        timedOut,
        sanitizerHit: hasSanitizerHit(stderr),
        stdoutHash: crypto.createHash('sha256').update(normOut).digest('hex').slice(0, 12),
        stdoutSnippet: stdout.slice(0, 200),
        stderrSnippet: stderr.slice(0, 200),
      });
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
    child.on('error', (err) => finish(127, err.message));
    child.on('close', (code, signal) => finish(code, signal));
    if (params.mode === 'stdin' && params.input.length > 0) {
      child.stdin.write(params.input);
    }
    child.stdin.end();
  });
}

function classifyDivergence(
  a: DifferentialExecOutcome,
  b: DifferentialExecOutcome,
  compareStdout: boolean,
): { kind: DivergenceKind; severity: DifferentialFinding['severity']; summary: string } | null {
  const crashA = isCrashSignal(a.signal);
  const crashB = isCrashSignal(b.signal);
  if (crashA !== crashB) {
    const culprit = crashA ? `A (${a.signal})` : `B (${b.signal})`;
    return {
      kind: 'crash_asymmetry',
      severity: 'critique',
      summary: `Crash asymétrique : ${culprit} plante alors que l’autre implémentation survit.`,
    };
  }
  if (a.sanitizerHit !== b.sanitizerHit) {
    const culprit = a.sanitizerHit ? 'A' : 'B';
    return {
      kind: 'sanitizer_asymmetry',
      severity: 'elevee',
      summary: `Alerte sanitizer (ASan/UBSan) déclenchée uniquement sur l’implémentation ${culprit}.`,
    };
  }
  if (a.timedOut !== b.timedOut) {
    const culprit = a.timedOut ? 'A' : 'B';
    return {
      kind: 'timeout_asymmetry',
      severity: 'elevee',
      summary: `Timeout asymétrique sur l’implémentation ${culprit} (risque DoS / boucle infinie).`,
    };
  }
  if (a.exitCode !== b.exitCode) {
    return {
      kind: 'exit_code_divergence',
      severity: 'moyenne',
      summary: `Code de sortie divergent (A=${a.exitCode ?? 'null'}, B=${b.exitCode ?? 'null'}).`,
    };
  }
  if (compareStdout && a.exitCode === 0 && a.stdoutHash !== b.stdoutHash) {
    return {
      kind: 'output_divergence',
      severity: 'faible',
      summary: `Sorties normalisées divergentes (A=${a.stdoutHash}, B=${b.stdoutHash}).`,
    };
  }
  return null;
}

/**
 * Runs differential testing between two binary implementations (A and B) of the
 * same file format or protocol on identical seed inputs and deterministic mutations.
 */
export async function runDifferentialTest(params: {
  binaryPathA: string;
  binaryPathB: string;
  mode?: 'stdin' | 'argv';
  seeds?: Array<Buffer | string>;
  seedFiles?: string[];
  maxExecutions?: number;
  seed?: number;
  timeoutPerRunMs?: number;
  compareStdout?: boolean;
}): Promise<DifferentialTestReport> {
  const start = Date.now();
  const mode = params.mode === 'argv' ? 'argv' : 'stdin';
  const maxExecutions = Math.max(1, Math.min(params.maxExecutions ?? 80, 1000));
  const timeoutMs = Math.max(100, Math.min(params.timeoutPerRunMs ?? 800, 5000));
  const compareStdout = params.compareStdout ?? true;
  const rand = createMulberry32(params.seed ?? 42);

  const srcA = path.resolve(params.binaryPathA);
  const srcB = path.resolve(params.binaryPathB);
  const runDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-diff-test-'));
  const binA = path.join(runDir, 'impl_a.bin');
  const binB = path.join(runDir, 'impl_b.bin');

  try {
    await Promise.all([fs.copyFile(srcA, binA), fs.copyFile(srcB, binB)]);
    await Promise.all([fs.chmod(binA, 0o555), fs.chmod(binB, 0o555)]);
    const [useUnshare, usePrlimit] = await Promise.all([supportsLinuxUnshare(), hasPrlimit()]);
    const env = buildSanitizedEnv(runDir);

    const corpus: Buffer[] = [];
    for (const sf of params.seedFiles ?? []) {
      const data = await fs.readFile(path.resolve(sf)).catch(() => null);
      if (data) corpus.push(data);
    }
    for (const s of params.seeds ?? []) {
      corpus.push(Buffer.isBuffer(s) ? s : Buffer.from(s, 'utf8'));
    }
    if (corpus.length === 0) {
      corpus.push(
        Buffer.alloc(0),
        Buffer.from('A\n'),
        Buffer.from('0\n'),
        Buffer.from('-1\n'),
        Buffer.from('A'.repeat(256)),
        Buffer.from('\x00\x01\x02\x03\xff\xfe'),
        Buffer.from('{"a": 1}\n'),
      );
    }

    const bySig = new Map<string, DifferentialFinding>();
    let totalInputs = 0;
    let divergencesFound = 0;

    for (let i = 0; i < maxExecutions; i++) {
      const input =
        i < corpus.length
          ? corpus[i]
          : mutateSeed(corpus[Math.floor(rand() * corpus.length)], rand);
      totalInputs++;
      const [outA, outB] = await Promise.all([
        runTarget({ binPath: binA, runDir, env, useUnshare, usePrlimit, mode, input, timeoutMs }),
        runTarget({ binPath: binB, runDir, env, useUnshare, usePrlimit, mode, input, timeoutMs }),
      ]);
      const diff = classifyDivergence(outA, outB, compareStdout);
      if (!diff) continue;
      divergencesFound++;
      const sig = crypto
        .createHash('sha256')
        .update(`${diff.kind}|${outA.signal}|${outA.exitCode}|${outB.signal}|${outB.exitCode}|${outA.sanitizerHit}|${outB.sanitizerHit}`)
        .digest('hex')
        .slice(0, 12);
      const existing = bySig.get(sig);
      if (existing) {
        existing.occurrences++;
        continue;
      }

      // Simple delta shrinking for critical/high findings
      let minimized = input;
      if (diff.severity === 'critique' || diff.severity === 'elevee') {
        let cur = input;
        for (let step = 0; step < 6 && cur.length > 2; step++) {
          const half = cur.subarray(0, Math.floor(cur.length / 2));
          const [tA, tB] = await Promise.all([
            runTarget({ binPath: binA, runDir, env, useUnshare, usePrlimit, mode, input: half, timeoutMs }),
            runTarget({ binPath: binB, runDir, env, useUnshare, usePrlimit, mode, input: half, timeoutMs }),
          ]);
          const tDiff = classifyDivergence(tA, tB, compareStdout);
          if (tDiff?.kind === diff.kind) {
            cur = half;
            minimized = half;
          } else {
            break;
          }
        }
      }

      bySig.set(sig, {
        id: `DIFF-${bySig.size + 1}`,
        signature: sig,
        kind: diff.kind,
        severity: diff.severity,
        inputLength: input.length,
        minimizedLength: minimized.length,
        inputPreview: previewBuf(minimized),
        outcomeA: outA,
        outcomeB: outB,
        occurrences: 1,
        summary: diff.summary,
      });
    }

    const sevRank = { critique: 0, elevee: 1, moyenne: 2, faible: 3 };
    const uniqueFindings = Array.from(bySig.values()).sort(
      (x, y) => sevRank[x.severity] - sevRank[y.severity] || y.occurrences - x.occurrences,
    );

    return {
      targetA: path.basename(srcA),
      targetB: path.basename(srcB),
      mode,
      totalInputs,
      durationMs: Date.now() - start,
      divergencesFound,
      uniqueFindings,
      networkIsolated: useUnshare && isSandboxNetworkIsolationEnabled(),
      limitations: [
        'Test différentiel mutationnel léger (pour les formats complexes, fournir un corpus de seeds représentatifs ou coupler avec AFL++).',
      ],
    };
  } finally {
    await fs.rm(runDir, { recursive: true, force: true }).catch(() => undefined);
  }
}
