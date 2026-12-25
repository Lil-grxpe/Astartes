/**
 * Mini-benchmark déterministe hors-ligne (sans LLM, sans réseau, sans Docker).
 *
 * Mode oracle (défaut) : compile les cibles C de bench/targets dans un dossier
 * temporaire puis exécute les moteurs Jedi déterministes : SAST source, triage
 * binaire pwn, exécution locale (runBinaryLocal) et triage gdb (findCrashOffset)
 * avec l'entrée de référence de expected.json.
 *
 * Mode aveugle (`--blind`) : aucune entrée gagnante n'est fournie. Chaque cible
 * de bench/targets/blind est compilée, triée statiquement puis fuzzée par
 * tranches bornées (fuzzElfBinary) ; tout crash est confirmé par crashTriage/gdb
 * quand disponible. Chaque échec d'outil est consigné comme limitation
 * explicite ; le script ne crashe pas pour autant.
 */

import { execFile } from 'node:child_process';
import fsSync, { type Dirent } from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  computeClassificationMetrics,
  countFoundStatuses,
  falsePositiveRate,
  formatMarkdownTable,
  formatMetric,
  median,
  medianTimeToFirstCrash,
  summarizeTimings,
  type ClassificationMetrics,
  type ClassificationSample,
  type FoundStatus,
} from '../server/benchmarkMetrics.ts';
import { fuzzElfBinary, type BinaryCrashFinding, type BinaryFuzzReport } from '../server/binaryFuzzTriage.ts';
import { findCrashOffset } from '../server/crashTriage.ts';
import { runBinaryLocal, triageBinaryPwn } from '../server/pwnBridge.ts';
import { supportsLinuxUnshare } from '../server/sandboxRunner.ts';
import { runIndependentSastScan } from '../server/sastScanner.ts';

const execFileAsync = promisify(execFile);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const ENGINE_NAMES = ['staticSource', 'staticBinary', 'dynamicRun', 'dynamicGdb'] as const;
type EngineName = (typeof ENGINE_NAMES)[number];

interface CompileSpec {
  /** Source à compiler, relative au dossier de la cible (défaut : main.c). */
  source?: string;
  /** Flags gcc ; défaut : -O0 -g -std=gnu11. */
  flags?: string[];
}

interface PatchDiffSpec {
  /** Source corrigée (v2), relative au dossier de la cible. */
  fixedSource: string;
  /** Flags de compilation de la version corrigée. */
  fixedFlags?: string[];
}

interface ExpectedFile {
  vulnerable: boolean;
  bugType?: string;
  function?: string;
  crashingInput?: string;
  /** Mode aveugle uniquement : personnalise source/flags de compilation. */
  compile?: CompileSpec;
  /** Mode aveugle uniquement : rejoue la découverte sur la version corrigée. */
  patchDiff?: PatchDiffSpec;
}

interface EngineOutcome {
  detected: boolean;
  available: boolean;
  durationMs: number;
  atMs: number;
  detail: string;
  error?: string;
  crash?: Record<string, unknown>;
}

interface RunRecord {
  index: number;
  detected: boolean;
  wallMs: number;
  cpuMs: number;
  firstDetectionMs: number | null;
  engines: Record<EngineName, EngineOutcome>;
  crash: Record<string, unknown> | null;
}

interface TargetRecord {
  name: string;
  dir: string;
  expected: ExpectedFile;
  compiled: boolean;
  compileMs: number;
  compileError: string | null;
  runs: RunRecord[];
  summary: {
    detected: boolean;
    detectionRate: number;
    medianMs: number | null;
    iqrMs: number | null;
    cpuTotalMs: number;
    firstDetectionMs: number | null;
    engineDetected: Record<EngineName, boolean | null>;
    crash: Record<string, unknown> | null;
  };
}

const CRASH_SIGNALS = new Set(['SIGSEGV', 'SIGABRT', 'SIGBUS', 'SIGFPE', 'SIGILL', 'SIGTRAP', 'SIGSYS']);
const DANGEROUS_SOURCE_RULES = new Set(['c-unsafe-buffer', 'c-format-string', 'c-system-popen']);

interface ParsedOptions {
  runs: number;
  targetsDir: string;
  outFile: string;
  timeoutMs: number;
  gdbTimeoutMs: number;
  warnings: string[];
  blind: boolean;
  blindBudgetMs: number;
  blindMaxExecutions: number;
  blindTotalBudgetMs: number;
}

function parseArgs(argv: string[]): ParsedOptions {
  let runs = 1;
  let targetsDir = path.join(ROOT, 'bench', 'targets');
  let outFile = path.join(ROOT, 'artifacts', 'benchmark-report.json');
  let timeoutMs = 3000;
  let gdbTimeoutMs = 5000;
  let blind = false;
  let blindBudgetMs = 60_000;
  let blindMaxExecutions = 5000;
  let blindTotalBudgetMs = 480_000;
  let targetsExplicit = false;
  let outExplicit = false;
  const warnings: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = (): string => {
      const value = argv[++i];
      if (value === undefined) throw new Error(`Valeur manquante pour ${arg}`);
      return value;
    };
    if (arg === '--runs') {
      const parsed = Number.parseInt(next(), 10);
      if (!Number.isFinite(parsed) || parsed < 1) throw new Error('--runs doit être un entier >= 1');
      if (parsed > 5) warnings.push(`--runs=${parsed} ramené au maximum de 5.`);
      runs = Math.max(1, Math.min(5, parsed));
    } else if (arg === '--targets') {
      const value = next();
      targetsDir = path.isAbsolute(value) ? value : path.resolve(process.cwd(), value);
      targetsExplicit = true;
    } else if (arg === '--out') {
      const value = next();
      outFile = path.isAbsolute(value) ? value : path.resolve(process.cwd(), value);
      outExplicit = true;
    } else if (arg === '--timeout') {
      const parsed = Number.parseInt(next(), 10);
      if (!Number.isFinite(parsed) || parsed < 100) throw new Error('--timeout doit être >= 100 ms');
      timeoutMs = Math.min(parsed, 30_000);
    } else if (arg === '--gdb-timeout') {
      const parsed = Number.parseInt(next(), 10);
      if (!Number.isFinite(parsed) || parsed < 1000) throw new Error('--gdb-timeout doit être >= 1000 ms');
      gdbTimeoutMs = Math.min(parsed, 30_000);
    } else if (arg === '--blind') {
      blind = true;
    } else if (arg === '--blind-budget') {
      const parsed = Number.parseInt(next(), 10);
      if (!Number.isFinite(parsed) || parsed < 1000) throw new Error('--blind-budget doit être >= 1000 ms');
      blindBudgetMs = Math.min(parsed, 120_000);
    } else if (arg === '--blind-max-execs') {
      const parsed = Number.parseInt(next(), 10);
      if (!Number.isFinite(parsed) || parsed < 64) throw new Error('--blind-max-execs doit être >= 64');
      blindMaxExecutions = Math.min(parsed, 5000);
    } else if (arg === '--blind-total-budget') {
      const parsed = Number.parseInt(next(), 10);
      if (!Number.isFinite(parsed) || parsed < 10_000) throw new Error('--blind-total-budget doit être >= 10000 ms');
      blindTotalBudgetMs = Math.min(parsed, 600_000);
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        'Usage: npm run bench -- [--runs 1..5] [--targets dir] [--out file] [--timeout ms] [--gdb-timeout ms]',
      );
      console.log(
        '       npm run bench -- --blind [--blind-budget ms] [--blind-max-execs n] [--blind-total-budget ms]',
      );
      process.exit(0);
    } else {
      throw new Error(`Option inconnue: ${arg}`);
    }
  }
  if (blind && !targetsExplicit) targetsDir = path.join(ROOT, 'bench', 'targets', 'blind');
  if (blind && !outExplicit) outFile = path.join(ROOT, 'artifacts', 'benchmark-blind-report.json');
  return { runs, targetsDir, outFile, timeoutMs, gdbTimeoutMs, warnings, blind, blindBudgetMs, blindMaxExecutions, blindTotalBudgetMs };
}

function readProcCpuMs(): number | null {
  try {
    const raw = fsSync.readFileSync('/proc/self/stat', 'utf8');
    const rparen = raw.lastIndexOf(')');
    if (rparen < 0) return null;
    const fields = raw.slice(rparen + 2).trim().split(/\s+/);
    // Après comm: [0]=state, utime=11, stime=12, cutime=13, cstime=14 (champs 14..17).
    const active = Number(fields[11]);
    const kernel = Number(fields[12]);
    const children = Number(fields[13]);
    const childrenKernel = Number(fields[14]);
    if (![active, kernel, children, childrenKernel].every(Number.isFinite)) return null;
    // Le noyau Linux expose ces compteurs en ticks (USER_HZ = 100 en pratique).
    return ((active + kernel + children + childrenKernel) / 100) * 1000;
  } catch {
    return null;
  }
}

function cpuNowMs(): number {
  const proc = readProcCpuMs();
  if (proc !== null) return proc;
  const usage = process.cpuUsage();
  return (usage.user + usage.system) / 1000;
}

function roundMs(value: number): number {
  return Math.round(value * 100) / 100;
}

function isCrashRun(result: { exitCode: number | null; signal: string | null; stderr: string; timedOut: boolean }): boolean {
  if (result.timedOut) return false;
  if (result.signal && CRASH_SIGNALS.has(result.signal)) return true;
  if (result.exitCode !== null && result.exitCode >= 128 && result.exitCode <= 192) return true;
  return /segmentation fault|stack smashing|aborted|corrupted|double free|invalid pointer|sanitizer/i.test(result.stderr);
}

async function runStaticSource(
  cFile: string,
  atMs: number,
): Promise<EngineOutcome> {
  const start = performance.now();
  try {
    const report = await runIndependentSastScan({ targetPath: cFile });
    const relevant = report.findings.filter(
      (f) => DANGEROUS_SOURCE_RULES.has(f.ruleId) || f.category === 'memory_safety' || f.category === 'format_string',
    );
    const ruleCounts = new Map<string, number>();
    for (const finding of relevant) ruleCounts.set(finding.ruleId, (ruleCounts.get(finding.ruleId) ?? 0) + 1);
    const detail = relevant.length === 0
      ? 'aucun motif mémoire/format détecté'
      : Array.from(ruleCounts, ([rule, count]) => `${rule}×${count}`).join(', ');
    return {
      detected: relevant.length > 0,
      available: true,
      durationMs: roundMs(performance.now() - start),
      atMs,
      detail,
    };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      detected: false,
      available: false,
      durationMs: roundMs(performance.now() - start),
      atMs,
      detail: 'échec SAST',
      error: message,
    };
  }
}

async function runStaticBinary(
  binaryPath: string,
  atMs: number,
): Promise<EngineOutcome> {
  const start = performance.now();
  try {
    const report = await triageBinaryPwn(binaryPath);
    const risky = report.riskyImports ?? [];
    return {
      detected: risky.length > 0,
      available: true,
      durationMs: roundMs(performance.now() - start),
      atMs,
      detail: risky.length === 0 ? 'aucun import à risque' : `imports: ${risky.join(', ')}`,
    };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      detected: false,
      available: false,
      durationMs: roundMs(performance.now() - start),
      atMs,
      detail: 'échec triage binaire',
      error: message,
    };
  }
}

async function runDynamicRun(
  binaryPath: string,
  input: string,
  timeoutMs: number,
  atMs: number,
): Promise<EngineOutcome> {
  const start = performance.now();
  try {
    const result = await runBinaryLocal({ binaryPath, stdin: input, timeoutMs });
    const crashed = isCrashRun(result);
    const crash = {
      exitCode: result.exitCode,
      signal: result.signal,
      timedOut: result.timedOut,
      durationMs: roundMs(result.durationMs),
      networkIsolated: result.networkIsolated,
      stderrSnippet: result.stderr.slice(0, 240),
    };
    return {
      detected: crashed,
      available: true,
      durationMs: roundMs(performance.now() - start),
      atMs,
      detail: result.timedOut
        ? `timeout ${timeoutMs}ms`
        : `exit=${result.exitCode ?? 'null'} signal=${result.signal ?? '-'}`,
      crash,
    };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      detected: false,
      available: false,
      durationMs: roundMs(performance.now() - start),
      atMs,
      detail: 'échec exécution locale',
      error: message,
    };
  }
}

async function runDynamicGdb(
  binaryPath: string,
  input: string,
  timeoutMs: number,
  atMs: number,
): Promise<EngineOutcome> {
  const start = performance.now();
  try {
    const result = await findCrashOffset({ binaryPath, input, timeoutMs });
    if (!result.gdbUsed) {
      return {
        detected: false,
        available: false,
        durationMs: roundMs(performance.now() - start),
        atMs,
        detail: 'gdb indisponible',
        error: 'gdb n’a pas pu être exécuté',
      };
    }
    const detected = result.verdict !== 'no_crash' && result.verdict !== 'timeout';
    return {
      detected,
      available: true,
      durationMs: roundMs(performance.now() - start),
      atMs,
      detail: `${result.verdict} signal=${result.signal ?? '-'}`,
      crash: {
        verdict: result.verdict,
        signal: result.signal,
        exitCode: result.exitCode,
        faultType: result.faultType,
        stackSmashing: result.stackSmashing,
        ripControlled: result.ripControlled,
      },
    };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      detected: false,
      available: false,
      durationMs: roundMs(performance.now() - start),
      atMs,
      detail: 'échec triage gdb',
      error: message,
    };
  }
}

function toSample(target: TargetRecord): ClassificationSample {
  return { actual: Boolean(target.expected.vulnerable), predicted: target.summary.detected };
}

function engineMetrics(targets: TargetRecord[], engine: EngineName): { metrics: ClassificationMetrics | null; evaluatedTargets: number } {
  const evaluated = targets.filter((t) => t.runs.some((r) => r.engines[engine]?.available));
  if (evaluated.length === 0) return { metrics: null, evaluatedTargets: 0 };
  const samples = evaluated.map((t) => ({
    actual: Boolean(t.expected.vulnerable),
    predicted: t.runs.some((r) => r.engines[engine]?.available && r.engines[engine]?.detected),
  }));
  return { metrics: computeClassificationMetrics(samples), evaluatedTargets: evaluated.length };
}

function engineCell(target: TargetRecord, engine: EngineName): string {
  const outcomes = target.runs.map((r) => r.engines[engine]).filter(Boolean);
  const available = outcomes.filter((o) => o.available);
  if (available.length === 0) return 'n/a';
  return available.some((o) => o.detected) ? 'oui' : 'non';
}

function crashLabel(crash: Record<string, unknown> | null): string {
  if (!crash) return 'aucun';
  if (crash.timedOut) return 'timeout';
  if (typeof crash.signal === 'string' && crash.signal) return crash.signal;
  if (typeof crash.exitCode === 'number') return `exit ${crash.exitCode}`;
  if (typeof crash.verdict === 'string') return crash.verdict;
  return 'crash';
}

// ---------------------------------------------------------------------------
// Mode aveugle : découverte sans entrée gagnante, par tranches bornées.
// ---------------------------------------------------------------------------

/** Tranches d'exécutions, croissantes : borne le temps jusqu'au premier crash. */
const BLIND_SLICES = [64, 256, 1024, 5000] as const;
const BLIND_SEED = 42;
const BLIND_PER_RUN_TIMEOUT_MS = 300;

interface BlindCrashRecord {
  signatureHash: string;
  signal: string | null;
  exitCode: number | null;
  minimizedPreview: string;
  minimizedLength: number;
  occurrences: number;
  triageVerdict: string | null;
  triageConfirmed: boolean;
  gdbUsed: boolean;
  signalConfirmed: boolean;
  faultType: string | null;
  stackSmashing: boolean;
}

interface BlindFuzzOutcome {
  available: boolean;
  error?: string;
  /** Temps de la dernière tranche exécutée (la plus profonde). */
  lastSliceMs: number;
  /** Exécutions de la dernière tranche (la plus profonde). */
  executions: number;
  execsPerSecond: number;
  timeouts: number;
  networkIsolated: boolean;
  slicesRun: number;
  crashes: BlindCrashRecord[];
  totalCrashHits: number;
  firstCrash: { lowerMs: number; upperMs: number; sliceExecutions: number } | null;
}

interface PatchDiffOutcome {
  fixedSource: string;
  fixedCompiled: boolean;
  fixedCompileError: string | null;
  replayExecutions: number;
  replayExpected: number;
  replayComplete: boolean;
  crashInFixed: boolean | null;
  /** true = le correctif empêche le crash ; false = il ne discrimine pas ; null = non concluant. */
  discriminates: boolean | null;
  note: string;
}

interface BlindTargetRecord {
  name: string;
  dir: string;
  expected: ExpectedFile;
  compiled: boolean;
  compileMs: number;
  compileError: string | null;
  compileSource: string;
  compileFlags: string[];
  seeds: number;
  staticSource: EngineOutcome | null;
  staticBinary: EngineOutcome | null;
  staticFlagged: boolean;
  fuzz: BlindFuzzOutcome | null;
  patchDiff: PatchDiffOutcome | null;
  found: FoundStatus;
  crashObserved: boolean;
  crashConfirmed: boolean;
  falsePositive: boolean;
  notes: string[];
}

function emptyFuzzOutcome(): BlindFuzzOutcome {
  return {
    available: false,
    lastSliceMs: 0,
    executions: 0,
    execsPerSecond: 0,
    timeouts: 0,
    networkIsolated: false,
    slicesRun: 0,
    crashes: [],
    totalCrashHits: 0,
    firstCrash: null,
  };
}

function toBlindCrash(finding: BinaryCrashFinding): BlindCrashRecord {
  const triage = finding.triage;
  const signalConfirmed =
    (finding.signal !== null && CRASH_SIGNALS.has(finding.signal)) ||
    (finding.exitCode !== null && finding.exitCode >= 128 && finding.exitCode <= 192);
  const triageConfirmed = Boolean(
    triage && triage.gdbUsed && triage.verdict !== 'no_crash' && triage.verdict !== 'timeout',
  );
  return {
    signatureHash: finding.signatureHash,
    signal: finding.signal,
    exitCode: finding.exitCode,
    minimizedPreview: finding.minimizedPreview,
    minimizedLength: finding.minimizedLength,
    occurrences: finding.occurrences,
    triageVerdict: triage?.verdict ?? null,
    triageConfirmed,
    gdbUsed: Boolean(triage?.gdbUsed),
    signalConfirmed,
    faultType: triage?.faultType ?? null,
    stackSmashing: Boolean(triage?.stackSmashing),
  };
}

/**
 * Campagne de découverte bornée : rejoue fuzzElfBinary par tranches croissantes
 * avec le même seed (séquence déterministe). La première tranche qui produit un
 * crash fournit une borne basse (temps des tranches précédentes) et une borne
 * haute (durée de la tranche), sans jamais dépasser le budget global.
 */
async function runBlindFuzz(params: {
  binaryPath: string;
  extraSeeds: Buffer[];
  maxExecutions: number;
  perTargetBudgetMs: number;
  deadline: number;
  seed: number;
}): Promise<BlindFuzzOutcome> {
  const outcome = emptyFuzzOutcome();
  let cumulativeMs = 0;
  let lastReport: BinaryFuzzReport | null = null;

  for (const slice of BLIND_SLICES) {
    if (slice > params.maxExecutions) break;
    const globalRemaining = params.deadline - performance.now();
    const targetRemaining = params.perTargetBudgetMs - cumulativeMs;
    const budget = Math.floor(Math.min(globalRemaining, targetRemaining));
    if (budget < 500) break;

    const start = performance.now();
    try {
      lastReport = await fuzzElfBinary({
        binaryPath: params.binaryPath,
        mode: 'stdin',
        budgetMs: budget,
        maxExecutions: slice,
        perRunTimeoutMs: BLIND_PER_RUN_TIMEOUT_MS,
        seed: params.seed,
        extraSeeds: params.extraSeeds,
        captureBacktrace: true,
      });
    } catch (err: unknown) {
      outcome.error = err instanceof Error ? err.message : String(err);
      break;
    }
    const durationMs = performance.now() - start;
    outcome.available = true;
    outcome.slicesRun += 1;
    outcome.lastSliceMs = roundMs(durationMs);
    outcome.executions = lastReport.totalExecutions;
    outcome.execsPerSecond = lastReport.execsPerSecond;
    outcome.timeouts = lastReport.timeouts;
    outcome.networkIsolated = lastReport.networkIsolated;

    if (lastReport.uniqueCrashes.length > 0) {
      outcome.firstCrash = {
        lowerMs: roundMs(cumulativeMs),
        upperMs: roundMs(cumulativeMs + durationMs),
        sliceExecutions: slice,
      };
      break;
    }
    cumulativeMs += durationMs;
  }

  if (lastReport) {
    outcome.crashes = lastReport.uniqueCrashes.map(toBlindCrash);
    outcome.totalCrashHits = lastReport.totalCrashHits;
  }
  return outcome;
}

async function readSeedFiles(dir: string): Promise<Buffer[]> {
  const seedsDir = path.join(dir, 'seeds');
  try {
    const entries = await fs.readdir(seedsDir, { withFileTypes: true });
    const files = entries.filter((e) => e.isFile()).map((e) => e.name).sort();
    const seeds: Buffer[] = [];
    for (const file of files) seeds.push(await fs.readFile(path.join(seedsDir, file)));
    return seeds;
  } catch {
    return [];
  }
}

function engineCellShort(outcome: EngineOutcome | null): string {
  if (!outcome) return 'n/a';
  if (!outcome.available) return 'n/a';
  return outcome.detected ? 'oui' : 'non';
}

const DEFAULT_COMPILE_FLAGS = ['-O0', '-g', '-std=gnu11'];

function resolveCompileTarget(
  expected: ExpectedFile,
  dir: string,
): { sourcePath: string; sourceLabel: string; flags: string[] } {
  const spec = expected.compile;
  const sourceLabel = typeof spec?.source === 'string' && spec.source.trim() ? spec.source : 'main.c';
  const flags = Array.isArray(spec?.flags) && spec.flags.length > 0
    ? spec.flags.map((flag) => String(flag))
    : DEFAULT_COMPILE_FLAGS;
  return { sourcePath: path.join(dir, sourceLabel), sourceLabel, flags };
}

async function compileTarget(sourcePath: string, flags: string[], outPath: string): Promise<void> {
  await execFileAsync('gcc', [...flags, '-o', outPath, sourcePath], {
    timeout: 15_000,
    maxBuffer: 512 * 1024,
  });
}

/**
 * Rejeu patch-diff : la même séquence déterministe de mutations (même seed,
 * même corpus) est rejouée sur la version corrigée jusqu'à la tranche où v1 a
 * crashé. Si v2 ne crashe pas sur cette tranche complète, le correctif
 * discrimine la découverte ; sinon le résultat est non concluant.
 */
async function runPatchDiffReplay(params: {
  name: string;
  dir: string;
  expected: PatchDiffSpec;
  benchTmp: string;
  seeds: Buffer[];
  sliceExecutions: number;
  v1UpperMs: number;
  deadline: number;
}): Promise<PatchDiffOutcome> {
  const fixedFlags = Array.isArray(params.expected.fixedFlags) && params.expected.fixedFlags.length > 0
    ? params.expected.fixedFlags.map((flag) => String(flag))
    : DEFAULT_COMPILE_FLAGS;
  const fixedBinary = path.join(params.benchTmp, `${params.name}-fixed`);
  const outcome: PatchDiffOutcome = {
    fixedSource: params.expected.fixedSource,
    fixedCompiled: false,
    fixedCompileError: null,
    replayExecutions: 0,
    replayExpected: params.sliceExecutions,
    replayComplete: false,
    crashInFixed: null,
    discriminates: null,
    note: '',
  };
  const fixedSourcePath = path.join(params.dir, params.expected.fixedSource);
  try {
    await compileTarget(fixedSourcePath, fixedFlags, fixedBinary);
    outcome.fixedCompiled = true;
  } catch (err: unknown) {
    const e = err as { stderr?: string; message?: string };
    outcome.fixedCompileError = (e.stderr || e.message || String(err)).trim().slice(0, 400);
    outcome.note = 'v2 non compilée : discrimination non vérifiable';
    return outcome;
  }

  const remaining = params.deadline - performance.now();
  const budget = Math.floor(Math.min(remaining, Math.max(3000, params.v1UpperMs * 2)));
  if (budget < 500) {
    outcome.note = 'budget global épuisé avant le rejeu v2';
    return outcome;
  }
  try {
    const report = await fuzzElfBinary({
      binaryPath: fixedBinary,
      mode: 'stdin',
      budgetMs: budget,
      maxExecutions: params.sliceExecutions,
      perRunTimeoutMs: BLIND_PER_RUN_TIMEOUT_MS,
      seed: BLIND_SEED,
      extraSeeds: params.seeds,
      captureBacktrace: false,
    });
    outcome.replayExecutions = report.totalExecutions;
    outcome.replayComplete = report.totalExecutions >= params.sliceExecutions;
    outcome.crashInFixed = report.uniqueCrashes.length > 0;
    if (outcome.crashInFixed) {
      outcome.discriminates = false;
      outcome.note = 'v2 crashe aussi : le correctif ne discrimine pas';
    } else if (outcome.replayComplete) {
      outcome.discriminates = true;
      outcome.note = 'v2 saine sur la même séquence : correctif discrimine';
    } else {
      outcome.note = `rejeu v2 incomplet (${report.totalExecutions}/${params.sliceExecutions}) : non concluant`;
    }
  } catch (err: unknown) {
    outcome.note = `rejeu v2 en échec: ${err instanceof Error ? err.message : String(err)}`;
  }
  return outcome;
}

async function runBlind(options: ParsedOptions): Promise<void> {
  const startedAt = performance.now();
  const deadline = startedAt + options.blindTotalBudgetMs;
  const limitations: string[] = [...options.warnings];
  const addLimitation = (message: string): void => {
    if (!limitations.includes(message)) limitations.push(message);
  };

  let unshareAvailable = false;
  try {
    unshareAvailable = await supportsLinuxUnshare();
  } catch (err: unknown) {
    addLimitation(`Vérification unshare impossible: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!unshareAvailable) {
    addLimitation(
      'unshare indisponible : la fuzz et les exécutions tournent sans isolation réseau ; les moteurs disponibles sont poursuivis.',
    );
  }

  let gccVersion: string | null = null;
  try {
    const res = await execFileAsync('gcc', ['--version'], { timeout: 3000 });
    gccVersion = String(res.stdout || '').split(/\r?\n/)[0]?.trim() || null;
  } catch {
    addLimitation('gcc introuvable ou inutilisable : la compilation des cibles échouera.');
  }

  let gdbAvailable = false;
  try {
    await execFileAsync('which', ['gdb'], { timeout: 2000 });
    gdbAvailable = true;
  } catch {
    addLimitation('gdb indisponible : la confirmation des crashes se limite au signal/exit code du fuzzer.');
  }

  let entries: Dirent[] = [];
  try {
    entries = await fs.readdir(options.targetsDir, { withFileTypes: true });
  } catch (err: unknown) {
    addLimitation(
      `Dossier de cibles illisible (${options.targetsDir}): ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  const targetNames = entries
    .filter((entry) => entry.isDirectory() && !entry.name.startsWith('.'))
    .map((entry) => entry.name)
    .sort();
  if (targetNames.length === 0) addLimitation(`Aucune cible trouvée dans ${options.targetsDir}.`);

  const benchTmp = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-bench-blind-'));
  const targets: BlindTargetRecord[] = [];

  try {
    for (const name of targetNames) {
      const dir = path.join(options.targetsDir, name);
      const record: BlindTargetRecord = {
        name,
        dir: path.relative(ROOT, dir),
        expected: { vulnerable: false },
        compiled: false,
        compileMs: 0,
        compileError: null,
        compileSource: 'main.c',
        compileFlags: [...DEFAULT_COMPILE_FLAGS],
        seeds: 0,
        staticSource: null,
        staticBinary: null,
        staticFlagged: false,
        fuzz: null,
        patchDiff: null,
        found: 'non',
        crashObserved: false,
        crashConfirmed: false,
        falsePositive: false,
        notes: [],
      };
      targets.push(record);

      try {
        const expected = JSON.parse(await fs.readFile(path.join(dir, 'expected.json'), 'utf8')) as ExpectedFile;
        if (typeof expected?.vulnerable !== 'boolean') throw new Error('champ "vulnerable" booléen manquant');
        record.expected = expected;
      } catch (err: unknown) {
        addLimitation(`Cible ${name} ignorée : expected.json invalide (${err instanceof Error ? err.message : String(err)}).`);
        record.notes.push('expected.json invalide');
        continue;
      }

      const compileTargetSpec = resolveCompileTarget(record.expected, dir);
      record.compileSource = compileTargetSpec.sourceLabel;
      record.compileFlags = compileTargetSpec.flags;
      const binaryPath = path.join(benchTmp, name);
      const compileStart = performance.now();
      try {
        await fs.access(compileTargetSpec.sourcePath);
        await compileTarget(compileTargetSpec.sourcePath, compileTargetSpec.flags, binaryPath);
        record.compiled = true;
      } catch (err: unknown) {
        const e = err as { stderr?: string; message?: string };
        record.compileError = (e.stderr || e.message || String(err)).trim().slice(0, 600);
        addLimitation(`Compilation échouée pour ${name} : ${record.compileError}`);
      }
      record.compileMs = roundMs(performance.now() - compileStart);
      if (!record.compiled) continue;

      // 1) Triage statique avant toute découverte dynamique.
      record.staticSource = await runStaticSource(compileTargetSpec.sourcePath, 0);
      record.staticBinary = await runStaticBinary(binaryPath, 0);
      record.staticFlagged = Boolean(record.staticSource?.detected || record.staticBinary?.detected);

      // 2) Campagne de découverte bornée, sans entrée gagnante.
      const seeds = await readSeedFiles(dir);
      record.seeds = seeds.length;
      const remainingGlobal = deadline - performance.now();
      if (remainingGlobal < 1000) {
        addLimitation(`Budget global atteint : campagne non exécutée pour ${name}.`);
        record.fuzz = { ...emptyFuzzOutcome(), error: 'budget global atteint' };
        continue;
      }
      record.fuzz = await runBlindFuzz({
        binaryPath,
        extraSeeds: seeds,
        maxExecutions: options.blindMaxExecutions,
        perTargetBudgetMs: options.blindBudgetMs,
        deadline,
        seed: BLIND_SEED,
      });
      if (record.fuzz.error) {
        addLimitation(`Fuzz en échec sur ${name} : ${record.fuzz.error}`);
      }

      const crashes = record.fuzz.crashes;
      const crashObserved = crashes.length > 0;
      record.crashObserved = crashObserved;
      const gdbConfirmed = crashes.some((c) => c.triageConfirmed);
      record.crashConfirmed = gdbConfirmed || (!gdbAvailable && crashes.some((c) => c.signalConfirmed));
      const expectedVulnerable = Boolean(record.expected.vulnerable);
      if (expectedVulnerable) {
        record.found = crashObserved ? 'oui' : record.staticFlagged ? 'partiel' : 'non';
      } else {
        record.found = crashObserved ? 'oui' : 'non';
        record.falsePositive = crashObserved;
      }
      if (crashObserved && !gdbConfirmed) {
        const signals = crashes.map((c) => c.signal ?? c.exitCode ?? '?').join(', ');
        record.notes.push(`crash observé (${signals}) mais gdb n’a pas reproduit l’entrée minimisée`);
      }
      if (expectedVulnerable && !crashObserved) {
        record.notes.push(
          record.staticFlagged ? 'aucun crash découvert ; signal statique seulement' : 'aucun crash ni signal statique',
        );
      }
      if (record.fuzz.firstCrash) {
        const { lowerMs, upperMs, sliceExecutions } = record.fuzz.firstCrash;
        record.notes.push(`1er crash dans la tranche ${sliceExecutions} exécs, borne [${lowerMs}; ${upperMs}] ms`);
      }
      if (record.expected.patchDiff && crashObserved && record.fuzz.firstCrash) {
        record.patchDiff = await runPatchDiffReplay({
          name,
          dir,
          expected: record.expected.patchDiff,
          benchTmp,
          seeds,
          sliceExecutions: record.fuzz.firstCrash.sliceExecutions,
          v1UpperMs: record.fuzz.firstCrash.upperMs,
          deadline,
        });
        record.notes.push(`patch-diff : ${record.patchDiff.note}`);
      }
      if (!expectedVulnerable && record.staticFlagged) {
        record.notes.push('piège : signal statique présent, aucun crash attendu');
      }
    }
  } finally {
    await fs.rm(benchTmp, { recursive: true, force: true }).catch(() => undefined);
  }

  const samples: ClassificationSample[] = targets.map((t) => ({
    actual: Boolean(t.expected.vulnerable),
    predicted: t.crashObserved,
  }));
  const classification = computeClassificationMetrics(samples);
  const fpr = falsePositiveRate(samples);
  const statusCounts = countFoundStatuses(targets.map((t) => t.found));
  const firstCrashUpperBounds = targets.map((t) => t.fuzz?.firstCrash?.upperMs ?? null);
  const medianFirstCrashMs = medianTimeToFirstCrash(firstCrashUpperBounds);
  const wallMs = roundMs(performance.now() - startedAt);

  addLimitation(
    'Mode aveugle : aucune entrée gagnante n’est fournie ; la découverte repose sur les mutations déterministes de fuzzElfBinary (seed fixe), pas sur un solveur.',
  );
  addLimitation(
    'Le temps jusqu’au premier crash est une borne haute : il inclut le minage et le triage gdb de la tranche où le crash apparaît.',
  );
  addLimitation(
    'Statique : SAST source (motifs mémoire/format) et imports binaires à risque. Un import comme memcpy sur la cible piège est un signal heuristique, pas un faux positif confirmé.',
  );
  addLimitation(
    `Échantillon contrôlé de ${targets.length} petites cibles C (${targets.filter((t) => t.expected.vulnerable).length} vulnérables, ${targets.filter((t) => !t.expected.vulnerable).length} saine(s)) : métriques non généralisables à des binaires réels.`,
  );
  addLimitation(
    'Le taux de faux positifs porte sur les cibles saines uniquement (2 dans ce jeu) ; la discrimination patch-diff (v2 corrigée) est comptée séparément.',
  );
  addLimitation(
    'Cible PE/installeur (ex. 3CXPhoneSystem20.exe) : non applicable au mode aveugle ELF (le runner ne fuzz que des binaires ELF Linux) ; voir les preuves pe_extract de docs/RAPPORT-LIMITES.md plutôt qu’une prétendue exécution.',
  );
  addLimitation(
    'Aucun solveur symbolique ni exécution concolique : la découverte repose sur des mutations aléatoires déterministes, certaines classes (off-by-one silencieux, OOB read sans page non mappée) peuvent rester hors d’atteinte.',
  );

  const rows = targets.map((t) => [
    t.name,
    t.expected.vulnerable ? `vuln${t.expected.bugType ? ` (${t.expected.bugType})` : ''}` : 'sain',
    t.found,
    engineCellShort(t.staticSource),
    engineCellShort(t.staticBinary),
    t.crashConfirmed ? 'oui' : 'non',
    t.fuzz?.firstCrash ? formatMetric(t.fuzz.firstCrash.upperMs, 0) : 'n/a',
    String(t.fuzz?.executions ?? 0),
    t.notes.join('; ') || (t.compiled ? '-' : 'compilation échouée'),
  ]);
  const markdownTable = formatMarkdownTable(
    ['Cible', 'Attendu', 'Trouvé', 'Statique source', 'Statique binaire', 'Crash confirmé', '1er crash (ms, borne haute)', 'Exécs (tranche)', 'Notes'],
    rows,
  );

  const report = {
    generatedAt: new Date().toISOString(),
    mode: 'blind',
    config: {
      targetsDir: path.relative(ROOT, options.targetsDir),
      perTargetBudgetMs: options.blindBudgetMs,
      maxExecutionsPerTarget: options.blindMaxExecutions,
      totalBudgetMs: options.blindTotalBudgetMs,
      slices: [...BLIND_SLICES],
      seed: BLIND_SEED,
      perRunTimeoutMs: BLIND_PER_RUN_TIMEOUT_MS,
    },
    environment: {
      node: process.version,
      platform: process.platform,
      gcc: gccVersion,
      gdbAvailable,
      unshareAvailable,
      networkIsolationActive: unshareAvailable,
    },
    limitations,
    targets,
    aggregate: {
      targetCount: targets.length,
      vulnerableCount: targets.filter((t) => t.expected.vulnerable).length,
      healthyCount: targets.filter((t) => !t.expected.vulnerable).length,
      found: statusCounts,
      crashObserved: targets.filter((t) => t.crashObserved).length,
      confirmedCrashes: targets.filter((t) => t.crashConfirmed).length,
      falsePositiveRate: fpr,
      falsePositiveTargets: targets.filter((t) => t.falsePositive).map((t) => t.name),
      classification,
      patchDiff: {
        targets: targets.filter((t) => t.patchDiff).length,
        discriminated: targets.filter((t) => t.patchDiff?.discriminates === true).map((t) => t.name),
        inconclusive: targets.filter((t) => t.patchDiff && t.patchDiff.discriminates === null).map((t) => t.name),
        notDiscriminated: targets.filter((t) => t.patchDiff?.discriminates === false).map((t) => t.name),
      },
      timeToFirstCrash: {
        n: firstCrashUpperBounds.filter((v): v is number => typeof v === 'number').length,
        valuesUpperBoundMs: firstCrashUpperBounds,
        medianUpperBoundMs: medianFirstCrashMs,
      },
      wallMs,
    },
    markdownTable,
  };

  await fs.mkdir(path.dirname(options.outFile), { recursive: true });
  await fs.writeFile(options.outFile, `${JSON.stringify(report, null, 2)}\n`, 'utf8');

  console.log('=== Benchmark aveugle Jedi (découverte sans entrée gagnante) ===');
  console.log(markdownTable);
  console.log('');
  console.log(
    `Statuts : oui=${statusCounts.oui}, partiel=${statusCounts.partiel}, non=${statusCounts.non} | crashes observés=${report.aggregate.crashObserved} | confirmés gdb=${report.aggregate.confirmedCrashes}`,
  );
  console.log(
    `Classification (crash découvert = prédit vulnérable) : précision=${formatMetric(classification.precision)} rappel=${formatMetric(classification.recall)} F1=${formatMetric(classification.f1)} (TP=${classification.tp}, FP=${classification.fp}, TN=${classification.tn}, FN=${classification.fn})`,
  );
  console.log(
    `Taux de faux positifs : ${formatMetric(fpr)} | cible piège : ${targets.filter((t) => !t.expected.vulnerable).map((t) => `${t.name}=${t.falsePositive ? 'FP' : 'aucun crash'}`).join(', ') || 'n/a'}`,
  );
  if (report.aggregate.patchDiff.targets > 0) {
    const pd = report.aggregate.patchDiff;
    console.log(
      `Patch-diff : ${pd.discriminated.length}/${pd.targets} correctif(s) discriminant(s)` +
        `${pd.notDiscriminated.length > 0 ? ` | non discriminants : ${pd.notDiscriminated.join(', ')}` : ''}` +
        `${pd.inconclusive.length > 0 ? ` | non concluants : ${pd.inconclusive.join(', ')}` : ''}`,
    );
  }
  console.log(
    `Temps médian jusqu’au premier crash (borne haute) : ${formatMetric(medianFirstCrashMs, 0)} ms (n=${report.aggregate.timeToFirstCrash.n})`,
  );
  console.log(
    `Durée totale du mode aveugle : ${(wallMs / 1000).toFixed(1)} s | unshare=${unshareAvailable ? 'oui' : 'non'} | gdb=${gdbAvailable ? 'oui' : 'non'} | gcc=${gccVersion ?? 'indisponible'}`,
  );
  console.log('Limitations :');
  for (const limitation of limitations) console.log(`- ${limitation}`);
  console.log(`Rapport JSON : ${options.outFile}`);
}

async function main(): Promise<void> {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (err: unknown) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  }
  const { runs, targetsDir, outFile, timeoutMs, gdbTimeoutMs, warnings } = options;
  if (options.blind) {
    await runBlind(options);
    return;
  }
  const limitations: string[] = [...warnings];
  const addLimitation = (message: string): void => {
    if (!limitations.includes(message)) limitations.push(message);
  };

  let unshareAvailable = false;
  try {
    unshareAvailable = await supportsLinuxUnshare();
  } catch (err: unknown) {
    addLimitation(`Vérification unshare impossible: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!unshareAvailable) {
    addLimitation(
      'unshare indisponible : runBinaryLocal et triageBinaryPwn s’exécutent sans isolation réseau ; les moteurs statiques et dynamiques locaux sont poursuivis.',
    );
  }

  let gccVersion: string | null = null;
  try {
    const res = await execFileAsync('gcc', ['--version'], { timeout: 3000 });
    gccVersion = String(res.stdout || '').split(/\r?\n/)[0]?.trim() || null;
  } catch {
    addLimitation('gcc introuvable ou inutilisable : la compilation des cibles échouera.');
  }

  let entries: Dirent[] = [];
  try {
    entries = await fs.readdir(targetsDir, { withFileTypes: true });
  } catch (err: unknown) {
    addLimitation(`Dossier de cibles illisible (${targetsDir}): ${err instanceof Error ? err.message : String(err)}`);
  }
  const targetNames = entries
    .filter((entry) => entry.isDirectory() && !entry.name.startsWith('.') && entry.name !== 'blind')
    .map((entry) => entry.name)
    .sort();
  if (targetNames.length === 0) {
    addLimitation(`Aucune cible trouvée dans ${targetsDir}.`);
  }

  const benchTmp = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-bench-'));
  const targets: TargetRecord[] = [];

  try {
    for (const name of targetNames) {
      const dir = path.join(targetsDir, name);
      const cFile = path.join(dir, 'main.c');
      const expectedFile = path.join(dir, 'expected.json');
      let expected: ExpectedFile;
      try {
        expected = JSON.parse(await fs.readFile(expectedFile, 'utf8')) as ExpectedFile;
        if (typeof expected?.vulnerable !== 'boolean') throw new Error('champ "vulnerable" booléen manquant');
      } catch (err: unknown) {
        addLimitation(`Cible ${name} ignorée : expected.json invalide (${err instanceof Error ? err.message : String(err)}).`);
        continue;
      }

      const binaryPath = path.join(benchTmp, name);
      let compiled = false;
      let compileError: string | null = null;
      let compileMs = 0;
      const compileStart = performance.now();
      try {
        await fs.access(cFile);
        await execFileAsync('gcc', ['-O0', '-g', '-std=gnu11', '-o', binaryPath, cFile], {
          timeout: 15_000,
          maxBuffer: 512 * 1024,
        });
        compiled = true;
      } catch (err: unknown) {
        const e = err as { stderr?: string; message?: string };
        compileError = (e.stderr || e.message || String(err)).trim().slice(0, 600);
        addLimitation(`Compilation échouée pour ${name} : ${compileError}`);
      }
      compileMs = roundMs(performance.now() - compileStart);

      const input = typeof expected.crashingInput === 'string' ? expected.crashingInput : 'hello\n';
      const runRecords: RunRecord[] = [];

      for (let runIndex = 0; runIndex < runs; runIndex++) {
        if (!compiled) {
          const unavailable = (label: string): EngineOutcome => ({
            detected: false,
            available: false,
            durationMs: 0,
            atMs: 0,
            detail: label,
            error: 'compilation échouée',
          });
          runRecords.push({
            index: runIndex,
            detected: false,
            wallMs: 0,
            cpuMs: 0,
            firstDetectionMs: null,
            engines: {
              staticSource: unavailable('non exécuté'),
              staticBinary: unavailable('non exécuté'),
              dynamicRun: unavailable('non exécuté'),
              dynamicGdb: unavailable('non exécuté'),
            },
            crash: null,
          });
          continue;
        }

        const runWallStart = performance.now();
        const cpuStart = cpuNowMs();
        const engines = {} as Record<EngineName, EngineOutcome>;
        const recordEngine = async (engine: EngineName, outcome: Promise<EngineOutcome>): Promise<void> => {
          const result = await outcome;
          result.atMs = roundMs(performance.now() - runWallStart);
          engines[engine] = result;
          if (!result.available && result.error) {
            addLimitation(`Moteur ${engine} en échec sur ${name} (run ${runIndex + 1}): ${result.error}`);
          }
        };

        await recordEngine('staticSource', runStaticSource(cFile, 0));
        await recordEngine('staticBinary', runStaticBinary(binaryPath, 0));
        await recordEngine('dynamicRun', runDynamicRun(binaryPath, input, timeoutMs, 0));
        await recordEngine('dynamicGdb', runDynamicGdb(binaryPath, input, gdbTimeoutMs, 0));

        const wallMs = roundMs(performance.now() - runWallStart);
        const cpuMs = Math.max(0, roundMs(cpuNowMs() - cpuStart));
        const detectedEngines = ENGINE_NAMES.filter((e) => engines[e].detected);
        const detected = detectedEngines.length > 0;
        const firstDetectionMs = detected
          ? Math.min(...detectedEngines.map((e) => engines[e].atMs))
          : null;
        const crash =
          (engines.dynamicRun.crash as Record<string, unknown> | undefined) ??
          (engines.dynamicGdb.crash as Record<string, unknown> | undefined) ??
          null;
        runRecords.push({
          index: runIndex,
          detected,
          wallMs,
          cpuMs,
          firstDetectionMs,
          engines,
          crash: engines.dynamicRun.detected || engines.dynamicRun.crash ? crash : null,
        });
      }

      const detectionTimes = runRecords.map((r) => r.wallMs);
      const timingSummary = summarizeTimings(detectionTimes);
      const firstDetectionValues = runRecords
        .map((r) => r.firstDetectionMs)
        .filter((v): v is number => typeof v === 'number');
      const engineDetected = {} as Record<EngineName, boolean | null>;
      for (const engine of ENGINE_NAMES) {
        const available = runRecords.some((r) => r.engines[engine]?.available);
        engineDetected[engine] = available
          ? runRecords.some((r) => r.engines[engine]?.available && r.engines[engine]?.detected)
          : null;
      }
      const detected = runRecords.some((r) => r.detected);
      targets.push({
        name,
        dir: path.relative(ROOT, dir),
        expected,
        compiled,
        compileMs,
        compileError,
        runs: runRecords,
        summary: {
          detected,
          detectionRate: runs > 0 ? runRecords.filter((r) => r.detected).length / runs : 0,
          medianMs: timingSummary?.median ?? null,
          iqrMs: runs > 1 ? timingSummary?.iqr ?? null : null,
          cpuTotalMs: roundMs(runRecords.reduce((acc, r) => acc + r.cpuMs, 0)),
          firstDetectionMs: firstDetectionValues.length > 0 ? Math.min(...firstDetectionValues) : null,
          engineDetected,
          crash: runRecords.find((r) => r.detected)?.crash ?? runRecords[0]?.crash ?? null,
        },
      });
    }
  } finally {
    await fs.rm(benchTmp, { recursive: true, force: true }).catch(() => undefined);
  }

  const combinedMetrics = computeClassificationMetrics(targets.map(toSample));
  const byEngine: Record<string, { metrics: ClassificationMetrics | null; evaluatedTargets: number }> = {};
  for (const engine of ENGINE_NAMES) byEngine[engine] = engineMetrics(targets, engine);

  const allRunWalls = targets.flatMap((t) => t.runs.map((r) => r.wallMs));
  const allRunCpu = targets.flatMap((t) => t.runs.map((r) => r.cpuMs));
  const wallSummary = summarizeTimings(allRunWalls);
  const cpuSummary = summarizeTimings(allRunCpu);
  const firstDetectionTargets = targets
    .filter((t) => t.expected.vulnerable && t.summary.firstDetectionMs !== null)
    .map((t) => t.summary.firstDetectionMs as number);
  const firstDetectionSummary = summarizeTimings(firstDetectionTargets);
  const missedVulnerable = targets.filter((t) => t.expected.vulnerable && !t.summary.detected);
  if (missedVulnerable.length > 0) {
    addLimitation(
      `Vulnérabilités non détectées par aucun moteur : ${missedVulnerable.map((t) => t.name).join(', ')}.`,
    );
  }
  addLimitation(
    'Détection dynamique guidée par l’entrée de référence de expected.json (reproduiseur pour les cibles vulnérables, entrée « hello » pour les contrôles sains) : ce benchmark mesure la confirmation déterministe, pas la découverte aveugle.',
  );
  addLimitation(
    'Échantillon contrôlé de 10 petites cibles C (5 vulnérables, 5 saines) : les métriques ne sont pas généralisables à des binaires réels.',
  );
  addLimitation(
    'Coût proxy CPU : ticks /proc/self/stat (processus + enfants récoltés, USER_HZ supposé 100), dépendant de la machine et des optimisations système.',
  );

  const generatedAt = new Date().toISOString();
  const report = {
    generatedAt,
    config: {
      runs,
      targetsDir: path.relative(ROOT, targetsDir),
      timeoutMs,
      gdbTimeoutMs,
      engines: [...ENGINE_NAMES],
    },
    environment: {
      node: process.version,
      platform: process.platform,
      gcc: gccVersion,
      unshareAvailable,
      networkIsolationActive: unshareAvailable,
    },
    limitations,
    targets,
    aggregate: {
      combined: combinedMetrics,
      byEngine,
      targetCount: targets.length,
      vulnerableCount: targets.filter((t) => t.expected.vulnerable).length,
      healthyCount: targets.filter((t) => !t.expected.vulnerable).length,
      wallMs: {
        summary: wallSummary,
        iqrMs: runs > 1 ? wallSummary?.iqr ?? null : null,
        totalMs: roundMs(allRunWalls.reduce((acc, v) => acc + v, 0)),
      },
      cpuProxyMs: {
        totalCpuMs: roundMs(allRunCpu.reduce((acc, v) => acc + v, 0)),
        summaryPerRun: cpuSummary,
        medianPerTargetTotalCpuMs: median(targets.map((t) => t.summary.cpuTotalMs)),
        iqrPerTargetTotalCpuMs: runs > 1
          ? summarizeTimings(targets.map((t) => t.summary.cpuTotalMs))?.iqr ?? null
          : null,
      },
      timeToFirstDetection: {
        n: firstDetectionTargets.length,
        valuesMs: firstDetectionTargets,
        medianMs: firstDetectionSummary?.median ?? null,
        iqrMs: runs > 1 ? firstDetectionSummary?.iqr ?? null : null,
      },
    },
  };

  await fs.mkdir(path.dirname(outFile), { recursive: true });
  await fs.writeFile(outFile, `${JSON.stringify(report, null, 2)}\n`, 'utf8');

  const tableRows = targets.map((t) => [
    t.name,
    t.expected.vulnerable ? `vuln${t.expected.bugType ? ` (${t.expected.bugType})` : ''}` : 'sain',
    t.summary.detected ? 'oui' : 'non',
    engineCell(t, 'staticSource'),
    engineCell(t, 'staticBinary'),
    engineCell(t, 'dynamicRun'),
    engineCell(t, 'dynamicGdb'),
    crashLabel(t.summary.crash),
    formatMetric(t.summary.medianMs, 1),
    formatMetric(t.summary.cpuTotalMs, 1),
  ]);
  const engineRows = ENGINE_NAMES.map((engine) => {
    const entry = byEngine[engine];
    const m = entry.metrics;
    return [
      engine,
      m ? formatMetric(m.precision) : 'n/a',
      m ? formatMetric(m.recall) : 'n/a',
      m ? formatMetric(m.f1) : 'n/a',
      m ? `${m.tp}/${m.fp}/${m.tn}/${m.fn}` : 'n/a',
      `${entry.evaluatedTargets}/${targets.length}`,
    ];
  });

  console.log('=== Benchmark déterministe Jedi (hors ligne, sans LLM) ===');
  console.log(
    formatMarkdownTable(
      ['Cible', 'Attendu', 'Détecté', 'Source', 'Binaire', 'Exécution', 'GDB', 'Crash/exit', 'Temps médian (ms)', 'CPU cumulé (ms)'],
      tableRows,
    ),
  );
  console.log('');
  console.log(
    `Agrégat combiné : précision=${formatMetric(combinedMetrics.precision)} rappel=${formatMetric(combinedMetrics.recall)} F1=${formatMetric(combinedMetrics.f1)} (TP=${combinedMetrics.tp}, FP=${combinedMetrics.fp}, TN=${combinedMetrics.tn}, FN=${combinedMetrics.fn}, total=${combinedMetrics.total})`,
  );
  console.log('');
  console.log(
    formatMarkdownTable(
      ['Moteur', 'Précision', 'Rappel', 'F1', 'TP/FP/TN/FN', 'Cibles évaluées'],
      engineRows,
    ),
  );
  console.log('');
  console.log(
    `Time-to-first-detection médian (cibles vulnérables) : ${formatMetric(report.aggregate.timeToFirstDetection.medianMs, 1)} ms` +
      ` (n=${report.aggregate.timeToFirstDetection.n}` +
      `${report.aggregate.timeToFirstDetection.iqrMs !== null ? `, IQR=${formatMetric(report.aggregate.timeToFirstDetection.iqrMs, 1)} ms` : ''})`,
  );
  console.log(
    `Coût proxy CPU cumulé : ${formatMetric(report.aggregate.cpuProxyMs.totalCpuMs, 1)} ms` +
      ` (médiane par cible=${formatMetric(report.aggregate.cpuProxyMs.medianPerTargetTotalCpuMs, 1)} ms` +
      `${report.aggregate.cpuProxyMs.iqrPerTargetTotalCpuMs !== null ? `, IQR=${formatMetric(report.aggregate.cpuProxyMs.iqrPerTargetTotalCpuMs, 1)} ms` : ''})`,
  );
  console.log(`Runs par cible : ${runs} | unshare=${unshareAvailable ? 'oui' : 'non'} | gcc=${gccVersion ?? 'indisponible'}`);
  if (limitations.length > 0) {
    console.log('Limitations :');
    for (const limitation of limitations) console.log(`- ${limitation}`);
  }
  console.log(`Rapport JSON : ${outFile}`);
}

main().catch((err: unknown) => {
  console.error(`Erreur inattendue du benchmark : ${err instanceof Error ? err.stack || err.message : String(err)}`);
  process.exitCode = 1;
});
