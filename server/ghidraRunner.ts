import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import type { GhidraDecompiledFunction, GhidraGlobalEntry, GhidraStringEntry } from '../src/types/audit.ts';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT_DIR = path.resolve(__dirname, '..', 'worker', 'ghidra');

export interface GhidraAnalysisResult {
  available: boolean;
  cacheHit: boolean;
  projectDir?: string;
  projectName?: string;
  program?: string;
  language?: string;
  imageBase?: string;
  functions: GhidraDecompiledFunction[];
  strings: GhidraStringEntry[];
  globals: GhidraGlobalEntry[];
  renamesApplied: string[];
  stdout: string;
  stderr: string;
  durationMs: number;
  note?: string;
}

async function locateAnalyzeHeadless(): Promise<string | null> {
  const explicit = (process.env.GHIDRA_HEADLESS_BIN || '').trim();
  if (explicit) {
    try {
      await fs.access(explicit);
      return explicit;
    } catch {
      // fallthrough
    }
  }
  const home = (process.env.GHIDRA_HOME || '/opt/ghidra').trim();
  const candidate = path.join(home, 'support', 'analyzeHeadless');
  try {
    await fs.access(candidate);
    return candidate;
  } catch {
    // try PATH
  }
  try {
    const res = await execFileAsync('which', ['analyzeHeadless'], { timeout: 2000 });
    return res.stdout.trim() || null;
  } catch {
    return null;
  }
}

/**
 * Runs Ghidra Headless on a local binary with a persistent per-SHA-256 project
 * cache. Subsequent calls (including single-function incremental queries and
 * symbol renames) reuse the analyzed project without re-importing.
 */
export async function runGhidraAnalysis(params: {
  binaryPath: string;
  targetFunction?: string;
  renameSpec?: string;
  timeoutMs?: number;
  cacheDir?: string;
}): Promise<GhidraAnalysisResult> {
  const start = Date.now();
  const resolved = path.resolve(params.binaryPath);
  const binBytes = await fs.readFile(resolved);
  const scriptPath = path.join(SCRIPT_DIR, 'DecompileAll.java');
  const scriptBytes = await fs.readFile(scriptPath).catch(() => Buffer.alloc(0));
  const ghidraBin = await locateAnalyzeHeadless();
  if (!ghidraBin) {
    return {
      available: false,
      cacheHit: false,
      functions: [],
      strings: [],
      globals: [],
      renamesApplied: [],
      stdout: '',
      stderr: '',
      durationMs: Date.now() - start,
      note:
        'Ghidra Headless (analyzeHeadless) introuvable sur cet hôte. Utilisez le Worker Système 2 (image Docker avec Ghidra) ou définissez GHIDRA_HOME/GHIDRA_HEADLESS_BIN.',
    };
  }

  const cacheRoot = params.cacheDir || process.env.JEDI_GHIDRA_CACHE_DIR || path.join(os.tmpdir(), 'jedi-ghidra-cache');
  const cacheKey = crypto
    .createHash('sha256')
    .update(binBytes)
    .update(scriptBytes)
    .digest('hex')
    .slice(0, 24);
  const projDir = path.join(cacheRoot, cacheKey);
  const projName = `Jedi_${cacheKey}`;
  const importedName = 'jedi_target.bin';
  const inputPath = path.join(projDir, importedName);
  const gprPath = path.join(projDir, `${projName}.gpr`);
  const outJsonPath = path.join(projDir, `decompile_${crypto.randomBytes(4).toString('hex')}.json`);
  await fs.mkdir(projDir, { recursive: true });

  let cacheHit = false;
  try {
    await fs.access(gprPath);
    cacheHit = true;
  } catch {
    cacheHit = false;
  }

  if (!cacheHit) {
    await fs.writeFile(inputPath, binBytes);
  }

  const targetFn = (params.targetFunction || '').trim();
  const renameSpec = (params.renameSpec || '').trim();
  // Défaut 600 s (JEDI_GHIDRA_TIMEOUT_MS) : l'ancien défaut de 180 s tuait
  // l'analyse initiale d'un gros PE avant la première sortie JSON.
  const envTimeoutMs = Math.floor(Number(process.env.JEDI_GHIDRA_TIMEOUT_MS));
  const defaultTimeoutMs = Number.isFinite(envTimeoutMs) && envTimeoutMs > 0 ? envTimeoutMs : 600_000;
  const timeoutMs = Math.max(20_000, Math.min(params.timeoutMs ?? defaultTimeoutMs, 1_800_000));
  // analyzeHeadless est verbeux sur les gros binaires : un maxBuffer trop
  // petit (8 Mio) tuait le processus avant l'écriture du JSON de sortie.
  const envBufferMb = Math.floor(Number(process.env.JEDI_GHIDRA_MAX_BUFFER_MB));
  const maxBuffer =
    (Number.isFinite(envBufferMb) && envBufferMb > 0 ? Math.min(envBufferMb, 1024) : 64) * 1024 * 1024;
  const ghidraArgs = cacheHit
    ? [
        projDir,
        projName,
        '-process',
        importedName,
        '-noanalysis',
        '-scriptPath',
        SCRIPT_DIR,
        '-postScript',
        'DecompileAll.java',
        outJsonPath,
        targetFn,
        renameSpec,
      ]
    : [
        projDir,
        projName,
        '-import',
        inputPath,
        '-scriptPath',
        SCRIPT_DIR,
        '-postScript',
        'DecompileAll.java',
        outJsonPath,
        targetFn,
        renameSpec,
      ];

  let stdout = '';
  let stderr = '';
  try {
    const res = await execFileAsync(ghidraBin, ghidraArgs, {
      cwd: projDir,
      timeout: timeoutMs,
      maxBuffer,
      env: { ...process.env, JAVA_TOOL_OPTIONS: process.env.JAVA_TOOL_OPTIONS || '-Xmx2g' },
    });
    stdout = res.stdout;
    stderr = res.stderr;
  } catch (err: unknown) {
    const e = err as { stdout?: string; stderr?: string; message?: string; killed?: boolean };
    stdout = e.stdout || '';
    stderr = `${e.stderr || ''}\n${e.killed ? `[timeout ${timeoutMs} ms]` : e.message || ''}`;
  }

  let parsed: {
    functions?: GhidraDecompiledFunction[];
    strings?: GhidraStringEntry[];
    globals?: GhidraGlobalEntry[];
    program?: string;
    language?: string;
    imageBase?: string;
    renamesApplied?: string[];
  } = {};
  try {
    parsed = JSON.parse(await fs.readFile(outJsonPath, 'utf8'));
  } catch {
    // script failed or produced no output
  } finally {
    await fs.rm(outJsonPath, { force: true }).catch(() => undefined);
  }

  return {
    available: true,
    cacheHit,
    projectDir: projDir,
    projectName: projName,
    program: parsed.program,
    language: parsed.language,
    imageBase: parsed.imageBase,
    functions: Array.isArray(parsed.functions) ? parsed.functions : [],
    strings: Array.isArray(parsed.strings) ? parsed.strings : [],
    globals: Array.isArray(parsed.globals) ? parsed.globals : [],
    renamesApplied: Array.isArray(parsed.renamesApplied) ? parsed.renamesApplied : [],
    stdout: stdout.slice(-4000),
    stderr: stderr.slice(-4000),
    durationMs: Date.now() - start,
    note:
      (parsed.functions?.length ?? 0) === 0
        ? 'Aucune fonction décompilée — vérifiez stderr Ghidra (projet en cache réutilisable).'
        : undefined,
  };
}
