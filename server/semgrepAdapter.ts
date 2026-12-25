import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export const SEMGREP_MAX_TIMEOUT_MS = 120_000;
export const SEMGREP_DEFAULT_TIMEOUT_MS = 60_000;
export const SEMGREP_DEFAULT_MAX_BUFFER = 16 * 1024 * 1024;
export const SEMGREP_DEFAULT_MAX_FINDINGS = 80;
export const SEMGREP_MAX_FINDINGS = 500;

export type SemgrepSeverity = 'critique' | 'elevee' | 'moyenne' | 'faible';

export interface SemgrepFinding {
  ruleId: string;
  severity: SemgrepSeverity;
  category: string;
  description: string;
  file: string;
  line: number;
  snippet: string;
}

export interface SemgrepProbeResult {
  available: boolean;
  executable?: string;
  version?: string;
  reason?: string;
}

export interface SemgrepParseResult {
  findings: SemgrepFinding[];
  errors: string[];
  truncated: boolean;
  totalResults: number;
  rulesApplied: number;
  filesScanned: number;
}

export interface SemgrepScanOptions {
  targetPath: string;
  /**
   * Périmètre déjà vérifié par l'appelant. Tout chemin cible résolu hors de ce
   * dossier/racine est refusé. Par défaut, le périmètre est la cible elle-même.
   */
  allowedRoot?: string;
  timeoutMs?: number;
  maxBuffer?: number;
  maxFindings?: number;
  config?: string;
  executable?: string;
}

export interface SemgrepScanResult {
  available: boolean;
  ok: boolean;
  reason?: string;
  findings: SemgrepFinding[];
  truncated: boolean;
  filesScanned: number;
  rulesApplied: number;
  errors: string[];
  durationMs: number;
}

function clampInt(value: number | undefined, fallback: number, min: number, max: number): number {
  const raw = typeof value === 'number' && Number.isFinite(value) ? Math.floor(value) : fallback;
  return Math.max(min, Math.min(raw, max));
}

function mapSeverity(raw: unknown): SemgrepSeverity {
  const s = String(raw ?? '').trim().toUpperCase();
  if (s === 'CRITICAL' || s === 'CRITIQUE') return 'critique';
  if (s === 'ERROR' || s === 'HIGH' || s === 'ELEVEE' || s === 'ÉLEVÉE') return 'elevee';
  if (s === 'WARNING' || s === 'MEDIUM' || s === 'MOYENNE') return 'moyenne';
  if (s === 'INFO' || s === 'LOW' || s === 'FAIBLE') return 'faible';
  return 'moyenne';
}

function inferCategory(ruleId: string, message: string, metadataCategory: unknown): string {
  const hay = `${ruleId} ${message} ${typeof metadataCategory === 'string' ? metadataCategory : ''}`.toLowerCase();
  if (/sql/.test(hay)) return 'sql_injection';
  if (/deserial|pickle|yaml|marshal|unserialize/.test(hay)) return 'deserialization';
  if (/xss|innerhtml|cross[.-]site/.test(hay)) return 'xss';
  if (/secret|hardcoded|password|api[_-]?key|credential/.test(hay)) return 'secrets';
  if (/path[.-]traversal|directory[.-]traversal|\.\.\//.test(hay)) return 'path_traversal';
  if (/crypto|weak[.-]hash|\bmd5\b|\bsha1\b|cipher/.test(hay)) return 'cryptography';
  if (/memory|buffer|overflow|\bstrcpy\b|\bgets\b|use[.-]after[.-]free/.test(hay)) return 'memory_safety';
  if (/code[.-]execution|\beval\b|\bexec\b/.test(hay)) return 'code_execution';
  if (/command|shell|subprocess|os\.system/.test(hay)) return 'command_injection';
  if (typeof metadataCategory === 'string' && metadataCategory.trim()) {
    return metadataCategory.trim().slice(0, 64);
  }
  return 'semgrep';
}

/**
 * Convertit la sortie JSON de Semgrep en findings du format SAST existant.
 * Fonction pure : ne lève jamais sur JSON invalide ou champs manquants.
 */
export function parseSemgrepJson(
  raw: string,
  options: { baseDir?: string; maxFindings?: number } = {},
): SemgrepParseResult {
  const maxFindings = clampInt(options.maxFindings, SEMGREP_DEFAULT_MAX_FINDINGS, 1, SEMGREP_MAX_FINDINGS);
  const baseDir = options.baseDir;
  const errors: string[] = [];

  if (typeof raw !== 'string' || raw.trim().length === 0) {
    return {
      findings: [],
      errors: ['Sortie Semgrep vide ou non textuelle.'],
      truncated: false,
      totalResults: 0,
      rulesApplied: 0,
      filesScanned: 0,
    };
  }

  let payload: unknown;
  try {
    payload = JSON.parse(raw.trim());
  } catch {
    const start = raw.indexOf('{');
    const end = raw.lastIndexOf('}');
    if (start >= 0 && end > start) {
      try {
        payload = JSON.parse(raw.slice(start, end + 1));
      } catch {
        payload = null;
      }
    } else {
      payload = null;
    }
  }

  if (!payload || typeof payload !== 'object') {
    return {
      findings: [],
      errors: ['JSON Semgrep illisible ou invalide.'],
      truncated: false,
      totalResults: 0,
      rulesApplied: 0,
      filesScanned: 0,
    };
  }

  const root = payload as Record<string, unknown>;
  const results = Array.isArray(root.results) ? (root.results as unknown[]) : [];
  if (Array.isArray(root.errors)) {
    for (const e of root.errors.slice(0, 10)) {
      if (typeof e === 'string') {
        errors.push(e.slice(0, 300));
      } else if (e && typeof e === 'object') {
        const obj = e as Record<string, unknown>;
        const msg = typeof obj.message === 'string' ? obj.message : typeof obj.type === 'string' ? obj.type : 'erreur Semgrep';
        errors.push(msg.slice(0, 300));
      }
    }
  }

  const pathsObj = root.paths && typeof root.paths === 'object' ? (root.paths as Record<string, unknown>) : null;
  const scannedPaths = Array.isArray(pathsObj?.scanned) ? (pathsObj!.scanned as unknown[]) : [];

  const findings: SemgrepFinding[] = [];
  const uniqueRules = new Set<string>();
  const resultFiles = new Set<string>();

  for (const item of results) {
    if (!item || typeof item !== 'object') continue;
    const result = item as Record<string, unknown>;
    const checkId = typeof result.check_id === 'string' && result.check_id.trim() ? result.check_id.trim() : 'semgrep-unknown';
    uniqueRules.add(checkId);

    const rawPath = typeof result.path === 'string' ? result.path.trim() : '';
    const resolvedPath = rawPath
      ? path.isAbsolute(rawPath) && baseDir
        ? path.relative(baseDir, rawPath) || path.basename(rawPath)
        : rawPath
      : '(inconnu)';
    resultFiles.add(resolvedPath);

    if (findings.length >= maxFindings) continue;

    const startObj = result.start && typeof result.start === 'object' ? (result.start as Record<string, unknown>) : null;
    const rawLine = startObj?.line;
    const line = typeof rawLine === 'number' && Number.isFinite(rawLine) && rawLine >= 1 ? Math.floor(rawLine) : 1;

    const extra = result.extra && typeof result.extra === 'object' ? (result.extra as Record<string, unknown>) : null;
    const rawMessage = extra?.message;
    const message = typeof rawMessage === 'string' && rawMessage.trim() ? rawMessage.trim() : checkId;
    const meta = extra?.metadata && typeof extra.metadata === 'object' ? (extra.metadata as Record<string, unknown>) : null;
    const snippet = typeof extra?.lines === 'string' ? extra.lines.trim().slice(0, 180) : '';

    findings.push({
      ruleId: checkId,
      severity: mapSeverity(extra?.severity),
      category: inferCategory(checkId, message, meta?.category),
      description: message.slice(0, 400),
      file: resolvedPath,
      line,
      snippet,
    });
  }

  return {
    findings,
    errors,
    truncated: results.length > maxFindings,
    totalResults: results.length,
    rulesApplied: uniqueRules.size,
    filesScanned: scannedPaths.length > 0 ? scannedPaths.length : resultFiles.size,
  };
}

/**
 * Vérifie que la cible résolue (realpath, donc symlinks compris) reste dans le
 * périmètre autorisé. Ne lève jamais : renvoie un refus explicite.
 */
export async function resolveWithinPerimeter(
  targetPath: string,
  allowedRoot?: string,
): Promise<{ ok: true; target: string; root: string } | { ok: false; reason: string }> {
  if (typeof targetPath !== 'string' || targetPath.trim().length === 0) {
    return { ok: false, reason: 'Chemin cible Semgrep vide ou invalide.' };
  }
  if (targetPath.includes('\0')) {
    return { ok: false, reason: 'Chemin cible Semgrep refusé (caractère NUL).' };
  }

  let realTarget: string;
  try {
    realTarget = await fs.realpath(targetPath);
  } catch {
    return { ok: false, reason: `Cible Semgrep introuvable ou inaccessible : ${path.basename(targetPath)}.` };
  }

  const rootInput = allowedRoot && allowedRoot.trim().length > 0 ? allowedRoot : targetPath;
  let realRoot: string;
  try {
    realRoot = await fs.realpath(rootInput);
  } catch {
    return { ok: false, reason: 'Périmètre autorisé Semgrep introuvable ou inaccessible.' };
  }

  const rel = path.relative(realRoot, realTarget);
  if (rel !== '' && (rel.startsWith('..') || path.isAbsolute(rel))) {
    return {
      ok: false,
      reason: `Chemin refusé par Semgrep : ${path.basename(realTarget)} est hors du périmètre autorisé (${path.basename(realRoot)}).`,
    };
  }
  return { ok: true, target: realTarget, root: realRoot };
}

/**
 * Détection bornée de l'exécutable Semgrep (which + sonde --version best-effort).
 * Ne lève jamais : si absent, renvoie { available: false, reason }.
 */
export async function probeSemgrep(
  options: { executable?: string; timeoutMs?: number } = {},
): Promise<SemgrepProbeResult> {
  const exe = options.executable?.trim() || 'semgrep';
  const timeoutMs = clampInt(options.timeoutMs, 3000, 250, 10_000);
  let located = exe;

  try {
    if (exe.includes('/') || exe.includes('\\')) {
      await fs.access(exe, fs.constants.X_OK);
    } else {
      const res = await execFileAsync('which', [exe], { timeout: timeoutMs, maxBuffer: 64 * 1024 });
      const first = String(res.stdout ?? '')
        .split(/\r?\n/)
        .map((l) => l.trim())
        .find((l) => l.length > 0);
      if (!first) {
        return { available: false, reason: `Semgrep introuvable sur l'hôte (${exe} absent du PATH).` };
      }
      located = first;
    }
  } catch {
    return { available: false, reason: `Semgrep introuvable sur l'hôte (${exe} absent du PATH ou non exécutable).` };
  }

  let version: string | undefined;
  try {
    const ver = await execFileAsync(located, ['--version'], { timeout: timeoutMs, maxBuffer: 64 * 1024 });
    const line = String(ver.stdout ?? '')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) => l.length > 0);
    if (line) version = line.slice(0, 80);
  } catch {
    // La sonde de version est seulement indicative ; l'exécutable reste utilisable.
  }

  return { available: true, executable: located, version };
}

interface ExecErrorLike {
  killed?: boolean;
  signal?: string | null;
  code?: number | string | null;
  stdout?: string | Buffer;
  stderr?: string | Buffer;
  message?: string;
}

/**
 * Exécute Semgrep en JSON sur une cible autorisée, avec timeout borné (≤ 120 s)
 * et maxBuffer explicite. Tout échec externe est renvoyé comme limitation
 * explicite dans le résultat, jamais comme exception non gérée.
 */
export async function scanWithSemgrep(options: SemgrepScanOptions): Promise<SemgrepScanResult> {
  const startedAt = Date.now();
  const timeoutMs = clampInt(options.timeoutMs, SEMGREP_DEFAULT_TIMEOUT_MS, 100, SEMGREP_MAX_TIMEOUT_MS);
  const maxBuffer = clampInt(options.maxBuffer, SEMGREP_DEFAULT_MAX_BUFFER, 64 * 1024, 64 * 1024 * 1024);
  const maxFindings = clampInt(options.maxFindings, SEMGREP_DEFAULT_MAX_FINDINGS, 1, SEMGREP_MAX_FINDINGS);
  const config = (typeof options.config === 'string' && options.config.trim()) || 'auto';

  const base = {
    findings: [] as SemgrepFinding[],
    truncated: false,
    filesScanned: 0,
    rulesApplied: 0,
    errors: [] as string[],
  };

  const probe = await probeSemgrep({
    executable: options.executable,
    timeoutMs: Math.min(3000, timeoutMs),
  });
  if (!probe.available) {
    return {
      ...base,
      available: false,
      ok: false,
      reason: probe.reason ?? 'Semgrep indisponible sur l’hôte.',
      durationMs: Date.now() - startedAt,
    };
  }

  const perimeter = await resolveWithinPerimeter(options.targetPath, options.allowedRoot);
  if (!perimeter.ok) {
    return {
      ...base,
      available: true,
      ok: false,
      reason: perimeter.reason,
      errors: [perimeter.reason],
      durationMs: Date.now() - startedAt,
    };
  }

  let baseDir = perimeter.target;
  try {
    const st = await fs.stat(perimeter.target);
    if (!st.isDirectory()) baseDir = path.dirname(perimeter.target);
  } catch {
    baseDir = path.dirname(perimeter.target);
  }

  const args = ['--json', '--quiet', '--config', config, perimeter.target];
  // S'assurer que la cible ne peut pas être interprétée comme une option CLI.
  if (perimeter.target.startsWith('-')) {
    return {
      ...base,
      available: true,
      ok: false,
      reason: 'Chemin cible Semgrep refusé (commence par « - »).',
      errors: ['Chemin cible Semgrep refusé (commence par « - »).'],
      durationMs: Date.now() - startedAt,
    };
  }

  const env = {
    ...process.env,
    SEMGREP_SEND_METRICS: 'off',
    SEMGREP_ENABLE_VERSION_CHECK: '0',
  };

  const handleFailure = (err: unknown, stdoutFallback?: string): SemgrepScanResult => {
    const e = (err && typeof err === 'object' ? err : {}) as ExecErrorLike;
    const stdout = typeof e.stdout === 'string' ? e.stdout : stdoutFallback ?? '';
    const stderr = typeof e.stderr === 'string' ? e.stderr.trim() : '';
    if (stdout.includes('{')) {
      const parsed = parseSemgrepJson(stdout, { baseDir, maxFindings });
      if (parsed.findings.length > 0 || (parsed.errors.length > 0 && parsed.rulesApplied > 0)) {
        return {
          available: true,
          ok: true,
          findings: parsed.findings,
          truncated: parsed.truncated,
          filesScanned: parsed.filesScanned,
          rulesApplied: parsed.rulesApplied,
          errors: [...parsed.errors, ...(stderr ? [`stderr: ${stderr.slice(0, 200)}`] : [])],
          durationMs: Date.now() - startedAt,
        };
      }
    }
    let reason: string;
    if (e.killed) {
      reason = `Semgrep interrompu après ${timeoutMs} ms (timeout borné).`;
    } else if (stderr) {
      reason = `Échec Semgrep (code ${String(e.code ?? 'inconnu')}) : ${stderr.split(/\r?\n/)[0].slice(0, 200)}`;
    } else {
      reason = `Échec Semgrep : ${String(e.message ?? e.signal ?? 'erreur inconnue').slice(0, 200)}`;
    }
    return {
      ...base,
      available: true,
      ok: false,
      reason,
      errors: [reason],
      durationMs: Date.now() - startedAt,
    };
  };

  try {
    const res = await execFileAsync(probe.executable ?? 'semgrep', args, {
      timeout: timeoutMs,
      maxBuffer,
      encoding: 'utf8',
      env,
    });
    const parsed = parseSemgrepJson(String(res.stdout ?? ''), { baseDir, maxFindings });
    return {
      available: true,
      ok: true,
      findings: parsed.findings,
      truncated: parsed.truncated,
      filesScanned: parsed.filesScanned,
      rulesApplied: parsed.rulesApplied,
      errors: parsed.errors,
      durationMs: Date.now() - startedAt,
    };
  } catch (err) {
    const stdout = (err as ExecErrorLike | null)?.stdout;
    return handleFailure(err, typeof stdout === 'string' ? stdout : undefined);
  }
}
