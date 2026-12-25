import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import type { GhidraDecompiledFunction } from '../src/types/audit.ts';
import { runGhidraAnalysis } from './ghidraRunner.ts';
import {
  computeSecurityCheckDelta,
  type SecurityCheckDelta,
  type SecurityFunctionSummary,
} from './structuralDiff.ts';

const execFileAsync = promisify(execFile);

const RISKY_CALL_RE = /\b(gets|strcpy|strncpy|strcat|strncat|sprintf|snprintf|vsprintf|vsnprintf|memcpy|memmove|alloca|realloc|malloc|calloc|free|system|popen|execve|execl|execvp|scanf|sscanf|printf|fprintf|dlopen)\b/g;

export interface CfgSignature {
  branches: number;
  calls: number;
  loops: number;
  estimatedBlocks: number;
  inDegree?: number;
  outDegree?: number;
  wlHash?: string;
}

export interface DiffFunctionSummary {
  name: string;
  size: number;
  bodyText: string;
  callees: string[];
  strings: string[];
  riskyCalls: string[];
  cfg?: CfgSignature;
}

function computeCfgSignature(bodyText: string, callees: string[]): CfgSignature {
  const branches = (bodyText.match(/\b(if|else|switch|case|je|jne|jz|jnz|jg|jl|jge|jle|ja|jb|b\.eq|b\.ne|cbz|cbnz)\b/gi) || []).length;
  const loops = (bodyText.match(/\b(for|while|do|loop)\b/gi) || []).length;
  const calls = callees.length || (bodyText.match(/\b(callq?|bl|jal)\b/gi) || []).length;
  return { branches, calls, loops, estimatedBlocks: Math.max(1, 1 + branches + loops) };
}

function cfgSimilarity(a?: CfgSignature, b?: CfgSignature): number {
  if (!a || !b) return 0.5;
  if (a.wlHash && b.wlHash && a.wlHash === b.wlHash) return 1;
  const diff =
    Math.abs(a.branches - b.branches) +
    Math.abs(a.calls - b.calls) +
    Math.abs(a.loops - b.loops) +
    Math.abs(a.estimatedBlocks - b.estimatedBlocks) +
    Math.abs((a.inDegree ?? 0) - (b.inDegree ?? 0)) +
    Math.abs((a.outDegree ?? 0) - (b.outDegree ?? 0));
  const norm = Math.max(
    1,
    a.branches + b.branches + a.calls + b.calls + a.loops + b.loops + a.estimatedBlocks + b.estimatedBlocks +
      (a.inDegree ?? 0) + (b.inDegree ?? 0) + (a.outDegree ?? 0) + (b.outDegree ?? 0),
  );
  return Math.max(0, 1 - (2 * diff) / norm);
}

/**
 * Computes a lightweight Weisfeiler-Lehman-style neighborhood hash per function
 * from CFG counts and sorted callee/caller structural degrees.
 */
function enrichCfgNeighborhoodHashes(fns: DiffFunctionSummary[]): void {
  const byName = new Map<string, DiffFunctionSummary>();
  const inDeg = new Map<string, number>();
  for (const f of fns) {
    byName.set(f.name, f);
    if (!f.cfg) f.cfg = computeCfgSignature(f.bodyText, f.callees);
  }
  for (const f of fns) {
    for (const c of f.callees) {
      inDeg.set(c, (inDeg.get(c) ?? 0) + 1);
    }
  }
  for (const f of fns) {
    const cfg = f.cfg!;
    cfg.inDegree = inDeg.get(f.name) ?? 0;
    cfg.outDegree = f.callees.length;
    const neighborSig = f.callees
      .map((c) => {
        const nf = byName.get(c)?.cfg;
        return nf ? `${nf.branches}:${nf.calls}:${nf.loops}` : 'ext';
      })
      .sort()
      .join(',');
    const raw = `${cfg.branches}|${cfg.calls}|${cfg.loops}|${cfg.estimatedBlocks}|${cfg.inDegree}|${cfg.outDegree}|${neighborSig}`;
    cfg.wlHash = crypto.createHash('sha256').update(raw).digest('hex').slice(0, 12);
  }
}

export async function detectExternalDiffTools(): Promise<{ bindiff: boolean; diaphora: boolean }> {
  const has = async (bin: string) =>
    execFileAsync('which', [bin], { timeout: 2000 }).then(() => true, () => false);
  const [bindiff, diaphora] = await Promise.all([has('bindiff'), has('diaphora')]);
  return { bindiff, diaphora };
}

export interface FunctionDiffEntry {
  name: string;
  status: 'added' | 'removed' | 'modified' | 'unchanged';
  sizeBefore: number;
  sizeAfter: number;
  sizeDelta: number;
  similarity: number;
  newRiskyCalls: string[];
  newStrings: string[];
  priorityScore: number;
  reasons: string[];
  unifiedDiff?: string;
  /** Delta structurel des contrôles de sécurité (enrichissement optionnel additif). */
  structuralDelta?: SecurityCheckDelta;
}

export interface BinaryDiffReport {
  fileA: string;
  fileB: string;
  sha256A: string;
  sha256B: string;
  backend: 'ghidra' | 'objdump-fallback';
  stats: {
    functionsA: number;
    functionsB: number;
    added: number;
    removed: number;
    modified: number;
    unchanged: number;
  };
  topAuditTargets: FunctionDiffEntry[];
  addedFunctions: FunctionDiffEntry[];
  modifiedFunctions: FunctionDiffEntry[];
  removedFunctions: string[];
  limitations: string[];
}

function normalizeCodeTokens(text: string): string[] {
  return text
    .replace(/0x[0-9a-fA-F]+/g, '0xNUM')
    .replace(/\bFUN_[0-9a-fA-F]+\b/g, 'FUN_X')
    .replace(/\bDAT_[0-9a-fA-F]+\b/g, 'DAT_X')
    .replace(/\bLAB_[0-9a-fA-F]+\b/g, 'LAB_X')
    .split(/[^a-zA-Z0-9_]+/)
    .filter((t) => t.length >= 2);
}

function jaccardSimilarity(tokensA: string[], tokensB: string[]): number {
  if (tokensA.length === 0 && tokensB.length === 0) return 1;
  const setA = new Set(tokensA);
  const setB = new Set(tokensB);
  let inter = 0;
  for (const t of setA) {
    if (setB.has(t)) inter++;
  }
  const union = setA.size + setB.size - inter;
  return union === 0 ? 1 : Number((inter / union).toFixed(3));
}

function buildUnifiedSnippet(nameA: string, textA: string, nameB: string, textB: string, maxLines = 80): string {
  const a = textA.split(/\r?\n/).slice(0, 160);
  const b = textB.split(/\r?\n/).slice(0, 160);
  // Real LCS-based ordered line diff
  const m = a.length;
  const n = b.length;
  const dp: Uint16Array[] = Array.from({ length: m + 1 }, () => new Uint16Array(n + 1));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }
  const out: string[] = [`--- a/${nameA}`, `+++ b/${nameB}`];
  let i = 0;
  let j = 0;
  while ((i < m || j < n) && out.length < maxLines) {
    if (i < m && j < n && a[i] === b[j]) {
      out.push(`  ${a[i]}`);
      i++;
      j++;
    } else if (i < m && (j === n || dp[i + 1][j] >= dp[i][j + 1])) {
      out.push(`- ${a[i++]}`);
    } else if (j < n) {
      out.push(`+ ${b[j++]}`);
    }
  }
  return out.join('\n');
}

const CONTROL_KEYWORDS = new Set([
  'if',
  'for',
  'while',
  'switch',
  'return',
  'sizeof',
  'catch',
  'function',
  'do',
  'else',
  'defined',
  'typeof',
]);

function collectSecurityCalls(fn: DiffFunctionSummary): string[] {
  const calls = new Set<string>();
  for (const c of fn.callees ?? []) {
    const trimmed = c.trim();
    if (trimmed) calls.add(trimmed);
  }
  for (const m of fn.bodyText.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*\(/g)) {
    const name = m[1];
    if (!CONTROL_KEYWORDS.has(name.toLowerCase())) calls.add(name);
  }
  // Appels en désassemblage (objdump/ARM) même si `callees` n'est pas fourni.
  for (const m of fn.bodyText.matchAll(
    /\b(?:callq?|bl|jal)\s+(?:[0-9a-fA-Fx]+\s+)?<?([A-Za-z_][A-Za-z0-9_.@$]*)>?/g,
  )) {
    const name = m[1].replace(/^[_]+/, '');
    if (name && !/^(?:rax|rbx|rcx|rdx|rsi|rdi|rsp|rbp|r8|r9|r10|r11|r12|r13|r14|r15)$/i.test(name)) {
      calls.add(name);
    }
  }
  return Array.from(calls);
}

function estimateStackSize(bodyText: string): number {
  let max = 0;
  for (const m of bodyText.matchAll(
    /\bsub\s+(?:rsp|esp|sp)\s*,\s*(?:sp\s*,\s*)?#?(0x[0-9a-fA-F]+|\d+)/g,
  )) {
    const raw = m[1];
    const value = raw.toLowerCase().startsWith('0x')
      ? Number.parseInt(raw.slice(2), 16)
      : Number.parseInt(raw, 10);
    if (Number.isFinite(value) && value > max && value < 16 * 1024 * 1024) max = value;
  }
  return max;
}

/**
 * Convertit un résumé de fonction du differ en entrée du diff structurel
 * (un bloc synthétique portant les appels reconnus, branches et pile estimée).
 */
export function toSecurityFunctionSummary(fn: DiffFunctionSummary): SecurityFunctionSummary {
  const branches = fn.cfg ? fn.cfg.branches : computeCfgSignature(fn.bodyText, fn.callees).branches;
  return {
    name: fn.name,
    blocks: [
      {
        address: '0',
        calls: collectSecurityCalls(fn),
        branches,
        stackSize: estimateStackSize(fn.bodyText),
      },
    ],
  };
}

function extractRiskyCalls(text: string, callees: string[]): string[] {
  const found = new Set<string>();
  const joined = `${text}\n${callees.join(' ')}`;
  for (const m of joined.matchAll(RISKY_CALL_RE)) {
    found.add(m[1]);
  }
  return Array.from(found).sort();
}

function isGenericName(name: string): boolean {
  return /^(FUN_|sub_|loc_)[0-9a-fA-F]+$/.test(name);
}

function fromGhidraFunctions(fns: GhidraDecompiledFunction[]): DiffFunctionSummary[] {
  return fns.map((fn) => {
    const bodyText = fn.pseudoC || '';
    const callees = (fn.calledFunctions ?? []).map((c) => c.split('@')[0]);
    return {
      name: fn.name,
      size: fn.size || bodyText.length,
      bodyText,
      callees,
      strings: fn.referencedStrings ?? [],
      riskyCalls: extractRiskyCalls(bodyText, callees),
      cfg: computeCfgSignature(bodyText, callees),
    };
  });
}

async function extractFunctionsWithObjdump(binaryPath: string): Promise<DiffFunctionSummary[]> {
  const res = await execFileAsync('objdump', ['-d', '--demangle', binaryPath], {
    timeout: 15_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  const list: DiffFunctionSummary[] = [];
  let curName = '';
  let curLines: string[] = [];
  let curCallees = new Set<string>();

  const flush = () => {
    if (!curName || curLines.length === 0) return;
    // Strip leading addresses/bytes so identical functions at different PIE offsets match cleanly
    const normalizedLines = curLines.map((l) =>
      l.replace(/^\s*[0-9a-f]+:\s*(?:[0-9a-f]{2}\s+)+/, '').replace(/#.*$/, '').trim(),
    );
    const bodyText = normalizedLines.join('\n');
    const callees = Array.from(curCallees);
    list.push({
      name: curName,
      size: curLines.length,
      bodyText,
      callees,
      strings: [],
      riskyCalls: extractRiskyCalls(bodyText, callees),
      cfg: computeCfgSignature(bodyText, callees),
    });
  };

  for (const line of res.stdout.split(/\r?\n/)) {
    const fnMatch = line.match(/^[0-9a-fA-F]+\s+<([^>]+)>:\s*$/);
    if (fnMatch) {
      flush();
      curName = fnMatch[1].split('@')[0];
      curLines = [];
      curCallees = new Set<string>();
      continue;
    }
    if (!curName) continue;
    if (!line.trim()) continue;
    curLines.push(line);
    const callM = line.match(/\b(?:callq?|bl|jal)\s+[0-9a-fA-Fx]+\s+<([^>]+)>/);
    if (callM) curCallees.add(callM[1].split('@')[0]);
  }
  flush();
  return list;
}

function scoreDiffEntry(entry: Omit<FunctionDiffEntry, 'priorityScore' | 'reasons'>): FunctionDiffEntry {
  const reasons: string[] = [];
  let score = 0;

  if (entry.status === 'added') {
    score += 45;
    reasons.push('Nouvelle fonction (surface d’attaque inédite)');
  } else if (entry.status === 'modified') {
    score += Math.round((1 - entry.similarity) * 40);
    reasons.push(`Code modifié (similarité ${(entry.similarity * 100).toFixed(0)}%)`);
  }
  if (entry.newRiskyCalls.length > 0) {
    score += Math.min(40, entry.newRiskyCalls.length * 15);
    reasons.push(`Nouveaux appels sensibles : ${entry.newRiskyCalls.join(', ')}`);
  }
  if (/(parse|decode|deserialize|handle|process|recv|read|auth|crypto|verify)/i.test(entry.name)) {
    score += 15;
    reasons.push('Nom évocateur de parsing/entrée/sécurité');
  }
  if (entry.sizeDelta > 20) {
    score += 10;
    reasons.push(`Taille en hausse (+${entry.sizeDelta})`);
  }
  if (entry.newStrings.length > 0) {
    score += Math.min(10, entry.newStrings.length * 3);
    reasons.push(`${entry.newStrings.length} nouvelle(s) chaîne(s) référencée(s)`);
  }
  if (entry.structuralDelta) {
    const sd = entry.structuralDelta;
    if (sd.removedChecks.length > 0) {
      reasons.push(`Contrôles de sécurité retirés : ${sd.removedChecks.join(', ')} (risque ${sd.risk})`);
    }
    if (sd.addedChecks.length > 0) {
      reasons.push(`Contrôles de sécurité ajoutés : ${sd.addedChecks.join(', ')}`);
    }
  }

  return {
    ...entry,
    priorityScore: Math.min(100, score),
    reasons,
  };
}

export function diffFunctionSets(
  fnsA: DiffFunctionSummary[],
  fnsB: DiffFunctionSummary[],
  options: { includeStructuralDelta?: boolean } = {},
): {
  stats: BinaryDiffReport['stats'];
  topAuditTargets: FunctionDiffEntry[];
  addedFunctions: FunctionDiffEntry[];
  modifiedFunctions: FunctionDiffEntry[];
  removedFunctions: string[];
} {
  const includeStructuralDelta = options.includeStructuralDelta !== false;
  const structuralFor = (
    oldFn: DiffFunctionSummary | null,
    newFn: DiffFunctionSummary | null,
  ): { structuralDelta?: SecurityCheckDelta } => {
    if (!includeStructuralDelta) return {};
    const oldSummary = oldFn ? toSecurityFunctionSummary(oldFn) : { name: newFn?.name ?? '', blocks: [] };
    const newSummary = newFn ? toSecurityFunctionSummary(newFn) : { name: oldFn?.name ?? '', blocks: [] };
    return { structuralDelta: computeSecurityCheckDelta(oldSummary, newSummary) };
  };
  enrichCfgNeighborhoodHashes(fnsA);
  enrichCfgNeighborhoodHashes(fnsB);
  const mapA = new Map<string, DiffFunctionSummary>();
  const mapB = new Map<string, DiffFunctionSummary>();
  for (const f of fnsA) mapA.set(f.name, f);
  for (const f of fnsB) mapB.set(f.name, f);

  const matchedB = new Set<string>();
  const addedFunctions: FunctionDiffEntry[] = [];
  const modifiedFunctions: FunctionDiffEntry[] = [];
  const removedFunctions: string[] = [];
  let unchanged = 0;

  // Match exact non-generic names first
  for (const [name, fA] of mapA.entries()) {
    if (isGenericName(name)) continue;
    const fB = mapB.get(name);
    if (!fB) {
      removedFunctions.push(name);
      continue;
    }
    matchedB.add(name);
    const tokA = normalizeCodeTokens(fA.bodyText);
    const tokB = normalizeCodeTokens(fB.bodyText);
    const similarity = jaccardSimilarity(tokA, tokB);
    const changed = similarity < 0.995 || fA.size !== fB.size;
    if (!changed) {
      unchanged++;
      continue;
    }
    const setRiskA = new Set(fA.riskyCalls);
    const newRiskyCalls = fB.riskyCalls.filter((c) => !setRiskA.has(c));
    const setStrA = new Set(fA.strings);
    const newStrings = fB.strings.filter((s) => !setStrA.has(s)).slice(0, 8);
    modifiedFunctions.push(
      scoreDiffEntry({
        name,
        status: 'modified',
        sizeBefore: fA.size,
        sizeAfter: fB.size,
        sizeDelta: fB.size - fA.size,
        similarity,
        newRiskyCalls,
        newStrings,
        unifiedDiff: buildUnifiedSnippet(fA.name, fA.bodyText, fB.name, fB.bodyText),
        ...structuralFor(fA, fB),
      }),
    );
  }

  // Fallback token-hash matching for stripped/generic FUN_* functions
  const genericA = fnsA.filter((f) => isGenericName(f.name));
  const genericB = fnsB.filter((f) => isGenericName(f.name));
  const unmatchedGenericB = new Set(genericB.map((f) => f.name));
  for (const fA of genericA) {
    const tokA = normalizeCodeTokens(fA.bodyText);
    let bestMatch: DiffFunctionSummary | null = null;
    let bestSim = 0;
    for (const fB of genericB) {
      if (!unmatchedGenericB.has(fB.name)) continue;
      const tokSim = jaccardSimilarity(tokA, normalizeCodeTokens(fB.bodyText));
      const cSim = cfgSimilarity(fA.cfg ?? computeCfgSignature(fA.bodyText, fA.callees), fB.cfg ?? computeCfgSignature(fB.bodyText, fB.callees));
      const sim = Number((0.65 * tokSim + 0.35 * cSim).toFixed(3));
      if (sim > bestSim) {
        bestSim = sim;
        bestMatch = fB;
      }
    }
    if (bestMatch && bestSim >= 0.55) {
      unmatchedGenericB.delete(bestMatch.name);
      matchedB.add(bestMatch.name);
      if (bestSim >= 0.995 && fA.size === bestMatch.size) {
        unchanged++;
      } else {
        const setRiskA = new Set(fA.riskyCalls);
        const setStrA = new Set(fA.strings);
        modifiedFunctions.push(
          scoreDiffEntry({
            name: `${fA.name} -> ${bestMatch.name}`,
            status: 'modified',
            sizeBefore: fA.size,
            sizeAfter: bestMatch.size,
            sizeDelta: bestMatch.size - fA.size,
            similarity: bestSim,
            newRiskyCalls: bestMatch.riskyCalls.filter((c) => !setRiskA.has(c)),
            newStrings: bestMatch.strings.filter((s) => !setStrA.has(s)).slice(0, 8),
            unifiedDiff: buildUnifiedSnippet(fA.name, fA.bodyText, bestMatch.name, bestMatch.bodyText),
            ...structuralFor(fA, bestMatch),
          }),
        );
      }
    } else {
      removedFunctions.push(fA.name);
    }
  }

  for (const fB of fnsB) {
    if (matchedB.has(fB.name)) continue;
    addedFunctions.push(
      scoreDiffEntry({
        name: fB.name,
        status: 'added',
        sizeBefore: 0,
        sizeAfter: fB.size,
        sizeDelta: fB.size,
        similarity: 0,
        newRiskyCalls: fB.riskyCalls,
        newStrings: fB.strings.slice(0, 8),
        ...structuralFor(null, fB),
      }),
    );
  }

  modifiedFunctions.sort((a, b) => b.priorityScore - a.priorityScore || a.similarity - b.similarity);
  addedFunctions.sort((a, b) => b.priorityScore - a.priorityScore || b.sizeAfter - a.sizeAfter);
  const topAuditTargets = [...modifiedFunctions, ...addedFunctions]
    .sort((a, b) => b.priorityScore - a.priorityScore)
    .slice(0, 20);

  return {
    stats: {
      functionsA: fnsA.length,
      functionsB: fnsB.length,
      added: addedFunctions.length,
      removed: removedFunctions.length,
      modified: modifiedFunctions.length,
      unchanged,
    },
    topAuditTargets,
    addedFunctions: addedFunctions.slice(0, 30),
    modifiedFunctions: modifiedFunctions.slice(0, 30),
    removedFunctions: removedFunctions.slice(0, 30),
  };
}

/**
 * Compares two versions of a binary (patch diffing or major version diffing)
 * using Ghidra Headless (SHA-256 cached) when available, falling back cleanly
 * to normalized objdump disassembly diffing.
 */
export async function diffBinaries(params: {
  binaryPathA: string;
  binaryPathB: string;
  useGhidra?: boolean;
  includeStructuralDelta?: boolean;
}): Promise<BinaryDiffReport> {
  const pathA = path.resolve(params.binaryPathA);
  const pathB = path.resolve(params.binaryPathB);
  const [bytesA, bytesB] = await Promise.all([fs.readFile(pathA), fs.readFile(pathB)]);
  const sha256A = crypto.createHash('sha256').update(bytesA).digest('hex');
  const sha256B = crypto.createHash('sha256').update(bytesB).digest('hex');
  const limitations: string[] = [];

  if (params.useGhidra !== false) {
    const [gA, gB] = await Promise.all([
      runGhidraAnalysis({ binaryPath: pathA, timeoutMs: 90_000 }).catch(() => null),
      runGhidraAnalysis({ binaryPath: pathB, timeoutMs: 90_000 }).catch(() => null),
    ]);
    if (gA?.available && gB?.available && gA.functions.length > 0 && gB.functions.length > 0) {
      const diff = diffFunctionSets(fromGhidraFunctions(gA.functions), fromGhidraFunctions(gB.functions), {
        includeStructuralDelta: params.includeStructuralDelta,
      });
      limitations.push('Appariement heuristique par nom/tokens pseudo-C (non équivalent à un isomorphisme de graphe BinDiff complet).');
      return {
        fileA: path.basename(pathA),
        fileB: path.basename(pathB),
        sha256A,
        sha256B,
        backend: 'ghidra',
        ...diff,
        limitations,
      };
    }
    limitations.push('Ghidra Headless indisponible sur au moins un des deux binaires : repli sur objdump -d normalisé.');
  }

  const [fnsA, fnsB] = await Promise.all([
    extractFunctionsWithObjdump(pathA),
    extractFunctionsWithObjdump(pathB),
  ]);
  const diff = diffFunctionSets(fnsA, fnsB, {
    includeStructuralDelta: params.includeStructuralDelta,
  });
  limitations.push('Diff effectué sur désassemblage objdump normalisé (sans pseudo-C Ghidra ni graphe BinDiff).');
  return {
    fileA: path.basename(pathA),
    fileB: path.basename(pathB),
    sha256A,
    sha256B,
    backend: 'objdump-fallback',
    ...diff,
    limitations,
  };
}
