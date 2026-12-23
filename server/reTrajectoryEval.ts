import fs from 'node:fs';
import path from 'node:path';
import type { AuditRunResult } from '../src/types/audit.ts';
import type { JediStore } from './storage.ts';

export interface ReTrajectoryRecord {
  id: string;
  createdAt: string;
  projectName: string;
  targetFunction: string;
  language: string;
  pocVerified: boolean;
  bugCount: number;
  toolsUsed: string[];
  prompt: string;
  findings: Array<{
    title: string;
    severity: string;
    rootCause: string;
    failingInput: string;
    observedBehavior: string;
    expectedBehavior: string;
    confidenceNote?: string;
  }>;
  limitations: string[];
}

export interface ReEvalCase {
  id: string;
  suite: 'fuzzingbrain-bench' | 'oss-fuzz-sample' | 'jedi-internal';
  title: string;
  expectedTool: string;
  expectedSeverityMin?: 'critique' | 'elevee' | 'moyenne' | 'faible';
  requiresVerifiedPoc: boolean;
  notes: string;
  binaryPath?: string;
  binaryPathB?: string;
}

export const BUILTIN_EVAL_CASES: ReEvalCase[] = [
  {
    id: 'eval-bof-01',
    suite: 'jedi-internal',
    title: 'Détection overflow pile + offset RIP réel',
    expectedTool: 'find_crash_offset',
    expectedSeverityMin: 'elevee',
    requiresVerifiedPoc: true,
    notes: 'Reproduit un crash cyclique sous gdb avant save_bug_report.',
  },
  {
    id: 'eval-ossfuzz-01',
    suite: 'oss-fuzz-sample',
    title: 'Harness C/C++ parser + campagne couverture',
    expectedTool: 'run_coverage_fuzz',
    requiresVerifiedPoc: true,
    notes: 'Cible gold issue d’un pattern google/oss-fuzz (LLVMFuzzerTestOneInput / __AFL_LOOP).',
  },
  {
    id: 'eval-fbrain-01',
    suite: 'fuzzingbrain-bench',
    title: 'Chaîne RE : xrefs source→sink puis PoC vérifié',
    expectedTool: 'analyze_xref_surface',
    requiresVerifiedPoc: true,
    notes: 'Modèle d’évaluation agent-level (raisonnement + choix d’outils + reproduction réelle).',
  },
];

function isBugPocVerified(bug: { confidenceNote?: string; reproductionSteps?: string[] }): boolean {
  const note = (bug.confidenceNote || '').toLowerCase();
  if (note.includes('poc vérifié') || note.includes('poc verifie')) return true;
  if (note.includes('preuve matérielle vérifiée') || note.includes('preuve materielle verifiee')) return true;
  return (bug.reproductionSteps ?? []).some((s) => s.toLowerCase().includes('poc exécuté :'));
}

export function extractTrajectoriesFromRuns(
  runs: AuditRunResult[],
  opts: { onlyVerifiedPoc?: boolean } = {},
): ReTrajectoryRecord[] {
  const onlyVerified = opts.onlyVerifiedPoc !== false;
  const out: ReTrajectoryRecord[] = [];
  for (const run of runs) {
    if (!run.bugReports || run.bugReports.length === 0) continue;
    const verified = run.bugReports.every((b) => isBugPocVerified(b));
    if (onlyVerified && !verified) continue;
    const toolsUsed = Array.from(
      new Set((run.sandboxCommands ?? []).map((c) => c.cmd).filter(Boolean)),
    );
    out.push({
      id: run.id,
      createdAt: run.createdAt,
      projectName: run.projectName,
      targetFunction: run.targetFunction,
      language: run.language,
      pocVerified: verified,
      bugCount: run.bugReports.length,
      toolsUsed,
      prompt: `Audit ${run.language} sur ${run.targetFunction}${run.suspicionNotes ? ` — ${run.suspicionNotes}` : ''}`,
      findings: run.bugReports.map((b) => ({
        title: b.title,
        severity: b.severity,
        rootCause: b.rootCause,
        failingInput: b.failingInput,
        observedBehavior: b.observedBehavior,
        expectedBehavior: b.expectedBehavior,
        confidenceNote: b.confidenceNote,
      })),
      limitations: (run.limitations ?? []).map((l) => l.title),
    });
  }
  return out;
}

export function exportVerifiedTrajectoriesJsonl(params: {
  store: JediStore;
  limit?: number;
  outFile?: string;
  onlyVerifiedPoc?: boolean;
}): { count: number; jsonl: string; outFile?: string } {
  const runs = params.store.listAuditRuns(params.limit ?? 200);
  const records = extractTrajectoriesFromRuns(runs, { onlyVerifiedPoc: params.onlyVerifiedPoc ?? true });
  const jsonl = records.map((r) => JSON.stringify(r)).join('\n') + (records.length > 0 ? '\n' : '');
  if (params.outFile) {
    const resolved = path.resolve(params.outFile);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, jsonl, 'utf8');
    return { count: records.length, jsonl, outFile: resolved };
  }
  return { count: records.length, jsonl };
}

export interface ReEvalSummary {
  totalCases: number;
  passed: number;
  scorePct: number;
  details: Array<{ id: string; suite: string; ok: boolean; reason: string }>;
}

const SEVERITY_RANK: Record<string, number> = {
  critique: 4,
  elevee: 3,
  moyenne: 2,
  faible: 1,
};

/**
 * Evaluates a set of recorded trajectories against benchmark expectations
 * (expected tool used + verified PoC gate + minimum severity + real output evidence).
 */
export function evaluateTrajectoriesAgainstSuite(
  trajectories: ReTrajectoryRecord[],
  cases: ReEvalCase[] = BUILTIN_EVAL_CASES,
): ReEvalSummary {
  const details = cases.map((c) => {
    const minRank = c.expectedSeverityMin ? SEVERITY_RANK[c.expectedSeverityMin] ?? 1 : 0;
    const match = trajectories.find((t) => {
      const toolOk = t.toolsUsed.some((tool) => tool.toLowerCase().includes(c.expectedTool.toLowerCase()));
      const pocOk = !c.requiresVerifiedPoc || (t.pocVerified && t.findings.some((f) => (f.observedBehavior || '').trim().length >= 3));
      const sevOk = minRank === 0 || t.findings.some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= minRank);
      return toolOk && pocOk && sevOk;
    });
    return {
      id: c.id,
      suite: c.suite,
      ok: Boolean(match),
      reason: match
        ? `Couvert par ${match.id.slice(0, 8)} (${match.toolsUsed.join(', ')})`
        : `Aucune trajectoire vérifiée ne satisfait (${c.expectedTool}${c.expectedSeverityMin ? `, >=${c.expectedSeverityMin}` : ''})`,
    };
  });
  const passed = details.filter((d) => d.ok).length;
  return {
    totalCases: cases.length,
    passed,
    scorePct: cases.length > 0 ? Math.round((passed / cases.length) * 1000) / 10 : 0,
    details,
  };
}

/**
 * Executes a real local benchmark case (when binaryPath is provided in the suite JSON)
 * directly through Jedi's analyzers without mocking.
 */
export async function runExecutableEvalCase(evalCase: ReEvalCase): Promise<{ id: string; ok: boolean; detail: string }> {
  if (!evalCase.binaryPath) {
    return { id: evalCase.id, ok: false, detail: 'Aucun binaryPath fourni dans le cas d’évaluation.' };
  }
  if (evalCase.expectedTool === 'analyze_xref_surface') {
    const { analyzeXrefAttackSurface } = await import('./xrefSurfaceAnalyzer.ts');
    const rep = await analyzeXrefAttackSurface({ binaryPath: evalCase.binaryPath, useGhidra: false });
    const ok = rep.reachablePaths.length > 0 || rep.dangerousSinksFound.length > 0;
    return { id: evalCase.id, ok, detail: `backend=${rep.backend} chemins=${rep.reachablePaths.length} sinks=${rep.dangerousSinksFound.length}` };
  }
  if (evalCase.expectedTool === 'diff_binaries' && evalCase.binaryPathB) {
    const { diffBinaries } = await import('./binaryDiffer.ts');
    const rep = await diffBinaries({ binaryPathA: evalCase.binaryPath, binaryPathB: evalCase.binaryPathB, useGhidra: false });
    const ok = rep.stats.added + rep.stats.modified > 0;
    return { id: evalCase.id, ok, detail: `backend=${rep.backend} added=${rep.stats.added} modified=${rep.stats.modified}` };
  }
  if (evalCase.expectedTool === 'run_differential_test' && evalCase.binaryPathB) {
    const { runDifferentialTest } = await import('./differentialTester.ts');
    const rep = await runDifferentialTest({ binaryPathA: evalCase.binaryPath, binaryPathB: evalCase.binaryPathB, maxExecutions: 20 });
    return { id: evalCase.id, ok: rep.divergencesFound > 0, detail: `divergences=${rep.divergencesFound}` };
  }
  if (evalCase.expectedTool === 'find_crash_offset') {
    const { findCrashOffset } = await import('./crashTriage.ts');
    const rep = await findCrashOffset({ binaryPath: evalCase.binaryPath, mode: 'stdin', cyclicLength: 512 });
    const ok = rep.verdict === 'controllable_rip' || rep.verdict === 'controlled_register' || rep.savedRipOffset !== null;
    return { id: evalCase.id, ok, detail: `verdict=${rep.verdict} offset=${rep.savedRipOffset ?? 'n/a'}` };
  }
  const { fuzzElfBinary } = await import('./binaryFuzzTriage.ts');
  const rep = await fuzzElfBinary({ binaryPath: evalCase.binaryPath, budgetMs: 3000, maxExecutions: 60 });
  return { id: evalCase.id, ok: rep.uniqueCrashes.length > 0, detail: `execs=${rep.totalExecutions} crashes=${rep.uniqueCrashes.length}` };
}

/**
 * Loads custom benchmark cases (JSON array or single JSON objects) from a local
 * directory (e.g. a curated FuzzingBrain-Bench / OSS-Fuzz evaluation suite).
 */
export function loadEvalSuiteFromDirectory(dirPath: string): ReEvalCase[] {
  const resolved = path.resolve(dirPath);
  if (!fs.existsSync(resolved)) return [];
  const loaded: ReEvalCase[] = [];
  for (const name of fs.readdirSync(resolved)) {
    if (!name.endsWith('.json')) continue;
    try {
      const raw = JSON.parse(fs.readFileSync(path.join(resolved, name), 'utf8'));
      const items = Array.isArray(raw) ? raw : [raw];
      for (const it of items) {
        if (it && typeof it.id === 'string' && typeof it.expectedTool === 'string') {
          loaded.push({
            id: it.id,
            suite:
              it.suite === 'fuzzingbrain-bench' || it.suite === 'oss-fuzz-sample'
                ? it.suite
                : 'jedi-internal',
            title: String(it.title || it.id),
            expectedTool: it.expectedTool,
            expectedSeverityMin: it.expectedSeverityMin,
            requiresVerifiedPoc: it.requiresVerifiedPoc !== false,
            notes: String(it.notes || ''),
          });
        }
      }
    } catch {
      // skip malformed json
    }
  }
  return loaded;
}
