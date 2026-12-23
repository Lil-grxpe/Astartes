import type {
  MutantOutcome,
  MutationReport,
  SandboxExecutionOptions,
  SupportedLanguage,
  TestScenario,
} from '../src/types/audit.ts';
import { executeInSandbox } from './sandboxRunner.ts';

interface CandidateMutant {
  id: string;
  operator: string;
  line: number;
  description: string;
  originalSnippet: string;
  mutatedSnippet: string;
  mutatedSource: string;
}

const MUTATION_RULES: Array<{
  operator: string;
  regex: RegExp;
  replace: string;
  desc: string;
}> = [
  { operator: 'REL_GTE_TO_GT', regex: />=/, replace: '>', desc: 'Remplace >= par > (off-by-one)' },
  { operator: 'REL_LTE_TO_LT', regex: /<=/, replace: '<', desc: 'Remplace <= par < (off-by-one)' },
  { operator: 'REL_LT_TO_LTE', regex: /\s<\s/, replace: ' <= ', desc: 'Remplace < par <= (borne)' },
  { operator: 'REL_GT_TO_GTE', regex: /\s>\s/, replace: ' >= ', desc: 'Remplace > par >= (borne)' },
  { operator: 'EQ_TO_NEQ', regex: /===/, replace: '!==', desc: 'Inverse égalité stricte === en !==' },
  { operator: 'LOGIC_AND_OR', regex: /\s&&\s/, replace: ' || ', desc: 'Inverse && en ||' },
  { operator: 'ARITH_PLUS_MINUS', regex: /\s\+\s/, replace: ' - ', desc: 'Remplace + par -' },
  { operator: 'ARITH_MINUS_PLUS', regex: /\s-\s/, replace: ' + ', desc: 'Remplace - par +' },
  { operator: 'ARITH_MUL_DIV', regex: /\s\*\s/, replace: ' / ', desc: 'Remplace * par /' },
  { operator: 'PY_AND_OR', regex: /\band\b/, replace: 'or', desc: 'Inverse and en or (Python)' },
];

export function generateCandidateMutants(
  sourceCode: string,
  language: SupportedLanguage,
  targetFunction: string,
  maxMutants = 8,
): CandidateMutant[] {
  if (language === 'binary') return [];

  const lines = sourceCode.split(/\r?\n/);
  const mutants: CandidateMutant[] = [];
  let inTargetRegion = !targetFunction.trim();

  for (let idx = 0; idx < lines.length && mutants.length < maxMutants; idx++) {
    const raw = lines[idx];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('import ') || trimmed.startsWith('from ')) {
      continue;
    }

    if (targetFunction.trim() && raw.includes(targetFunction)) {
      inTargetRegion = true;
    }

    // Prioritize lines inside or near targetFunction first; fall back if not found
    if (!inTargetRegion && idx < lines.length / 3) {
      continue;
    }

    for (const rule of MUTATION_RULES) {
      if (mutants.length >= maxMutants) break;
      if (rule.operator === 'PY_AND_OR' && language !== 'python') continue;
      if ((rule.operator === 'EQ_TO_NEQ' || rule.operator === 'LOGIC_AND_OR') && language === 'python') continue;

      if (rule.regex.test(raw)) {
        const mutatedLine = raw.replace(rule.regex, rule.replace);
        if (mutatedLine === raw) continue;
        const nextLines = [...lines];
        nextLines[idx] = mutatedLine;
        mutants.push({
          id: `MUT-${String(mutants.length + 1).padStart(2, '0')}`,
          operator: rule.operator,
          line: idx + 1,
          description: rule.desc,
          originalSnippet: trimmed,
          mutatedSnippet: mutatedLine.trim(),
          mutatedSource: nextLines.join('\n'),
        });
        break; // max 1 mutation per line to keep mutant pool diverse
      }
    }
  }

  return mutants;
}

export async function runMutationTestingInSandbox(params: {
  language: SupportedLanguage;
  sourceCode: string;
  testCode: string;
  targetFunction: string;
  scenarios: TestScenario[];
  options?: SandboxExecutionOptions;
  maxMutants?: number;
}): Promise<MutationReport> {
  const totalStart = Date.now();
  const candidates = generateCandidateMutants(
    params.sourceCode,
    params.language,
    params.targetFunction,
    params.maxMutants ?? 8,
  );

  if (candidates.length === 0) {
    return {
      totalMutants: 0,
      killed: 0,
      survived: 0,
      equivalentOrError: 0,
      mutationScorePct: 0,
      mutants: [],
      durationMs: Date.now() - totalStart,
    };
  }

  const baseline = await executeInSandbox({
    language: params.language,
    sourceCode: params.sourceCode,
    testCode: params.testCode,
    scenarios: params.scenarios,
    options: params.options,
    timeoutMs: 6000,
  });

  const baselinePassedIds = new Set(
    baseline.results.filter((r) => r.status === 'passed').map((r) => r.id),
  );
  const baselineFailedCount = baseline.results.filter((r) => r.status !== 'passed').length;

  const outcomes: MutantOutcome[] = [];
  const batchSize = 4;

  for (let i = 0; i < candidates.length; i += batchSize) {
    const batch = candidates.slice(i, i + batchSize);
    const batchRes = await Promise.all(
      batch.map(async (mut): Promise<MutantOutcome> => {
        const mStart = Date.now();
        const run = await executeInSandbox({
          language: params.language,
          sourceCode: mut.mutatedSource,
          testCode: params.testCode,
          scenarios: params.scenarios,
          options: params.options,
          timeoutMs: 4000,
        });

        const compileErr = run.results.some((r) => r.id === 'SC-COMPILE' || r.id === 'SC-PY-LOAD');
        if (compileErr) {
          return {
            id: mut.id,
            operator: mut.operator,
            line: mut.line,
            description: mut.description,
            originalSnippet: mut.originalSnippet,
            mutatedSnippet: mut.mutatedSnippet,
            status: 'compile_error',
            durationMs: Date.now() - mStart,
          };
        }

        const timedOut = run.results.some((r) => r.status === 'timeout');
        if (timedOut) {
          return {
            id: mut.id,
            operator: mut.operator,
            line: mut.line,
            description: mut.description,
            originalSnippet: mut.originalSnippet,
            mutatedSnippet: mut.mutatedSnippet,
            status: 'timeout',
            durationMs: Date.now() - mStart,
          };
        }

        const failedCount = run.results.filter((r) => r.status !== 'passed').length;
        const brokePassingTest = run.results.some(
          (r) => baselinePassedIds.has(r.id) && r.status !== 'passed',
        );
        const killed = brokePassingTest || failedCount > baselineFailedCount;

        return {
          id: mut.id,
          operator: mut.operator,
          line: mut.line,
          description: mut.description,
          originalSnippet: mut.originalSnippet,
          mutatedSnippet: mut.mutatedSnippet,
          status: killed ? 'killed' : 'survived',
          durationMs: Date.now() - mStart,
        };
      }),
    );
    outcomes.push(...batchRes);
  }

  const killed = outcomes.filter((m) => m.status === 'killed' || m.status === 'timeout').length;
  const survived = outcomes.filter((m) => m.status === 'survived').length;
  const equivalentOrError = outcomes.filter((m) => m.status === 'compile_error').length;
  const effectiveDenominator = killed + survived;
  const mutationScorePct =
    effectiveDenominator > 0 ? Math.round((killed / effectiveDenominator) * 1000) / 10 : 0;

  return {
    totalMutants: outcomes.length,
    killed,
    survived,
    equivalentOrError,
    mutationScorePct,
    mutants: outcomes,
    durationMs: Date.now() - totalStart,
  };
}
