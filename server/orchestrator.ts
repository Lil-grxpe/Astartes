import crypto from 'node:crypto';
import type {
  AstSliceResult,
  AuditPipelineProgress,
  AuditProfile,
  AuditRunResult,
  BugReportItem,
  CveFinding,
  CveScanMeta,
  ExecutedTestResult,
  FuzzCampaignReport,
  SandboxExecutionOptions,
  SupportedLanguage,
  TestScenario,
  WebGroundingSource,
  WebProbeReport,
} from '../src/types/audit.ts';
import { detectLanguageFromCode, parseArchitectureContext } from '../src/utils/auditLogic.ts';
import { softwareProjectToArchitectureContext } from '../src/utils/workspaceBridge.ts';
import { sliceProgramAst, validateTestCodeSyntax } from './astSlicer.ts';
import { analyzeCvesPostSlice } from './cveAnalyzer.ts';
import { generateAuditDiagrams } from './diagramGenerator.ts';
import { runCoverageGuidedFuzzing } from './fuzzEngine.ts';
import {
  analyzeSandboxFailures,
  generateTargetedTests,
} from './geminiAnalyzer.ts';
import { collectAuditLimitations } from './limitations.ts';
import { getProvidersSnapshot } from './llmProvidersRouter.ts';
import { executeInSandbox } from './sandboxRunner.ts';
import { isSandboxNetworkIsolationEnabled } from './sandboxNetworkPolicy.ts';
import { getJediPreferences } from './settingsManager.ts';
import { getJediStore, type JediStore } from './storage.ts';
import { dispatchSubagents } from './subagentDispatcher.ts';
import { probeWebRoutesInSandbox } from './webApiSandbox.ts';
import { computeConsolidatedVerdict } from './workerManager.ts';

export interface OrchestratedAuditRequest {
  projectName: string;
  language?: SupportedLanguage;
  profile?: AuditProfile;
  providerId?: string;
  modelId?: string;
  subagentProviderId?: string;
  subagentModelId?: string;
  sourceCode: string;
  architectureRaw?: string;
  targetFunction: string;
  suspicionNotes?: string;
  binaryBuffer?: Buffer;
  binaryPath?: string;
  artifactId?: string;
  binaryFileName?: string;
  workspaceProjectId?: string;
  workspaceNodeId?: string;
  sandboxOptions?: SandboxExecutionOptions;
  fuzzBudgetMs?: number;
  fuzzMaxExecutions?: number;
  skipFuzzing?: boolean;
  offlineOnly?: boolean;
  allowToolInstall?: boolean;
  store?: JediStore | null;
  onProgress?: (event: AuditPipelineProgress) => void;
}

function isProviderActive(providerId: string): boolean {
  const snapshot = getProvidersSnapshot();
  const prov = snapshot.providers.find((p) => p.id === providerId);
  return Boolean(prov?.configured);
}

/**
 * Synthétise une suite de tests exécutable et déterministe à partir du slice AST
 * et des contre-exemples minimisés découverts par le fuzzer greybox — sans aucun appel LLM.
 */
export function buildDeterministicOfflineSuite(params: {
  language: SupportedLanguage;
  targetFunction: string;
  astSlice: AstSliceResult;
  fuzzReport?: FuzzCampaignReport;
}): { scenarios: TestScenario[]; testCode: string; analysisNotes: string } {
  const fnName = params.astSlice.targetFunction || params.targetFunction;
  const counterExamples = params.fuzzReport?.counterExamples ?? [];
  const scenarios: TestScenario[] = [];

  if (params.language === 'typescript' || params.language === 'javascript') {
    const ext = params.language === 'typescript' ? './target.ts' : './target.mjs';
    const blocks: string[] = [
      `import test from 'node:test';`,
      `import assert from 'node:assert/strict';`,
      `import * as targetMod from '${ext}';`,
      ``,
      `const targetFn = targetMod[${JSON.stringify(fnName)}] ?? targetMod.default?.[${JSON.stringify(fnName)}] ?? targetMod.default;`,
      ``,
    ];

    scenarios.push({
      id: 'SC-01',
      title: `Existence et appelabilité du symbole ${fnName}`,
      category: 'nominal',
      rationale: 'Vérifie que la fonction extraite du slice AST est bien exportée et appelable dans le sandbox isolé.',
      targetedBranchOrLine: `L${params.astSlice.startLine}-L${params.astSlice.endLine}`,
      inputSummary: `typeof ${fnName} === 'function'`,
    });
    blocks.push(
      `test('[SC-01] Existence et appelabilité du symbole ${fnName}', () => {`,
      `  assert.equal(typeof targetFn, 'function', 'La fonction cible ${fnName} doit être exportée');`,
      `});`,
      ``,
    );

    const nominalArgs = params.astSlice.parameters.map((p) => {
      const t = p.typeHint.toLowerCase();
      if (t.includes('[]') || t.startsWith('array')) return [];
      if (t.includes('number')) return 10;
      if (t.includes('string')) return 'sample';
      if (t.includes('bool')) return true;
      return {};
    });

    scenarios.push({
      id: 'SC-02',
      title: `Exécution nominale déterministe sur ${fnName}`,
      category: 'nominal',
      rationale: 'Exerce la fonction cible avec des entrées typées dérivées de la signature AST.',
      targetedBranchOrLine: `L${params.astSlice.startLine}`,
      inputSummary: JSON.stringify(nominalArgs),
    });
    blocks.push(
      `test('[SC-02] Exécution nominale déterministe sur ${fnName}', () => {`,
      `  const out = targetFn(...${JSON.stringify(nominalArgs)});`,
      `  assert.notEqual(out, undefined);`,
      `  if (typeof out === 'number') assert.equal(Number.isFinite(out), true);`,
      `});`,
      ``,
    );

    counterExamples.slice(0, 6).forEach((ce, idx) => {
      const scId = `FUZZ-${String(idx + 1).padStart(2, '0')}`;
      const minArgsJson = JSON.stringify(ce.minimizedInput);
      scenarios.push({
        id: scId,
        title: `Contre-exemple minimisé (${ce.errorType}, ${ce.shrinkSteps} étapes de shrink)`,
        category: 'fuzz_pbt',
        rationale: `Découvert automatiquement par le fuzzer greybox (${ce.source}) et réduit en ${ce.shrinkSteps} étapes.`,
        targetedBranchOrLine: `seed:${ce.seedHash}`,
        inputSummary: minArgsJson,
      });
      blocks.push(
        `test('[${scId}] Contre-exemple minimisé (${ce.errorType.replace(/'/g, '')})', () => {`,
        `  const args = ${minArgsJson};`,
        `  const res = targetFn(...args);`,
        `  if (typeof res === 'number') {`,
        `    assert.equal(Number.isFinite(res), true, 'Retour numérique non fini détecté');`,
        `  } else if (res && typeof res === 'object') {`,
        `    for (const [k, v] of Object.entries(res)) {`,
        `      if (typeof v === 'number') {`,
        `        assert.equal(Number.isFinite(v), true, 'Champ ' + k + ' non fini');`,
        `        if (/total|amount|balance|price|subtotal|tax/i.test(k)) {`,
        `          assert.ok(v >= 0, 'Invariant financier violé: ' + k + '=' + v);`,
        `        }`,
        `      }`,
        `    }`,
        `  }`,
        `});`,
        ``,
      );
    });

    if (counterExamples.length === 0) {
      scenarios.push({
        id: 'FUZZ-01',
        title: 'Résilience aux entrées nulles / limites (synthèse AST)',
        category: 'boundary',
        rationale: 'Vérifie que des paramètres nuls ou limites sont gérés proprement.',
        targetedBranchOrLine: `L${params.astSlice.startLine}`,
        inputSummary: JSON.stringify(params.astSlice.parameters.map(() => null)),
      });
      blocks.push(
        `test('[FUZZ-01] Résilience aux entrées nulles / limites', () => {`,
        `  const res = targetFn(...${JSON.stringify(params.astSlice.parameters.map(() => null))});`,
        `  if (typeof res === 'number') assert.equal(Number.isFinite(res), true);`,
        `});`,
        ``,
      );
    }

    return {
      scenarios,
      testCode: blocks.join('\n'),
      analysisNotes: `Mode moteur Linux local (sans LLM) : slice AST (${params.astSlice.engine}) + ${params.fuzzReport?.totalExecutions ?? 0} exécutions greybox (${counterExamples.length} contre-exemple(s) minimisé(s)).`,
    };
  }

  if (params.language === 'python') {
    const lines: string[] = [
      `import json, math, unittest`,
      `import target_module`,
      ``,
      `target_fn = getattr(target_module, ${JSON.stringify(fnName)})`,
      ``,
      `class TestJediDeterministic(unittest.TestCase):`,
      `    def test_SC_01_callable(self):`,
      `        self.assertTrue(callable(target_fn))`,
      ``,
    ];
    scenarios.push({
      id: 'SC-01',
      title: `Symbole Python ${fnName} importable et appelable`,
      category: 'nominal',
      rationale: 'Vérifie le chargement isolé du module cible.',
      targetedBranchOrLine: `L${params.astSlice.startLine}`,
      inputSummary: `callable(${fnName})`,
    });

    counterExamples.slice(0, 6).forEach((ce, idx) => {
      const scId = `FUZZ-${String(idx + 1).padStart(2, '0')}`;
      const methodSuffix = String(idx + 1).padStart(2, '0');
      const payload = JSON.stringify(ce.minimizedInput);
      scenarios.push({
        id: scId,
        title: `Contre-exemple minimisé (${ce.errorType}, ${ce.shrinkSteps} étapes de shrink)`,
        category: 'fuzz_pbt',
        rationale: `Découvert par le fuzzer greybox Python (${ce.source}) et réduit en ${ce.shrinkSteps} étapes.`,
        targetedBranchOrLine: `seed:${ce.seedHash}`,
        inputSummary: payload,
      });
      lines.push(
        `    def test_FUZZ_${methodSuffix}_counter_example(self):`,
        `        args = json.loads(${JSON.stringify(payload)})`,
        `        res = target_fn(*args)`,
        `        if isinstance(res, float):`,
        `            self.assertTrue(math.isfinite(res), f"Retour non fini: {res}")`,
        ``,
      );
    });

    return {
      scenarios,
      testCode: lines.join('\n'),
      analysisNotes: `Mode moteur Python local (sans LLM) : slice AST + ${params.fuzzReport?.totalExecutions ?? 0} exécutions greybox (${counterExamples.length} contre-exemple(s) minimisé(s)).`,
    };
  }

  // Fallback C / C++ harness
  const isCpp = params.astSlice.engine.includes('C++');
  scenarios.push({
    id: 'SC-01',
    title: `Compilation et sanitaire ${isCpp ? 'C++17' : 'C'} pour ${fnName}`,
    category: 'nominal',
    rationale: 'Compile la cible avec ASan/UBSan + gcov dans le sandbox Linux.',
    targetedBranchOrLine: `L${params.astSlice.startLine}`,
    inputSummary: 'Compilation & validation ABI',
  });
  const cTest = `#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "${isCpp ? 'target.cpp' : 'target.c'}"

int main(void) {
    printf("[JEDI_TEST] SC-01|PASS|0.10|Compilation ASan/UBSan + gcov réussie\\n");
    return 0;
}
`;
  return {
    scenarios,
    testCode: cTest,
    analysisNotes: `Harnais ${isCpp ? 'C++17' : 'C'} ASan/UBSan déterministe généré sans LLM pour ${fnName}.`,
  };
}

function buildDeterministicBugReports(params: {
  targetFunction: string;
  testResults: ExecutedTestResult[];
  fuzzReport?: FuzzCampaignReport;
  dependencyNames: string[];
}): { executiveSummary: string; bugReports: BugReportItem[] } {
  const failing = params.testResults.filter((r) => r.status !== 'passed');
  const ceList = params.fuzzReport?.counterExamples ?? [];

  if (failing.length === 0 && ceList.length === 0) {
    return {
      executiveSummary: `Moteur déterministe Jedi : ${params.testResults.length} test(s) et ${params.fuzzReport?.totalExecutions ?? 0} exécutions greybox réussies sur \`${params.targetFunction}\` (couverture pic ${params.fuzzReport?.peakLineCoveragePct ?? 0}%).`,
      bugReports: [],
    };
  }

  const bugReports: BugReportItem[] = [];
  const seenKeys = new Set<string>();

  for (const ce of ceList) {
    const key = `${ce.errorType}:${ce.errorMessage.slice(0, 60)}`;
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);

    const id = `BUG-${String(bugReports.length + 1).padStart(2, '0')}`;
    const isCritical = /TypeError|RangeError|InvariantViolation|ZeroDivisionError|ReferenceError/i.test(ce.errorType);
    bugReports.push({
      id,
      testId: ce.id,
      title: `${ce.errorType} prouvé par fuzzer greybox sur ${params.targetFunction}`,
      severity: isCritical ? 'critique' : 'elevee',
      category: ce.errorType === 'InvariantViolation' ? 'Violation d’invariant métier' : `Exception non gérée (${ce.errorType})`,
      affectedFunction: params.targetFunction,
      dependencyImpact: params.dependencyNames.slice(0, 4),
      rootCause: `Le fuzzer guidé par couverture a déclenché \`${ce.errorType}: ${ce.errorMessage}\` après ${ce.discoveredAtMs} ms (source : ${ce.source}) et a minimisé le contre-exemple en ${ce.shrinkSteps} étapes de delta-debugging.`,
      reproductionSteps: [
        `Isoler \`${params.targetFunction}\` en lecture seule (chmod 0444) dans le sandbox Linux`,
        `Invoquer \`${params.targetFunction}\` avec le contre-exemple minimal (hash CAS ${ce.seedHash})`,
        `Observer l'anomalie reproductible : ${ce.errorType} (${ce.errorMessage})`,
      ],
      failingInput: JSON.stringify(ce.minimizedInput),
      observedBehavior: `${ce.errorType}: ${ce.errorMessage}`,
      expectedBehavior: `Validation stricte des entrées et préservation des invariants sans exception non contrôlée ni valeur non finie.`,
      recommendedPatch: `// Ajouter une validation explicite en entrée de ${params.targetFunction} pour rejeter ou normaliser : ${JSON.stringify(ce.minimizedInput)}`,
      fullPatchedFunction: '',
      confidenceNote: `Preuve matérielle 100% déterministe (seed=${params.fuzzReport?.seed ?? 42}, shrink=${ce.shrinkSteps} étapes, CAS=${ce.seedHash}).`,
    });
  }

  for (const fail of failing) {
    if (fail.id.startsWith('FUZZ-') && bugReports.length > 0) continue;
    const key = `${fail.id}:${(fail.errorMessage || '').slice(0, 60)}`;
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);

    const id = `BUG-${String(bugReports.length + 1).padStart(2, '0')}`;
    bugReports.push({
      id,
      testId: fail.id,
      title: fail.title,
      severity: fail.status === 'timeout' ? 'critique' : 'elevee',
      category: fail.category,
      affectedFunction: params.targetFunction,
      dependencyImpact: params.dependencyNames.slice(0, 4),
      rootCause: fail.errorMessage || fail.stderr || 'Échec confirmé dans le sandbox confiné.',
      reproductionSteps: [
        `Exécuter le scénario ${fail.id} dans le sandbox Linux isolé`,
        `Inspecter la trace d'erreur capturée (${fail.durationMs} ms)`,
      ],
      failingInput: fail.inputSummary || fail.id,
      observedBehavior: fail.errorMessage || fail.stderr || 'Échec assertion',
      expectedBehavior: `Passage complet du scénario ${fail.id} sans régression.`,
      recommendedPatch: `// Corriger la branche déclenchée par ${fail.id} dans ${params.targetFunction}`,
      fullPatchedFunction: '',
      confidenceNote: `Échec confirmé en sandbox Linux isolé (durée ${fail.durationMs} ms).`,
    });
  }

  return {
    executiveSummary: `${bugReports.length} anomalie(s) prouvée(s) matériellement sur \`${params.targetFunction}\` (${params.fuzzReport?.totalExecutions ?? 0} exécutions greybox, ${ceList.length} contre-exemple(s) minimisé(s), ${failing.length} échec(s) sandbox).`,
    bugReports,
  };
}

function isHarnessLoaderFailure(rawOutput: string, results: ExecutedTestResult[]): boolean {
  if (results.length === 0) return true;
  if (results.every((r) => r.status === 'error')) return true;
  return /SyntaxError:|Cannot find module|ERR_MODULE_NOT_FOUND|ImportError:|IndentationError:|error: expected/i.test(
    rawOutput,
  );
}

export async function runFullAuditPipeline(request: OrchestratedAuditRequest): Promise<AuditRunResult> {
  const pipelineStart = Date.now();
  const runId = crypto.randomUUID();
  const profile: AuditProfile = request.profile ?? 'pbt_fuzz';
  const providerId = request.providerId || 'google';
  const modelId = request.modelId || 'gemini-4-hydrogen';
  const subagentProviderId = request.subagentProviderId || providerId;
  const subagentModelId = request.subagentModelId || modelId;
  const store = request.store === undefined ? getJediStore() : request.store;
  const emit = request.onProgress ?? (() => undefined);

  // Hydrate seamlessly from Atlas workspace if workspaceProjectId / workspaceNodeId provided
  let sourceCode = request.sourceCode ?? '';
  let architectureRaw = request.architectureRaw ?? '';
  let binaryBuffer = request.binaryBuffer;
  let binaryPath = request.binaryPath;
  let artifactId = request.artifactId;
  let binaryFileName = request.binaryFileName;

  if (store && request.workspaceProjectId) {
    const atlasProj = store.getAtlasProject(request.workspaceProjectId);
    if (atlasProj) {
      if (!architectureRaw.trim()) {
        architectureRaw = softwareProjectToArchitectureContext(atlasProj).rawInput;
      }
      if (!sourceCode.trim() && request.workspaceNodeId) {
        const nodeCode = store.getAtlasNodeCode(atlasProj.id, request.workspaceNodeId);
        if (nodeCode) sourceCode = nodeCode;
      }
      if (!binaryPath && !binaryBuffer && atlasProj.binaryArtifactId) {
        const storedArt = store.getBinaryArtifact(atlasProj.binaryArtifactId);
        if (storedArt) {
          binaryPath = storedArt.diskPath;
          artifactId = storedArt.id;
          binaryFileName = binaryFileName || storedArt.fileName;
        }
      }
    }
  }

  const language: SupportedLanguage =
    request.language ?? (binaryPath || binaryBuffer ? 'binary' : detectLanguageFromCode(sourceCode));

  const prefs = getJediPreferences(store ?? undefined);
  const sbPrefs = prefs.sandbox;

  const sandboxOptions: SandboxExecutionOptions = {
    blockNetwork: request.sandboxOptions?.blockNetwork ?? sbPrefs.blockNetwork,
    enableLoopbackMock: request.sandboxOptions?.enableLoopbackMock ?? sbPrefs.enableLoopbackMock,
    deterministicClockIso: request.sandboxOptions?.deterministicClockIso,
    randomSeed: request.sandboxOptions?.randomSeed ?? sbPrefs.randomSeed,
    enableSanitizers: request.sandboxOptions?.enableSanitizers ?? sbPrefs.enableSanitizers,
    faultInjectionMode: request.sandboxOptions?.faultInjectionMode ?? sbPrefs.faultInjectionMode,
    isolationRing: request.sandboxOptions?.isolationRing ?? sbPrefs.isolationRing,
    maxCpuSec: request.sandboxOptions?.maxCpuSec ?? sbPrefs.maxCpuSec,
    maxProcesses: request.sandboxOptions?.maxProcesses ?? sbPrefs.maxProcesses,
    maxFileSizeMb: request.sandboxOptions?.maxFileSizeMb ?? sbPrefs.maxFileSizeMb,
  };

  const effectiveOfflineOnly = request.offlineOnly ?? sbPrefs.offlineOnly;
  const effectiveAllowToolInstall = request.allowToolInstall ?? sbPrefs.allowToolInstall;

  emit({
    stage: 'architecture',
    message: `Dispatch sous-agents (${subagentProviderId}/${subagentModelId}) : GPS JSON, slice strict & recherche d’outils`,
    detail: `Ciblage de ${request.targetFunction} (${language}) · Profil ${profile}`,
  });

  const fullArchitecture = parseArchitectureContext(architectureRaw, request.targetFunction);

  // Step 1: Dispatch specialized subagents (slice-navigator + tool-researcher + sandbox-operator)
  const subagentRes = await dispatchSubagents({
    runId,
    language,
    sourceCode,
    fullArchitecture,
    targetFunction: request.targetFunction,
    suspicionNotes: request.suspicionNotes ?? '',
    binaryBuffer,
    binaryPath,
    artifactId,
    binaryFileName,
    subagentProviderId,
    subagentModelId,
    offlineOnly: effectiveOfflineOnly,
    allowToolInstall: effectiveAllowToolInstall,
  });

  const {
    focusedArchitecture,
    gpsTraces,
    binaryInspection,
    astSlice,
    toolResearch,
    sandboxCommands,
    subagentTasks,
    llmSliceCode,
    reBriefing,
    llmContextStats,
  } = subagentRes;

  // Step 2: Coverage-Guided Greybox Fuzzing + Automatic Shrinking (works 100% locally!)
  let fuzzReport: FuzzCampaignReport | undefined;
  if (
    !request.skipFuzzing &&
    (language === 'typescript' || language === 'javascript' || language === 'python' || language === 'c')
  ) {
    emit({
      stage: 'generation',
      message: 'Fuzzing greybox guidé par couverture & shrinking automatique',
      detail: `Prédicats AST : ${astSlice?.branchPredicates.length ?? 0} · Corpus CAS continu activé`,
    });

    const defaultFuzzBudget =
      profile === 'deep_coverage'
        ? Math.max(sbPrefs.fuzzBudgetMs, 2600)
        : sbPrefs.fuzzBudgetMs;
    const defaultFuzzExecs =
      profile === 'deep_coverage'
        ? Math.max(sbPrefs.fuzzMaxExecutions, 500)
        : sbPrefs.fuzzMaxExecutions;

    fuzzReport = await runCoverageGuidedFuzzing({
      projectName: request.projectName,
      language,
      sourceCode,
      targetFunction: request.targetFunction,
      astSlice,
      budgetMs: request.fuzzBudgetMs ?? defaultFuzzBudget,
      maxExecutions: request.fuzzMaxExecutions ?? defaultFuzzExecs,
      seed: sandboxOptions.randomSeed ?? 42,
      options: sandboxOptions,
      store,
    });
  }

  // Step 3: Test Suite Synthesis by Lead Orchestrator LLM — receives STRICTLY the bounded slice, NEVER full source/binary
  const useLlm = !effectiveOfflineOnly && isProviderActive(providerId);
  const synthStart = Date.now();
  let generated: { analysisNotes: string; scenarios: TestScenario[]; testCode: string };

  const cmdHints =
    sandboxCommands.length > 0
      ? `\n\nSORTIES DES COMMANDES CONFINÉES DU SOUS-AGENT SANDBOX :\n${sandboxCommands
          .map((c) => `$ ${c.cmd} ${c.args.join(' ')} (exit=${c.exitCode})\n${c.stdout.slice(0, 600)}`)
          .join('\n---\n')}`
      : '';

  const fuzzHints =
    fuzzReport && fuzzReport.counterExamples.length > 0
      ? `\n\nCONTRE-EXEMPLES RÉELS DÉCOUVERTS PAR LE FUZZER GREYBOX (à transformer en tests de régression):\n${JSON.stringify(
          fuzzReport.counterExamples.map((c) => ({
            id: c.id,
            minimizedInput: c.minimizedInput,
            errorType: c.errorType,
            errorMessage: c.errorMessage,
          })),
          null,
          2,
        )}`
      : '';

  if (useLlm) {
    emit({
      stage: 'generation',
      message: `Orchestrateur (${providerId}/${modelId}) : synthèse sur slice strict (${llmContextStats.reductionPct}% réduit)`,
      detail: fuzzReport
        ? `Fuzzer greybox : ${fuzzReport.totalExecutions} execs · ${fuzzReport.counterExamples.length} contre-exemple(s) minimisé(s)`
        : `Outils recommandés : ${toolResearch.recommendedTools.map((t) => t.name).join(', ')}`,
    });

    generated = await generateTargetedTests({
      providerId,
      modelId,
      language,
      profile,
      // CRITICAL: Pass ONLY the minimal AST slice (or ABI hints in binary mode) — NEVER the full source/binary!
      sourceCode: language === 'binary' ? sourceCode : llmSliceCode,
      architecture: focusedArchitecture,
      binaryInspection,
      targetFunction: request.targetFunction,
      suspicionNotes: `${request.suspicionNotes ?? ''}${fuzzHints}${cmdHints}${reBriefing?.formattedPrompt ? `\n\n${reBriefing.formattedPrompt.slice(0, 1800)}` : ''}`.trim(),
    });

    // Syntax dry-run guardrail (Section 8.2): check before consuming sandbox cycles
    if (language !== 'binary') {
      const syntaxCheck = await validateTestCodeSyntax({
        language,
        testCode: generated.testCode,
        sourceCode,
      });
      if (!syntaxCheck.valid && astSlice) {
        const fallback = buildDeterministicOfflineSuite({
          language,
          targetFunction: request.targetFunction,
          astSlice,
          fuzzReport,
        });
        generated = {
          ...fallback,
          analysisNotes: `${fallback.analysisNotes} (Garde-fou AST activé suite à erreur syntaxe LLM : ${syntaxCheck.errors[0] ?? 'inconnue'})`,
        };
      }
    }
  } else {
    emit({
      stage: 'generation',
      message: 'Synthèse déterministe locale depuis le slice AST & les contre-exemples fuzzer',
      detail: `${fuzzReport?.counterExamples.length ?? 0} contre-exemple(s) minimisé(s) convertis en tests exécutables`,
    });
    generated = buildDeterministicOfflineSuite({
      language,
      targetFunction: request.targetFunction,
      astSlice:
        astSlice ??
        (await sliceProgramAst({
          language,
          sourceCode,
          targetFunction: request.targetFunction,
        })),
      fuzzReport,
    });
  }

  subagentTasks.push({
    id: 'SUB-05',
    role: 'test-synthesizer',
    title: useLlm ? 'Synthèse des tests sur slice strict (Orchestrateur)' : 'Synthèse déterministe locale',
    providerId: useLlm ? providerId : 'local-engine',
    modelId: useLlm ? modelId : 'jedi-deterministic-linux',
    status: useLlm ? 'completed' : 'fallback_local',
    durationMs: Date.now() - synthStart,
    summary: `${generated.scenarios.length} scénario(s) synthétisé(s) depuis ${llmContextStats.sliceSentBytes} o (artefact complet : ${llmContextStats.fullArtifactBytes} o)`,
    contextBytesSent: llmContextStats.sliceSentBytes,
  });

  emit({
    stage: 'provisioning',
    message: sandboxOptions.blockNetwork
      ? isSandboxNetworkIsolationEnabled()
        ? 'Confinement Linux (CLONE_NEWNET + loopback mock HTTP/TCP + rlimits) & montage RO'
        : 'Confinement Linux (namespaces user/pid/ipc/mount + rlimits, réseau hôte complet) & montage RO'
      : 'Provisionnement du sandbox isolé (source RO + rlimits)',
    detail: `Anneau ${sandboxOptions.isolationRing ?? 0} · Seed ${sandboxOptions.randomSeed ?? 42} · Artefact complet ${language} (0444)`,
  });

  emit({
    stage: 'execution',
    message: 'Exécution confinée sur l’artefact complet & collecte couverture',
    detail: `${generated.scenarios.length} scénario(s) en cours d'épreuve`,
  });

  // ALWAYS execute against the FULL unmodified source/binary mounted RO (0444)
  let sandboxRes = await executeInSandbox({
    language,
    sourceCode,
    testCode: generated.testCode,
    scenarios: generated.scenarios,
    binaryBuffer,
    binaryPath,
    binaryFileName,
    options: sandboxOptions,
  });

  // Closed-loop 1-shot LLM harness repair if the test harness itself failed to load/compile
  if (useLlm && isHarnessLoaderFailure(sandboxRes.rawOutput, sandboxRes.results)) {
    emit({
      stage: 'execution',
      message: 'Boucle fermée : auto-réparation du harnais suite à une erreur de compilation/import',
      detail: sandboxRes.rawOutput.slice(0, 140),
    });
    try {
      const repaired = await generateTargetedTests({
        providerId,
        modelId,
        language,
        profile,
        sourceCode: language === 'binary' ? sourceCode : llmSliceCode,
        architecture: focusedArchitecture,
        binaryInspection,
        targetFunction: request.targetFunction,
        suspicionNotes: `${request.suspicionNotes ?? ''}\n\nERREUR HARNAIS SANDBOX À CORRIGER IMPÉRATIVEMENT (ne pas confondre avec un bug cible) :\n${sandboxRes.rawOutput.slice(0, 1200)}`.trim(),
      });
      const syntaxOk =
        language === 'binary'
          ? true
          : (await validateTestCodeSyntax({ language, testCode: repaired.testCode, sourceCode })).valid;
      if (syntaxOk && repaired.testCode.trim()) {
        const retrySandbox = await executeInSandbox({
          language,
          sourceCode,
          testCode: repaired.testCode,
          scenarios: repaired.scenarios,
          binaryBuffer,
          binaryPath,
          binaryFileName,
          options: sandboxOptions,
        });
        if (!isHarnessLoaderFailure(retrySandbox.rawOutput, retrySandbox.results)) {
          generated = repaired;
          sandboxRes = retrySandbox;
        }
      }
    } catch {
      // keep initial sandbox result if repair fails
    }
  }

  emit({
    stage: 'analysis',
    message: 'Corrélation forensique, reconnaissance CVE & génération de schémas',
    detail: `${sandboxRes.results.filter((r) => r.status !== 'passed').length} échec(s) sandbox · ${fuzzReport?.counterExamples.length ?? 0} contre-exemple(s) fuzzer`,
  });

  let analysis: { executiveSummary: string; bugReports: BugReportItem[] };
  if (useLlm && sandboxRes.results.some((r) => r.status !== 'passed')) {
    analysis = await analyzeSandboxFailures({
      providerId,
      modelId,
      language,
      // Pass ONLY the minimal slice to failure analysis too!
      sourceCode: language === 'binary' ? sourceCode : llmSliceCode,
      architecture: focusedArchitecture,
      binaryInspection,
      targetFunction: request.targetFunction,
      suspicionNotes: request.suspicionNotes ?? '',
      testResults: sandboxRes.results,
      rawRunnerOutput: sandboxRes.rawOutput,
    });
  } else {
    analysis = buildDeterministicBugReports({
      targetFunction: request.targetFunction,
      testResults: sandboxRes.results,
      fuzzReport,
      dependencyNames: focusedArchitecture.nodes.map((n) => n.name),
    });
  }

  // Local confined HTTP route & OpenAPI probe (when HTTP handlers/specs exist in source)
  let webProbeReport: WebProbeReport | undefined;
  if (language === 'typescript' || language === 'javascript' || language === 'python') {
    try {
      webProbeReport = await Promise.race([
        probeWebRoutesInSandbox({
          language,
          sourceCode,
          timeoutMs: 6500,
        }),
        new Promise<undefined>((resolve) => setTimeout(() => resolve(undefined), 7000)),
      ]);
    } catch {
      // non-blocking web probe
    }
  }

  // Merge any proven loopback web vulnerabilities into bugReports when not already reported
  if (webProbeReport?.findings) {
    for (const wf of webProbeReport.findings) {
      if (!wf.vulnerable) continue;
      const alreadyMentioned = analysis.bugReports.some(
        (b) => b.failingInput.includes(wf.path) || b.title.includes(wf.path),
      );
      if (!alreadyMentioned) {
        analysis.bugReports.push({
          id: `BUG-WEB-${String(analysis.bugReports.length + 1).padStart(2, '0')}`,
          testId: wf.id,
          title: `Vulnérabilité HTTP détectée en sonde loopback (${wf.method} ${wf.path})`,
          severity: 'elevee',
          category: `Web Probe (${wf.probeKind})`,
          affectedFunction: request.targetFunction,
          dependencyImpact: focusedArchitecture.nodes.map((n) => n.name).slice(0, 4),
          rootCause: wf.detail,
          reproductionSteps: [
            `Démarrer l’application confinée sur 127.0.0.1`,
            `Envoyer la sonde ${wf.probeKind} sur ${wf.method} ${wf.path}`,
          ],
          failingInput: `${wf.method} ${wf.path} (${wf.probeKind})`,
          observedBehavior: `HTTP ${wf.statusCode} — ${wf.detail}`,
          expectedBehavior: 'Rejet sécurisé (400/403) sans fuite d’erreur interne ni écho non échappé.',
          recommendedPatch: `// Valider et assainir les paramètres entrants sur ${wf.method} ${wf.path}`,
          confidenceNote: `Preuve directe par sonde HTTP loopback confinée (status ${wf.statusCode}).`,
        });
      }
    }
  }

  // Post-analysis CVE recognition (OSV + NVD + Firecrawl local if enabled)
  let cveFindings: CveFinding[] = [];
  let cveScanMeta: CveScanMeta | undefined;
  let cveDeepSources: WebGroundingSource[] = [];
  if (!effectiveOfflineOnly) {
    try {
      const cveRes = await Promise.race([
        analyzeCvesPostSlice({
          sourceCode: language === 'binary' ? binaryInspection?.targetedSliceAsm || '' : llmSliceCode || sourceCode,
          language,
          targetFunction: request.targetFunction,
          suspicionNotes: `${request.suspicionNotes ?? ''}\n${analysis.bugReports.map((b) => `${b.category}: ${b.title}`).join('\n')}`,
          importedSymbols: binaryInspection?.importedSymbols,
          rodataStrings: binaryInspection?.rodataStrings,
          providerId: useLlm ? subagentProviderId : undefined,
          modelId: useLlm ? subagentModelId : undefined,
          store: store ?? undefined,
        }),
        new Promise<null>((resolve) => setTimeout(() => resolve(null), 6500)),
      ]);
      if (cveRes) {
        cveFindings = cveRes.findings;
        cveScanMeta = cveRes.scanMeta;
        cveDeepSources = cveRes.deepWebSources;
      }
    } catch {
      // non-blocking post-analysis enrichment
    }
  }

  const deepWebSources = Array.from(
    new Map(
      [...(toolResearch.sources ?? []), ...cveDeepSources].map((s) => [s.uri, s]),
    ).values(),
  );

  const tools = Array.from(
    new Set([
      ...sandboxRes.toolsInstalled,
      ...(sandboxRes.isolation.loopbackEnabled ? ['loopback-http-tcp-mock'] : []),
      ...(webProbeReport?.booted ? [`web-probe(${webProbeReport.probesExecuted} HTTP)`] : []),
      ...toolResearch.recommendedTools
        .filter((t) => t.installStatus === 'installed')
        .map((t) => `installed:${t.packageName}`),
      ...(astSlice ? [`AST:${astSlice.engine}`] : []),
      ...(fuzzReport ? [`GreyboxFuzzer(${fuzzReport.totalExecutions} execs)`] : []),
    ]),
  );

  const limitations = collectAuditLimitations({
    language,
    sourceCode,
    useLlm,
    offlineOnly: effectiveOfflineOnly,
    sandboxOptions,
    isolation: sandboxRes.isolation,
    sandboxToolsInstalled: tools,
    parsedArchitecture: focusedArchitecture,
    testResults: sandboxRes.results,
    binaryInspection,
    webProbeReport,
    cveScanMeta,
  });

  const rawResult: AuditRunResult = {
    id: runId,
    projectName: request.projectName,
    createdAt: new Date().toISOString(),
    language,
    profile,
    providerId: useLlm ? providerId : 'local-engine',
    modelId: useLlm ? modelId : 'jedi-deterministic-linux',
    subagentProviderId: effectiveOfflineOnly ? 'local-engine' : subagentProviderId,
    subagentModelId: effectiveOfflineOnly ? 'jedi-deterministic-linux' : subagentModelId,
    targetFunction: request.targetFunction,
    suspicionNotes: request.suspicionNotes ?? '',
    sourceCode:
      language === 'binary' && binaryInspection
        ? binaryInspection.targetedSliceAsm
        : sourceCode,
    architectureRaw: focusedArchitecture.sliced ? focusedArchitecture.rawInput : architectureRaw,
    parsedArchitecture: focusedArchitecture,
    astSlice,
    fuzzReport,
    toolResearch,
    sandboxCommands,
    subagentTasks,
    llmContextStats,
    gpsTraces,
    binaryInspection,
    sandboxOptions,
    sandboxToolsInstalled: tools,
    provisionSteps: sandboxRes.provisionSteps,
    isolation: sandboxRes.isolation,
    coverage: sandboxRes.coverage,
    generatedTestCode: generated.testCode,
    scenarios: generated.scenarios,
    testResults: sandboxRes.results,
    bugReports: analysis.bugReports,
    patchVerifications: {},
    cveFindings,
    cveScanMeta,
    webProbeReport,
    limitations,
    deepWebSources,
    workspaceProjectId: request.workspaceProjectId,
    workspaceNodeId: request.workspaceNodeId,
    executiveSummary: analysis.executiveSummary || generated.analysisNotes,
    rawRunnerOutput: sandboxRes.rawOutput,
    exitCode: sandboxRes.exitCode,
    totalDurationMs: Date.now() - pipelineStart,
  };

  rawResult.diagrams = generateAuditDiagrams(rawResult);
  rawResult.workerJobs = [];
  rawResult.consolidatedVerdict = computeConsolidatedVerdict(rawResult);

  return store ? store.saveAuditRun(rawResult) : rawResult;
}

