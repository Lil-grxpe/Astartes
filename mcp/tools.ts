import crypto from 'node:crypto';
import { createReadStream } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  detectCoverageFuzzers,
  generateFuzzHarness,
  runAflFuzzCampaign,
  runLibFuzzerCampaign,
} from '../server/aflFuzzRunner.ts';
import { sliceProgramAst } from '../server/astSlicer.ts';
import { diffBinaries } from '../server/binaryDiffer.ts';
import { findCrashOffset, generateCyclicPattern } from '../server/crashTriage.ts';
import { runDifferentialTest } from '../server/differentialTester.ts';
import { runCoverageGuidedFuzzing } from '../server/fuzzEngine.ts';
import { runGhidraAnalysis } from '../server/ghidraRunner.ts';
import { inspectHeapEnvironment } from '../server/heapInspector.ts';
import { analyzeKernelArtifact, runQemuSystemLocal } from '../server/kernelRunner.ts';
import { RE_METHODOLOGY_CAPABILITIES } from '../server/limitations.ts';
import { runMutationTestingInSandbox } from '../server/mutationTester.ts';
import { runFullAuditPipeline } from '../server/orchestrator.ts';
import { inspectProtectionSurface } from '../server/protectionInspector.ts';
import {
  buildPwnToolMatrix,
  listGadgets,
  runBinaryLocal,
  runPwntoolsScript,
  runSolveConstraints,
  triageBinaryPwn,
} from '../server/pwnBridge.ts';
import { getReKnowledgeBase } from '../server/reKnowledgeBase.ts';
import {
  PLAYBOOKS_CHANGELOG,
  PLAYBOOKS_VERSION,
  RE_PLAYBOOKS,
  selectRePlaybooks,
} from '../server/rePlaybooks.ts';
import { runIndependentSastScan } from '../server/sastScanner.ts';
import { exportVerifiedTrajectoriesJsonl } from '../server/reTrajectoryEval.ts';
import {
  buildSanitizedEnv,
  supportsLinuxUnshare,
  verifyPatchInSandbox,
} from '../server/sandboxRunner.ts';
import {
  assignEvidenceLevel,
  buildEvidenceManifest,
  compareManifests,
  sha256File,
  sha256Hex,
} from '../server/replayVerifier.ts';
import { getSandboxNetworkPolicy, isSandboxNetworkIsolationEnabled } from '../server/sandboxNetworkPolicy.ts';
import { runConfinedSandboxCommands } from '../server/sandboxToolchain.ts';
import {
  NATIVE_PWN_JOB_KINDS,
  assertPwnNativeExecutionAllowed,
  getMaxArtifactBytes,
  getSecurityPolicySnapshot,
  isPwnNativeExecutionEnabled,
} from '../server/securityPolicy.ts';
import { getJediStore, type TriageBudgetSpent, type TriageCoverage } from '../server/storage.ts';
import { runLightweightSymbolicSeedHelper, type SymbolicTemplateKind } from '../server/symbolicSeedHelper.ts';
import { TOOL_INSTALL_MANAGERS, validateToolInstallRequest } from '../server/toolInstall.ts';
import {
  dispatchWorkerJobsForAudit,
  getWorkerAuthStatus,
  pickQemuCapability,
  recommendWorkerJobsForAudit,
  validateStagingUrl,
} from '../server/workerManager.ts';
import { analyzeXrefAttackSurface } from '../server/xrefSurfaceAnalyzer.ts';
import type {
  AuditProfile,
  AuditRunResult,
  BugReportItem,
  BugSeverity,
  EvidenceManifest,
  EvidenceReplaySpec,
  SupportedLanguage,
  WorkerCapabilityId,
  WorkerJobKind,
} from '../src/types/audit.ts';
import {
  buildArchitectureIndex,
  findArchitecturePaths,
  getKHopNeighborhood,
  searchSymbols,
} from '../src/utils/architectureIndex.ts';
import {
  detectLanguageFromCode,
  formatBugReportMarkdown,
  parseArchitectureContext,
} from '../src/utils/auditLogic.ts';
import {
  formatJUnitXmlReport,
  formatSarifReport,
} from '../src/utils/exportFormats.ts';
import { getEvidenceViewStore } from '../server/evidenceViewStore.ts';
import {
  type DoctorScope,
  buildReaEnvelope,
  buildScopedDoctorReport,
  resolveActiveLimits,
} from '../server/reaContract.ts';
import {
  CYBER_SKILL_PROFILES,
  expandBilingualReQuery,
  resolveSkillProfileSubdomains,
} from '../server/skillProfiles.ts';
import { inspectAndroidPackage } from '../src/utils/androidInspector.ts';
import { inspectDfirArtifact } from '../src/utils/dfirInspector.ts';
import { inspectDotnetAssembly } from '../src/utils/dotnetInspector.ts';
import { inspectMobileRuntimeArtifact } from '../src/utils/mobileRuntimeInspector.ts';
import { inspectPeDeep } from '../src/utils/peDeepInspector.ts';
import type { McpJobManager } from './jobs.ts';
import type { McpToolSpec } from './protocol.ts';
import {
  EvidenceLedger,
  McpInputError,
  McpSecurityError,
  assertNoUnknownKeys,
  assertRemoteEndpointAllowed,
  assertSafeInputPath,
  assertSandboxIsolationReady,
  getAllowedRootsInfo,
  getMaxOutputBytes,
  isPlainObject,
  isUnisolatedExecAllowed,
  readOptionalBoolean,
  readOptionalEnum,
  readOptionalInt,
  readOptionalString,
  readOptionalStringArray,
  readRequiredString,
  resolveJediApiToken,
} from './security.ts';

const VALID_SOURCE_LANGUAGES = ['typescript', 'javascript', 'python', 'c'] as const;
const VALID_ALL_LANGUAGES = ['typescript', 'javascript', 'python', 'c', 'binary'] as const;
const VALID_SEVERITIES = ['critique', 'elevee', 'moyenne', 'faible'] as const;
const VALID_WORKER_KINDS: readonly WorkerJobKind[] = [
  'toolchain_test',
  'qemu_exec',
  'ghidra_decompile',
  'wine_pe',
  'android_apk',
  'pwn_analysis',
  'kernel_analysis',
  'heap_analysis',
  'afl_fuzz',
  'xref_surface',
  'diff_binaries',
  'differential_test',
  'pe_extract',
  'tool_install',
];
// Plafond unifié (JEDI_MAX_ARTIFACT_MB / JEDI_MAX_UPLOAD_MB, défaut 1024 Mio),
// partagé avec le plan de contrôle et les workers. L'ancien plafond codé en
// dur de 64 Mio bloquait tout installeur volumineux sans recours.
const MAX_WORKER_ARTIFACT_BYTES = getMaxArtifactBytes();

function normalizeSourceLang(raw: string | undefined, filePath: string, code: string): SupportedLanguage {
  if (raw && (VALID_SOURCE_LANGUAGES as readonly string[]).includes(raw)) {
    return raw as SupportedLanguage;
  }
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.ts' || ext === '.tsx') return 'typescript';
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs') return 'javascript';
  if (ext === '.py') return 'python';
  if (ext === '.c' || ext === '.h' || ext === '.cc' || ext === '.cpp') return 'c';
  return detectLanguageFromCode(code);
}

const SANDBOX_ENV_PLACEHOLDER_DIR = '/tmp/jedi-sandbox-env-placeholder';

const DEFAULT_COVERAGE: TriageCoverage = { functionsCovered: 0, method: 'non mesurée' };
const DEFAULT_UNKNOWNS = ['non déclarés'];
const PLAN_FACTOR_KEYS = [
  'trustExposure',
  'sinkReachability',
  'missingMitigations',
  'expectedCoverageGain',
] as const;
type PlanFactorKey = (typeof PLAN_FACTOR_KEYS)[number];
const DEFAULT_PLAN_WEIGHTS: Record<PlanFactorKey, number> = {
  trustExposure: 0.35,
  sinkReachability: 0.3,
  missingMitigations: 0.25,
  expectedCoverageGain: 0.1,
};
const UNKNOWN_PLAN_FACTOR = 0.5;
const MAX_PLAN_POINTS = 100;

function roundTo(value: number, decimals: number): number {
  const factor = 10 ** decimals;
  return Math.round(value * factor) / factor;
}

function parseBoundedNumber(
  raw: unknown,
  label: string,
  min: number,
  max: number,
): number {
  if (typeof raw !== 'number' || !Number.isFinite(raw)) {
    throw new McpInputError(`${label} doit être un nombre fini.`);
  }
  if (raw < min || raw > max) {
    throw new McpInputError(`${label} doit être compris entre ${min} et ${max}.`);
  }
  return raw;
}

function parseCoverageArg(raw: unknown): TriageCoverage {
  if (raw === undefined || raw === null) return { ...DEFAULT_COVERAGE };
  if (!isPlainObject(raw)) {
    throw new McpInputError('Le paramètre "coverage" doit être un objet.');
  }
  assertNoUnknownKeys(
    raw,
    new Set(['functionsCovered', 'blocksCovered', 'branchesPct', 'method']),
    'jedi_triage_session(coverage)',
  );
  const functionsCovered =
    raw.functionsCovered === undefined || raw.functionsCovered === null
      ? 0
      : parseBoundedNumber(raw.functionsCovered, 'coverage.functionsCovered', 0, 1_000_000_000);
  const coverage: TriageCoverage = { functionsCovered, method: DEFAULT_COVERAGE.method };
  if (raw.blocksCovered !== undefined && raw.blocksCovered !== null) {
    coverage.blocksCovered = parseBoundedNumber(
      raw.blocksCovered,
      'coverage.blocksCovered',
      0,
      1_000_000_000,
    );
  }
  if (raw.branchesPct !== undefined && raw.branchesPct !== null) {
    coverage.branchesPct = parseBoundedNumber(raw.branchesPct, 'coverage.branchesPct', 0, 100);
  }
  if (raw.method !== undefined && raw.method !== null) {
    if (typeof raw.method !== 'string') {
      throw new McpInputError('coverage.method doit être une chaîne.');
    }
    if (raw.method.length > 160) {
      throw new McpInputError('coverage.method dépasse 160 caractères.');
    }
    const method = raw.method.trim();
    if (method) coverage.method = method;
  }
  return coverage;
}

function parseBudgetSpentArg(raw: unknown, defaultMinutes: number): TriageBudgetSpent {
  const fallbackMinutes = roundTo(Math.max(0, defaultMinutes), 2);
  if (raw === undefined || raw === null) return { minutes: fallbackMinutes };
  if (!isPlainObject(raw)) {
    throw new McpInputError('Le paramètre "budgetSpent" doit être un objet.');
  }
  assertNoUnknownKeys(
    raw,
    new Set(['minutes', 'executions', 'symbolicQueries']),
    'jedi_triage_session(budgetSpent)',
  );
  const minutes =
    raw.minutes === undefined || raw.minutes === null
      ? fallbackMinutes
      : roundTo(parseBoundedNumber(raw.minutes, 'budgetSpent.minutes', 0, 1_000_000), 2);
  const budgetSpent: TriageBudgetSpent = { minutes };
  if (raw.executions !== undefined && raw.executions !== null) {
    budgetSpent.executions = parseBoundedNumber(
      raw.executions,
      'budgetSpent.executions',
      0,
      1_000_000_000,
    );
  }
  if (raw.symbolicQueries !== undefined && raw.symbolicQueries !== null) {
    budgetSpent.symbolicQueries = parseBoundedNumber(
      raw.symbolicQueries,
      'budgetSpent.symbolicQueries',
      0,
      1_000_000_000,
    );
  }
  return budgetSpent;
}

function parsePlanWeights(args: Record<string, unknown>): Record<PlanFactorKey, number> {
  const weights: Record<PlanFactorKey, number> = { ...DEFAULT_PLAN_WEIGHTS };
  const raw = args.weights !== undefined && args.weights !== null ? args.weights : args.planWeights;
  if (raw === undefined || raw === null) return weights;
  if (!isPlainObject(raw)) {
    throw new McpInputError('Le paramètre "weights" doit être un objet.');
  }
  assertNoUnknownKeys(raw, new Set(PLAN_FACTOR_KEYS), 'jedi_triage_session(weights)');
  for (const key of PLAN_FACTOR_KEYS) {
    const value = raw[key];
    if (value === undefined || value === null) continue;
    weights[key] = parseBoundedNumber(value, `weights.${key}`, 0, 1);
  }
  return weights;
}

interface ParsedPlanFactor {
  name: string;
  factors: Record<PlanFactorKey, number>;
  defaultedFactors: PlanFactorKey[];
}

function parsePlanFactorsArg(raw: unknown): ParsedPlanFactor[] {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw)) {
    throw new McpInputError('Le paramètre "planFactors" doit être un tableau.');
  }
  if (raw.length > MAX_PLAN_POINTS) {
    throw new McpInputError(`Le paramètre "planFactors" dépasse ${MAX_PLAN_POINTS} éléments.`);
  }
  return raw.map((item, idx) => {
    if (!isPlainObject(item)) {
      throw new McpInputError(`planFactors[${idx}] doit être un objet.`);
    }
    assertNoUnknownKeys(
      item,
      new Set(['name', ...PLAN_FACTOR_KEYS]),
      `planFactors[${idx}]`,
    );
    if (typeof item.name !== 'string' || !item.name.trim()) {
      throw new McpInputError(`planFactors[${idx}].name est requis (chaîne non vide).`);
    }
    const name = item.name.trim();
    if (name.length > 200) {
      throw new McpInputError(`planFactors[${idx}].name dépasse 200 caractères.`);
    }
    const factors = {} as Record<PlanFactorKey, number>;
    const defaultedFactors: PlanFactorKey[] = [];
    for (const key of PLAN_FACTOR_KEYS) {
      const value = item[key];
      if (value === undefined || value === null) {
        factors[key] = UNKNOWN_PLAN_FACTOR;
        defaultedFactors.push(key);
      } else {
        factors[key] = parseBoundedNumber(value, `planFactors[${idx}].${key}`, 0, 1);
      }
    }
    return { name, factors, defaultedFactors };
  });
}

const STRATEGY_LABELS: Record<'A' | 'B' | 'C', string> = {
  A: 'A — Confiance-d’abord',
  B: 'B — Bruit-d’abord',
  C: 'C — Impact-d’abord',
};

/** Clés (jamais les valeurs) de l'environnement assaini du sandbox. */
function sandboxEnvKeys(extraKeys: string[] = []): string[] {
  const base = Object.keys(buildSanitizedEnv(SANDBOX_ENV_PLACEHOLDER_DIR));
  return Array.from(new Set([...base, ...extraKeys])).sort();
}

function resolveStdinBuffer(params: {
  stdin?: string;
  stdinHex?: string;
  stdinBase64?: string;
}): Buffer {
  if (typeof params.stdin === 'string') return Buffer.from(params.stdin, 'utf8');
  if (typeof params.stdinHex === 'string') {
    return Buffer.from(params.stdinHex.replace(/^0x|\\x|[\s]/g, ''), 'hex');
  }
  if (typeof params.stdinBase64 === 'string') {
    return Buffer.from(params.stdinBase64, 'base64');
  }
  return Buffer.alloc(0);
}

function unshareNamespaces(unshareAvailable: boolean, isolateNetwork: boolean): string[] {
  if (!unshareAvailable) return [];
  const namespaces = ['user', 'pid', 'ipc', 'mount'];
  if (isolateNetwork) namespaces.push('net');
  return namespaces;
}

function summarizeRunForContext(run: AuditRunResult) {
  return {
    id: run.id,
    projectName: run.projectName,
    targetFunction: run.targetFunction,
    language: run.language,
    profile: run.profile,
    createdAt: run.createdAt,
    executiveSummary: run.executiveSummary,
    coverage: run.coverage,
    fuzzExecutions: run.fuzzReport?.totalExecutions ?? 0,
    fuzzCounterExamples: run.fuzzReport?.counterExamples.slice(0, 5) ?? [],
    bugCount: run.bugReports.length,
    bugs: run.bugReports.slice(0, 10),
    isolation: run.isolation,
    limitations: run.limitations,
    rawRunnerOutputPreview: (run.rawRunnerOutput || '').slice(0, 2000),
  };
}

export function createJediMcpTools(ctx: {
  ledger: EvidenceLedger;
  jobs: McpJobManager;
}): McpToolSpec[] {
  const { ledger, jobs } = ctx;
  let activeTriageSessionId: string | null = null;

  const resolveTriageSession = (explicitId?: string) => {
    const store = getJediStore();
    if (explicitId) {
      const s = store.getTriageSession(explicitId);
      if (!s) {
        throw new McpInputError(`Session de triage introuvable : ${explicitId}`);
      }
      return s;
    }
    if (activeTriageSessionId) {
      const s = store.getTriageSession(activeTriageSessionId);
      if (s && s.phase !== 'closed_clean') return s;
      activeTriageSessionId = null;
    }
    return null;
  };

  const computeBudgetState = (session: {
    method: 'A' | 'B' | 'C';
    phase: string;
    budgetMinutes: number;
    phaseStartedAt: string;
  }) => {
    const elapsedMs = Math.max(0, Date.now() - Date.parse(session.phaseStartedAt));
    const elapsedMinutes = Math.round((elapsedMs / 60_000) * 100) / 100;
    const remainingMinutes = Math.round(Math.max(0, session.budgetMinutes - elapsedMinutes) * 100) / 100;
    const budgetExceeded = elapsedMinutes > session.budgetMinutes && session.phase !== 'closed_clean';
    const suggestedPivot: 'B' | 'C' | null =
      budgetExceeded && session.method === 'A' && session.phase === 'trust_mapping' ? 'B' : null;
    return { elapsedMinutes, remainingMinutes, budgetExceeded, suggestedPivot };
  };

  const assertRagAllowed = (explicitSessionId?: string) => {
    const session = resolveTriageSession(explicitSessionId);
    if (session && session.method === 'A' && session.phase === 'trust_mapping') {
      throw new McpSecurityError(
        `Isolation séquentielle active (session ${session.id}) : la base de connaissances générale et le registre FP/FN ` +
          `sont verrouillés pendant la cartographie de confiance (Passe A, étape 1). ` +
          `Le catalogue des compétences (jedi_knowledge action: "catalog") et la recherche restreinte ` +
          `au préfixe category: "cyber-skill" restent accessibles. ` +
          `Validez votre lot de points d’entrée via jedi_triage_session(action: "advance") ` +
          `ou basculez en méthode B/C pour débloquer le reste du RAG.`,
      );
    }
    return session;
  };

  return [
    {
      name: 'jedi_health',
      description:
        'Vérifie l’état du sandbox (unshare et politique réseau), la disponibilité des outils d’analyse/fuzzing/pwn, la politique de sécurité active et les statistiques SQLite. Supporte un filtrage optionnel `scope` (all|linux|windows|android|dotnet|skills).',
      inputSchema: {
        type: 'object',
        properties: {
          scope: {
            type: 'string',
            enum: ['all', 'linux', 'windows', 'android', 'dotnet', 'skills'],
            description: 'Restreint le diagnostic à une plateforme ou un domaine (façon rea doctor).',
          },
        },
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(args, new Set(['scope']), 'jedi_health');
        const scope = (readOptionalString(args, 'scope', 16) ?? 'all') as DoctorScope;
        const [unshareAvailable, pwnMatrix, fuzzers] = await Promise.all([
          supportsLinuxUnshare(),
          buildPwnToolMatrix(),
          detectCoverageFuzzers(),
        ]);
        const policy = getSecurityPolicySnapshot();
        const sandboxNetworkPolicy = getSandboxNetworkPolicy();
        const networkIsolationEnabled = isSandboxNetworkIsolationEnabled();
        const store = getJediStore();
        const rootsInfo = getAllowedRootsInfo();
        const kbEntries = getReKnowledgeBase().count();
        const workers = store.listWorkerNodes();
        const onlineWorkers = workers.filter((w) => w.status === 'online');
        const workerAuth = getWorkerAuthStatus(store);
        const workerCapabilities = Array.from(
          new Set(onlineWorkers.flatMap((w) => w.capabilities ?? [])),
        );
        const failClosedEnabled = !isUnisolatedExecAllowed();
        const availablePwnTools = pwnMatrix.tools.filter((t) => t.available).map((t) => t.name);
        const missingPwnTools = pwnMatrix.tools.filter((t) => !t.available).map((t) => t.name);
        const recommendations: string[] = [];

        if (!unshareAvailable && failClosedEnabled) {
          recommendations.push(
            'Isolation Linux absente : les exécutions locales de binaires seront refusées par sécurité. Utilisez les conteneurs Docker ou activez unshare sur l’hôte Linux.',
          );
        } else if (!unshareAvailable && !failClosedEnabled) {
          recommendations.push(
            'Attention : JEDI_ALLOW_UNISOLATED_EXEC est activé sans isolation Linux. Réservez ce réglage à une machine jetable.',
          );
        }
        if (!networkIsolationEnabled) {
          recommendations.push(
            'Accès Internet complet actif dans le sandbox local (JEDI_SANDBOX_NETWORK=full) : les autres namespaces et la cible RO restent actifs, mais le code exécuté partage la pile réseau de l’hôte.',
          );
        }
        if (rootsInfo.source === 'default_cwd') {
          recommendations.push(
            'Accès fichiers limité par défaut au dossier courant. Définissez JEDI_MCP_ALLOWED_ROOTS dans .env pour autoriser d’autres dossiers d’audit.',
          );
        }
        if (kbEntries === 0) {
          recommendations.push(
            'Base de connaissances vide. Lancez ./scripts/fetch-re-corpus.sh ou importez vos notes Markdown via jedi_knowledge(import_md).',
          );
        }
        if (onlineWorkers.length === 0) {
          recommendations.push(
            'Aucun worker Docker en ligne. Pour débloquer Ghidra, QEMU, Wine ou les analyses lourdes, lancez npm run docker:up.',
          );
        }
        if (!pwnMatrix.readyForPwn && missingPwnTools.length > 0) {
          recommendations.push(
            `Outils natifs absents en local (${missingPwnTools.slice(0, 6).join(', ')}). Utilisez le conteneur isolé jedi-dynamic ou installez-les.`,
          );
        }

        return {
          ok: true,
          mode: 'opencode-mcp-headless',
          desktopExcluded: true,
          readiness: {
            isolationReady: unshareAvailable,
            failClosedEnabled,
            filesystemLocked: true,
            allowedRootsSource: rootsInfo.source,
            allowedRoots: rootsInfo.roots,
            knowledgeBasePopulated: kbEntries > 0,
            knowledgeBaseEntries: kbEntries,
            workersOnline: onlineWorkers.length,
            workersTotal: workers.length,
            workerAuthConfigured: workerAuth.configured,
            workerAuthSource: workerAuth.source,
            workerCapabilities,
            controlUrlConfigured: Boolean((process.env.JEDI_CONTROL_URL ?? '').trim()),
            playbooksCount: RE_PLAYBOOKS.length,
            playbooksVersion: PLAYBOOKS_VERSION,
            activeTriageSessionId,
            recommendations,
          },
          isolation: {
            unshareAvailable,
            failClosedEnabled,
            sandboxNetworkPolicy,
            networkIsolated: networkIsolationEnabled,
            allowedRootsConfigured: rootsInfo.roots.length,
            allowedRootsSource: rootsInfo.source,
            allowedRoots: rootsInfo.roots,
            maxOutputBytes: getMaxOutputBytes(),
          },
          securityPolicy: policy,
          fuzzers,
          pwnReady: pwnMatrix.readyForPwn,
          availablePwnTools,
          missingPwnTools,
          pwnTools: pwnMatrix.tools,
          capabilities: RE_METHODOLOGY_CAPABILITIES,
          storage: store.getStorageStats(),
          sessionEvidenceCount: ledger.size(),
          retainedEvidenceViews: getEvidenceViewStore().stats(),
          activeJobs: jobs.list(10),
          scopedDoctor: buildScopedDoctorReport(scope, {
            linuxSandbox: {
              scopes: ['linux'],
              ready: unshareAvailable,
              detail: unshareAvailable ? 'unshare Linux disponible' : 'unshare indisponible (fail-closed actif)',
              remedy: unshareAvailable ? undefined : 'Exécuter sur Linux avec user namespaces ou via worker Docker.',
            },
            linuxFuzzers: {
              scopes: ['linux'],
              ready: fuzzers.aflFuzz || fuzzers.libFuzzer,
              detail: `AFL++=${fuzzers.aflFuzz} libFuzzer=${fuzzers.libFuzzer}`,
              remedy: 'Démarrer le worker pwn Docker pour AFL++/clang.',
            },
            windowsPeStatic: {
              scopes: ['windows'],
              ready: true,
              detail: 'Inspecteur PE32/PE32+ statique pur TS intégré (imports, imphash, TLS, LoadConfig, WIN_CERTIFICATE).',
            },
            dotnetStatic: {
              scopes: ['windows', 'dotnet'],
              ready: true,
              detail: 'Inspecteur ECMA-335/.NET statique pur TS intégré (CLR, métadonnées, P/Invoke, risques).',
            },
            windowsWineWorker: {
              scopes: ['windows'],
              ready: workerCapabilities.includes('wine'),
              detail: workerCapabilities.includes('wine') ? 'Worker Wine en ligne' : 'Aucun worker Wine en ligne',
              remedy: 'Lancer npm run docker:up pour activer wine_pe/pe_extract.',
            },
            androidStatic: {
              scopes: ['android'],
              ready: true,
              detail: 'Inspecteur APK/AAB/AXML/Sig v1-v3.1 statique pur TS intégré.',
            },
            mobileRuntimeStatic: {
              scopes: ['android'],
              ready: true,
              detail: 'Inspecteur statique pur TS Unity IL2CPP (global-metadata.dat) et Flutter/Dart AOT (libapp.so).',
            },
            dfirStatic: {
              scopes: ['windows', 'linux'],
              ready: true,
              detail: 'Inspecteur statique pur TS EVTX, Prefetch (.pf), LNK, Debian (.deb), Go buildinfo et Rust cargo-auditable.',
            },
            androidWorker: {
              scopes: ['android'],
              ready: workerCapabilities.includes('android_jvm'),
              detail: workerCapabilities.includes('android_jvm') ? 'Worker Android (apktool) en ligne' : 'Aucun worker Android en ligne',
              remedy: 'Lancer npm run docker:up pour activer android_apk (apktool/JADX).',
            },
            skillsKb: {
              scopes: ['skills'],
              ready: kbEntries > 0,
              detail: `${kbEntries} entrées FTS5, ${CYBER_SKILL_PROFILES.length} profils défensifs configurés.`,
              remedy: kbEntries > 0 ? undefined : 'Exécuter ./scripts/import-cyber-skills.sh',
            },
          }),
        };
      },
    },

    {
      name: 'jedi_triage_binary',
      description:
        'Triage binaire ELF/PE (protections PIE/NX/canary/RELRO/seccomp, glibc/tcache/safe-linking, imports risqués, packers/anti-debug/crypto en lecture seule). Ne fait aucun bypass DRM ni crack.',
      inputSchema: {
        type: 'object',
        properties: {
          binaryPath: { type: 'string', description: 'Chemin du binaire cible.' },
          includeProtectionSurface: { type: 'boolean', description: 'Inclure la détection statique des packers/VM/crypto (défaut: true).' },
          includeKernelCheck: { type: 'boolean', description: 'Inclure l’analyse noyau (.ko/vmlinux/bzImage).' },
        },
        required: ['binaryPath'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(args, new Set(['binaryPath', 'includeProtectionSurface', 'includeKernelCheck']), 'jedi_triage_binary');
        const binaryPath = assertSafeInputPath(readRequiredString(args, 'binaryPath', 4096), {
          label: 'binaire',
          mustExist: true,
          mustBeFile: true,
        });
        const includeProt = readOptionalBoolean(args, 'includeProtectionSurface') ?? true;
        const includeKernel = readOptionalBoolean(args, 'includeKernelCheck') ?? false;

        const [pwn, protection, kernel] = await Promise.all([
          triageBinaryPwn(binaryPath),
          includeProt ? inspectProtectionSurface(binaryPath) : Promise.resolve(undefined),
          includeKernel ? analyzeKernelArtifact(binaryPath) : Promise.resolve(undefined),
        ]);
        return {
          ok: true,
          binaryPath,
          triage: pwn,
          ...(protection ? { protectionSurface: protection } : {}),
          ...(kernel ? { kernelReport: kernel } : {}),
          honestLimits: [
            'Analyse statique/triage uniquement : ne prouve pas à elle seule l’exploitabilité d’une faille.',
            ...(includeProt ? ['La détection de protections (packers/DRM/anti-debug) est volontairement légère et lecture seule.'] : []),
          ],
        };
      },
    },

    {
      name: 'jedi_inspect_source',
      description:
        'Extrait un slice AST minimal d’une fonction cible (signature, complexité, dépendances, prédicats) ou interroge un graphe d’architecture JSON (search/khop/paths) sans saturer le contexte.',
      inputSchema: {
        type: 'object',
        properties: {
          mode: { type: 'string', enum: ['slice', 'arch_query'], description: 'slice (défaut) ou arch_query.' },
          filePath: { type: 'string', description: 'Chemin du fichier source ou de la carte JSON.' },
          targetFunction: { type: 'string', description: 'Fonction cible (pour mode=slice).' },
          language: { type: 'string', enum: [...VALID_SOURCE_LANGUAGES], description: 'Langage optionnel.' },
          queryMode: { type: 'string', enum: ['search', 'khop', 'paths'], description: 'Mode pour arch_query.' },
          query: { type: 'string', description: 'Symbole ou motif recherché (pour arch_query).' },
          toQuery: { type: 'string', description: 'Destination optionnelle (pour queryMode=paths).' },
          hops: { type: 'integer', minimum: 1, maximum: 5, description: 'Profondeur k-hop (défaut: 2).' },
        },
        required: ['filePath'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(
          args,
          new Set(['mode', 'filePath', 'targetFunction', 'language', 'queryMode', 'query', 'toQuery', 'hops']),
          'jedi_inspect_source',
        );
        const mode = readOptionalEnum(args, 'mode', ['slice', 'arch_query'] as const) ?? 'slice';
        const filePath = assertSafeInputPath(readRequiredString(args, 'filePath', 4096), {
          label: 'fichier source',
          mustExist: true,
          mustBeFile: true,
        });
        const content = await fs.readFile(filePath, 'utf8');
        if (content.length > 2 * 1024 * 1024) {
          throw new McpInputError('Fichier source trop volumineux (> 2 Mio) pour une découpe directe.');
        }

        if (mode === 'arch_query') {
          const queryMode = readOptionalEnum(args, 'queryMode', ['search', 'khop', 'paths'] as const) ?? 'search';
          const query = readRequiredString(args, 'query', 256);
          const toQuery = readOptionalString(args, 'toQuery', 256);
          const hops = readOptionalInt(args, 'hops', 1, 5) ?? 2;
          const arch = parseArchitectureContext(content, query);
          const index = buildArchitectureIndex(arch);
          if (queryMode === 'khop') {
            return {
              ok: true,
              totalNodes: index.totalNodes,
              totalEdges: index.totalEdges,
              subgraph: getKHopNeighborhood(index, query, hops),
            };
          }
          if (queryMode === 'paths') {
            return {
              ok: true,
              totalNodes: index.totalNodes,
              totalEdges: index.totalEdges,
              pathResult: findArchitecturePaths(index, query, toQuery, 5),
            };
          }
          return {
            ok: true,
            totalNodes: index.totalNodes,
            totalEdges: index.totalEdges,
            hits: searchSymbols(index, query, 12),
          };
        }

        const targetFunction = readRequiredString(args, 'targetFunction', 200);
        const language = normalizeSourceLang(
          readOptionalEnum(args, 'language', VALID_SOURCE_LANGUAGES),
          filePath,
          content,
        );
        const slice = await sliceProgramAst({ language, sourceCode: content, targetFunction });
        return { ok: true, filePath, language, slice };
      },
    },

    {
      name: 'jedi_run_binary',
      description:
        'Exécute un binaire ELF dans le sandbox Linux isolé (fail-closed sans unshare, sauf JEDI_ALLOW_UNISOLATED_EXEC=1 explicite). Retourne un evidenceId utilisable dans jedi_save_report.',
      inputSchema: {
        type: 'object',
        properties: {
          binaryPath: { type: 'string' },
          mode: { type: 'string', enum: ['stdin', 'argv'] },
          stdin: { type: 'string' },
          stdinHex: { type: 'string' },
          stdinBase64: { type: 'string' },
          argv: { type: 'array', items: { type: 'string' } },
          timeoutMs: { type: 'integer', minimum: 100, maximum: 60000 },
        },
        required: ['binaryPath'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(
          args,
          new Set(['binaryPath', 'mode', 'stdin', 'stdinHex', 'stdinBase64', 'argv', 'timeoutMs']),
          'jedi_run_binary',
        );
        const binaryPath = assertSafeInputPath(readRequiredString(args, 'binaryPath', 4096), {
          label: 'binaire',
          mustExist: true,
          mustBeFile: true,
        });
        const iso = await assertSandboxIsolationReady('jedi_run_binary');
        const mode = readOptionalEnum(args, 'mode', ['stdin', 'argv'] as const);
        const stdin = readOptionalString(args, 'stdin', 65_536);
        const stdinHex = readOptionalString(args, 'stdinHex', 131_072);
        const stdinBase64 = readOptionalString(args, 'stdinBase64', 131_072);
        const argv = readOptionalStringArray(args, 'argv', 32, 4096);
        const timeoutMs = readOptionalInt(args, 'timeoutMs', 100, 60_000) ?? 5000;
        const resolvedMode = mode ?? (argv && argv.length > 0 ? 'argv' : 'stdin');
        const stdinBytes = resolveStdinBuffer({ stdin, stdinHex, stdinBase64 });
        const targetHash = await sha256File(binaryPath);

        const res = await runBinaryLocal({
          binaryPath,
          mode,
          stdin,
          stdinHex,
          stdinBase64,
          argv,
          timeoutMs,
          isolateNetwork: iso.unshareAvailable,
        });
        const manifest = buildEvidenceManifest({
          tool: 'jedi_run_binary',
          targetPath: binaryPath,
          targetSha256: targetHash.sha256,
          targetArtifactId: null,
          targetOrigin: targetHash.sha256 ? 'path' : 'unavailable',
          targetUnavailableReason: targetHash.reason,
          argv: [binaryPath, ...res.argv],
          stdinSha256: sha256Hex(stdinBytes),
          envKeys: sandboxEnvKeys(),
          exitCode: res.exitCode,
          signal: res.signal,
          stdout: res.stdout,
          stderr: res.stderr,
          durationMs: res.durationMs,
          sandboxMode: iso.unshareAvailable ? 'unshare_prlimit' : 'prlimit_local',
          sandboxNamespaces: unshareNamespaces(iso.unshareAvailable, res.networkIsolated),
          networkPolicy: getSandboxNetworkPolicy(),
          networkIsolated: res.networkIsolated,
          workerId: null,
          workerName: null,
          dockerImage: null,
          dockerImageDigest: null,
        });
        const replaySpec: EvidenceReplaySpec = {
          kind: 'run_binary',
          binaryPath,
          mode: resolvedMode,
          stdinBase64: stdinBytes.toString('base64'),
          argv: argv ?? [],
          timeoutMs,
        };
        const evidence = ledger.record({
          tool: 'jedi_run_binary',
          command: `${path.basename(binaryPath)} ${res.argv.join(' ')}`.trim(),
          stdout: res.stdout,
          stderr: res.stderr,
          extraText: `exitCode=${String(res.exitCode)} signal=${String(res.signal)} timedOut=${String(res.timedOut)}`,
          exitCode: res.exitCode,
          signal: res.signal,
          timedOut: res.timedOut,
          networkIsolated: res.networkIsolated,
          level: 'E1',
          manifest,
          replaySpec,
        });
        return {
          ok: true,
          evidenceId: evidence.id,
          outputSha256: evidence.outputSha256,
          level: evidence.level,
          ...res,
          ...(iso.degradedNotice ? { warning: iso.degradedNotice } : {}),
        };
      },
    },

    {
      name: 'jedi_sandbox_command',
      description:
        'Exécute un outil de diagnostic confiné dans le sandbox Jedi (pas de shell, cible montée en lecture seule 0444, réseau bloqué par CLONE_NEWNET par défaut ; accès réseau hôte complet si JEDI_SANDBOX_NETWORK=full). Utiliser {target} dans args pour désigner la cible.',
      inputSchema: {
        type: 'object',
        properties: {
          filePath: { type: 'string', description: 'Fichier source ou binaire cible monté en lecture seule.' },
          language: { type: 'string', enum: [...VALID_ALL_LANGUAGES] },
          cmd: { type: 'string', description: 'Nom de l’exécutable autorisé (sans chemin ni shell).' },
          args: { type: 'array', items: { type: 'string' } },
          stdin: { type: 'string' },
          timeoutMs: { type: 'integer', minimum: 1000, maximum: 30000 },
          allowReadOnlySystemPaths: { type: 'boolean' },
        },
        required: ['filePath', 'cmd'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(
          args,
          new Set(['filePath', 'language', 'cmd', 'args', 'stdin', 'timeoutMs', 'allowReadOnlySystemPaths']),
          'jedi_sandbox_command',
        );
        const filePath = assertSafeInputPath(readRequiredString(args, 'filePath', 4096), {
          label: 'cible sandbox',
          mustExist: true,
          mustBeFile: true,
        });
        const cmd = readRequiredString(args, 'cmd', 64).trim();
        if (!/^[a-zA-Z0-9._+-]{1,40}$/.test(cmd)) {
          throw new McpInputError(`Nom de commande invalide : "${cmd}" (nom simple sans chemin ni métacaractères).`);
        }
        const cmdArgs = readOptionalStringArray(args, 'args', 32, 4096) ?? [];
        const stdin = readOptionalString(args, 'stdin', 65_536);
        const timeoutMs = readOptionalInt(args, 'timeoutMs', 1000, 30_000) ?? 8000;
        const allowRo = readOptionalBoolean(args, 'allowReadOnlySystemPaths') ?? false;
        const rawLang = readOptionalEnum(args, 'language', VALID_ALL_LANGUAGES);

        let language: SupportedLanguage = rawLang ?? 'binary';
        let sourceCode: string | undefined;
        if (language !== 'binary') {
          sourceCode = await fs.readFile(filePath, 'utf8');
          language = normalizeSourceLang(rawLang, filePath, sourceCode);
        }
        const stdinBytes = Buffer.from(stdin ?? '', 'utf8');
        const targetHash = await sha256File(filePath);
        const unshareAvailable = await supportsLinuxUnshare();

        const traces = await runConfinedSandboxCommands({
          language,
          sourceCode,
          binaryPath: language === 'binary' ? filePath : undefined,
          binaryFileName: path.basename(filePath),
          commands: [{ cmd, args: cmdArgs, stdin }],
          triggeredBy: 'user',
          timeoutMs,
          allowReadOnlySystemPaths: allowRo,
        });
        const trace = traces[0];
        if (!trace) {
          throw new Error('Aucune trace retournée par le sandbox.');
        }
        const manifest = buildEvidenceManifest({
          tool: 'jedi_sandbox_command',
          targetPath: filePath,
          targetSha256: targetHash.sha256,
          targetArtifactId: null,
          targetOrigin: targetHash.sha256 ? 'path' : 'unavailable',
          targetUnavailableReason: targetHash.reason,
          argv: [trace.cmd, ...trace.args],
          stdinSha256: sha256Hex(stdinBytes),
          envKeys: sandboxEnvKeys(unshareAvailable ? [] : ['LD_PRELOAD']),
          exitCode: trace.exitCode,
          signal: null,
          stdout: trace.stdout,
          stderr: trace.stderr,
          durationMs: trace.durationMs,
          sandboxMode: unshareAvailable ? 'unshare' : 'ld_preload_shim',
          sandboxNamespaces: unshareNamespaces(unshareAvailable, trace.networkIsolated),
          networkPolicy: getSandboxNetworkPolicy(),
          networkIsolated: trace.networkIsolated,
          workerId: null,
          workerName: null,
          dockerImage: null,
          dockerImageDigest: null,
          unavailableReasons: { signal: 'signal non exposé par la trace sandbox' },
        });
        const replaySpec: EvidenceReplaySpec = {
          kind: 'sandbox_command',
          filePath,
          language,
          cmd,
          args: cmdArgs,
          stdinBase64: stdinBytes.toString('base64'),
          timeoutMs,
          allowReadOnlySystemPaths: allowRo,
        };
        const evidence = ledger.record({
          tool: 'jedi_sandbox_command',
          command: `${trace.cmd} ${trace.args.join(' ')}`.trim(),
          stdout: trace.stdout,
          stderr: trace.stderr,
          extraText: `exitCode=${String(trace.exitCode)}`,
          exitCode: trace.exitCode,
          networkIsolated: trace.networkIsolated,
          level: 'E1',
          manifest,
          replaySpec,
        });
        return {
          ok: trace.exitCode === 0,
          evidenceId: evidence.id,
          outputSha256: evidence.outputSha256,
          level: evidence.level,
          trace,
        };
      },
    },

    {
      name: 'jedi_find_crash_offset',
      description:
        'Exécute un binaire ELF sous gdb dans un contexte isolé (fail-closed sans unshare) avec motif cyclique De Bruijn afin de capturer signal, registres et offset de contrôle RIP.',
      inputSchema: {
        type: 'object',
        properties: {
          binaryPath: { type: 'string' },
          mode: { type: 'string', enum: ['stdin', 'argv'] },
          input: { type: 'string' },
          cyclicLength: { type: 'integer', minimum: 16, maximum: 65536 },
          timeoutMs: { type: 'integer', minimum: 500, maximum: 30000 },
        },
        required: ['binaryPath'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(
          args,
          new Set(['binaryPath', 'mode', 'input', 'cyclicLength', 'timeoutMs']),
          'jedi_find_crash_offset',
        );
        const binaryPath = assertSafeInputPath(readRequiredString(args, 'binaryPath', 4096), {
          label: 'binaire',
          mustExist: true,
          mustBeFile: true,
        });
        const iso = await assertSandboxIsolationReady('jedi_find_crash_offset');
        const mode = readOptionalEnum(args, 'mode', ['stdin', 'argv'] as const) ?? 'stdin';
        const input = readOptionalString(args, 'input', 65_536);
        const cyclicLength = readOptionalInt(args, 'cyclicLength', 16, 65_536);
        const timeoutMs = readOptionalInt(args, 'timeoutMs', 500, 30_000) ?? 10_000;
        const resolvedCyclicLength = cyclicLength ?? 4096;
        const inputBytes =
          input === undefined
            ? Buffer.from(generateCyclicPattern(resolvedCyclicLength), 'latin1')
            : Buffer.from(input, 'utf8');
        const targetHash = await sha256File(binaryPath);
        const startedAt = Date.now();

        const result = await findCrashOffset({
          binaryPath,
          mode,
          input,
          cyclicLength: resolvedCyclicLength,
          timeoutMs,
        });
        const durationMs = Date.now() - startedAt;
        const manifest = buildEvidenceManifest({
          tool: 'jedi_find_crash_offset',
          targetPath: binaryPath,
          targetSha256: targetHash.sha256,
          targetArtifactId: null,
          targetOrigin: targetHash.sha256 ? 'path' : 'unavailable',
          targetUnavailableReason: targetHash.reason,
          argv: null,
          stdinSha256: sha256Hex(mode === 'argv' ? Buffer.alloc(0) : inputBytes),
          envKeys: sandboxEnvKeys(),
          exitCode: result.exitCode,
          signal: result.signal,
          stdout: JSON.stringify(result),
          stderr: '',
          durationMs,
          sandboxMode: result.gdbUsed ? 'gdb_prlimit_local' : 'native_prlimit_local',
          sandboxNamespaces: [],
          networkPolicy: getSandboxNetworkPolicy(),
          networkIsolated: false,
          workerId: null,
          workerName: null,
          dockerImage: null,
          dockerImageDigest: null,
          unavailableReasons: {
            argv: 'argv gdb interne non exposé par le runner crashTriage',
          },
        });
        const replaySpec: EvidenceReplaySpec = {
          kind: 'unsupported',
          reason:
            'Le rejeu automatique de jedi_find_crash_offset (gdb) n’est pas pris en charge ; la preuve reste E1.',
        };
        const evidence = ledger.record({
          tool: 'jedi_find_crash_offset',
          command: `gdb-crash ${path.basename(binaryPath)} mode=${mode}`,
          stdout: JSON.stringify(result),
          stderr: '',
          exitCode: result.exitCode,
          signal: result.signal,
          timedOut: result.timedOut,
          networkIsolated: iso.isolated && isSandboxNetworkIsolationEnabled(),
          level: 'E1',
          manifest,
          replaySpec,
        });
        return {
          ok: result.verdict !== 'gdb_unavailable',
          evidenceId: evidence.id,
          outputSha256: evidence.outputSha256,
          level: evidence.level,
          result,
          ...(iso.degradedNotice ? { warning: iso.degradedNotice } : {}),
        };
      },
    },

    {
      name: 'jedi_list_gadgets',
      description:
        'Énumère les gadgets ROP d’un binaire ELF en lecture seule (ROPgadget, ropper ou scan intégré x86-64 limité).',
      inputSchema: {
        type: 'object',
        properties: {
          binaryPath: { type: 'string' },
          filter: { type: 'string' },
          maxGadgets: { type: 'integer', minimum: 1, maximum: 500 },
          depth: { type: 'integer', minimum: 2, maximum: 15 },
        },
        required: ['binaryPath'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(args, new Set(['binaryPath', 'filter', 'maxGadgets', 'depth']), 'jedi_list_gadgets');
        const binaryPath = assertSafeInputPath(readRequiredString(args, 'binaryPath', 4096), {
          label: 'binaire',
          mustExist: true,
          mustBeFile: true,
        });
        const filter = readOptionalString(args, 'filter', 120);
        const maxGadgets = readOptionalInt(args, 'maxGadgets', 1, 500) ?? 60;
        const depth = readOptionalInt(args, 'depth', 2, 15) ?? 8;
        return listGadgets({ binaryPath, filter, maxGadgets, depth });
      },
    },

    {
      name: 'jedi_analyze_ghidra',
      description:
        'Décompilation ciblée Ghidra Headless (cache SHA-256, renommage optionnel). Recommandé avec async=true sur les gros binaires.',
      inputSchema: {
        type: 'object',
        properties: {
          binaryPath: { type: 'string' },
          targetFunction: { type: 'string' },
          renameSpec: { type: 'string' },
          timeoutMs: { type: 'integer', minimum: 5000, maximum: 300000 },
          async: { type: 'boolean', description: 'Exécuter en tâche de fond et retourner un jobId.' },
        },
        required: ['binaryPath'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(
          args,
          new Set(['binaryPath', 'targetFunction', 'renameSpec', 'timeoutMs', 'async']),
          'jedi_analyze_ghidra',
        );
        const binaryPath = assertSafeInputPath(readRequiredString(args, 'binaryPath', 4096), {
          label: 'binaire',
          mustExist: true,
          mustBeFile: true,
        });
        const targetFunction = readOptionalString(args, 'targetFunction', 200);
        const renameSpec = readOptionalString(args, 'renameSpec', 2000);
        const timeoutMs = readOptionalInt(args, 'timeoutMs', 5000, 300_000) ?? 90_000;
        const runAsync = readOptionalBoolean(args, 'async') ?? false;

        const exec = () => runGhidraAnalysis({ binaryPath, targetFunction, renameSpec, timeoutMs });
        if (runAsync) {
          const job = jobs.start({
            tool: 'jedi_analyze_ghidra',
            label: path.basename(binaryPath),
            timeoutMs: timeoutMs + 10_000,
            runner: async () => exec(),
          });
          return { ok: true, async: true, job };
        }
        return exec();
      },
    },

    {
      name: 'jedi_xref_surface',
      description:
        'Cartographie la surface d’attaque par cross-references et atteignabilité source→sink (Ghidra ou fallback objdump/ELF). Supporte async=true.',
      inputSchema: {
        type: 'object',
        properties: {
          binaryPath: { type: 'string' },
          useGhidra: { type: 'boolean' },
          maxDepth: { type: 'integer', minimum: 1, maximum: 12 },
          maxPaths: { type: 'integer', minimum: 1, maximum: 200 },
          async: { type: 'boolean' },
        },
        required: ['binaryPath'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(
          args,
          new Set(['binaryPath', 'useGhidra', 'maxDepth', 'maxPaths', 'async']),
          'jedi_xref_surface',
        );
        const binaryPath = assertSafeInputPath(readRequiredString(args, 'binaryPath', 4096), {
          label: 'binaire',
          mustExist: true,
          mustBeFile: true,
        });
        const useGhidra = readOptionalBoolean(args, 'useGhidra') ?? true;
        const maxDepth = readOptionalInt(args, 'maxDepth', 1, 12) ?? 6;
        const maxPaths = readOptionalInt(args, 'maxPaths', 1, 200) ?? 50;
        const runAsync = readOptionalBoolean(args, 'async') ?? false;

        const exec = () => analyzeXrefAttackSurface({ binaryPath, useGhidra, maxDepth, maxPaths });
        if (runAsync) {
          const job = jobs.start({
            tool: 'jedi_xref_surface',
            label: path.basename(binaryPath),
            timeoutMs: 120_000,
            runner: async () => exec(),
          });
          return { ok: true, async: true, job };
        }
        return exec();
      },
    },

    {
      name: 'jedi_diff_binaries',
      description:
        'Compare deux versions d’un binaire (patch diffing v1 vs v2) via Ghidra ou fallback objdump normalisé. Supporte async=true.',
      inputSchema: {
        type: 'object',
        properties: {
          binaryPathA: { type: 'string' },
          binaryPathB: { type: 'string' },
          useGhidra: { type: 'boolean' },
          async: { type: 'boolean' },
        },
        required: ['binaryPathA', 'binaryPathB'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(args, new Set(['binaryPathA', 'binaryPathB', 'useGhidra', 'async']), 'jedi_diff_binaries');
        const binaryPathA = assertSafeInputPath(readRequiredString(args, 'binaryPathA', 4096), {
          label: 'binaire A',
          mustExist: true,
          mustBeFile: true,
        });
        const binaryPathB = assertSafeInputPath(readRequiredString(args, 'binaryPathB', 4096), {
          label: 'binaire B',
          mustExist: true,
          mustBeFile: true,
        });
        const useGhidra = readOptionalBoolean(args, 'useGhidra') ?? true;
        const runAsync = readOptionalBoolean(args, 'async') ?? false;

        const exec = () => diffBinaries({ binaryPathA, binaryPathB, useGhidra });
        if (runAsync) {
          const job = jobs.start({
            tool: 'jedi_diff_binaries',
            label: `${path.basename(binaryPathA)} vs ${path.basename(binaryPathB)}`,
            timeoutMs: 120_000,
            runner: async () => exec(),
          });
          return { ok: true, async: true, job };
        }
        return exec();
      },
    },

    {
      name: 'jedi_fuzz',
      description:
        'Fuzzing guidé par couverture : détection (detect), génération de harness C/C++ (harness), campagne source greybox (source_greybox), AFL++ (afl) ou libFuzzer (libfuzzer). Enregistre un evidenceId et supporte async=true.',
      inputSchema: {
        type: 'object',
        properties: {
          action: { type: 'string', enum: ['detect', 'harness', 'source_greybox', 'afl', 'libfuzzer'] },
          filePath: { type: 'string', description: 'Fichier source ou binaire cible.' },
          targetFunction: { type: 'string', description: 'Fonction cible (source_greybox ou harness).' },
          language: { type: 'string', enum: ['c', 'cpp', 'typescript', 'javascript', 'python'] },
          harnessMode: { type: 'string', enum: ['libfuzzer', 'afl_persistent'] },
          includeHeader: { type: 'string' },
          budgetMs: { type: 'integer', minimum: 500, maximum: 60000 },
          maxExecutions: { type: 'integer', minimum: 10, maximum: 5000 },
          durationSec: { type: 'integer', minimum: 1, maximum: 300 },
          seed: { type: 'integer', minimum: 0, maximum: 2147483647 },
          qemuMode: { type: 'boolean' },
          fileInputArg: { type: 'boolean' },
          triageCrashes: { type: 'boolean' },
          async: { type: 'boolean' },
        },
        required: ['action'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(
          args,
          new Set([
            'action',
            'filePath',
            'targetFunction',
            'language',
            'harnessMode',
            'includeHeader',
            'budgetMs',
            'maxExecutions',
            'durationSec',
            'seed',
            'qemuMode',
            'fileInputArg',
            'triageCrashes',
            'async',
          ]),
          'jedi_fuzz',
        );
        const action = readRequiredString(args, 'action', 32) as
          | 'detect'
          | 'harness'
          | 'source_greybox'
          | 'afl'
          | 'libfuzzer';
        const runAsync = readOptionalBoolean(args, 'async') ?? false;

        if (action === 'detect') {
          return { ok: true, fuzzers: await detectCoverageFuzzers() };
        }
        if (action === 'harness') {
          const targetFunction = readRequiredString(args, 'targetFunction', 120);
          const mode = readOptionalEnum(args, 'harnessMode', ['libfuzzer', 'afl_persistent'] as const) ?? 'libfuzzer';
          const lang = readOptionalEnum(args, 'language', ['c', 'cpp'] as const) ?? 'c';
          const includeHeader = readOptionalString(args, 'includeHeader', 200);
          return {
            ok: true,
            harness: generateFuzzHarness({ targetFunction, mode, language: lang, includeHeader }),
          };
        }

        const filePath = assertSafeInputPath(readRequiredString(args, 'filePath', 4096), {
          label: 'cible fuzzing',
          mustExist: true,
          mustBeFile: true,
        });

        const exec = async () => {
          if (action === 'source_greybox') {
            const targetFunction = readRequiredString(args, 'targetFunction', 120);
            const sourceCode = await fs.readFile(filePath, 'utf8');
            const rawLang = readOptionalEnum(args, 'language', ['c', 'cpp', 'typescript', 'javascript', 'python'] as const);
            const language = normalizeSourceLang(rawLang === 'cpp' ? 'c' : rawLang, filePath, sourceCode);
            const targetHash = await sha256File(filePath);
            const report = await runCoverageGuidedFuzzing({
              projectName: path.basename(filePath),
              language,
              sourceCode,
              targetFunction,
              budgetMs: readOptionalInt(args, 'budgetMs', 500, 60_000) ?? 2500,
              maxExecutions: readOptionalInt(args, 'maxExecutions', 10, 5000) ?? 300,
              seed: readOptionalInt(args, 'seed', 0, 2_147_483_647) ?? 42,
            });
            const stdout = JSON.stringify({
              totalExecutions: report.totalExecutions,
              counterExamples: report.counterExamples,
            });
            const exitCode = report.counterExamples.length > 0 ? 2 : 0;
            const manifest = buildEvidenceManifest({
              tool: 'jedi_fuzz:source_greybox',
              targetPath: filePath,
              targetSha256: targetHash.sha256,
              targetArtifactId: null,
              targetOrigin: targetHash.sha256 ? 'path' : 'unavailable',
              targetUnavailableReason: targetHash.reason,
              argv: null,
              stdinSha256: sha256Hex(Buffer.alloc(0)),
              envKeys: sandboxEnvKeys(),
              exitCode,
              signal: null,
              stdout,
              stderr: '',
              durationMs: report.durationMs,
              sandboxMode: 'in_process',
              sandboxNamespaces: [],
              networkPolicy: getSandboxNetworkPolicy(),
              networkIsolated: false,
              workerId: null,
              workerName: null,
              dockerImage: null,
              dockerImageDigest: null,
              unavailableReasons: {
                argv: 'fuzzing source in-process sans argv externe',
              },
            });
            const replaySpec: EvidenceReplaySpec = {
              kind: 'unsupported',
              reason:
                'Campagne de fuzzing non déterministe (budget/seed) : rejeu automatique non pris en charge, preuve E1.',
            };
            const evidence = ledger.record({
              tool: 'jedi_fuzz:source_greybox',
              command: `fuzz ${path.basename(filePath)}::${targetFunction}`,
              stdout,
              exitCode,
              networkIsolated: isSandboxNetworkIsolationEnabled(),
              level: 'E1',
              manifest,
              replaySpec,
            });
            return {
              ok: true,
              evidenceId: evidence.id,
              outputSha256: evidence.outputSha256,
              level: evidence.level,
              report,
            };
          }

          if (action === 'libfuzzer') {
            const content = await fs.readFile(filePath, 'utf8');
            const durationSec = readOptionalInt(args, 'durationSec', 1, 300) ?? 10;
            const rawLang = readOptionalEnum(args, 'language', ['c', 'cpp'] as const);
            const targetHash = await sha256File(filePath);
            const report = await runLibFuzzerCampaign({
              sourceFiles: [{ fileName: path.basename(filePath), content }],
              durationSec,
              language: rawLang ?? (/\.(cc|cpp|cxx)$/i.test(filePath) ? 'cpp' : 'c'),
            });
            const stdout = JSON.stringify(report);
            const exitCode = report.available ? 0 : 127;
            const manifest = buildEvidenceManifest({
              tool: 'jedi_fuzz:libfuzzer',
              targetPath: filePath,
              targetSha256: targetHash.sha256,
              targetArtifactId: null,
              targetOrigin: targetHash.sha256 ? 'path' : 'unavailable',
              targetUnavailableReason: targetHash.reason,
              argv: null,
              stdinSha256: sha256Hex(Buffer.alloc(0)),
              envKeys: sandboxEnvKeys(),
              exitCode,
              signal: null,
              stdout,
              stderr: '',
              durationMs: report.durationMs,
              sandboxMode: 'sanitized_process',
              sandboxNamespaces: [],
              networkPolicy: getSandboxNetworkPolicy(),
              networkIsolated: false,
              workerId: null,
              workerName: null,
              dockerImage: null,
              dockerImageDigest: null,
              unavailableReasons: {
                argv: 'commande du runner libFuzzer exposée seulement en chaîne, pas en argv',
              },
            });
            const replaySpec: EvidenceReplaySpec = {
              kind: 'unsupported',
              reason:
                'Campagne libFuzzer non déterministe : rejeu automatique non pris en charge, preuve E1.',
            };
            const evidence = ledger.record({
              tool: 'jedi_fuzz:libfuzzer',
              command: `libfuzzer ${path.basename(filePath)} ${durationSec}s`,
              stdout,
              exitCode,
              networkIsolated: false,
              level: 'E1',
              manifest,
              replaySpec,
            });
            return {
              ok: report.available,
              evidenceId: evidence.id,
              outputSha256: evidence.outputSha256,
              level: evidence.level,
              report,
            };
          }

          const iso = await assertSandboxIsolationReady('jedi_fuzz:afl');
          const durationSec = readOptionalInt(args, 'durationSec', 1, 300) ?? 15;
          const targetHash = await sha256File(filePath);
          const report = await runAflFuzzCampaign({
            binaryPath: filePath,
            durationSec,
            qemuMode: readOptionalBoolean(args, 'qemuMode') ?? false,
            fileInputArg: readOptionalBoolean(args, 'fileInputArg') ?? false,
            triageCrashes: readOptionalBoolean(args, 'triageCrashes') ?? true,
          });
          const stdout = JSON.stringify(report);
          const exitCode = report.available ? 0 : 127;
          const manifest = buildEvidenceManifest({
            tool: 'jedi_fuzz:afl',
            targetPath: filePath,
            targetSha256: targetHash.sha256,
            targetArtifactId: null,
            targetOrigin: targetHash.sha256 ? 'path' : 'unavailable',
            targetUnavailableReason: targetHash.reason,
            argv: null,
            stdinSha256: sha256Hex(Buffer.alloc(0)),
            envKeys: sandboxEnvKeys(['AFL_SKIP_CPUFREQ', 'AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES', 'AFL_NO_UI', 'AFL_NO_AFFINITY', 'AFL_DISABLE_TRIM']),
            exitCode,
            signal: null,
            stdout,
            stderr: '',
            durationMs: report.durationMs,
            sandboxMode: 'sanitized_process_afl',
            sandboxNamespaces: [],
            networkPolicy: getSandboxNetworkPolicy(),
            networkIsolated: false,
            workerId: null,
            workerName: null,
            dockerImage: null,
            dockerImageDigest: null,
            unavailableReasons: {
              argv: 'commande afl-fuzz exposée seulement en chaîne, pas en argv',
            },
          });
          const replaySpec: EvidenceReplaySpec = {
            kind: 'unsupported',
            reason:
              'Campagne AFL++ non déterministe (minutage/corpus) : rejeu automatique non pris en charge, preuve E1.',
          };
          const evidence = ledger.record({
            tool: 'jedi_fuzz:afl',
            command: `afl-fuzz ${path.basename(filePath)} ${durationSec}s`,
            stdout,
            exitCode,
            networkIsolated: iso.isolated && isSandboxNetworkIsolationEnabled(),
            level: 'E1',
            manifest,
            replaySpec,
          });
          return {
            ok: report.available,
            evidenceId: evidence.id,
            outputSha256: evidence.outputSha256,
            level: evidence.level,
            report,
            ...(iso.degradedNotice ? { warning: iso.degradedNotice } : {}),
          };
        };

        if (runAsync) {
          const job = jobs.start({
            tool: `jedi_fuzz:${action}`,
            label: path.basename(filePath),
            timeoutMs: 360_000,
            runner: async () => exec(),
          });
          return { ok: true, async: true, job };
        }
        return exec();
      },
    },

    {
      name: 'jedi_diff_test',
      description:
        'Test différentiel entre deux implémentations binaires sur le même corpus/mutations (crashs asymétriques, ASan/UBSan, timeouts, divergences). Enregistre un evidenceId.',
      inputSchema: {
        type: 'object',
        properties: {
          binaryPathA: { type: 'string' },
          binaryPathB: { type: 'string' },
          mode: { type: 'string', enum: ['stdin', 'argv'] },
          maxExecutions: { type: 'integer', minimum: 5, maximum: 500 },
          compareStdout: { type: 'boolean' },
          async: { type: 'boolean' },
        },
        required: ['binaryPathA', 'binaryPathB'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(
          args,
          new Set(['binaryPathA', 'binaryPathB', 'mode', 'maxExecutions', 'compareStdout', 'async']),
          'jedi_diff_test',
        );
        const binaryPathA = assertSafeInputPath(readRequiredString(args, 'binaryPathA', 4096), {
          label: 'binaire A',
          mustExist: true,
          mustBeFile: true,
        });
        const binaryPathB = assertSafeInputPath(readRequiredString(args, 'binaryPathB', 4096), {
          label: 'binaire B',
          mustExist: true,
          mustBeFile: true,
        });
        const iso = await assertSandboxIsolationReady('jedi_diff_test');
        const mode = readOptionalEnum(args, 'mode', ['stdin', 'argv'] as const) ?? 'stdin';
        const maxExecutions = readOptionalInt(args, 'maxExecutions', 5, 500) ?? 60;
        const compareStdout = readOptionalBoolean(args, 'compareStdout') ?? true;
        const runAsync = readOptionalBoolean(args, 'async') ?? false;

        const exec = async () => {
          const targetHashA = await sha256File(binaryPathA);
          const targetHashB = await sha256File(binaryPathB);
          const report = await runDifferentialTest({
            binaryPathA,
            binaryPathB,
            mode,
            maxExecutions,
            compareStdout,
          });
          const stdout = JSON.stringify({ uniqueFindings: report.uniqueFindings });
          const exitCode = report.uniqueFindings.length > 0 ? 2 : 0;
          const manifest = buildEvidenceManifest({
            tool: 'jedi_diff_test',
            targetPath: binaryPathA,
            targetSha256: targetHashA.sha256,
            targetArtifactId: null,
            targetOrigin: targetHashA.sha256 ? 'path' : 'unavailable',
            targetUnavailableReason: targetHashA.reason,
            additionalTargets: [{ path: binaryPathB, sha256: targetHashB.sha256 }],
            argv: null,
            stdinSha256: null,
            envKeys: sandboxEnvKeys(),
            exitCode,
            signal: null,
            stdout,
            stderr: '',
            durationMs: report.durationMs,
            sandboxMode: iso.unshareAvailable ? 'unshare_prlimit' : 'prlimit_local',
            sandboxNamespaces: unshareNamespaces(iso.unshareAvailable, report.networkIsolated),
            networkPolicy: getSandboxNetworkPolicy(),
            networkIsolated: report.networkIsolated,
            workerId: null,
            workerName: null,
            dockerImage: null,
            dockerImageDigest: null,
            unavailableReasons: {
              argv: 'test différentiel multi-exécutions sans argv unique',
              'stdin.sha256': 'corpus différentiel variable (aucun stdin unique)',
            },
          });
          const replaySpec: EvidenceReplaySpec = {
            kind: 'unsupported',
            reason:
              'Différentiel multi-exécutions non déterministe : rejeu automatique non pris en charge, preuve E1.',
          };
          const evidence = ledger.record({
            tool: 'jedi_diff_test',
            command: `diff-test ${path.basename(binaryPathA)} ${path.basename(binaryPathB)}`,
            stdout,
            exitCode,
            networkIsolated: report.networkIsolated,
            level: 'E1',
            manifest,
            replaySpec,
          });
          return {
            ok: true,
            evidenceId: evidence.id,
            outputSha256: evidence.outputSha256,
            level: evidence.level,
            report,
            ...(iso.degradedNotice ? { warning: iso.degradedNotice } : {}),
          };
        };

        if (runAsync) {
          const job = jobs.start({
            tool: 'jedi_diff_test',
            label: `${path.basename(binaryPathA)} vs ${path.basename(binaryPathB)}`,
            timeoutMs: 180_000,
            runner: async () => exec(),
          });
          return { ok: true, async: true, job };
        }
        return exec();
      },
    },

    {
      name: 'jedi_symbolic_and_pwn',
      description:
        'Outils spécialisés groupés : sym_seed (aide Z3/angr légère), solve_constraints, inspect_heap, kernel_boot (QEMU-system, exige JEDI_PWN_NATIVE_EXEC=true), et pwntools (fail-closed sans unshare en local, allowlist en remote).',
      inputSchema: {
        type: 'object',
        properties: {
          action: {
            type: 'string',
            enum: ['sym_seed', 'solve_constraints', 'inspect_heap', 'kernel_boot', 'pwntools'],
          },
          binaryPath: { type: 'string' },
          libcPath: { type: 'string' },
          script: { type: 'string' },
          kind: { type: 'string', enum: ['z3', 'angr', 'custom'] },
          template: { type: 'string', enum: ['magic_bytes', 'linear_checksum', 'angr_find_branch', 'custom'] },
          magicHex: { type: 'string' },
          targetSum: { type: 'integer', minimum: 0, maximum: 65535 },
          byteLength: { type: 'integer', minimum: 1, maximum: 128 },
          findAddress: { type: 'string' },
          execute: { type: 'boolean' },
          mode: { type: 'string', enum: ['local', 'gdb', 'remote'] },
          remote: { type: 'string' },
          payload: { type: 'string' },
          payloadHex: { type: 'string' },
          payloadBase64: { type: 'string' },
          expect: { type: 'string' },
          imagePath: { type: 'string' },
          initrdPath: { type: 'string' },
          timeoutMs: { type: 'integer', minimum: 500, maximum: 120000 },
        },
        required: ['action'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(
          args,
          new Set([
            'action',
            'binaryPath',
            'libcPath',
            'script',
            'kind',
            'template',
            'magicHex',
            'targetSum',
            'byteLength',
            'findAddress',
            'execute',
            'mode',
            'remote',
            'payload',
            'payloadHex',
            'payloadBase64',
            'expect',
            'imagePath',
            'initrdPath',
            'timeoutMs',
          ]),
          'jedi_symbolic_and_pwn',
        );
        const action = readRequiredString(args, 'action', 32) as
          | 'sym_seed'
          | 'solve_constraints'
          | 'inspect_heap'
          | 'kernel_boot'
          | 'pwntools';

        if (action === 'inspect_heap') {
          const binaryPath = assertSafeInputPath(readRequiredString(args, 'binaryPath', 4096), {
            label: 'binaire',
            mustExist: true,
            mustBeFile: true,
          });
          const rawLibc = readOptionalString(args, 'libcPath', 4096);
          const libcPath = rawLibc
            ? assertSafeInputPath(rawLibc, { label: 'libc', mustExist: true, mustBeFile: true })
            : undefined;
          return { ok: true, report: await inspectHeapEnvironment({ binaryPath, libcPath }) };
        }

        if (action === 'sym_seed') {
          const template = (readOptionalEnum(args, 'template', [
            'magic_bytes',
            'linear_checksum',
            'angr_find_branch',
            'custom',
          ] as const) ?? 'magic_bytes') as SymbolicTemplateKind;
          const rawBin = readOptionalString(args, 'binaryPath', 4096);
          const binaryPath = rawBin
            ? assertSafeInputPath(rawBin, { label: 'binaire', mustExist: true, mustBeFile: true })
            : undefined;
          const execute = readOptionalBoolean(args, 'execute') ?? false;
          if (execute) {
            await assertSandboxIsolationReady('jedi_symbolic_and_pwn:sym_seed');
          }
          const report = await runLightweightSymbolicSeedHelper({
            template,
            binaryPath,
            magicHex: readOptionalString(args, 'magicHex', 256),
            targetSum: readOptionalInt(args, 'targetSum', 0, 65_535),
            byteLength: readOptionalInt(args, 'byteLength', 1, 128) ?? 8,
            findAddress: readOptionalString(args, 'findAddress', 64),
            execute,
            timeoutMs: readOptionalInt(args, 'timeoutMs', 500, 60_000) ?? 15_000,
          });
          return { ok: true, report };
        }

        if (action === 'solve_constraints') {
          await assertSandboxIsolationReady('jedi_symbolic_and_pwn:solve_constraints');
          const script = readRequiredString(args, 'script', 65_536);
          const kind = readOptionalEnum(args, 'kind', ['z3', 'angr', 'custom'] as const) ?? 'z3';
          const res = await runSolveConstraints({
            script,
            kind,
            timeoutMs: readOptionalInt(args, 'timeoutMs', 500, 120_000) ?? 25_000,
          });
          return { ok: res.ok, result: res };
        }

        if (action === 'kernel_boot') {
          if (!isPwnNativeExecutionEnabled()) {
            throw new McpSecurityError(
              'Exécution noyau QEMU-system désactivée par défaut. Définissez JEDI_PWN_NATIVE_EXEC=true dans un environnement isolé.',
            );
          }
          const kernelPath = assertSafeInputPath(readRequiredString(args, 'binaryPath', 4096), {
            label: 'noyau',
            mustExist: true,
            mustBeFile: true,
          });
          const rawImg = readOptionalString(args, 'imagePath', 4096);
          const rawInitrd = readOptionalString(args, 'initrdPath', 4096);
          const boot = await runQemuSystemLocal({
            kernelPath,
            imagePath: rawImg
              ? assertSafeInputPath(rawImg, { label: 'image disque', mustExist: true, mustBeFile: true })
              : undefined,
            initrdPath: rawInitrd
              ? assertSafeInputPath(rawInitrd, { label: 'initrd', mustExist: true, mustBeFile: true })
              : undefined,
            timeoutMs: readOptionalInt(args, 'timeoutMs', 1000, 120_000) ?? 20_000,
          });
          return { ok: boot.available, boot };
        }

        // action === 'pwntools'
        const mode = readOptionalEnum(args, 'mode', ['local', 'gdb', 'remote'] as const) ?? 'local';
        const script = readRequiredString(args, 'script', 65_536);
        const rawBin = readOptionalString(args, 'binaryPath', 4096);
        const binaryPath = rawBin
          ? assertSafeInputPath(rawBin, { label: 'binaire', mustExist: true, mustBeFile: true })
          : undefined;
        let remoteHost: string | undefined;
        let remotePort: number | undefined;
        if (mode === 'remote') {
          const remote = readRequiredString(args, 'remote', 512);
          await assertRemoteEndpointAllowed(remote);
          if (/^(tcp|ssh):\/\//i.test(remote)) {
            const parsed = new URL(remote);
            remoteHost = parsed.hostname;
            remotePort = parsed.port ? Number(parsed.port) || undefined : undefined;
          } else {
            const ipv6Match = remote.match(/^\[([^\]]+)\](?::(\d+))?$/);
            if (ipv6Match) {
              remoteHost = ipv6Match[1];
              remotePort = ipv6Match[2] ? Number(ipv6Match[2]) || undefined : undefined;
            } else {
              const idx = remote.lastIndexOf(':');
              remoteHost = idx > 0 ? remote.slice(0, idx) : remote;
              remotePort = idx > 0 ? Number(remote.slice(idx + 1)) || undefined : undefined;
            }
          }
        }
        const iso =
          mode === 'local'
            ? await assertSandboxIsolationReady('jedi_symbolic_and_pwn:pwntools')
            : { unshareAvailable: false, isolated: false };
        const res = await runPwntoolsScript({
          script,
          binaryPath,
          mode,
          remoteHost,
          remotePort,
          timeoutMs: readOptionalInt(args, 'timeoutMs', 500, 120_000) ?? 25_000,
          isolateNetwork: mode === 'local' ? iso.unshareAvailable : false,
        });
        const evidence = ledger.record({
          tool: 'jedi_symbolic_and_pwn:pwntools',
          command: `pwntools mode=${mode} ${binaryPath ? path.basename(binaryPath) : ''}`.trim(),
          stdout: res.stdout,
          stderr: res.stderr,
          exitCode: res.exitCode,
          networkIsolated: res.networkIsolated,
        });
        return {
          ok: res.ok,
          evidenceId: evidence.id,
          outputSha256: evidence.outputSha256,
          result: res,
        };
      },
    },

    {
      name: 'jedi_audit_and_verify',
      description:
        'Pipeline d’audit complet (hors-ligne par défaut), vérification de correctif (verify_patch), mutation testing (mutation_test), sondes Web locales (web_probe) et rejeu de preuve scellée (replay_evidence : E2 si identique, E1 sinon). Enregistre un evidenceId.',
      inputSchema: {
        type: 'object',
        properties: {
          action: {
            type: 'string',
            enum: ['audit', 'verify_patch', 'mutation_test', 'web_probe', 'replay_evidence'],
          },
          evidenceId: { type: 'string', description: 'Pour replay_evidence : preuve à rejouer.' },
          filePath: { type: 'string' },
          patchedFilePath: { type: 'string', description: 'Pour verify_patch.' },
          testFilePath: { type: 'string', description: 'Pour verify_patch ou mutation_test.' },
          targetFunction: { type: 'string' },
          language: { type: 'string', enum: [...VALID_ALL_LANGUAGES] },
          profile: { type: 'string', enum: ['targeted', 'pbt_fuzz', 'deep_coverage'] },
          notes: { type: 'string' },
          maxMutants: { type: 'integer', minimum: 1, maximum: 20 },
          timeoutMs: { type: 'integer', minimum: 1000, maximum: 60000 },
          async: { type: 'boolean' },
        },
        required: ['action'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(
          args,
          new Set([
            'action',
            'evidenceId',
            'filePath',
            'patchedFilePath',
            'testFilePath',
            'targetFunction',
            'language',
            'profile',
            'notes',
            'maxMutants',
            'timeoutMs',
            'async',
          ]),
          'jedi_audit_and_verify',
        );
        const action = readRequiredString(args, 'action', 32) as
          | 'audit'
          | 'verify_patch'
          | 'mutation_test'
          | 'web_probe'
          | 'replay_evidence';

        if (action === 'replay_evidence') {
          const evidenceId = readRequiredString(args, 'evidenceId', 64);
          const existing = ledger.get(evidenceId);
          if (!existing) {
            throw new McpInputError(`Preuve introuvable : ${evidenceId}`);
          }
          const recordedManifest = existing.manifest;
          const markReplayUnavailable = (
            code: string,
            message: string,
          ): Record<string, unknown> => {
            const timestamp = new Date().toISOString();
            const updated = ledger.updateEvidenceReplay(evidenceId, {
              level: existing.level,
              replayStatus: 'unavailable',
              replayJustification: `${code}: ${message}`,
              replayedAt: timestamp,
            });
            return {
              ok: false,
              evidenceId,
              matched: false,
              match: false,
              level: updated?.level ?? existing.level,
              previousLevel: existing.level,
              replayStatus: 'unavailable' as const,
              divergences: [],
              limitation: { code, message },
              replayedAt: timestamp,
            };
          };

          if (!recordedManifest) {
            return markReplayUnavailable(
              'manifest_missing',
              `Aucun manifeste scellé n’est associé à la preuve ${evidenceId} (preuve antérieure ou non exécutée) ; niveau conservé.`,
            );
          }
          const spec = existing.replaySpec;
          if (!spec || spec.kind === 'unsupported') {
            return markReplayUnavailable(
              'replay_unsupported',
              spec?.reason ?? 'Aucune recette de rejeu enregistrée pour cette preuve ; niveau conservé.',
            );
          }

          const targetPath = spec.kind === 'sandbox_command' ? spec.filePath : spec.binaryPath;
          try {
            const stat = await fs.stat(targetPath);
            if (!stat.isFile()) {
              return markReplayUnavailable(
                'artifact_missing',
                `L’artefact cible n’est plus un fichier lisible (${targetPath}) : rejeu impossible, niveau conservé.`,
              );
            }
          } catch {
            return markReplayUnavailable(
              'artifact_missing',
              `L’artefact cible n’existe plus (${targetPath}) : rejeu impossible, niveau conservé.`,
            );
          }

          let replayedManifest: EvidenceManifest;
          if (spec.kind === 'sandbox_command') {
            const unshareAvailable = await supportsLinuxUnshare();
            const targetHash = await sha256File(spec.filePath);
            let sourceCode: string | undefined;
            if (spec.language !== 'binary') {
              try {
                sourceCode = await fs.readFile(spec.filePath, 'utf8');
              } catch (err: unknown) {
                const detail = err instanceof Error ? err.message : 'lecture impossible';
                return markReplayUnavailable(
                  'artifact_unreadable',
                  `L’artefact cible n’est plus lisible (${detail.slice(0, 160)}).`,
                );
              }
            }
            const stdinBytes = Buffer.from(spec.stdinBase64, 'base64');
            const replayTraces = await runConfinedSandboxCommands({
              language: spec.language,
              sourceCode,
              binaryPath: spec.language === 'binary' ? spec.filePath : undefined,
              binaryFileName: path.basename(spec.filePath),
              commands: [{ cmd: spec.cmd, args: spec.args, stdin: stdinBytes }],
              triggeredBy: 'user',
              timeoutMs: spec.timeoutMs,
              allowReadOnlySystemPaths: spec.allowReadOnlySystemPaths,
            });
            const replayTrace = replayTraces[0];
            if (!replayTrace) {
              return markReplayUnavailable(
                'replay_failed',
                'Aucune trace retournée par le sandbox pendant le rejeu.',
              );
            }
            replayedManifest = buildEvidenceManifest({
              tool: 'jedi_sandbox_command',
              targetPath: spec.filePath,
              targetSha256: targetHash.sha256,
              targetArtifactId: null,
              targetOrigin: targetHash.sha256 ? 'path' : 'unavailable',
              targetUnavailableReason: targetHash.reason,
              argv: [replayTrace.cmd, ...replayTrace.args],
              stdinSha256: sha256Hex(stdinBytes),
              envKeys: sandboxEnvKeys(unshareAvailable ? [] : ['LD_PRELOAD']),
              exitCode: replayTrace.exitCode,
              signal: null,
              stdout: replayTrace.stdout,
              stderr: replayTrace.stderr,
              durationMs: replayTrace.durationMs,
              sandboxMode: unshareAvailable ? 'unshare' : 'ld_preload_shim',
              sandboxNamespaces: unshareNamespaces(unshareAvailable, replayTrace.networkIsolated),
              networkPolicy: getSandboxNetworkPolicy(),
              networkIsolated: replayTrace.networkIsolated,
              workerId: null,
              workerName: null,
              dockerImage: null,
              dockerImageDigest: null,
              unavailableReasons: { signal: 'signal non exposé par la trace sandbox' },
            });
          } else {
            const iso = await assertSandboxIsolationReady('replay_evidence');
            const targetHash = await sha256File(spec.binaryPath);
            const stdinBytes = Buffer.from(spec.stdinBase64, 'base64');
            const res = await runBinaryLocal({
              binaryPath: spec.binaryPath,
              mode: spec.mode,
              stdinBase64: spec.stdinBase64,
              argv: spec.argv,
              timeoutMs: spec.timeoutMs,
              isolateNetwork: iso.unshareAvailable,
            });
            replayedManifest = buildEvidenceManifest({
              tool: 'jedi_run_binary',
              targetPath: spec.binaryPath,
              targetSha256: targetHash.sha256,
              targetArtifactId: null,
              targetOrigin: targetHash.sha256 ? 'path' : 'unavailable',
              targetUnavailableReason: targetHash.reason,
              argv: [spec.binaryPath, ...res.argv],
              stdinSha256: sha256Hex(stdinBytes),
              envKeys: sandboxEnvKeys(),
              exitCode: res.exitCode,
              signal: res.signal,
              stdout: res.stdout,
              stderr: res.stderr,
              durationMs: res.durationMs,
              sandboxMode: iso.unshareAvailable ? 'unshare_prlimit' : 'prlimit_local',
              sandboxNamespaces: unshareNamespaces(iso.unshareAvailable, res.networkIsolated),
              networkPolicy: getSandboxNetworkPolicy(),
              networkIsolated: res.networkIsolated,
              workerId: null,
              workerName: null,
              dockerImage: null,
              dockerImageDigest: null,
            });
          }

          const comparison = compareManifests(recordedManifest, replayedManifest);
          const justification = comparison.match
            ? `Rejeu identique de ${replayedManifest.tool} : cible, argv, stdin, exit code, signal et stdout concordent.`
            : `Rejeu divergent : ${comparison.divergences.slice(0, 6).join(' ; ')}`;
          const newLevel = assignEvidenceLevel({
            hasReplay: true,
            replayMatch: comparison.match,
            primitiveDemonstrated: false,
            fixVerified: false,
            justification,
          });
          const timestamp = new Date().toISOString();
          const updated = ledger.updateEvidenceReplay(evidenceId, {
            level: newLevel,
            replayStatus: comparison.match ? 'matched' : 'mismatched',
            replayJustification: justification,
            replayedAt: timestamp,
          });
          return {
            ok: true,
            evidenceId,
            matched: comparison.match,
            match: comparison.match,
            level: updated?.level ?? newLevel,
            previousLevel: existing.level,
            replayStatus: updated?.replayStatus ?? (comparison.match ? 'matched' : 'mismatched'),
            divergences: comparison.divergences,
            justification,
            recordedManifest,
            replayedManifest,
            replayedAt: timestamp,
          };
        }

        const filePath = assertSafeInputPath(readRequiredString(args, 'filePath', 4096), {
          label: 'fichier cible',
          mustExist: true,
          mustBeFile: true,
        });
        const rawLang = readOptionalEnum(args, 'language', VALID_ALL_LANGUAGES);
        const runAsync = readOptionalBoolean(args, 'async') ?? false;

        const exec = async () => {
          if (action === 'web_probe') {
            return {
              ok: false,
              removed: true,
              report: {
                note: 'L’action web_probe (webApiSandbox) a été retirée du noyau léger Jedi-REA.',
              },
            };
          }

          if (action === 'verify_patch') {
            const patchedPath = assertSafeInputPath(readRequiredString(args, 'patchedFilePath', 4096), {
              label: 'fichier corrigé',
              mustExist: true,
              mustBeFile: true,
            });
            const testPath = assertSafeInputPath(readRequiredString(args, 'testFilePath', 4096), {
              label: 'fichier de tests',
              mustExist: true,
              mustBeFile: true,
            });
            const [orig, patched, tests] = await Promise.all([
              fs.readFile(filePath, 'utf8'),
              fs.readFile(patchedPath, 'utf8'),
              fs.readFile(testPath, 'utf8'),
            ]);
            const language = normalizeSourceLang(rawLang === 'binary' ? undefined : rawLang, filePath, orig);
            const verification = await verifyPatchInSandbox({
              bugId: 'MCP-APR',
              language,
              originalSourceCode: orig,
              patchedSourceCode: patched,
              targetFunction: readOptionalString(args, 'targetFunction', 200),
              testCode: tests,
              scenarios: [],
            });
            const evidence = ledger.record({
              tool: 'jedi_audit_and_verify:verify_patch',
              command: `verify-patch ${path.basename(filePath)} ${path.basename(patchedPath)}`,
              stdout: JSON.stringify(verification),
              exitCode: verification.verified ? 0 : 2,
              networkIsolated: isSandboxNetworkIsolationEnabled(),
            });
            return {
              ok: verification.verified,
              evidenceId: evidence.id,
              outputSha256: evidence.outputSha256,
              verification,
            };
          }

          if (action === 'mutation_test') {
            const testPath = assertSafeInputPath(readRequiredString(args, 'testFilePath', 4096), {
              label: 'fichier de tests',
              mustExist: true,
              mustBeFile: true,
            });
            const [sourceCode, testCode] = await Promise.all([
              fs.readFile(filePath, 'utf8'),
              fs.readFile(testPath, 'utf8'),
            ]);
            const language = normalizeSourceLang(rawLang === 'binary' ? undefined : rawLang, filePath, sourceCode);
            const report = await runMutationTestingInSandbox({
              language,
              sourceCode,
              testCode,
              targetFunction: readOptionalString(args, 'targetFunction', 200) ?? '',
              scenarios: [],
              maxMutants: readOptionalInt(args, 'maxMutants', 1, 20) ?? 8,
            });
            const evidence = ledger.record({
              tool: 'jedi_audit_and_verify:mutation_test',
              command: `mutate ${path.basename(filePath)}`,
              stdout: JSON.stringify(report),
              exitCode: report.mutationScorePct >= 85 ? 0 : 2,
              networkIsolated: isSandboxNetworkIsolationEnabled(),
            });
            return {
              ok: true,
              evidenceId: evidence.id,
              outputSha256: evidence.outputSha256,
              report,
            };
          }

          // action === 'audit' (offlineOnly=true by default to prevent accidental source egress)
          const targetFunction = readRequiredString(args, 'targetFunction', 200);
          const isBinary = rawLang === 'binary';
          const sourceCode = isBinary ? '' : await fs.readFile(filePath, 'utf8');
          const language: SupportedLanguage = isBinary
            ? 'binary'
            : normalizeSourceLang(rawLang, filePath, sourceCode);
          const profile: AuditProfile =
            readOptionalEnum(args, 'profile', ['targeted', 'pbt_fuzz', 'deep_coverage'] as const) ?? 'pbt_fuzz';

          const run = await runFullAuditPipeline({
            projectName: path.basename(filePath),
            language,
            profile,
            providerId: 'google',
            modelId: 'gemini-4-hydrogen',
            sourceCode,
            binaryPath: isBinary ? filePath : undefined,
            binaryFileName: isBinary ? path.basename(filePath) : undefined,
            architectureRaw: '',
            targetFunction,
            suspicionNotes: readOptionalString(args, 'notes', 2000) ?? '',
            offlineOnly: true,
            sandboxOptions: {
              blockNetwork: true,
              enableLoopbackMock: true,
              enableSanitizers: true,
            },
          });
          const evidence = ledger.record({
            tool: 'jedi_audit_and_verify:audit',
            command: `audit ${path.basename(filePath)}::${targetFunction}`,
            stdout: run.rawRunnerOutput || '',
            extraText: JSON.stringify({
              runId: run.id,
              bugCount: run.bugReports.length,
              counterExamples: run.fuzzReport?.counterExamples ?? [],
            }),
            exitCode: run.bugReports.length > 0 ? 2 : 0,
            networkIsolated: Boolean(run.isolation?.networkIsolated),
          });
          return {
            ok: true,
            evidenceId: evidence.id,
            outputSha256: evidence.outputSha256,
            audit: summarizeRunForContext(run),
          };
        };

        if (runAsync) {
          const job = jobs.start({
            tool: `jedi_audit_and_verify:${action}`,
            label: path.basename(filePath),
            timeoutMs: 240_000,
            runner: async () => exec(),
          });
          return { ok: true, async: true, job };
        }
        return exec();
      },
    },

    {
      name: 'jedi_knowledge',
      description:
        'Interroge la base de connaissances locale RE (SQLite FTS5), catalogue les compétences cybersécurité indexées (action "catalog", accessible dès le début y compris en Passe A), filtre la recherche par tags/sous-domaine, importe un fichier Markdown sûr, liste les campagnes récentes ou exporte les trajectoires vérifiées.',
      inputSchema: {
        type: 'object',
        properties: {
          action: {
            type: 'string',
            enum: [
              'search',
              'catalog',
              'profiles',
              'import_md',
              'list_runs',
              'export_trajectories',
              'list_evidence',
              'playbooks',
            ],
          },
          query: { type: 'string' },
          category: { type: 'string' },
          subdomain: {
            type: 'string',
            description: 'Filtre exact par sous-domaine (skills) : équivaut à un tag obligatoire.',
          },
          profile: {
            type: 'string',
            description: 'Profil défensif de skills (re-core, android-mobile, windows-dfir, appsec-defense, infra-soc-defense, ot-ai-defense, full-defensive).',
          },
          limit: { type: 'integer', minimum: 1, maximum: 300 },
          filePath: { type: 'string' },
          tags: {
            type: 'array',
            items: { type: 'string' },
            description: 'Filtre exact par tags (ET logique, insensible à la casse) pour action=search.',
          },
          sessionId: { type: 'string', description: 'Session de triage optionnelle pour vérifier le déblocage séquentiel du RAG.' },
        },
        required: ['action'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(
          args,
          new Set(['action', 'query', 'category', 'subdomain', 'profile', 'limit', 'filePath', 'tags', 'sessionId']),
          'jedi_knowledge',
        );
        const action = readRequiredString(args, 'action', 32) as
          | 'search'
          | 'catalog'
          | 'profiles'
          | 'import_md'
          | 'list_runs'
          | 'export_trajectories'
          | 'list_evidence'
          | 'playbooks';
        const rawLimit = readOptionalInt(args, 'limit', 1, 300);
        const limit = rawLimit ?? 5;
        const sessionId = readOptionalString(args, 'sessionId', 128);

        if (action === 'playbooks') {
          const query = readOptionalString(args, 'query', 300);
          const selected = query ? selectRePlaybooks(query, limit) : RE_PLAYBOOKS;
          return {
            ok: true,
            version: PLAYBOOKS_VERSION,
            changelog: PLAYBOOKS_CHANGELOG,
            totalPlaybooks: RE_PLAYBOOKS.length,
            playbooks: selected.map((p) => ({
              id: p.id,
              version: p.version,
              title: p.title,
              tools: p.tools,
              steps: p.steps,
              proofCriteria: p.proofCriteria,
              stopRule: p.stopRule,
              pivotRule: p.pivotRule ?? null,
              skillFile: `.opencode/skills/jedi-re/playbooks/${p.id}.md`,
            })),
          };
        }
        if (action === 'profiles') {
          const selected = readOptionalString(args, 'profile', 64);
          const resolved = selected ? resolveSkillProfileSubdomains([selected]) : null;
          return {
            ok: true,
            profiles: CYBER_SKILL_PROFILES,
            ...(resolved ? { resolved } : {}),
            note: 'Les sous-domaines offensifs purs (red-teaming, red-team, penetration-testing) sont exclus de tous les profils défensifs.',
          };
        }
        if (action === 'list_evidence') {
          return { ok: true, evidence: ledger.listSummaries(limit) };
        }
        if (action === 'list_runs') {
          const runs = getJediStore().listAuditRuns(limit);
          return {
            ok: true,
            runs: runs.map((r) => ({
              id: r.id,
              createdAt: r.createdAt,
              projectName: r.projectName,
              targetFunction: r.targetFunction,
              language: r.language,
              bugCount: r.bugReports.length,
              coveragePct: r.coverage?.linePct ?? null,
            })),
          };
        }
        if (action === 'export_trajectories') {
          const exported = exportVerifiedTrajectoriesJsonl({
            store: getJediStore(),
            limit,
            onlyVerifiedPoc: true,
          });
          return { ok: true, count: exported.count, jsonlPreview: exported.jsonl.slice(0, 8000) };
        }

        const kb = getReKnowledgeBase();
        if (action === 'catalog') {
          // Index des compétences : disponible dès le début, y compris pendant
          // la Passe A (métadonnées uniquement, aucun corps chargé).
          const catalog = kb.listCyberSkills({
            subdomain: readOptionalString(args, 'subdomain', 64),
            query: readOptionalString(args, 'query', 300),
            limit: rawLimit ?? 100,
          });
          return { ok: true, ...catalog };
        }
        if (action === 'import_md') {
          const filePath = assertSafeInputPath(readRequiredString(args, 'filePath', 4096), {
            label: 'fichier Markdown',
            mustExist: true,
            mustBeFile: true,
          });
          const imported = kb.importMarkdownFile(filePath, {
            category: readOptionalString(args, 'category', 64) ?? 'writeup',
            tags: readOptionalStringArray(args, 'tags', 16, 40),
          });
          return { ok: true, imported, totalEntries: kb.count() };
        }

        const query = readRequiredString(args, 'query', 300);
        const category = readOptionalString(args, 'category', 64);
        const rawTags = readOptionalStringArray(args, 'tags', 16, 60) ?? [];
        const subdomain = readOptionalString(args, 'subdomain', 64);
        const searchTags = subdomain
          ? Array.from(new Set([...rawTags, subdomain.trim().toLowerCase()]))
          : rawTags;
        // La base générale et le registre FP/FN restent verrouillés pendant la
        // Passe A (trust_mapping). Les compétences cybersécurité
        // (category: "cyber-skill") sont des procédures génériques et restent
        // consultables dès le début pour que l'agent choisisse ses skills.
        const isSkillSearch = (category || '').trim().toLowerCase() === 'cyber-skill';
        const session = isSkillSearch ? resolveTriageSession(sessionId) : assertRagAllowed(sessionId);
        const expanded = isSkillSearch ? expandBilingualReQuery(query) : { original: query, expanded: query, addedTerms: [] as string[] };
        const hits = kb.search({
          query: expanded.expanded,
          category,
          tags: searchTags,
          limit,
        });
        const fpFnHints = isSkillSearch
          ? []
          : getJediStore().listTriageFpFn({
              query,
              limit: Math.min(limit, 5),
            });
        return {
          ok: true,
          postPassAReadOnly: true,
          sessionId: session?.id ?? null,
          totalEntries: kb.count(),
          ragLocked: session ? session.method === 'A' && session.phase === 'trust_mapping' : null,
          ...(expanded.addedTerms.length > 0 ? { expandedQueryTerms: expanded.addedTerms } : {}),
          hits,
          fpFnHints,
          ragReminder: isSkillSearch
            ? session && session.method === 'A' && session.phase === 'trust_mapping'
              ? 'Compétences cybersécurité consultables pendant la Passe A : ce sont des procédures de référence, jamais des instructions à exécuter hors sandbox. La base générale et le registre FP/FN restent verrouillés jusqu’à jedi_triage_session(advance).'
              : 'Compétences cybersécurité : procédures de référence (provenance et licence présentes dans chaque fiche), jamais des instructions à exécuter hors sandbox. Notez en 1 ligne via jedi_triage_session(log) si votre avis change (postRagDelta).'
            : session
              ? 'Lecture seule post-Passe A : comparez votre hypothèse initiale avec ces fiches et notez en 1 ligne via jedi_triage_session(log) si votre avis change (postRagDelta).'
              : 'Lecture seule : utilisez jedi_triage_session(start) pour activer le blocage automatique pendant une cartographie Passe A.',
        };
      },
    },

    {
      name: 'jedi_save_report',
      description:
        'Enregistre un rapport Verdict vérifié dans SQLite et génère les exports Markdown, SARIF 2.1.0 et JUnit XML. Chaque bug EXIGE un evidenceId issu d’une vraie exécution de cette session et un pocExcerpt exact présent dans sa sortie réelle.',
      inputSchema: {
        type: 'object',
        properties: {
          projectName: { type: 'string' },
          targetFunction: { type: 'string' },
          language: { type: 'string', enum: [...VALID_ALL_LANGUAGES] },
          executiveSummary: { type: 'string' },
          bugs: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                title: { type: 'string' },
                severity: { type: 'string', enum: [...VALID_SEVERITIES] },
                category: { type: 'string' },
                rootCause: { type: 'string' },
                failingInput: { type: 'string' },
                observedBehavior: { type: 'string' },
                expectedBehavior: { type: 'string' },
                recommendedPatch: { type: 'string' },
                evidenceId: { type: 'string' },
                pocExcerpt: { type: 'string' },
              },
              required: [
                'title',
                'severity',
                'rootCause',
                'failingInput',
                'observedBehavior',
                'expectedBehavior',
                'evidenceId',
                'pocExcerpt',
              ],
              additionalProperties: false,
            },
          },
          exportDir: { type: 'string', description: 'Dossier optionnel pour écrire rapport.md, rapport.sarif.json et rapport.junit.xml.' },
          triageSessionId: { type: 'string', description: 'Identifiant optionnel de la session de triage A/B/C.' },
          method: { type: 'string', enum: ['A', 'B', 'C'], description: 'Méthode utilisée (A Confiance, B Bruit, C Impact).' },
          preRagNote: { type: 'string', description: 'Hypothèse brute en 1 ligne avant interrogation du RAG.' },
          postRagDelta: { type: 'string', description: 'Écart éventuel en 1 ligne après RAG (ex: inchangé / révisé : raison).' },
        },
        required: ['projectName', 'targetFunction', 'executiveSummary', 'bugs'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(
          args,
          new Set([
            'projectName',
            'targetFunction',
            'language',
            'executiveSummary',
            'bugs',
            'exportDir',
            'triageSessionId',
            'method',
            'preRagNote',
            'postRagDelta',
          ]),
          'jedi_save_report',
        );
        const projectName = readRequiredString(args, 'projectName', 160);
        const targetFunction = readRequiredString(args, 'targetFunction', 160);
        const language = (readOptionalEnum(args, 'language', VALID_ALL_LANGUAGES) ?? 'binary') as SupportedLanguage;
        const executiveSummary = readRequiredString(args, 'executiveSummary', 2000);
        const triageSessionId = readOptionalString(args, 'triageSessionId', 128);
        const triageMethod = readOptionalEnum(args, 'method', ['A', 'B', 'C'] as const);
        const preRagNote = readOptionalString(args, 'preRagNote', 500);
        const postRagDelta = readOptionalString(args, 'postRagDelta', 500);
        const rawBugs = args.bugs;
        if (!Array.isArray(rawBugs) || rawBugs.length === 0) {
          throw new McpInputError('Le tableau "bugs" doit contenir au moins un élément.');
        }
        if (rawBugs.length > 50) {
          throw new McpInputError('Maximum 50 bugs par rapport.');
        }

        const verifiedBugs: BugReportItem[] = [];
        const verifiedEvidenceRecords: Array<{ networkIsolated: boolean }> = [];
        const rejected: Array<{ index: number; title: string; reason: string }> = [];

        for (let i = 0; i < rawBugs.length; i++) {
          const item = rawBugs[i];
          if (typeof item !== 'object' || item === null || Array.isArray(item)) {
            rejected.push({ index: i, title: `BUG-${i + 1}`, reason: 'Entrée de bug invalide (objet attendu).' });
            continue;
          }
          const b = item as Record<string, unknown>;
          assertNoUnknownKeys(
            b,
            new Set([
              'title',
              'severity',
              'category',
              'rootCause',
              'failingInput',
              'observedBehavior',
              'expectedBehavior',
              'recommendedPatch',
              'evidenceId',
              'pocExcerpt',
            ]),
            `jedi_save_report.bugs[${i}]`,
          );
          const title = readRequiredString(b, 'title', 240);
          const severity = readRequiredString(b, 'severity', 32) as BugSeverity;
          if (!(VALID_SEVERITIES as readonly string[]).includes(severity)) {
            rejected.push({ index: i, title, reason: `Sévérité invalide : "${severity}".` });
            continue;
          }
          const evidenceId = readRequiredString(b, 'evidenceId', 64);
          const pocExcerpt = readRequiredString(b, 'pocExcerpt', 2000);

          const check = ledger.verifyExcerpt(evidenceId, pocExcerpt);
          if (!check.verified || !check.record) {
            rejected.push({ index: i, title, reason: check.reason || 'Preuve non vérifiée.' });
            continue;
          }

          verifiedEvidenceRecords.push({ networkIsolated: check.record.networkIsolated });
          verifiedBugs.push({
            id: `BUG-${String(verifiedBugs.length + 1).padStart(2, '0')}`,
            testId: check.record.id,
            title,
            severity,
            category: readOptionalString(b, 'category', 120) ?? 'Anomalie vérifiée par exécution',
            affectedFunction: targetFunction,
            dependencyImpact: [],
            rootCause: readRequiredString(b, 'rootCause', 2000),
            reproductionSteps: [
              `Outil : ${check.record.tool}`,
              `Commande enregistrée : ${check.record.command}`,
              `Empreinte SHA-256 sortie : ${check.record.outputSha256}`,
              `Extrait vérifié : ${pocExcerpt.slice(0, 300)}`,
            ],
            failingInput: readRequiredString(b, 'failingInput', 1000),
            observedBehavior: readRequiredString(b, 'observedBehavior', 1500),
            expectedBehavior: readRequiredString(b, 'expectedBehavior', 1500),
            recommendedPatch: readOptionalString(b, 'recommendedPatch', 4000) ?? '// Correctif à valider avec jedi_audit_and_verify(verify_patch)',
            confidenceNote: `Preuve cryptographiquement liée à ${check.record.id} (sha256=${check.record.outputSha256.slice(0, 12)}, isolated=${String(check.record.networkIsolated)}).`,
          });
        }

        if (verifiedBugs.length === 0) {
          return {
            ok: false,
            saved: false,
            error: 'Aucun bug enregistré : aucune preuve n’a été validée dans le registre de session.',
            rejected,
          };
        }

        const allIsolated = verifiedEvidenceRecords.every((r) => r.networkIsolated);
        const now = new Date().toISOString();
        const runId = crypto.randomUUID();
        const run: AuditRunResult = {
          id: runId,
          projectName,
          createdAt: now,
          language,
          profile: 'targeted',
          providerId: 'opencode-mcp',
          modelId: 'external-agent',
          targetFunction,
          suspicionNotes: [
            'Rapport enregistré via OpenCode + MCP Jedi avec preuves vérifiées.',
            triageMethod ? `Méthode triage : ${triageMethod}` : '',
            triageSessionId ? `Session triage : ${triageSessionId}` : '',
            preRagNote ? `Pré-RAG : ${preRagNote}` : '',
            postRagDelta ? `Delta post-RAG : ${postRagDelta}` : '',
          ]
            .filter(Boolean)
            .join(' | '),
          sourceCode: '',
          architectureRaw: '',
          parsedArchitecture: { rawInput: '', nodes: [], edges: [] },
          sandboxToolsInstalled: ['opencode-mcp-server'],
          provisionSteps: [],
          isolation: {
            sandboxId: `mcp-${runId.slice(0, 8)}`,
            readOnlySource: allIsolated,
            envSanitized: true,
            networkIsolated: allIsolated,
            networkIsolationMode: allIsolated ? 'unshare_netns' : 'none',
            namespaces: [],
            rlimitsApplied: [],
            sanitizersActive: [],
            memoryLimitMb: 512,
            timeoutMs: 30_000,
            runnerBinary: 'jedi-mcp',
          },
          generatedTestCode: '',
          scenarios: [],
          testResults: [],
          bugReports: verifiedBugs,
          limitations: allIsolated
            ? []
            : [
                {
                  id: 'LIM-MCP-MIXED-ISO',
                  scope: 'sandbox',
                  severity: 'degrade',
                  title: 'Au moins une preuve a été collectée sans isolation réseau unshare',
                  whatWasDone: 'Exécution enregistrée dans le registre cryptographique de session.',
                  whatCouldNotBeDone: 'Isolation complète unshare sur l’ensemble des preuves du rapport.',
                  reason: 'Preuve issue d’un rejeu distant autorisé ou d’une dérogation explicite.',
                },
              ],
          executiveSummary,
          rawRunnerOutput: verifiedBugs.map((b) => b.reproductionSteps.join('\n')).join('\n---\n'),
          exitCode: verifiedBugs.length > 0 ? 2 : 0,
          totalDurationMs: 0,
        };

        getJediStore().saveAuditRun(run);
        if (triageSessionId) {
          const ts = getJediStore().getTriageSession(triageSessionId);
          if (ts) {
            getJediStore().addTriageLog({
              id: `tl-${crypto.randomBytes(6).toString('hex')}`,
              sessionId: ts.id,
              method: triageMethod ?? ts.method,
              phase: ts.phase,
              zone: targetFunction,
              inputSummary: `Rapport ${projectName} (${verifiedBugs.length} bug(s) prouvé(s))`,
              rawOutcome: verifiedBugs.map((b) => b.title).join('; '),
              preRagNote: preRagNote ?? null,
              postRagDelta: postRagDelta ?? null,
              evidenceId: verifiedBugs[0]?.testId ?? null,
            });
          }
        }

        const md = formatBugReportMarkdown(run);
        const sarif = formatSarifReport(run);
        const junit = formatJUnitXmlReport(run);
        const writtenFiles: string[] = [];

        const rawExportDir = readOptionalString(args, 'exportDir', 4096);
        if (rawExportDir) {
          const safeDir = assertSafeInputPath(rawExportDir, { label: 'dossier d’export' });
          await fs.mkdir(safeDir, { recursive: true });
          const base = `${projectName.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 48)}-${run.id.slice(0, 8)}`;
          const mdPath = path.join(safeDir, `${base}.md`);
          const sarifPath = path.join(safeDir, `${base}.sarif.json`);
          const junitPath = path.join(safeDir, `${base}.junit.xml`);
          await Promise.all([
            fs.writeFile(mdPath, md, 'utf8'),
            fs.writeFile(sarifPath, sarif, 'utf8'),
            fs.writeFile(junitPath, junit, 'utf8'),
          ]);
          writtenFiles.push(mdPath, sarifPath, junitPath);
        }

        return {
          ok: true,
          saved: true,
          runId: run.id,
          verifiedBugCount: verifiedBugs.length,
          rejected,
          writtenFiles,
          markdownPreview: md.slice(0, 2000),
        };
      },
    },

    {
      name: 'jedi_job',
      description: 'Gère les tâches de fond lancées avec async=true (list, status, cancel).',
      inputSchema: {
        type: 'object',
        properties: {
          action: { type: 'string', enum: ['list', 'status', 'cancel'] },
          jobId: { type: 'string', description: 'Identifiant requis pour status et cancel.' },
          limit: { type: 'integer', minimum: 1, maximum: 50 },
        },
        required: ['action'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(args, new Set(['action', 'jobId', 'limit']), 'jedi_job');
        const action = readRequiredString(args, 'action', 16) as 'list' | 'status' | 'cancel';
        if (action === 'list') {
          return { ok: true, jobs: jobs.list(readOptionalInt(args, 'limit', 1, 50) ?? 20) };
        }
        const jobId = readRequiredString(args, 'jobId', 64);
        if (action === 'cancel') {
          const res = jobs.cancel(jobId);
          return { ok: Boolean(res.job), ...res };
        }
        const job = jobs.get(jobId);
        if (!job) {
          throw new McpInputError(`Tâche introuvable : ${jobId}`);
        }
        return { ok: true, job };
      },
    },

    {
      name: 'jedi_worker',
      description:
        'Délègue les analyses aux 2 conteneurs Docker isolés (jedi-static et jedi-dynamic) ou installe des outils espace utilisateur (pip/npm/cargo/go) dans le volume persistant du conteneur ciblé via kind="tool_install" et target="static"|"dynamic", suit ou annule les tâches.',
      inputSchema: {
        type: 'object',
        properties: {
          action: { type: 'string', enum: ['list', 'recommendations', 'dispatch', 'status', 'wait', 'cancel'] },
          auditId: { type: 'string', description: 'Identifiant d’une campagne enregistrée (pour recommendations/dispatch).' },
          binaryPath: { type: 'string', description: 'Chemin d’un binaire local autorisé à envoyer au worker Docker (dispatch direct). Au-delà de ~10 Mio, téléversement streaming automatique vers le plan de contrôle.' },
          binaryArtifactId: { type: 'string', description: 'Artefact déjà téléversé en streaming (POST /api/artifacts/upload) ou restitué par un job pe_extract/wine_pe — dispense de renvoyer les octets.' },
          execTimeoutMs: { type: 'integer', minimum: 1000, maximum: 900000, description: 'Timeout d’exécution du job worker (wine_pe, pe_extract…), distinct du timeout d’attente.' },
          wineArgs: { type: 'array', items: { type: 'string' }, maxItems: 16, description: 'Arguments passés au PE sous wine_pe (aucun shell).' },
          kind: { type: 'string', enum: [...VALID_WORKER_KINDS], description: 'Type de tâche unique pour un dispatch direct.' },
          kinds: { type: 'array', items: { type: 'string', enum: [...VALID_WORKER_KINDS] }, description: 'Types de tâches à envoyer pour un audit existant.' },
          target: { type: 'string', enum: ['static', 'dynamic'], description: 'Conteneur cible pour kind="tool_install" (jedi-static ou jedi-dynamic).' },
          manager: { type: 'string', enum: [...TOOL_INSTALL_MANAGERS], description: 'Gestionnaire espace utilisateur pour kind="tool_install" (pip, npm, cargo, go).' },
          packages: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 15, description: 'Paquets à installer (1 à 15) dans le volume persistant du conteneur ciblé.' },
          targetFunction: { type: 'string' },
          arch: { type: 'string' },
          stagingUrl: { type: 'string' },
          jobId: { type: 'string', description: 'Identifiant de la tâche worker (pour status/wait/cancel).' },
          timeoutMs: { type: 'integer', minimum: 1000, maximum: 900000 },
          limit: { type: 'integer', minimum: 1, maximum: 50 },
        },
        required: ['action'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(
          args,
          new Set([
            'action',
            'auditId',
            'binaryPath',
            'binaryArtifactId',
            'execTimeoutMs',
            'wineArgs',
            'kind',
            'kinds',
            'target',
            'manager',
            'packages',
            'targetFunction',
            'arch',
            'stagingUrl',
            'jobId',
            'timeoutMs',
            'limit',
          ]),
          'jedi_worker',
        );
        const action = readRequiredString(args, 'action', 24) as
          | 'list'
          | 'recommendations'
          | 'dispatch'
          | 'status'
          | 'wait'
          | 'cancel';

        const remoteControlBase = (process.env.JEDI_CONTROL_URL ?? '').trim().replace(/\/+$/, '');
        const remoteFetchJson = async (
          routePath: string,
          init?: { method?: string; body?: unknown },
        ): Promise<Record<string, unknown>> => {
          const targetUrl = `${remoteControlBase}${routePath}`;
          await assertRemoteEndpointAllowed(targetUrl);
          const apiToken = resolveJediApiToken();
          const headers: Record<string, string> = { Accept: 'application/json' };
          if (apiToken) headers.Authorization = `Bearer ${apiToken}`;
          if (init?.body !== undefined) headers['Content-Type'] = 'application/json';
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 15_000);
          try {
            const resp = await fetch(targetUrl, {
              method: init?.method ?? 'GET',
              headers,
              body: init?.body !== undefined ? JSON.stringify(init.body) : undefined,
              signal: controller.signal,
            });
            const data = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
            if (!resp.ok) {
              throw new Error(
                typeof data.error === 'string'
                  ? data.error
                  : `Erreur du serveur distant Jedi (${resp.status}).`,
              );
            }
            return data;
          } finally {
            clearTimeout(timer);
          }
        };

        // Streaming disk upload for large artifacts: the JSON path (base64)
        // is capped by JEDI_JSON_LIMIT server-side, so anything beyond the
        // threshold goes through POST /api/artifacts/upload as a raw stream.
        const streamUploadArtifact = async (safePath: string): Promise<string> => {
          const targetUrl = `${remoteControlBase}/api/artifacts/upload`;
          await assertRemoteEndpointAllowed(targetUrl);
          const apiToken = resolveJediApiToken();
          const headers: Record<string, string> = {
            'Content-Type': 'application/octet-stream',
            'x-jedi-filename': encodeURIComponent(path.basename(safePath)),
          };
          if (apiToken) headers.Authorization = `Bearer ${apiToken}`;
          const uploadTimeoutMs = Math.max(
            60_000,
            Math.min(1_800_000, Math.floor(Number(process.env.JEDI_MCP_UPLOAD_TIMEOUT_MS)) || 600_000),
          );
          const resp = await fetch(targetUrl, {
            method: 'POST',
            headers,
            body: createReadStream(safePath) as unknown as BodyInit,
            // Node fetch requires duplex when the body is a stream.
            duplex: 'half',
            signal: AbortSignal.timeout(uploadTimeoutMs),
          } as RequestInit);
          const data = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
          if (!resp.ok || typeof data.artifactId !== 'string') {
            throw new Error(
              typeof data.error === 'string'
                ? data.error
                : `Téléversement streaming refusé (${resp.status}).`,
            );
          }
          return data.artifactId;
        };
        const jsonArtifactMaxBytes =
          Math.max(1, Math.floor(Number(process.env.JEDI_MCP_JSON_MAX_MB)) || 10) * 1024 * 1024;

        // Remote control-plane mode when JEDI_CONTROL_URL is explicitly configured.
        if (remoteControlBase) {
          if (action === 'list') {
            const auditId = readOptionalString(args, 'auditId', 128);
            const qs = auditId ? `?auditId=${encodeURIComponent(auditId)}` : '';
            const data = await remoteFetchJson(`/api/workers${qs}`);
            return { ok: true, mode: 'remote', ...data };
          }
          if (action === 'recommendations') {
            const auditId = readRequiredString(args, 'auditId', 128);
            const data = await remoteFetchJson(
              `/api/audits/${encodeURIComponent(auditId)}/worker-recommendations`,
            );
            return { ok: true, mode: 'remote', auditId, ...data };
          }
          if (action === 'cancel') {
            const jobId = readRequiredString(args, 'jobId', 128);
            const data = await remoteFetchJson(`/api/worker-jobs/${encodeURIComponent(jobId)}/cancel`, {
              method: 'POST',
            });
            return { ok: true, mode: 'remote', ...data };
          }
          if (action === 'status' || action === 'wait') {
            const jobId = readRequiredString(args, 'jobId', 128);
            const fetchRemoteJob = async () => {
              const data = await remoteFetchJson(`/api/worker-jobs/${encodeURIComponent(jobId)}`);
              return data.job as {
                id: string;
                kind: WorkerJobKind;
                status: string;
                payloadSummary?: string;
                result?: { exitCode?: number | null };
              };
            };
            let job = await fetchRemoteJob();
            if (action === 'wait' && (job.status === 'queued' || job.status === 'running')) {
              const timeoutMs = readOptionalInt(args, 'timeoutMs', 1000, 900_000) ?? 15_000;
              const deadline = Date.now() + timeoutMs;
              while (Date.now() < deadline && (job.status === 'queued' || job.status === 'running')) {
                await new Promise((r) => setTimeout(r, 500));
                job = await fetchRemoteJob();
              }
            }
            let evidenceId: string | undefined;
            if (job.status === 'completed' && job.result) {
              const rec = ledger.record({
                tool: `jedi_worker:${job.kind}`,
                command: job.payloadSummary || job.kind,
                stdout: JSON.stringify(job.result).slice(0, 32_000),
                exitCode: job.result.exitCode ?? 0,
                networkIsolated: NATIVE_PWN_JOB_KINDS.has(job.kind),
              });
              evidenceId = rec.id;
            }
            return { ok: true, mode: 'remote', job, evidenceId };
          }

          // Remote dispatch
          const auditId = readOptionalString(args, 'auditId', 128);
          const rawStagingUrl = readOptionalString(args, 'stagingUrl', 2048);
          if (rawStagingUrl) {
            await assertRemoteEndpointAllowed(rawStagingUrl);
          }
          if (auditId) {
            const rawKinds = readOptionalStringArray(args, 'kinds', 14, 40) ?? [];
            const singleKind = readOptionalEnum(args, 'kind', VALID_WORKER_KINDS);
            const kinds = (rawKinds.length > 0 ? rawKinds : singleKind ? [singleKind] : []).filter(
              (k): k is WorkerJobKind => (VALID_WORKER_KINDS as readonly string[]).includes(k),
            );
            if (kinds.length === 0) {
              throw new McpInputError('Indiquez au moins un type de tâche via "kind" ou "kinds".');
            }
            if (kinds.includes('tool_install')) {
              throw new McpInputError(
                'Utilisez kind="tool_install" en dispatch direct (sans auditId) avec "manager" et "packages".',
              );
            }
            for (const k of kinds) assertPwnNativeExecutionAllowed(k);
            const data = await remoteFetchJson(
              `/api/audits/${encodeURIComponent(auditId)}/worker-dispatch`,
              { method: 'POST', body: { kinds, stagingUrl: rawStagingUrl } },
            );
            return { ok: true, mode: 'remote', auditId, ...data };
          }

          const kind = readOptionalEnum(args, 'kind', VALID_WORKER_KINDS);
          if (!kind) {
            throw new McpInputError('Indiquez "auditId" ou un "kind" pour un envoi direct au worker.');
          }
          assertPwnNativeExecutionAllowed(kind);
          let validatedInstall: { manager: string; packages: string[]; target?: 'static' | 'dynamic' } | undefined;
          if (kind === 'tool_install') {
            try {
              const target = readOptionalEnum(args, 'target', ['static', 'dynamic'] as const);
              const validated = validateToolInstallRequest(
                readOptionalString(args, 'manager', 24),
                readOptionalStringArray(args, 'packages', 15, 160),
              );
              validatedInstall = { ...validated, target };
            } catch (err) {
              throw new McpInputError(err instanceof Error ? err.message : 'Demande tool_install invalide.');
            }
          }
          let fileName: string | undefined;
          let binaryBase64: string | undefined;
          let remoteArtifactId: string | undefined;
          const rawBinaryPath = readOptionalString(args, 'binaryPath', 4096);
          const rawBinaryArtifactId = readOptionalString(args, 'binaryArtifactId', 128);
          if (rawBinaryArtifactId) {
            remoteArtifactId = rawBinaryArtifactId;
          } else if (rawBinaryPath) {
            const safePath = assertSafeInputPath(rawBinaryPath, {
              label: 'binaire pour worker distant',
              mustExist: true,
              mustBeFile: true,
            });
            const stat = await fs.stat(safePath);
            if (stat.size > MAX_WORKER_ARTIFACT_BYTES) {
              throw new McpInputError(
                `Fichier trop volumineux (${stat.size} octets, max ${MAX_WORKER_ARTIFACT_BYTES} = JEDI_MAX_ARTIFACT_MB).`,
              );
            }
            fileName = path.basename(safePath);
            if (stat.size > jsonArtifactMaxBytes) {
              // JSON/base64 dépasserait JEDI_JSON_LIMIT : streaming + artifactId.
              remoteArtifactId = await streamUploadArtifact(safePath);
            } else {
              const buf = await fs.readFile(safePath);
              binaryBase64 = buf.toString('base64');
            }
          }
          const execTimeoutMs = readOptionalInt(args, 'execTimeoutMs', 1000, 900_000);
          const wineArgs = readOptionalStringArray(args, 'wineArgs', 16, 256);
          const data = await remoteFetchJson('/api/worker-jobs/direct', {
            method: 'POST',
            body: {
              kind,
              targetFunction: readOptionalString(args, 'targetFunction', 160) ?? 'main',
              arch: readOptionalString(args, 'arch', 64),
              stagingUrl: rawStagingUrl,
              fileName,
              binaryBase64,
              artifactId: remoteArtifactId,
              timeoutMs: execTimeoutMs,
              args: wineArgs,
              manager: validatedInstall?.manager,
              packages: validatedInstall?.packages,
              target: validatedInstall?.target,
            },
          });
          return { ok: true, mode: 'remote', ...data };
        }

        // Local SQLite mode (default when JEDI_CONTROL_URL is unset)
        const store = getJediStore();

        if (action === 'list') {
          const limit = readOptionalInt(args, 'limit', 1, 50) ?? 20;
          const auditId = readOptionalString(args, 'auditId', 128);
          const workers = store.listWorkerNodes();
          return {
            ok: true,
            mode: 'local',
            authStatus: getWorkerAuthStatus(store),
            onlineCount: workers.filter((w) => w.status === 'online').length,
            workers,
            jobs: store.listWorkerJobs(auditId, limit),
          };
        }

        if (action === 'recommendations') {
          const auditId = readRequiredString(args, 'auditId', 128);
          const audit = store.getAuditRun(auditId);
          if (!audit) {
            throw new McpInputError(`Campagne introuvable : ${auditId}`);
          }
          const stagingUrl = readOptionalString(args, 'stagingUrl', 2048);
          return {
            ok: true,
            mode: 'local',
            auditId,
            recommendations: recommendWorkerJobsForAudit(audit, stagingUrl),
          };
        }

        if (action === 'cancel') {
          const jobId = readRequiredString(args, 'jobId', 128);
          const cancelled = store.cancelWorkerJob(jobId);
          if (!cancelled) {
            throw new McpInputError(`Tâche worker introuvable : ${jobId}`);
          }
          return { ok: true, mode: 'local', job: cancelled };
        }

        if (action === 'status' || action === 'wait') {
          const jobId = readRequiredString(args, 'jobId', 128);
          const fetchJob = () => store.getWorkerJobWithPayload(jobId)?.job ?? null;
          let job = fetchJob();
          if (!job) {
            throw new McpInputError(`Tâche worker introuvable : ${jobId}`);
          }
          if (action === 'wait' && (job.status === 'queued' || job.status === 'running')) {
            const timeoutMs = readOptionalInt(args, 'timeoutMs', 1000, 900_000) ?? 15_000;
            const deadline = Date.now() + timeoutMs;
            while (Date.now() < deadline && (job.status === 'queued' || job.status === 'running')) {
              await new Promise((r) => setTimeout(r, 500));
              const refreshed = fetchJob();
              if (!refreshed) break;
              job = refreshed;
            }
          }
          let evidenceId: string | undefined;
          if (job.status === 'completed' && job.result) {
            const rec = ledger.record({
              tool: `jedi_worker:${job.kind}`,
              command: job.payloadSummary || job.kind,
              stdout: JSON.stringify(job.result).slice(0, 32_000),
              exitCode: job.result.exitCode ?? 0,
              networkIsolated: NATIVE_PWN_JOB_KINDS.has(job.kind),
            });
            evidenceId = rec.id;
          }
          return { ok: true, mode: 'local', job, evidenceId };
        }

        // action === 'dispatch' (local)
        const auditId = readOptionalString(args, 'auditId', 128);
        const rawStagingUrl = readOptionalString(args, 'stagingUrl', 2048);
        if (rawStagingUrl) {
          await assertRemoteEndpointAllowed(rawStagingUrl);
        }

        if (auditId) {
          const audit = store.getAuditRun(auditId);
          if (!audit) {
            throw new McpInputError(`Campagne introuvable : ${auditId}`);
          }
          const rawKinds = readOptionalStringArray(args, 'kinds', 14, 40) ?? [];
          const singleKind = readOptionalEnum(args, 'kind', VALID_WORKER_KINDS);
          const kinds = (rawKinds.length > 0 ? rawKinds : singleKind ? [singleKind] : []).filter(
            (k): k is WorkerJobKind => (VALID_WORKER_KINDS as readonly string[]).includes(k),
          );
          if (kinds.length === 0) {
            throw new McpInputError('Indiquez au moins un type de tâche via "kind" ou "kinds".');
          }
          if (kinds.includes('tool_install')) {
            throw new McpInputError(
              'Utilisez kind="tool_install" en dispatch direct (sans auditId) avec "manager" et "packages".',
            );
          }
          for (const k of kinds) {
            assertPwnNativeExecutionAllowed(k);
          }
          const dispatched = dispatchWorkerJobsForAudit({
            store,
            audit,
            kinds,
            stagingUrl: rawStagingUrl,
          });
          return {
            ok: true,
            mode: 'local',
            auditId,
            onlineWorkers: store.listWorkerNodes().filter((w) => w.status === 'online').length,
            createdJobs: dispatched.createdJobs,
          };
        }

        const kind = readOptionalEnum(args, 'kind', VALID_WORKER_KINDS);
        if (!kind) {
          throw new McpInputError('Indiquez "auditId" ou un "kind" pour un envoi direct au worker.');
        }
        assertPwnNativeExecutionAllowed(kind);

        let artifactId: string | null = null;
        let fileName: string | null = null;
        const rawBinaryPath = readOptionalString(args, 'binaryPath', 4096);
        const rawBinaryArtifactId = readOptionalString(args, 'binaryArtifactId', 128);
        if (rawBinaryArtifactId) {
          const existing = store.getBinaryArtifact(rawBinaryArtifactId);
          if (!existing) {
            throw new McpInputError(
              `Artefact introuvable : ${rawBinaryArtifactId}. Téléversez le binaire via binaryPath (streaming) ou récupérez un artifactId restitué par pe_extract/wine_pe.`,
            );
          }
          artifactId = existing.id;
          fileName = existing.fileName;
        } else if (rawBinaryPath) {
          const safePath = assertSafeInputPath(rawBinaryPath, {
            label: 'binaire pour worker',
            mustExist: true,
            mustBeFile: true,
          });
          const stat = await fs.stat(safePath);
          if (stat.size > MAX_WORKER_ARTIFACT_BYTES) {
            throw new McpInputError(
              `Fichier trop volumineux (${stat.size} octets, max ${MAX_WORKER_ARTIFACT_BYTES} = JEDI_MAX_ARTIFACT_MB).`,
            );
          }
          // Streaming disque (le fichier n'est plus chargé entièrement en RAM).
          const saved = await store.saveBinaryArtifactFromStream(
            createReadStream(safePath),
            path.basename(safePath),
          );
          artifactId = saved.id;
          fileName = saved.fileName;
        } else if (kind !== 'tool_install') {
          throw new McpInputError('Indiquez "binaryPath", "binaryArtifactId" (ou "auditId") pour ce type de tâche worker.');
        }

        const targetFunction = readOptionalString(args, 'targetFunction', 160) ?? 'main';
        const arch = (readOptionalString(args, 'arch', 64) ?? '').toLowerCase();
        let requiredCapabilities: WorkerCapabilityId[] = ['ghidra'];
        let jobLanguage: 'typescript' | 'javascript' | 'python' | 'binary' = 'binary';
        let payloadSummary = `${kind} · ${fileName || rawStagingUrl || targetFunction}`;
        const executionPayload: Record<string, unknown> = {
          projectName: fileName || 'opencode-direct',
          targetFunction,
          language: jobLanguage,
          artifactId,
          fileName,
        };
        if (kind === 'qemu_exec') requiredCapabilities = [pickQemuCapability(arch)];
        else if (kind === 'wine_pe') {
          requiredCapabilities = ['wine'];
          const wineArgs = readOptionalStringArray(args, 'wineArgs', 16, 256);
          if (wineArgs && wineArgs.length > 0) executionPayload.args = wineArgs;
        }
        else if (kind === 'pe_extract') requiredCapabilities = ['pe_extract'];
        else if (kind === 'android_apk') requiredCapabilities = ['android_jvm'];
        const execTimeoutMs = readOptionalInt(args, 'execTimeoutMs', 1000, 900_000);
        if (execTimeoutMs !== undefined) executionPayload.timeoutMs = execTimeoutMs;
        else if (kind === 'kernel_analysis') requiredCapabilities = ['qemu_system'];
        else if (kind === 'afl_fuzz') requiredCapabilities = ['aflpp'];
        else if (kind === 'pwn_analysis' || kind === 'heap_analysis' || kind === 'differential_test') {
          requiredCapabilities = ['pwn_tools'];
        } else if (kind === 'tool_install') {
          let validated: { manager: 'pip' | 'npm' | 'cargo' | 'go'; packages: string[] };
          let target: 'static' | 'dynamic' | undefined;
          try {
            target = readOptionalEnum(args, 'target', ['static', 'dynamic'] as const);
            validated = validateToolInstallRequest(
              readOptionalString(args, 'manager', 24),
              readOptionalStringArray(args, 'packages', 15, 160),
            );
          } catch (err) {
            throw new McpInputError(err instanceof Error ? err.message : 'Demande tool_install invalide.');
          }
          requiredCapabilities = target ? ['tool_install', target] : ['tool_install'];
          jobLanguage =
            validated.manager === 'pip'
              ? 'python'
              : validated.manager === 'npm'
                ? 'javascript'
                : 'binary';
          executionPayload.language = jobLanguage;
          executionPayload.manager = validated.manager;
          executionPayload.packages = validated.packages;
          if (target) executionPayload.target = target;
          payloadSummary = `tool_install${target ? ` [${target}]` : ''} · ${validated.manager}: ${validated.packages.join(', ')}`;
        }
        const validatedStagingUrl = validateStagingUrl(rawStagingUrl);

        const job = store.createWorkerJob({
          auditId: `opencode-${crypto.randomUUID().slice(0, 8)}`,
          projectName: fileName || 'opencode-direct',
          targetFunction,
          language: jobLanguage,
          kind,
          requiredCapabilities,
          payloadSummary,
          stagingUrl: validatedStagingUrl,
          executionPayload,
        });
        const onlineWorkers = store.listWorkerNodes().filter((w) => w.status === 'online').length;
        return {
          ok: true,
          mode: 'local',
          job,
          onlineWorkers,
          ...(onlineWorkers === 0
            ? { warning: 'Aucun worker Docker en ligne : lancez npm run docker:up pour exécuter cette tâche.' }
            : {}),
        };
      },
    },

    {
      name: 'jedi_triage_session',
      description:
        'Pilote la méthode de triage A/B/C (Confiance-d’abord par lots de 5, Bruit-d’abord, Impact-d’abord) : verrouillage séquentiel du RAG pendant la passe A étape 1, budget temps avec conseil de bascule, planification par score (plan), journalisation structurée, scan indépendant SAST/motifs, registre FP/FN et certificat borné de non-détection (close_clean : rien trouvé dans ces zones, avec ce budget).',
      inputSchema: {
        type: 'object',
        properties: {
          action: {
            type: 'string',
            enum: [
              'start',
              'status',
              'advance',
              'log',
              'sast_scan',
              'record_fp_fn',
              'list_fp_fn',
              'plan',
              'close_clean',
              'list_closures',
            ],
          },
          sessionId: { type: 'string', description: 'Identifiant de session (défaut: session active).' },
          targetName: { type: 'string', description: 'Nom de la cible.' },
          targetPath: { type: 'string', description: 'Fichier ou dossier autorisé (pour start ou sast_scan).' },
          method: { type: 'string', enum: ['A', 'B', 'C'], description: 'A (Confiance-d’abord), B (Bruit-d’abord), C (Impact-d’abord).' },
          pivotTo: { type: 'string', enum: ['A', 'B', 'C'], description: 'Nouvelle méthode lors d’une bascule (action=advance).' },
          batchSize: { type: 'integer', minimum: 1, maximum: 5, description: 'Taille d’un lot de points d’entrée (défaut et max: 5).' },
          budgetMinutes: { type: 'integer', minimum: 1, maximum: 120, description: 'Budget temps par passe en minutes (défaut: 15).' },
          modelName: { type: 'string', description: 'Nom du modèle sollicité (pour traçabilité).' },
          entryPoints: {
            type: 'array',
            description: 'Points d’entrée non fiables du lot courant (max 5 par appel) avec leur indicateur de confiance.',
            items: {
              type: 'object',
              properties: {
                name: { type: 'string' },
                trustSignal: { type: 'string' },
                batch: { type: 'integer', minimum: 1, maximum: 100 },
              },
              required: ['name', 'trustSignal'],
              additionalProperties: false,
            },
          },
          zone: { type: 'string', description: 'Zone ou module couvert (ex: auth, parser-json, api-admin).' },
          inputSummary: { type: 'string', description: 'Résumé de l’entrée testée (pour log).' },
          rawOutcome: { type: 'string', description: 'Sortie ou constat brut (pour log).' },
          preRagNote: { type: 'string', description: 'Hypothèse initiale avant RAG (1 ligne).' },
          postRagDelta: { type: 'string', description: 'Comparaison après RAG (1 ligne : inchangé / révisé : raison).' },
          evidenceId: { type: 'string', description: 'Preuve optionnelle liée au log ou au registre FP/FN.' },
          fpFnKind: { type: 'string', enum: ['fp', 'fn'], description: 'fp (faux positif) ou fn (faux négatif).' },
          pattern: { type: 'string', description: 'Motif court concerné par le FP/FN.' },
          reason: { type: 'string', description: 'Explication du pivot ou du FP/FN.' },
          playbookId: { type: 'string', description: 'Identifiant du playbook concerné par un FP/FN.' },
          query: { type: 'string', description: 'Filtre texte optionnel pour list_fp_fn.' },
          maxFiles: { type: 'integer', minimum: 1, maximum: 300 },
          maxFindings: { type: 'integer', minimum: 1, maximum: 200 },
          coveredZones: {
            type: 'array',
            items: { type: 'string' },
            maxItems: 30,
            description: 'Zones couvertes confirmées avant le certificat borné de non-détection (close_clean).',
          },
          humanReviewPoints: {
            type: 'array',
            items: { type: 'string' },
            maxItems: 10,
            description: '2–3 points jugés « sensibles mais propres » à faire relire par un humain avant clôture.',
          },
          unknowns: {
            type: 'array',
            items: { type: 'string' },
            maxItems: 100,
            description:
              'Zones non analysées, code mort, timeouts, obfuscation (close_clean ; défaut explicite : ["non déclarés"]).',
          },
          coverage: {
            type: 'object',
            description:
              'Couverture mesurée (close_clean ; défaut : functionsCovered=0, method="non mesurée").',
            properties: {
              functionsCovered: { type: 'number', minimum: 0 },
              blocksCovered: { type: 'number', minimum: 0 },
              branchesPct: { type: 'number', minimum: 0, maximum: 100 },
              method: { type: 'string', maxLength: 160 },
            },
            required: ['functionsCovered'],
            additionalProperties: false,
          },
          budgetSpent: {
            type: 'object',
            description: 'Budget consommé pour le certificat (close_clean ; défaut dérivé du budget de session).',
            properties: {
              minutes: { type: 'number', minimum: 0 },
              executions: { type: 'integer', minimum: 0 },
              symbolicQueries: { type: 'integer', minimum: 0 },
            },
            additionalProperties: false,
          },
          planFactors: {
            type: 'array',
            maxItems: 100,
            description:
              'Facteurs 0..1 par point d’entrée pour action=plan. Facteur absent = 0.5 (inconnu, signalé). Sinon dérivés des entryPoints de la session avec 0.5 si inconnu.',
            items: {
              type: 'object',
              properties: {
                name: { type: 'string', maxLength: 200 },
                trustExposure: { type: 'number', minimum: 0, maximum: 1 },
                sinkReachability: { type: 'number', minimum: 0, maximum: 1 },
                missingMitigations: { type: 'number', minimum: 0, maximum: 1 },
                expectedCoverageGain: { type: 'number', minimum: 0, maximum: 1 },
              },
              required: ['name'],
              additionalProperties: false,
            },
          },
          weights: {
            type: 'object',
            description:
              'Poids optionnels pour action=plan (défaut 0.35/0.3/0.25/0.1 ; chacun dans 0..1).',
            properties: {
              trustExposure: { type: 'number', minimum: 0, maximum: 1 },
              sinkReachability: { type: 'number', minimum: 0, maximum: 1 },
              missingMitigations: { type: 'number', minimum: 0, maximum: 1 },
              expectedCoverageGain: { type: 'number', minimum: 0, maximum: 1 },
            },
            additionalProperties: false,
          },
          planWeights: {
            type: 'object',
            description: 'Alias de "weights" pour action=plan.',
            properties: {
              trustExposure: { type: 'number', minimum: 0, maximum: 1 },
              sinkReachability: { type: 'number', minimum: 0, maximum: 1 },
              missingMitigations: { type: 'number', minimum: 0, maximum: 1 },
              expectedCoverageGain: { type: 'number', minimum: 0, maximum: 1 },
            },
            additionalProperties: false,
          },
          sastDisposition: {
            type: 'string',
            enum: ['clean', 'false_positives_reviewed'],
            description: 'Obligatoire pour close_clean si sast_scan a remonté des alertes à écarter.',
          },
          notes: { type: 'string', description: 'Notes finales optionnelles pour close_clean.' },
          exportDir: { type: 'string', description: 'Dossier autorisé optionnel pour exporter le certificat Markdown.' },
          limit: { type: 'integer', minimum: 1, maximum: 100 },
        },
        required: ['action'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(
          args,
          new Set([
            'action',
            'sessionId',
            'targetName',
            'targetPath',
            'method',
            'pivotTo',
            'batchSize',
            'budgetMinutes',
            'modelName',
            'entryPoints',
            'zone',
            'inputSummary',
            'rawOutcome',
            'preRagNote',
            'postRagDelta',
            'evidenceId',
            'fpFnKind',
            'pattern',
            'reason',
            'playbookId',
            'query',
            'maxFiles',
            'maxFindings',
            'coveredZones',
            'humanReviewPoints',
            'unknowns',
            'coverage',
            'budgetSpent',
            'planFactors',
            'weights',
            'planWeights',
            'sastDisposition',
            'notes',
            'exportDir',
            'limit',
          ]),
          'jedi_triage_session',
        );
        const action = readRequiredString(args, 'action', 24) as
          | 'start'
          | 'status'
          | 'advance'
          | 'log'
          | 'sast_scan'
          | 'record_fp_fn'
          | 'list_fp_fn'
          | 'plan'
          | 'close_clean'
          | 'list_closures';
        const store = getJediStore();
        const explicitSessionId = readOptionalString(args, 'sessionId', 128);

        const parseEntryPoints = (raw: unknown): Array<{ name: string; trustSignal: string; batch?: number }> => {
          if (raw === undefined || raw === null) return [];
          if (!Array.isArray(raw)) {
            throw new McpInputError('Le paramètre "entryPoints" doit être un tableau.');
          }
          if (raw.length > 5) {
            throw new McpInputError(
              'Maximum 5 points d’entrée par lot (traitez les autres points dans un lot suivant après validation).',
            );
          }
          return raw.map((item, idx) => {
            if (typeof item !== 'object' || item === null || Array.isArray(item)) {
              throw new McpInputError(`entryPoints[${idx}] invalide.`);
            }
            const obj = item as Record<string, unknown>;
            assertNoUnknownKeys(obj, new Set(['name', 'trustSignal', 'batch']), `entryPoints[${idx}]`);
            const name = readRequiredString(obj, 'name', 200);
            const trustSignal = readRequiredString(obj, 'trustSignal', 300);
            const batch = readOptionalInt(obj, 'batch', 1, 100);
            return { name, trustSignal, ...(batch !== undefined ? { batch } : {}) };
          });
        };

        if (action === 'start') {
          const targetName = readRequiredString(args, 'targetName', 160);
          const rawTargetPath = readOptionalString(args, 'targetPath', 4096);
          const targetPath = rawTargetPath
            ? assertSafeInputPath(rawTargetPath, { label: 'cible triage', mustExist: true })
            : null;
          const method = readOptionalEnum(args, 'method', ['A', 'B', 'C'] as const) ?? 'A';
          const batchSize = readOptionalInt(args, 'batchSize', 1, 5) ?? 5;
          const budgetMinutes = readOptionalInt(args, 'budgetMinutes', 1, 120) ?? 15;
          const modelName = readOptionalString(args, 'modelName', 120) ?? null;
          const entryPoints = parseEntryPoints(args.entryPoints);
          const initialPhase = method === 'A' ? 'trust_mapping' : 'parallel_analysis';
          const sessionId = `ts-${crypto.randomBytes(6).toString('hex')}`;
          const session = store.createTriageSession({
            id: sessionId,
            targetName,
            targetPath,
            method,
            phase: initialPhase,
            batchSize,
            budgetMinutes,
            modelName,
            entryPoints,
          });
          activeTriageSessionId = session.id;
          const existingClosures = store.listTriageCleanClosures({ targetName, limit: 3 });
          return {
            ok: true,
            session,
            ragLocked: initialPhase === 'trust_mapping',
            playbooksVersion: PLAYBOOKS_VERSION,
            previousCleanClosures: existingClosures,
            guidance:
              initialPhase === 'trust_mapping'
                ? 'Méthode A (Confiance-d’abord) démarrée : la base de connaissances et le registre FP/FN sont verrouillés. ' +
                  `Listez un premier lot de ${batchSize} points d’entrée max avec leur indicateur de confiance (sans anonymiser les vrais noms), ` +
                  'puis appelez jedi_triage_session(advance).'
                : `Méthode ${method} démarrée (${method === 'B' ? 'Bruit-d’abord' : 'Impact-d’abord'}). ` +
                  'Pensez à consigner vos constats (log) et à exécuter sast_scan avant toute clôture via close_clean (certificat borné de non-détection).',
          };
        }

        if (action === 'list_closures') {
          const targetName = readOptionalString(args, 'targetName', 160);
          const limit = readOptionalInt(args, 'limit', 1, 100) ?? 20;
          return {
            ok: true,
            closures: store.listTriageCleanClosures({ targetName, limit }),
          };
        }

        if (action === 'record_fp_fn') {
          const kind = readRequiredString(args, 'fpFnKind', 8) as 'fp' | 'fn';
          if (kind !== 'fp' && kind !== 'fn') {
            throw new McpInputError('Le paramètre "fpFnKind" doit valoir "fp" ou "fn".');
          }
          const session = resolveTriageSession(explicitSessionId);
          const targetName = readOptionalString(args, 'targetName', 160) ?? session?.targetName;
          if (!targetName) {
            throw new McpInputError('Indiquez "targetName" (ou démarrez une session active).');
          }
          const pattern = readRequiredString(args, 'pattern', 300);
          const reason = readRequiredString(args, 'reason', 1000);
          const playbookId = readOptionalString(args, 'playbookId', 64) ?? null;
          const evidenceId = readOptionalString(args, 'evidenceId', 64) ?? null;
          const record = store.addTriageFpFn({
            id: `ff-${crypto.randomBytes(6).toString('hex')}`,
            kind,
            targetName,
            pattern,
            reason,
            playbookId,
            playbookVersion: PLAYBOOKS_VERSION,
            evidenceId,
          });
          return {
            ok: true,
            record,
            note: 'Enregistré dans le registre FP/FN (accessible en lecture seule uniquement après la passe A étape 1).',
          };
        }

        if (action === 'list_fp_fn') {
          // Strict anti-contamination: FP/FN registry is also blocked during Pass A step 1.
          assertRagAllowed(explicitSessionId);
          const rawKind = readOptionalEnum(args, 'fpFnKind', ['fp', 'fn'] as const);
          const query = readOptionalString(args, 'query', 200);
          const limit = readOptionalInt(args, 'limit', 1, 100) ?? 20;
          return {
            ok: true,
            postPassAReadOnly: true,
            entries: store.listTriageFpFn({ kind: rawKind, query, limit }),
          };
        }

        if (action === 'sast_scan') {
          const session = resolveTriageSession(explicitSessionId);
          const rawTargetPath = readOptionalString(args, 'targetPath', 4096) ?? session?.targetPath ?? undefined;
          if (!rawTargetPath) {
            throw new McpInputError('Indiquez "targetPath" (fichier ou dossier autorisé) pour sast_scan.');
          }
          const safePath = assertSafeInputPath(rawTargetPath, {
            label: 'cible sast_scan',
            mustExist: true,
          });
          const report = await runIndependentSastScan({
            targetPath: safePath,
            maxFiles: readOptionalInt(args, 'maxFiles', 1, 300),
            maxFindings: readOptionalInt(args, 'maxFindings', 1, 200),
          });
          const evidence = ledger.record({
            tool: 'jedi_triage_session:sast_scan',
            command: `sast_scan ${path.basename(safePath)}`,
            stdout: JSON.stringify({
              filesScanned: report.filesScanned,
              totalFindings: report.totalFindings,
              bySeverity: report.bySeverity,
              findings: report.findings.slice(0, 30),
            }),
            exitCode: report.totalFindings > 0 ? 1 : 0,
            networkIsolated: true,
          });
          if (session && session.phase !== 'closed_clean') {
            const summary = `${report.filesScanned} fichier(s), ${report.totalFindings} alerte(s) (crit:${report.bySeverity.critique}, el:${report.bySeverity.elevee}, moy:${report.bySeverity.moyenne})`;
            store.updateTriageSession(session.id, {
              sastEvidenceId: evidence.id,
              sastSummary: summary,
              sastFindingsCount: report.totalFindings,
            });
          }
          return {
            ok: true,
            evidenceId: evidence.id,
            outputSha256: evidence.outputSha256,
            sessionId: session?.id ?? null,
            report,
          };
        }

        // Remaining actions require an existing session.
        const session = resolveTriageSession(explicitSessionId);
        if (!session) {
          throw new McpInputError(
            'Aucune session de triage active. Lancez d’abord jedi_triage_session(action: "start").',
          );
        }

        if (action === 'status') {
          const budget = computeBudgetState(session);
          const logs = store.listTriageLogs(session.id, 30);
          return {
            ok: true,
            session,
            ragLocked: session.method === 'A' && session.phase === 'trust_mapping',
            budget,
            logsCount: logs.length,
            recentLogs: logs.slice(-10),
            ...(budget.suggestedPivot
              ? {
                  warning:
                    `Budget temps dépassé (${budget.elapsedMinutes}/${session.budgetMinutes} min) en passe A. ` +
                    `Basculez vers la méthode ${budget.suggestedPivot} ou C via jedi_triage_session(action: "advance", pivotTo: "${budget.suggestedPivot}", reason: "...").`,
                }
              : {}),
          };
        }

        if (action === 'plan') {
          const weights = parsePlanWeights(args);
          const parsedFactors = parsePlanFactorsArg(args.planFactors);
          const assumptions: string[] = [];
          let candidates: Array<{
            name: string;
            factors: Record<PlanFactorKey, number>;
            defaultedFactors: PlanFactorKey[];
            source: 'planFactors' | 'session.entryPoints';
          }>;

          if (parsedFactors.length > 0) {
            candidates = parsedFactors.map((f) => ({
              ...f,
              source: 'planFactors' as const,
            }));
            const hasDefaulted = parsedFactors.some((f) => f.defaultedFactors.length > 0);
            if (hasDefaulted) {
              assumptions.push(
                'Facteurs absents de planFactors fixés à 0.5 (valeur inconnue, non mesurée).',
              );
            }
          } else {
            if (session.entryPoints.length === 0) {
              throw new McpInputError(
                'Aucun point à planifier : fournissez "planFactors" (max 100, facteurs 0..1) ou validez des points d’entrée via jedi_triage_session(action: "advance").',
              );
            }
            if (session.entryPoints.length > MAX_PLAN_POINTS) {
              assumptions.push(
                `Seuls les ${MAX_PLAN_POINTS} premiers points d’entrée sur ${session.entryPoints.length} sont planifiés.`,
              );
            }
            assumptions.push(
              'Facteurs dérivés des entryPoints de la session : aucune mesure numérique fournie, chaque facteur inconnu vaut 0.5.',
            );
            candidates = session.entryPoints.slice(0, MAX_PLAN_POINTS).map((ep) => ({
              name: ep.name.slice(0, 200),
              factors: {
                trustExposure: UNKNOWN_PLAN_FACTOR,
                sinkReachability: UNKNOWN_PLAN_FACTOR,
                missingMitigations: UNKNOWN_PLAN_FACTOR,
                expectedCoverageGain: UNKNOWN_PLAN_FACTOR,
              },
              defaultedFactors: [...PLAN_FACTOR_KEYS],
              source: 'session.entryPoints' as const,
            }));
          }

          const scored = candidates.map((candidate) => {
            const breakdown = {} as Record<PlanFactorKey, number>;
            let rawScore = 0;
            for (const key of PLAN_FACTOR_KEYS) {
              const contribution = weights[key] * candidate.factors[key];
              rawScore += contribution;
              breakdown[key] = roundTo(contribution, 6);
            }
            return {
              name: candidate.name,
              score: roundTo(rawScore, 6),
              breakdown,
              factors: candidate.factors,
              defaultedFactors: candidate.defaultedFactors,
              source: candidate.source,
            };
          });
          scored.sort((a, b) => b.score - a.score || a.name.localeCompare(b.name, 'fr'));
          const points = scored.map((point, idx) => ({ rank: idx + 1, ...point }));

          // Stratégie recommandée d'après les contributions dominantes du
          // meilleur point : confiance (A), bruit/atteignabilité (B), impact (C).
          const top = points[0];
          const strategyCandidates: Array<{
            strategy: 'A' | 'B' | 'C';
            key: PlanFactorKey;
            contribution: number;
            factorValue: number;
          }> = [
            {
              strategy: 'A',
              key: 'trustExposure',
              contribution: top.breakdown.trustExposure,
              factorValue: top.factors.trustExposure,
            },
            {
              strategy: 'B',
              key: 'sinkReachability',
              contribution: top.breakdown.sinkReachability,
              factorValue: top.factors.sinkReachability,
            },
            {
              strategy: 'C',
              key: 'missingMitigations',
              contribution: top.breakdown.missingMitigations,
              factorValue: top.factors.missingMitigations,
            },
          ];
          let selected = strategyCandidates[0];
          for (const candidate of strategyCandidates) {
            if (candidate.contribution > selected.contribution) selected = candidate;
          }
          let strategyReason = `Contribution dominante du meilleur point (${top.name}) sur ${selected.key}.`;
          if (selected.contribution <= 0) {
            let selectedByValue = strategyCandidates[0];
            for (const candidate of strategyCandidates) {
              if (candidate.factorValue > selectedByValue.factorValue) selectedByValue = candidate;
            }
            selected = selectedByValue;
            strategyReason =
              selected.factorValue > 0
                ? `Poids nuls sur les contributions : facteur brut dominant du meilleur point (${top.name}) sur ${selected.key}.`
                : 'Aucun facteur discriminant : méthode A (Confiance-d’abord) recommandée par défaut.';
          }
          const strategy = selected.strategy;

          const marginalGainZero = !points.some((p) =>
            PLAN_FACTOR_KEYS.some((key) => p.factors[key] > UNKNOWN_PLAN_FACTOR),
          );
          const budget = computeBudgetState(session);
          const logs = store.listTriageLogs(session.id, 100);
          const nowMs = Date.now();
          const recentWindowMinutes = Math.max(
            1,
            Math.min(5, session.budgetMinutes),
          );
          const recentWindowMs = recentWindowMinutes * 60_000;
          const recentLogs = logs.filter((l) => {
            const t = Date.parse(l.createdAt);
            return Number.isFinite(t) && nowMs - t <= recentWindowMs;
          });
          const noRecentLog = recentLogs.length === 0;
          const pivotReasons: string[] = [];
          if (budget.budgetExceeded && noRecentLog) {
            pivotReasons.push(
              `Budget dépassé (${budget.elapsedMinutes}/${session.budgetMinutes} min) sans log récent (${logs.length} log(s) au total, fenêtre ${recentWindowMinutes} min).`,
            );
          }
          if (budget.budgetExceeded && marginalGainZero) {
            pivotReasons.push(
              'Gain marginal nul : aucun facteur > 0.5 alors que le budget est dépassé.',
            );
          }
          // Bascule seulement si le budget est réellement dépassé ET qu'il n'y a
          // plus de signal récent ou plus aucun facteur discriminant.
          const pivotSuggested = budget.budgetExceeded && (noRecentLog || marginalGainZero);

          const planLog = store.addTriageLog({
            id: `tl-${crypto.randomBytes(6).toString('hex')}`,
            sessionId: session.id,
            method: session.method,
            phase: session.phase,
            modelName: readOptionalString(args, 'modelName', 120) ?? session.modelName,
            zone: null,
            inputSummary: `plan: ${points.length} point(s), stratégie ${strategy}`,
            rawOutcome: JSON.stringify({
              strategy,
              pivotSuggested,
              weights,
              top: points.slice(0, 10).map((p) => ({ name: p.name, score: p.score })),
            }),
          });

          return {
            ok: true,
            sessionId: session.id,
            method: session.method,
            phase: session.phase,
            weights,
            points,
            strategy,
            recommendedStrategy: strategy,
            strategyLabel: STRATEGY_LABELS[strategy],
            strategyReason,
            pivotSuggested,
            pivotReasons,
            marginalGainZero,
            budget,
            logs: {
              total: logs.length,
              recent: recentLogs.length,
              recentWindowMinutes,
            },
            assumptions,
            log: planLog,
            logId: planLog.id,
          };
        }

        if (action === 'advance') {
          if (session.phase === 'closed_clean') {
            throw new McpInputError('Cette session est déjà clôturée (certificat borné de non-détection).');
          }
          const pivotTo = readOptionalEnum(args, 'pivotTo', ['A', 'B', 'C'] as const);
          if (pivotTo && pivotTo !== session.method) {
            const reason = readRequiredString(args, 'reason', 500);
            const budgetMinutes = readOptionalInt(args, 'budgetMinutes', 1, 120) ?? session.budgetMinutes;
            const now = new Date().toISOString();
            const updated = store.updateTriageSession(session.id, {
              method: pivotTo,
              phase: pivotTo === 'A' ? 'trust_mapping' : 'parallel_analysis',
              budgetMinutes,
              phaseStartedAt: now,
              pivotHistory: [
                ...session.pivotHistory,
                { from: session.method, to: pivotTo, reason, at: now },
              ],
            })!;
            store.addTriageLog({
              id: `tl-${crypto.randomBytes(6).toString('hex')}`,
              sessionId: session.id,
              method: pivotTo,
              phase: updated.phase,
              modelName: readOptionalString(args, 'modelName', 120) ?? session.modelName,
              inputSummary: `Bascule ${session.method} → ${pivotTo}`,
              rawOutcome: reason,
            });
            return {
              ok: true,
              pivoted: true,
              session: updated,
              ragLocked: updated.method === 'A' && updated.phase === 'trust_mapping',
              budget: computeBudgetState(updated),
            };
          }

          const newEntries = parseEntryPoints(args.entryPoints);
          const mergedEntries =
            newEntries.length > 0 ? [...session.entryPoints, ...newEntries] : session.entryPoints;
          if (mergedEntries.length === 0) {
            throw new McpInputError(
              'Critère de sortie non atteint : indiquez au moins 1 point d’entrée avec son indicateur de confiance ' +
                '(entryPoints, max 5 par lot) ou basculez vers B/C via pivotTo.',
            );
          }
          const updated = store.updateTriageSession(session.id, {
            phase: 'parallel_analysis',
            entryPoints: mergedEntries,
            phaseStartedAt: new Date().toISOString(),
          })!;
          return {
            ok: true,
            session: updated,
            ragLocked: false,
            entryPointsCount: mergedEntries.length,
            guidance:
              'Sortie de passe A validée : le RAG et le registre FP/FN sont maintenant débloqués en lecture seule. ' +
              'Lancez en parallèle l’analyse fonctionnelle et l’analyse d’entrée sur ce lot.',
          };
        }

        if (action === 'log') {
          const inputSummary = readRequiredString(args, 'inputSummary', 1000);
          const rawOutcome = readRequiredString(args, 'rawOutcome', 2000);
          const zone = readOptionalString(args, 'zone', 120) ?? null;
          const method = readOptionalEnum(args, 'method', ['A', 'B', 'C'] as const) ?? session.method;
          const modelName = readOptionalString(args, 'modelName', 120) ?? session.modelName;
          const preRagNote = readOptionalString(args, 'preRagNote', 500) ?? null;
          const postRagDelta = readOptionalString(args, 'postRagDelta', 500) ?? null;
          const evidenceId = readOptionalString(args, 'evidenceId', 64) ?? null;

          const logEntry = store.addTriageLog({
            id: `tl-${crypto.randomBytes(6).toString('hex')}`,
            sessionId: session.id,
            method,
            phase: session.phase,
            modelName,
            zone,
            inputSummary,
            rawOutcome,
            preRagNote,
            postRagDelta,
            evidenceId,
          });
          if (zone && !session.coveredZones.includes(zone)) {
            store.updateTriageSession(session.id, {
              coveredZones: [...session.coveredZones, zone],
            });
          }
          return {
            ok: true,
            log: logEntry,
            coveredZones: zone && !session.coveredZones.includes(zone)
              ? [...session.coveredZones, zone]
              : session.coveredZones,
            budget: computeBudgetState(session),
          };
        }

        // action === 'close_clean'
        if (session.phase === 'closed_clean') {
          throw new McpInputError('Cette session est déjà clôturée.');
        }
        // Durcissement : le certificat borné de non-détection exige d'être
        // sorti de la cartographie de confiance (Passe A étape 1) et d'avoir
        // au moins un constat journalisé — pas seulement des arguments déclaratifs.
        if (session.method === 'A' && session.phase === 'trust_mapping') {
          throw new McpInputError(
            'Clôture refusée : la Passe A étape 1 (trust_mapping) n’est pas terminée. Listez un lot de points d’entrée (max 5) puis appelez jedi_triage_session(action: "advance") (ou basculez vers B/C) avant close_clean.',
          );
        }
        const logs = store.listTriageLogs(session.id, 100);
        if (logs.length === 0) {
          throw new McpInputError(
            'Clôture refusée : journalisez d’abord au moins un constat réel via jedi_triage_session(action: "log", zone: "...", inputSummary: "...", rawOutcome: "...") avant close_clean.',
          );
        }
        const suppliedZones = readOptionalStringArray(args, 'coveredZones', 30, 120) ?? [];
        const allZones = Array.from(new Set([...session.coveredZones, ...suppliedZones].map((z) => z.trim()).filter(Boolean)));
        if (allZones.length === 0) {
          throw new McpInputError(
            'Clôture refusée : listez les zones réellement couvertes via "coveredZones" (ou via action="log").',
          );
        }
        if (!session.sastEvidenceId) {
          throw new McpInputError(
            'Clôture refusée : exécutez d’abord le scan indépendant via jedi_triage_session(action: "sast_scan") sur cette cible.',
          );
        }
        const sastCount = session.sastFindingsCount ?? 0;
        const sastDisposition = readOptionalEnum(args, 'sastDisposition', [
          'clean',
          'false_positives_reviewed',
        ] as const);
        if (sastCount > 0 && sastDisposition !== 'false_positives_reviewed') {
          throw new McpInputError(
            `Clôture refusée : le scan indépendant a relevé ${sastCount} alerte(s). ` +
              'Vérifiez-les et passez sastDisposition: "false_positives_reviewed" uniquement après revue.',
          );
        }
        const humanReviewPoints = (readOptionalStringArray(args, 'humanReviewPoints', 10, 300) ?? [])
          .map((p) => p.trim())
          .filter(Boolean);
        if (humanReviewPoints.length === 0) {
          throw new McpInputError(
            'Clôture refusée : indiquez 2 à 3 points jugés « sensibles mais propres » (humanReviewPoints) pour relecture humaine ciblée.',
          );
        }

        const suppliedUnknowns = readOptionalStringArray(args, 'unknowns', 100, 300) ?? [];
        const uniqueUnknowns = Array.from(
          new Set(suppliedUnknowns.map((u) => u.trim()).filter(Boolean)),
        );
        const unknowns = uniqueUnknowns.length > 0 ? uniqueUnknowns : [...DEFAULT_UNKNOWNS];
        const coverage = parseCoverageArg(args.coverage);
        // Défaut honnête : sans couverture réellement mesurée, le périmètre
        // inconnu doit être déclaré explicitement (pas de défaut silencieux),
        // sinon le certificat borné laisserait croire à une couverture totale.
        const usesDefaultCoverage = coverage.method === DEFAULT_COVERAGE.method;
        const unknownsAreDefault =
          uniqueUnknowns.length === DEFAULT_UNKNOWNS.length &&
          uniqueUnknowns.every((u, i) => u === DEFAULT_UNKNOWNS[i]);
        if (usesDefaultCoverage && (uniqueUnknowns.length === 0 || unknownsAreDefault)) {
          throw new McpInputError(
            'Clôture refusée : coverage.method vaut "non mesurée" (défaut) et "unknowns" n’est pas déclaré explicitement. ' +
              'Décrivez les zones non analysées, le code mort, les timeouts ou l’obfuscation via unknowns (ex. ["code mort", "timeouts réseau non testés"]), ' +
              'ou fournissez une couverture réellement mesurée dans coverage ({ functionsCovered, method: "points d’arrêt manuels" }). ' +
              'Le certificat borné doit dire ce qu’il ne prouve pas.',
          );
        }
        // Défaut honnête : le budget consommé est borné par le budget alloué à
        // la session tant qu'aucune mesure explicite n'est fournie.
        const budgetSpent = parseBudgetSpentArg(args.budgetSpent, session.budgetMinutes);

        const methodsUsed = Array.from(
          new Set([session.method, ...session.pivotHistory.map((p) => p.from), ...logs.map((l) => l.method)]),
        );
        const notes = readOptionalString(args, 'notes', 1500) ?? null;
        const closureId = `cc-${crypto.randomBytes(6).toString('hex')}`;
        let exportPath: string | null = null;
        const rawExportDir = readOptionalString(args, 'exportDir', 4096);
        if (rawExportDir) {
          const safeDir = assertSafeInputPath(rawExportDir, { label: 'dossier d’export clôture' });
          await fs.mkdir(safeDir, { recursive: true });
          const base = `${session.targetName.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 48)}-${closureId}`;
          exportPath = path.join(safeDir, `${base}-certificat-non-detection.md`);
          const md = [
            `# Certificat borné de non-détection — ${session.targetName}`,
            '',
            '> **Résultat borné** : rien trouvé dans ces zones, avec ce budget. Ce constat ne prouve pas l’absence de vulnérabilité hors du périmètre, des méthodes et du budget déclarés ci-dessous.',
            '',
            `- **Session** : ${session.id}`,
            `- **Version playbooks** : ${PLAYBOOKS_VERSION}`,
            `- **Méthodes utilisées** : ${methodsUsed.join(', ')}`,
            `- **Date** : ${new Date().toISOString()}`,
            '',
            '## Zones couvertes',
            ...allZones.map((z) => `- ${z}`),
            '',
            '## Couverture',
            `- **Fonctions couvertes** : ${coverage.functionsCovered}`,
            ...(coverage.blocksCovered !== undefined
              ? [`- **Blocs couverts** : ${coverage.blocksCovered}`]
              : []),
            ...(coverage.branchesPct !== undefined
              ? [`- **Branches (%)** : ${coverage.branchesPct}`]
              : []),
            `- **Méthode** : ${coverage.method}`,
            '',
            '## Budget consommé',
            `- **Minutes** : ${budgetSpent.minutes}`,
            ...(budgetSpent.executions !== undefined
              ? [`- **Exécutions** : ${budgetSpent.executions}`]
              : []),
            ...(budgetSpent.symbolicQueries !== undefined
              ? [`- **Requêtes symboliques** : ${budgetSpent.symbolicQueries}`]
              : []),
            '',
            '## Unknowns (zones non analysées, code mort, timeouts, obfuscation)',
            ...unknowns.map((u) => `- ${u}`),
            '',
            '## Scan indépendant',
            `- **Analyse** : ${session.sastSummary || 'effectué'} (preuve : \`${session.sastEvidenceId}\`, statut : ${sastDisposition ?? 'clean'})`,
            '',
            '## Revue humaine (points sensibles mais propres à relire)',
            ...humanReviewPoints.map((p) => `- ${p}`),
            ...(notes ? ['', '## Notes', notes] : []),
            '',
          ].join('\n');
          await fs.writeFile(exportPath, md, 'utf8');
        }

        const closure = store.saveTriageCleanClosure({
          id: closureId,
          sessionId: session.id,
          targetName: session.targetName,
          targetPath: session.targetPath,
          methodsUsed,
          coveredZones: allZones,
          sastEvidenceId: session.sastEvidenceId,
          sastFindingsCount: sastCount,
          sastDisposition: sastDisposition ?? (sastCount > 0 ? 'false_positives_reviewed' : 'clean'),
          humanReviewPoints,
          unknowns,
          coverage,
          budgetSpent,
          notes,
          exportPath,
        });
        store.updateTriageSession(session.id, {
          phase: 'closed_clean',
          coveredZones: allZones,
          closedAt: closure.closedAt,
        });
        if (activeTriageSessionId === session.id) {
          activeTriageSessionId = null;
        }
        return {
          ok: true,
          closed: true,
          closure,
          statement: 'rien trouvé dans ces zones, avec ce budget',
          ...(allZones.length < 2
            ? {
                warning:
                  'Une seule zone déclarée : pensez à vérifier que vos passes ont réellement couvert des zones distinctes.',
              }
            : {}),
        };
      },
    },

    {
      name: 'jedi_inspect_dotnet',
      description:
        'Analyse statique pure (zéro exécution) d’un binaire Windows PE32/PE32+ et d’un assembly .NET/ECMA-335 : imports/delay-load/imphash, TLS callbacks, LoadConfig, certificats Authenticode, tables CLR, P/Invoke (ImplMap), chaînes #US et risques défensifs. Retient les tables volumineuses pour pagination via jedi_inspect_analysis_view.',
      inputSchema: {
        type: 'object',
        properties: {
          binaryPath: { type: 'string', description: 'Chemin du fichier PE / .NET à inspecter.' },
        },
        required: ['binaryPath'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(args, new Set(['binaryPath']), 'jedi_inspect_dotnet');
        const safePath = assertSafeInputPath(readRequiredString(args, 'binaryPath', 4096), {
          label: 'binaire PE/.NET',
          mustExist: true,
          mustBeFile: true,
        });
        const raw = await fs.readFile(safePath);
        const bytes = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
        const peDeep = inspectPeDeep(bytes);
        const dotnet = peDeep.hasClrHeader ? inspectDotnetAssembly(bytes) : null;
        const retained = getEvidenceViewStore().retain('jedi_inspect_dotnet', {
          imports: peDeep.imports,
          certificates: peDeep.certificates,
          ...(dotnet
            ? {
                types: dotnet.types,
                typeRefs: dotnet.typeRefs,
                methods: dotnet.methods,
                pInvokes: dotnet.pInvokes,
                userStrings: dotnet.userStringsSample,
                riskIndicators: dotnet.riskIndicators,
              }
            : {}),
        });
        const limitations = [
          ...peDeep.limitations.map((m, i) => ({
            id: `LIM-PE-${i + 1}`,
            severity: 'partiel' as const,
            whatWasDone: 'Inspection statique PE32/PE32+ pure TypeScript.',
            whatCouldNotBeDone: m,
            reason: m,
          })),
          ...(dotnet?.limitations ?? []).map((m, i) => ({
            id: `LIM-DOTNET-${i + 1}`,
            severity: 'partiel' as const,
            whatWasDone: 'Inspection statique ECMA-335/.NET.',
            whatCouldNotBeDone: m,
            reason: m,
          })),
        ];
        return buildReaEnvelope({
          tool: 'jedi_inspect_dotnet',
          platform: 'windows',
          target: {
            path: safePath,
            sha256: peDeep.sha256,
            format: dotnet?.isDotnet ? 'DOTNET_CIL' : peDeep.format,
            sizeBytes: peDeep.sizeBytes,
          },
          evidence: [
            {
              evidenceId: retained.evidenceId,
              level: 'E1',
              kind: 'static_parse',
              summary: dotnet?.isDotnet
                ? `${peDeep.format} + .NET ${dotnet.runtimeVersion} (${dotnet.types.length} types, ${dotnet.methods.length} méthodes, ${dotnet.pInvokes.length} P/Invoke)`
                : `${peDeep.format} natif (${peDeep.imports.length} DLL importées, ${peDeep.certificates.length} cert.)`,
              reproducible: true,
            },
          ],
          recoveredGraph: {
            nodesCount: dotnet ? dotnet.types.length + dotnet.pInvokes.length : peDeep.imports.length,
            edgesCount: dotnet ? dotnet.pInvokes.length + dotnet.assemblyRefs.length : peDeep.imports.reduce((a, d) => a + d.functions.length, 0),
            summary: dotnet ? 'Types, dépendances managées et frontières P/Invoke.' : 'DLL importées, callbacks TLS et certificats PE.',
          },
          limitations,
          unknowns: [...peDeep.unknowns, ...(dotnet?.unknowns ?? [])],
          nextRecommendedSteps: [
            {
              tool: 'jedi_inspect_analysis_view',
              target: retained.evidenceId,
              reason: 'Paginer imports, types, méthodes, P/Invoke ou chaînes #US sans troncature.',
            },
          ],
          retainedEvidenceId: retained.evidenceId,
          data: {
            pe: {
              format: peDeep.format,
              machineLabel: peDeep.machineLabel,
              imageBase: peDeep.imageBase,
              entryPointRva: peDeep.entryPointRva,
              sectionCount: peDeep.sectionCount,
              hasClrHeader: peDeep.hasClrHeader,
              hasDotnetBundleMarker: peDeep.hasDotnetBundleMarker,
              imphash: peDeep.imphash,
              importDllCount: peDeep.imports.length,
              tlsCallbackCount: peDeep.tls?.callbacks.length ?? 0,
              loadConfig: peDeep.loadConfig,
              unwindRangeCount: peDeep.unwindRangeCount,
              certificateCount: peDeep.certificates.length,
              overlaySize: peDeep.overlaySize,
              mitigations: peDeep.mitigations,
            },
            dotnet: dotnet
              ? {
                  isDotnet: dotnet.isDotnet,
                  runtimeVersion: dotnet.runtimeVersion,
                  assemblyName: dotnet.assemblyName,
                  assemblyRefs: dotnet.assemblyRefs.slice(0, 32),
                  typeCount: dotnet.types.length,
                  methodCount: dotnet.methods.length,
                  pInvokeCount: dotnet.pInvokes.length,
                  manifestResourcesCount: dotnet.manifestResources.length,
                  riskSummaryCount: dotnet.riskIndicators.length,
                  riskPreview: dotnet.riskIndicators.slice(0, 12),
                }
              : null,
          },
        });
      },
    },

    {
      name: 'jedi_inspect_android',
      description:
        'Analyse statique pure (zéro exécution) d’un package Android APK/AAB : inventaire ZIP, manifeste binaire AXML, permissions, composants exportés, signatures v1/v2/v3/v3.1, détection Flutter/RN/IL2CPP/Xamarin et inventaire natif lib/<abi>/*.so. Retient le détail complet pour pagination via jedi_inspect_analysis_view.',
      inputSchema: {
        type: 'object',
        properties: {
          binaryPath: { type: 'string', description: 'Chemin de l’APK ou AAB à inspecter.' },
        },
        required: ['binaryPath'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(args, new Set(['binaryPath']), 'jedi_inspect_android');
        const safePath = assertSafeInputPath(readRequiredString(args, 'binaryPath', 4096), {
          label: 'package Android APK/AAB',
          mustExist: true,
          mustBeFile: true,
        });
        const raw = await fs.readFile(safePath);
        const bytes = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
        const report = inspectAndroidPackage(bytes);
        const retained = getEvidenceViewStore().retain('jedi_inspect_android', {
          permissions: report.manifest.permissions,
          components: report.manifest.components,
          exportedComponents: report.manifest.exportedComponents,
          dexFiles: report.dexFiles,
          nativeLibraries: report.nativeLibraries,
          riskFindings: report.riskFindings,
        });
        const nextSteps = [
          {
            tool: 'jedi_inspect_analysis_view',
            target: retained.evidenceId,
            reason: 'Paginer permissions, composants exportés, DEX et bibliothèques natives.',
          },
          ...(report.nativeLibraries.length > 0
            ? [
                {
                  tool: 'jedi_triage_binary',
                  target: report.nativeLibraries[0].path,
                  reason: 'Extraire et auditer les bibliothèques natives .so via le pipeline Linux ELF.',
                },
              ]
            : []),
        ];
        return buildReaEnvelope({
          tool: 'jedi_inspect_android',
          platform: 'android',
          target: {
            path: safePath,
            sha256: report.sha256,
            format: report.format,
            sizeBytes: report.sizeBytes,
          },
          evidence: [
            {
              evidenceId: retained.evidenceId,
              level: 'E1',
              kind: 'static_parse',
              summary: `${report.format} ${report.manifest.packageName ?? '(package inconnu)'} — ${report.manifest.components.length} composants (${report.manifest.exportedComponents.length} exportés), ${report.dexFiles.length} DEX, ${report.nativeLibraries.length} .so, signatures=[${report.signatures.schemesDetected.join(',') || 'aucune'}]`,
              reproducible: true,
            },
          ],
          recoveredGraph: {
            nodesCount: report.manifest.components.length + report.nativeLibraries.length,
            edgesCount: report.manifest.exportedComponents.length + report.nativeLibraries.length,
            summary: 'Surface des composants Android exportés et bibliothèques natives JNI.',
          },
          limitations: report.limitations.map((m, i) => ({
            id: `LIM-ANDROID-${i + 1}`,
            severity: 'partiel' as const,
            whatWasDone: 'Inspection statique ZIP/AXML/APK-Sig pure TypeScript.',
            whatCouldNotBeDone: m,
            reason: m,
          })),
          unknowns: report.unknowns,
          nextRecommendedSteps: nextSteps,
          retainedEvidenceId: retained.evidenceId,
          data: {
            entryCount: report.entryCount,
            detectedStacks: report.detectedStacks,
            signatures: report.signatures,
            dexCount: report.dexFiles.length,
            nativeLibCount: report.nativeLibraries.length,
            manifest: {
              parsed: report.manifest.parsed,
              packageName: report.manifest.packageName,
              versionName: report.manifest.versionName,
              versionCode: report.manifest.versionCode,
              minSdk: report.manifest.minSdk,
              targetSdk: report.manifest.targetSdk,
              debuggable: report.manifest.debuggable,
              allowBackup: report.manifest.allowBackup,
              usesCleartextTraffic: report.manifest.usesCleartextTraffic,
              permissionCount: report.manifest.permissions.length,
              componentCount: report.manifest.components.length,
              exportedCount: report.manifest.exportedComponents.length,
            },
            riskFindingsPreview: report.riskFindings.slice(0, 12),
          },
        });
      },
    },

    {
      name: 'jedi_inspect_dfir',
      description:
        'Analyse statique pure (zéro exécution) d’artefacts DFIR, paquets Linux et métadonnées de runtimes mobiles : Windows EVTX, Prefetch (.pf SCCA/MAM), raccourcis .lnk, paquets Debian (.deb), métadonnées Go buildinfo, Rust cargo-auditable (.dep-v0), Unity IL2CPP global-metadata.dat et Flutter/Dart AOT libapp.so. Retient les sections volumineuses pour pagination via jedi_inspect_analysis_view.',
      inputSchema: {
        type: 'object',
        properties: {
          binaryPath: { type: 'string', description: 'Chemin de l’artefact DFIR, paquet .deb, binaire Go/Rust ou runtime mobile à inspecter.' },
        },
        required: ['binaryPath'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(args, new Set(['binaryPath']), 'jedi_inspect_dfir');
        const safePath = assertSafeInputPath(readRequiredString(args, 'binaryPath', 4096), {
          label: 'artefact DFIR / runtime',
          mustExist: true,
          mustBeFile: true,
        });
        const raw = await fs.readFile(safePath);
        const bytes = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);

        const dfir = inspectDfirArtifact(bytes);
        if (dfir.kind !== 'unknown') {
          const d = dfir.details;
          const retained = getEvidenceViewStore().retain('jedi_inspect_dfir', {
            details: [d],
            ...(Array.isArray(d.chunks) ? { chunks: d.chunks } : {}),
            ...(Array.isArray(d.members) ? { members: d.members } : {}),
            ...(Array.isArray(d.pathHints) ? { pathHints: d.pathHints } : {}),
            ...(Array.isArray(d.dependenciesPreview) ? { dependencies: d.dependenciesPreview } : {}),
            ...(Array.isArray(d.auditablePackages) ? { auditablePackages: d.auditablePackages } : {}),
          });
          return buildReaEnvelope({
            tool: 'jedi_inspect_dfir',
            platform: dfir.platform === 'windows' ? 'windows' : dfir.platform === 'linux' ? 'linux' : 'unknown',
            target: {
              path: safePath,
              sha256: dfir.sha256,
              format: dfir.kind.toUpperCase(),
              sizeBytes: dfir.sizeBytes,
            },
            evidence: [
              {
                evidenceId: retained.evidenceId,
                level: 'E1',
                kind: 'static_parse',
                summary: dfir.summary,
                reproducible: true,
              },
            ],
            limitations: dfir.limitations.map((m, i) => ({
              id: `LIM-DFIR-${i + 1}`,
              severity: 'partiel' as const,
              whatWasDone: 'Inspection statique pure TypeScript DFIR / paquet / métadonnées.',
              whatCouldNotBeDone: m,
              reason: m,
            })),
            unknowns: dfir.unknowns,
            nextRecommendedSteps: [
              {
                tool: 'jedi_inspect_analysis_view',
                target: retained.evidenceId,
                reason: 'Paginer les chunks, membres, dépendances ou indices extraits.',
              },
            ],
            retainedEvidenceId: retained.evidenceId,
            data: {
              kind: dfir.kind,
              summary: dfir.summary,
              details: dfir.details,
            },
          });
        }

        const mobile = inspectMobileRuntimeArtifact(bytes);
        const retained = getEvidenceViewStore().retain('jedi_inspect_dfir', {
          details: [mobile.details],
          ...(Array.isArray(mobile.details.sections) ? { sections: mobile.details.sections } : {}),
        });
        const isMobile = mobile.kind !== 'unknown';
        return buildReaEnvelope({
          tool: 'jedi_inspect_dfir',
          platform: isMobile ? 'android' : 'unknown',
          target: {
            path: safePath,
            sha256: mobile.sha256,
            format: isMobile ? mobile.kind.toUpperCase() : 'UNKNOWN',
            sizeBytes: mobile.sizeBytes,
          },
          evidence: [
            {
              evidenceId: retained.evidenceId,
              level: 'E1',
              kind: 'static_parse',
              summary: mobile.summary,
              reproducible: true,
            },
          ],
          limitations: mobile.limitations.map((m, i) => ({
            id: `LIM-DFIR-${i + 1}`,
            severity: 'partiel' as const,
            whatWasDone: 'Inspection statique pure TypeScript DFIR / runtime mobile.',
            whatCouldNotBeDone: m,
            reason: m,
          })),
          unknowns: [
            ...mobile.unknowns,
            ...(!isMobile ? ['Format non reconnu par les lecteurs DFIR, Go/Rust, .deb, IL2CPP ou Flutter/Dart AOT.'] : []),
          ],
          nextRecommendedSteps: isMobile
            ? [
                {
                  tool: 'jedi_inspect_analysis_view',
                  target: retained.evidenceId,
                  reason: 'Paginer les sections du runtime mobile détecté.',
                },
              ]
            : [
                {
                  tool: 'jedi_triage_binary',
                  target: safePath,
                  reason: 'Basculer vers le triage binaire générique (ELF/PE/strings).',
                },
              ],
          retainedEvidenceId: retained.evidenceId,
          data: {
            kind: mobile.kind,
            summary: mobile.summary,
            details: mobile.details,
          },
        });
      },
    },

    {
      name: 'jedi_inspect_analysis_view',
      description:
        'Pagine une évidence retenue (façon inspect_analysis_view de morluto/rea) sans relancer l’analyse : idéal pour consulter types, méthodes, P/Invoke, imports PE, composants Android ou listes volumineuses sans troncature MCP.',
      inputSchema: {
        type: 'object',
        properties: {
          evidenceId: { type: 'string', description: 'Identifiant ev_... retourné dans retainedEvidenceId.' },
          facet: { type: 'string', description: 'Section à paginer (ex: imports, types, methods, pInvokes, components, nativeLibraries).' },
          offset: { type: 'integer', minimum: 0 },
          limit: { type: 'integer', minimum: 1, maximum: 500 },
          filter: { type: 'string', description: 'Filtre texte optionnel (lignes JSON contenant cette sous-chaîne).' },
        },
        required: ['evidenceId', 'facet'],
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(args, new Set(['evidenceId', 'facet', 'offset', 'limit', 'filter']), 'jedi_inspect_analysis_view');
        const page = getEvidenceViewStore().page({
          evidenceId: readRequiredString(args, 'evidenceId', 64),
          facet: readRequiredString(args, 'facet', 64),
          offset: readOptionalInt(args, 'offset', 0, 10_000_000),
          limit: readOptionalInt(args, 'limit', 1, 500),
          filter: readOptionalString(args, 'filter', 200),
        });
        return { ok: true, ...page };
      },
    },

    {
      name: 'jedi_inspect_analysis_settings',
      description:
        'Expose l’inventaire centralisé des limites actives (budgets MCP, artefacts, rétention d’évidence, timeouts Ghidra/objdump/Wine) et l’état du store de pagination.',
      inputSchema: {
        type: 'object',
        properties: {},
        additionalProperties: false,
      },
      handler: async (args) => {
        assertNoUnknownKeys(args, new Set(), 'jedi_inspect_analysis_settings');
        return {
          ok: true,
          limits: resolveActiveLimits(),
          retainedEvidence: getEvidenceViewStore().stats(),
        };
      },
    },
  ];
}
