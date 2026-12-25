export type SupportedLanguage = 'typescript' | 'javascript' | 'python' | 'c' | 'binary';

export type AuditProfile = 'targeted' | 'pbt_fuzz' | 'deep_coverage';

export type TestCategory =
  | 'nominal'
  | 'boundary'
  | 'malformed'
  | 'dependency_fault'
  | 'concurrency_state'
  | 'security'
  | 'fuzz_pbt';

export type TestStatus = 'passed' | 'failed' | 'timeout' | 'error';

/**
 * Taxonomie de preuve Jedi (du plus faible au plus fort) :
 * - E0 : hypothèse LLM seule, sans exécution vérifiée.
 * - E1 : extrait vérifié d'une exécution passée (evidenceId actuel) ; une
 *   preuve statique ou non rejouable reste E1.
 * - E2 : anomalie reproduite à froid par rejeu identique (manifeste scellé).
 * - E3 : primitive de sécurité démontrée (contrôle RIP/PC, OOB ASan, bypass
 *   d'invariant, crash asymétrique différentiel) avec justification.
 * - E4 : preuve différentielle de correctif (échoue sur v1, plus sur v2,
 *   régression verte) avec justification.
 */
export type EvidenceLevel = 'E0' | 'E1' | 'E2' | 'E3' | 'E4';

export const EVIDENCE_LEVEL_DEFINITIONS: Record<EvidenceLevel, string> = {
  E0: 'Hypothèse LLM seule, sans exécution vérifiée.',
  E1: 'Extrait vérifié d’une exécution passée (evidenceId) ; preuve statique ou non rejouable.',
  E2: 'Anomalie reproduite à froid par rejeu identique du manifeste scellé.',
  E3: 'Primitive de sécurité démontrée (contrôle RIP/PC, OOB ASan, bypass d’invariant, crash asymétrique différentiel).',
  E4: 'Preuve différentielle de correctif (échoue sur v1, plus sur v2, régression verte).',
};

export type EvidenceReplayStatus = 'not_replayed' | 'matched' | 'mismatched' | 'unavailable';

export interface EvidenceManifestTarget {
  path: string | null;
  sha256: string | null;
  artifactId: string | null;
  origin: 'path' | 'cas' | 'unavailable';
}

export interface EvidenceManifest {
  schemaVersion: 1;
  recordedAt: string;
  tool: string;
  target: EvidenceManifestTarget;
  additionalTargets?: Array<{ path: string; sha256: string | null }>;
  argv: string[] | null;
  stdinSha256: string | null;
  envKeys: string[] | null;
  exitCode: number | null;
  signal: string | null;
  stdoutSha256: string | null;
  stderrSha256: string | null;
  durationMs: number | null;
  sandbox: {
    mode: string | null;
    namespaces: string[] | null;
    networkPolicy: 'isolated' | 'full' | null;
    networkIsolated: boolean | null;
  };
  runtime: {
    nodeVersion: string;
    kernelRelease: string;
  };
  worker: {
    id: string | null;
    name: string | null;
  };
  docker: {
    image: string | null;
    imageDigest: string | null;
  };
  unavailableReasons: Record<string, string>;
}

export type EvidenceReplaySpec =
  | {
      kind: 'sandbox_command';
      filePath: string;
      language: SupportedLanguage;
      cmd: string;
      args: string[];
      stdinBase64: string;
      timeoutMs: number;
      allowReadOnlySystemPaths: boolean;
    }
  | {
      kind: 'run_binary';
      binaryPath: string;
      mode: 'stdin' | 'argv';
      stdinBase64: string;
      argv: string[];
      timeoutMs: number;
    }
  | {
      kind: 'unsupported';
      reason: string;
    };

export type BugSeverity = 'critique' | 'elevee' | 'moyenne' | 'faible';

export interface DependencyNode {
  id: string;
  name: string;
  kind: 'module' | 'function' | 'external' | 'datastore';
  riskNote?: string;
  address?: string;
  sizeBytes?: number;
  section?: string;
  file?: string;
  lineRange?: [number, number];
}

export interface DependencyEdge {
  from: string;
  to: string;
  relation: string;
  critical?: boolean;
}

export interface ArchitectureContext {
  rawInput: string;
  nodes: DependencyNode[];
  edges: DependencyEdge[];
  summary?: string;
}

export interface GpsQueryTrace {
  tool: 'search_symbols' | 'get_k_hop_neighborhood' | 'find_paths' | 'slice_binary_symbol';
  argument: string;
  resultSummary: string;
  matchedCount: number;
}

export interface BinarySymbolInfo {
  name: string;
  address: string;
  size: number;
  type: string;
  bind: string;
  section: string;
}

export interface BinaryInspectionSummary {
  fileName: string;
  fileSizeBytes: number;
  sha256: string;
  format: string;
  arch: string;
  platformLabel?: string;
  elfType: 'ET_DYN' | 'ET_EXEC' | 'ET_REL' | 'PE_EXE' | 'PE_DLL' | 'MACHO' | 'WASM' | 'ARCHIVE_JAR_APK' | 'RAW_BIN' | 'UNKNOWN';
  artifactId?: string;
  streamedFromDisk?: boolean;
  fileSignature?: string;
  shannonEntropy?: number;
  packerSuspected?: string;
  sections: Array<{ name: string; address: string; size: number }>;
  definedSymbols: BinarySymbolInfo[];
  importedSymbols: string[];
  rodataStrings: string[];
  targetedSliceAsm: string;
  targetedSliceSymbols: string[];
  hiddenDependencies: string[];
  jsonMatchedDependencies: string[];
}

export interface LoopbackMockRequestHit {
  timestamp: string;
  protocol: 'http' | 'tcp';
  method: string;
  path: string;
  statusCode: number;
  mode: string;
}

export interface ToolRecommendation {
  name: string;
  ecosystem: 'system' | 'npm' | 'pip';
  packageName: string;
  purpose: string;
  installStatus?: 'already_available' | 'installed' | 'skipped' | 'failed';
  installDetail?: string;
}

export interface WebGroundingSource {
  title: string;
  uri: string;
  url?: string;
  snippet?: string;
}

export interface ToolResearchReport {
  targetFormat: string;
  summary: string;
  usedWebSearch: boolean;
  providerId: string;
  modelId: string;
  sources: WebGroundingSource[];
  recommendedTools: ToolRecommendation[];
  suggestedCommands: Array<{ cmd: string; args: string[]; rationale: string }>;
}

export interface SandboxCommandTrace {
  id: string;
  cmd: string;
  args: string[];
  exitCode: number | null;
  durationMs: number;
  stdout: string;
  stderr: string;
  networkIsolated: boolean;
  triggeredBy: 'orchestrator' | 'subagent' | 'user';
}

export interface SubagentTaskReport {
  id: string;
  role: 'tool-researcher' | 'slice-navigator' | 'sandbox-operator' | 'test-synthesizer' | 'patch-verifier' | 're-specialist';
  title: string;
  providerId: string;
  modelId: string;
  status: 'completed' | 'fallback_local' | 'failed';
  durationMs: number;
  summary: string;
  contextBytesSent: number;
}

export interface SandboxExecutionOptions {
  blockNetwork: boolean;
  enableLoopbackMock?: boolean;
  deterministicClockIso?: string;
  randomSeed?: number;
  enableSanitizers?: boolean;
  faultInjectionMode?: 'none' | 'timeout_or_error' | 'corrupt_payload' | 'stale_read';
  isolationRing?: 0 | 1 | 2;
  maxCpuSec?: number;
  maxProcesses?: number;
  maxFileSizeMb?: number;
}

export interface AstBranchPredicate {
  line: number;
  expression: string;
  kind: 'if' | 'ternary' | 'switch' | 'loop' | 'logical';
  extractedLiterals: Array<string | number | boolean>;
}

export interface AstSliceResult {
  language: SupportedLanguage;
  engine: string;
  targetFunction: string;
  found: boolean;
  startLine: number;
  endLine: number;
  signature: string;
  parameters: Array<{ name: string; typeHint: string; optional: boolean }>;
  returnTypeHint: string;
  cyclomaticComplexity: number;
  backwardSliceSymbols: string[];
  forwardSliceCallers: string[];
  importedSymbols: string[];
  referencedGlobals: string[];
  branchPredicates: AstBranchPredicate[];
  minimalCompilableSlice: string;
  syntaxValid: boolean;
  syntaxErrors: string[];
}

export interface FuzzCounterExample {
  id: string;
  seedHash: string;
  originalInput: unknown;
  minimizedInput: unknown;
  shrinkSteps: number;
  errorType: string;
  errorMessage: string;
  stackTrace?: string;
  lineHitCount: number;
  discoveredAtMs: number;
  source: 'dictionary' | 'mutator' | 'constraint_solver' | 'cas_corpus' | 'llm_seed' | 'c_asan_fuzzer';
}

export interface FuzzCampaignReport {
  targetFunction: string;
  language: SupportedLanguage;
  seed: number;
  durationMs: number;
  totalExecutions: number;
  execsPerSecond: number;
  corpusInitialSize: number;
  corpusFinalSize: number;
  newSeedsPersisted: number;
  constraintSeedsGenerated: number;
  peakLineCoveragePct: number;
  coveredLines: number[];
  uncoveredLines: number[];
  plateausDetected: number;
  llmSeedsInjected: number;
  counterExamples: FuzzCounterExample[];
  coverageTimeline: Array<{ execs: number; linePct: number; corpusSize: number }>;
}

export interface TestScenario {
  id: string;
  title: string;
  category: TestCategory;
  rationale: string;
  targetedBranchOrLine?: string;
  inputSummary: string;
}

export interface ExecutedTestResult {
  id: string;
  title: string;
  category: TestCategory;
  status: TestStatus;
  durationMs: number;
  stdout: string;
  stderr: string;
  errorMessage?: string;
  stackTrace?: string;
  rationale?: string;
  inputSummary?: string;
  iterations?: number;
}

export interface CoverageReport {
  tool: string;
  linePct: number;
  branchPct: number | null;
  funcsPct: number | null;
  coveredLines: number[];
  uncoveredLines: number[];
  totalLines: number;
}

export interface MutantOutcome {
  id: string;
  operator: string;
  line: number;
  description: string;
  originalSnippet: string;
  mutatedSnippet: string;
  status: 'killed' | 'survived' | 'compile_error' | 'timeout';
  durationMs: number;
}

export interface MutationReport {
  totalMutants: number;
  killed: number;
  survived: number;
  equivalentOrError: number;
  mutationScorePct: number;
  mutants: MutantOutcome[];
  durationMs: number;
}

export interface SandboxIsolationMeta {
  sandboxId: string;
  readOnlySource: boolean;
  envSanitized: boolean;
  networkIsolated: boolean;
  networkIsolationMode?: 'unshare_netns' | 'ld_preload_connect' | 'none';
  loopbackEnabled?: boolean;
  mockHttpUrl?: string;
  mockTcpPort?: number;
  networkMockHits?: LoopbackMockRequestHit[];
  namespaces: string[];
  rlimitsApplied?: string[];
  isolationRing?: 0 | 1 | 2;
  sanitizersActive: string[];
  deterministicClockIso?: string;
  randomSeed?: number;
  memoryLimitMb: number;
  timeoutMs: number;
  runnerBinary: string;
}

export interface BugReportItem {
  id: string;
  testId: string;
  title: string;
  severity: BugSeverity;
  category: string;
  affectedFunction: string;
  dependencyImpact: string[];
  rootCause: string;
  reproductionSteps: string[];
  failingInput: string;
  observedBehavior: string;
  expectedBehavior: string;
  recommendedPatch: string;
  fullPatchedFunction?: string;
  confidenceNote: string;
}

export interface PatchVerificationResult {
  bugId: string;
  verified: boolean;
  beforePassed: number;
  beforeFailed: number;
  afterPassed: number;
  afterFailed: number;
  gate1CounterExampleFixed?: boolean;
  gate2RegressionSuitePassed?: boolean;
  gate3DifferentialFuzzPassed?: boolean;
  differentialFuzzExecs?: number;
  differentialFuzzNewFailures?: number;
  afterCoverage?: CoverageReport;
  rawOutput: string;
  durationMs: number;
  patchedSourceCode: string;
}

export interface SandboxProvisionStep {
  step: string;
  detail: string;
  status: 'done' | 'skipped' | 'failed';
  durationMs: number;
}

export type ProviderApiFormat = 'google' | 'openai-compatible' | 'anthropic';

export interface LlmModelInfo {
  id: string;
  name: string;
  contextWindow: number;
  maxOutput: number;
  capabilities: {
    reasoning: boolean;
    code: boolean;
    structuredOutput: boolean;
    local?: boolean;
  };
  tier: 'flagship' | 'fast' | 'open-weight' | 'local';
  releaseDate?: string;
}

export interface LlmProviderInfo {
  id: string;
  rank: number;
  name: string;
  category: 'frontier' | 'inference' | 'aggregator' | 'cloud' | 'local';
  apiFormat: ProviderApiFormat;
  baseUrl: string;
  envVar: string;
  docsUrl: string;
  configured?: boolean;
  models: LlmModelInfo[];
}

export interface StaticCodeMetrics {
  totalLines: number;
  nonEmptyLines: number;
  branchCount: number;
  cyclomaticComplexity: number;
  riskHotspots: Array<{ line: number; label: string }>;
}

export interface CveFinding {
  cveId: string;
  packageName: string;
  ecosystem: string;
  installedVersion?: string;
  fixedVersion?: string;
  severity: BugSeverity;
  cvssScore?: number;
  certainty: 'confirmed' | 'probable' | 'cwe_analogue';
  cweIds: string[];
  summary: string;
  codeComparison: string;
  references: string[];
  sourceEngine: 'osv' | 'nvd' | 'firecrawl' | 'llm_heuristic';
}

export interface AuditDiagramNode {
  id: string;
  label: string;
  kind: string;
  status?: 'entry' | 'hop' | 'vulnerable' | 'sink' | 'guarded' | 'fixed';
  detail?: string;
  lineRef?: string;
}

export interface AuditDiagramEdge {
  from: string;
  to: string;
  label: string;
  critical?: boolean;
}

export interface AuditDiagramSequenceStep {
  from: string;
  to: string;
  label: string;
  kind: 'call' | 'response' | 'fault' | 'crash' | 'guard';
}

export interface AuditDiagram {
  id: string;
  kind: 'source_to_sink' | 'sequence' | 'state_comparison';
  title: string;
  subtitle: string;
  mermaidCode: string;
  nodes: AuditDiagramNode[];
  edges: AuditDiagramEdge[];
  sequenceSteps?: AuditDiagramSequenceStep[];
}

export type AuditLimitationScope =
  | 'sandbox'
  | 'binary'
  | 'cve'
  | 'deepweb'
  | 'llm'
  | 'coverage'
  | 'web'
  | 'mcp';

export type AuditLimitationSeverity = 'bloque' | 'partiel' | 'degrade';

export interface AuditLimitation {
  id: string;
  scope: AuditLimitationScope;
  severity: AuditLimitationSeverity;
  title: string;
  whatWasDone: string;
  whatCouldNotBeDone: string;
  reason: string;
  suggestedWorkaround?: string;
}

export interface WebProbeFinding {
  id: string;
  method: string;
  path: string;
  probeKind: string;
  statusCode: number;
  vulnerable: boolean;
  detail: string;
  responseExcerpt?: string;
}

export interface WebProbeReport {
  booted: boolean;
  framework: string;
  targetUrl?: string;
  routesDiscovered: number;
  probesExecuted: number;
  findings: WebProbeFinding[];
  honestNote: string;
}

export interface CveScanMeta {
  ecosystemsDetected: string[];
  versionedPackagesCount: number;
  unpinnedPackagesCount: number;
  osvQueried: boolean;
  osvReachable: boolean;
  nvdQueried: boolean;
  nvdReachable: boolean;
  deepWebEngine: string;
  honestNote?: string;
}

export type WorkerCapabilityId =
  | 'rust'
  | 'go'
  | 'java'
  | 'php'
  | 'csharp'
  | 'qemu_aarch64'
  | 'qemu_arm'
  | 'qemu_riscv64'
  | 'qemu_mips'
  | 'qemu_ppc'
  | 'qemu_s390x'
  | 'qemu_system'
  | 'pwn_tools'
  | 'aflpp'
  | 'ghidra'
  | 'playwright'
  | 'firecrawl'
  | 'wine'
  | 'android_jvm'
  | 'pe_extract'
  | 'tool_install';

export interface WorkerNodeRecord {
  id: string;
  name: string;
  hostname: string;
  platform: string;
  status: 'online' | 'busy' | 'offline';
  capabilities: WorkerCapabilityId[];
  versions: Record<string, string>;
  lastHeartbeatAt: string;
  registeredAt: string;
  activeJobId?: string | null;
}

export type WorkerJobKind =
  | 'toolchain_test'
  | 'qemu_exec'
  | 'ghidra_decompile'
  | 'playwright_crawl'
  | 'wine_pe'
  | 'android_apk'
  | 'pwn_analysis'
  | 'kernel_analysis'
  | 'heap_analysis'
  | 'afl_fuzz'
  | 'xref_surface'
  | 'diff_binaries'
  | 'differential_test'
  | 'pe_extract'
  | 'tool_install';

export type WorkerJobStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';

export interface GhidraStackSlot {
  name: string;
  dataType: string;
  stackOffset: number;
  size: number;
  isParameter: boolean;
}

export interface GhidraStringEntry {
  address: string;
  value: string;
  refCount: number;
}

export interface GhidraGlobalEntry {
  name: string;
  address: string;
  size: number;
  dataType: string;
}

export interface GhidraDecompiledFunction {
  name: string;
  address: string;
  signature: string;
  size?: number;
  pseudoC: string;
  stackFrame?: GhidraStackSlot[];
  calledFunctions?: string[];
  callers?: string[];
  referencedStrings?: string[];
}

export interface PlaywrightScreenshotMeta {
  url: string;
  title: string;
  status: number;
  consoleErrors: number;
}

export interface WorkerJobResult {
  summary: string;
  exitCode: number | null;
  durationMs: number;
  executedTools: string[];
  pseudoC?: string;
  decompiledFunctions?: GhidraDecompiledFunction[];
  ghidraStrings?: GhidraStringEntry[];
  ghidraGlobals?: GhidraGlobalEntry[];
  ghidraCacheHit?: boolean;
  renamesApplied?: string[];
  testResults?: ExecutedTestResult[];
  webFindings?: WebProbeFinding[];
  screenshotsMeta?: PlaywrightScreenshotMeta[];
  stdout: string;
  stderr: string;
  limitations?: string[];
}

export interface WorkerJobRecord {
  id: string;
  auditId: string;
  projectName: string;
  kind: WorkerJobKind;
  targetFunction: string;
  language: SupportedLanguage;
  status: WorkerJobStatus;
  assignedWorkerId?: string | null;
  assignedWorkerName?: string | null;
  requiredCapabilities: WorkerCapabilityId[];
  payloadSummary: string;
  stagingUrl?: string;
  createdAt: string;
  startedAt?: string | null;
  finishedAt?: string | null;
  result?: WorkerJobResult;
  error?: string | null;
}

export interface ConsolidatedVerdictSummary {
  system1Status: 'completed' | 'partial';
  system2Status: 'none' | 'queued' | 'running' | 'completed' | 'partial_failed';
  combinedPassed: number;
  combinedFailed: number;
  ghidraDecompiledCount: number;
  playwrightFindingsCount: number;
  resolvedLimitationIds: string[];
  updatedAt: string;
}

export interface AuditRunResult {
  id: string;
  projectName: string;
  createdAt: string;
  language: SupportedLanguage;
  profile: AuditProfile;
  providerId: string;
  modelId: string;
  subagentProviderId?: string;
  subagentModelId?: string;
  targetFunction: string;
  suspicionNotes: string;
  sourceCode: string;
  architectureRaw: string;
  parsedArchitecture: ArchitectureContext;
  astSlice?: AstSliceResult;
  fuzzReport?: FuzzCampaignReport;
  toolResearch?: ToolResearchReport;
  sandboxCommands?: SandboxCommandTrace[];
  subagentTasks?: SubagentTaskReport[];
  llmContextStats?: {
    fullArtifactBytes: number;
    sliceSentBytes: number;
    reductionPct: number;
  };
  persistedToSqlite?: boolean;
  casArtifacts?: Array<{ kind: string; sha256: string; sizeBytes: number }>;
  gpsTraces?: GpsQueryTrace[];
  binaryInspection?: BinaryInspectionSummary;
  sandboxOptions?: SandboxExecutionOptions;
  sandboxToolsInstalled: string[];
  provisionSteps: SandboxProvisionStep[];
  isolation?: SandboxIsolationMeta;
  coverage?: CoverageReport;
  mutationReport?: MutationReport;
  generatedTestCode: string;
  scenarios: TestScenario[];
  testResults: ExecutedTestResult[];
  bugReports: BugReportItem[];
  patchVerifications?: Record<string, PatchVerificationResult>;
  cveFindings?: CveFinding[];
  cveScanMeta?: CveScanMeta;
  webProbeReport?: WebProbeReport;
  diagrams?: AuditDiagram[];
  limitations?: AuditLimitation[];
  workerJobs?: WorkerJobRecord[];
  consolidatedVerdict?: ConsolidatedVerdictSummary;
  deepWebSources?: WebGroundingSource[];
  workspaceProjectId?: string;
  workspaceNodeId?: string;
  executiveSummary: string;
  rawRunnerOutput: string;
  exitCode: number | null;
  totalDurationMs: number;
}

export interface PresetProject {
  id: string;
  name: string;
  shortDesc: string;
  language: SupportedLanguage;
  targetFunction: string;
  suspicionNotes: string;
  sourceCode: string;
  architectureRaw: string;
  binaryPresetId?: string;
}

export interface AuditPipelineProgress {
  stage: 'architecture' | 'generation' | 'provisioning' | 'execution' | 'analysis' | 'complete' | 'error';
  message: string;
  detail?: string;
}

export interface JediSandboxPreferences {
  blockNetwork: boolean;
  enableLoopbackMock: boolean;
  enableSanitizers: boolean;
  isolationRing: 0 | 1 | 2;
  faultInjectionMode: 'none' | 'timeout_or_error' | 'corrupt_payload' | 'stale_read';
  randomSeed: number;
  maxCpuSec: number;
  maxProcesses: number;
  maxFileSizeMb: number;
  fuzzBudgetMs: number;
  fuzzMaxExecutions: number;
  allowToolInstall: boolean;
  offlineOnly: boolean;
}

export interface JediWorkerPreferences {
  controlUrlHint: string;
  defaultWorkerName: string;
  defaultStagingUrl: string;
}

export interface JediRuntimePreferences {
  ollamaBaseUrl: string;
  sandbox: JediSandboxPreferences;
  worker: JediWorkerPreferences;
  updatedAt?: string;
}
